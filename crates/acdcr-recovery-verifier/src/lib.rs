// SPDX-License-Identifier: Apache-2.0
//! Monotonic Out-of-Band Containment State Machine (`ACDCR-SPEC-00`, `ACDCR-SPEC-05`,
//! `ACDCR-SPEC-12`, & `SPEC-CHAIN-006`) and Content-Addressed Pre-Taint Recovery Primitives (`SPEC-REC-001`).

pub mod v2_workspace;
pub use v2_workspace::{
    append_v2_containment_transition, attest_v2_recovered_bundle, attest_workspace_commit_v2,
    attest_workspace_commit_v2_with_registry, authorize_v2_recovery_bundle,
    authorize_v2_recovery_bundle_with_registry, inspect_and_enforce_v2_commit_crash_window,
    parse_and_verify_v2_recovery_authorization, CrashWindowLowerdirMatch,
    CrashWindowReconciliationDiagnostics, V2RecoveryAuthResult, V2RecoveryAuthorization,
    V2RecoveryRequest, WorkspaceCommitAttestationResult,
};

use acdcr_broker::{AcdcrBroker, HydratedContainmentState};
use acdcr_custody::{
    validate_local_seed_assurance, CustodyKeyRegistry, CustodyRegistryHwm,
};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder, EvidenceLogBuilderV2};
use acdcr_evidence::{
    compute_record_hash, parse_anchor_head_for_verifier, verify_bundle_inputs, BundleRawInputs,
    EventType, ExitCode, TrustDomain, SPEC_VERSION,
};
use acdcr_jcs::{
    parse_restricted_jcs, parse_wire_canonical_doc, parse_wire_canonical_ndjson,
    to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES, MAX_SAFE_INT,
};
use acdcr_supervisor::{validate_scope_id, OsSupervisor, SupervisorSpawnGrant};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GENESIS_STATE_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const AGENT_REGISTRATION_FILE: &str = "agent_registration.jcs.json";
const CONTAINMENT_LEDGER_FILE: &str = "containment_ledger.jcs.ndjson";
const CONTAINMENT_HEAD_FILE: &str = "containment_head.jcs.json";
const CONSUMED_RECOVERIES_FILE: &str = "consumed_recoveries.jcs.ndjson";
const CUSTODY_REGISTRY_HWM_FILE: &str = "custody_registry_hwm.jcs.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum MonotonicState {
    Init = 0,
    Running = 1,
    Held = 2,
    Frozen = 3,
    Snapshotted = 4,
    TornDown = 5,
    Recovered = 6,
}

impl MonotonicState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Init => "INIT",
            Self::Running => "RUNNING",
            Self::Held => "HELD",
            Self::Frozen => "FROZEN",
            Self::Snapshotted => "SNAPSHOTTED",
            Self::TornDown => "TORN_DOWN",
            Self::Recovered => "RECOVERED",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "INIT" => Some(Self::Init),
            "RUNNING" => Some(Self::Running),
            "HELD" => Some(Self::Held),
            "FROZEN" => Some(Self::Frozen),
            "SNAPSHOTTED" => Some(Self::Snapshotted),
            "TORN_DOWN" => Some(Self::TornDown),
            "RECOVERED" => Some(Self::Recovered),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SixStepContainmentReceipt {
    pub step1_gate_closed_ack: bool,
    pub step2_lease_revoked: bool,
    pub step3_os_frozen: bool,
    pub step4_isolation_verified: bool,
    pub step5_snapshot_sha256: String,
    pub step6_torn_down: bool,
}

#[derive(Debug, Clone)]
pub struct StagedContainmentTimestamps {
    pub held_at_unix_ms: i64,
    pub held_at_mono_ns: i64,
    pub frozen_observed_unix_ms: i64,
    pub frozen_observed_mono_ns: i64,
    pub snapshot_captured_unix_ms: i64,
    pub snapshot_captured_mono_ns: i64,
    pub teardown_completed_unix_ms: i64,
    pub teardown_completed_mono_ns: i64,
    pub cgroup_events_raw: String,
    pub agent_process_alive_at_freeze: bool,
    pub snapshot_sha256: String,
    pub step1_gate_closed_ack: bool,
    pub step2_lease_revoked: bool,
    pub step3_os_frozen: bool,
    pub step4_isolation_verified: bool,
    pub step6_torn_down: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconstructedContainment {
    pub agent_id: String,
    pub state: MonotonicState,
    pub persisted_head_state: Option<MonotonicState>,
    pub containment_epoch: i64,
    pub quarantined: bool,
    pub registered: bool,
    pub head_ledger_seq: Option<i64>,
    pub head_state_hash: String,
    pub active_run_id: Option<String>,
    pub integrity_compromised: bool,
    pub failure_reason: Option<String>,
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn verifying_key_from_hex(pub_hex: &str) -> Result<VerifyingKey, String> {
    if !is_lower_hex_len(pub_hex, 64) {
        return Err("expected 64-char lowercase hex Ed25519 public key".to_string());
    }
    let bytes = hex::decode(pub_hex).map_err(|_| "invalid Ed25519 public key hex".to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Ed25519 public key must be 32 bytes".to_string())?;
    let vk = VerifyingKey::from_bytes(&arr)
        .map_err(|_| "invalid Ed25519 public key bytes".to_string())?;
    if vk.is_weak() {
        return Err("weak Ed25519 verifying key rejected".to_string());
    }
    Ok(vk)
}

fn verify_strict_ed25519(
    vk: &VerifyingKey,
    msg: &[u8],
    sig_hex: &str,
    ctx: &str,
) -> Result<(), String> {
    if vk.is_weak() {
        return Err(format!("{ctx}: weak Ed25519 verifying key rejected"));
    }
    if !is_lower_hex_len(sig_hex, 128) {
        return Err(format!("{ctx}: expected 128-char lowercase hex signature"));
    }
    let sig_vec = hex::decode(sig_hex).map_err(|_| format!("{ctx}: invalid signature hex"))?;
    let sig_arr: [u8; 64] = sig_vec
        .try_into()
        .map_err(|_| format!("{ctx}: signature length != 64"))?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig)
        .map_err(|_| format!("{ctx}: Ed25519 strict signature verification failed"))
}

fn get_exact_object<'a>(
    val: &'a JcsValue,
    expected_keys: &[&str],
    ctx: &str,
) -> Result<HashMap<&'a str, &'a JcsValue>, String> {
    let entries = val
        .as_object()
        .ok_or_else(|| format!("{ctx}: expected JSON object"))?;
    let allowed: HashSet<&str> = expected_keys.iter().copied().collect();
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if !allowed.contains(k.as_str()) {
            return Err(format!("{ctx}: unknown field '{k}'"));
        }
        map.insert(k.as_str(), v);
    }
    for &req in expected_keys {
        if !map.contains_key(req) {
            return Err(format!("{ctx}: missing required field '{req}'"));
        }
    }
    Ok(map)
}

fn req_nonempty_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, String> {
    let s = map
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{ctx}.{field}: expected string"))?;
    if s.is_empty() {
        return Err(format!("{ctx}.{field}: string must not be empty"));
    }
    Ok(s)
}

fn req_spec_version(map: &HashMap<&str, &JcsValue>, ctx: &str) -> Result<(), String> {
    let sv = req_nonempty_str(map, "spec_version", ctx)?;
    if sv != SPEC_VERSION {
        return Err(format!(
            "{ctx}.spec_version: expected '{SPEC_VERSION}', got '{sv}'"
        ));
    }
    Ok(())
}

fn req_int_min(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    min_val: i64,
    ctx: &str,
) -> Result<i64, String> {
    let n = map
        .get(field)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| format!("{ctx}.{field}: expected integer"))?;
    if n < min_val || n > MAX_SAFE_INT {
        return Err(format!(
            "{ctx}.{field}: integer {n} out of range [{min_val}, {MAX_SAFE_INT}]"
        ));
    }
    Ok(n)
}

fn req_hex<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    len: usize,
    ctx: &str,
) -> Result<&'a str, String> {
    let s = map
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("{ctx}.{field}: expected hex string"))?;
    if !is_lower_hex_len(s, len) {
        return Err(format!(
            "{ctx}.{field}: expected {len}-char lowercase hex"
        ));
    }
    Ok(s)
}

fn without_fields(val: &JcsValue, omit: &[&str]) -> JcsValue {
    let entries = val.as_object().expect("already validated as object");
    let filtered: Vec<(String, JcsValue)> = entries
        .iter()
        .filter(|(k, _)| !omit.contains(&k.as_str()))
        .cloned()
        .collect();
    JcsValue::Object(filtered)
}

fn compute_containment_state_hash(unsigned_record: &JcsValue) -> Result<String, String> {
    let jcs_bytes = to_canonical_bytes(unsigned_record).map_err(|e| e.to_string())?;
    let mut hasher = Sha256::new();
    hasher.update(b"ACDCR-CONTAINMENT-RECORD-V1\0");
    hasher.update(&jcs_bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn containment_record_signing_message(state_hash: &str) -> Vec<u8> {
    let mut msg = Vec::with_capacity(27 + state_hash.len());
    msg.extend_from_slice(b"ACDCR-CONTAINMENT-STATE-V1\0");
    msg.extend_from_slice(state_hash.as_bytes());
    msg
}

fn containment_head_signing_message(unsigned_head: &JcsValue) -> Result<Vec<u8>, String> {
    let head_bytes = to_canonical_bytes(unsigned_head).map_err(|e| e.to_string())?;
    let mut msg = Vec::with_capacity(26 + head_bytes.len());
    msg.extend_from_slice(b"ACDCR-CONTAINMENT-HEAD-V1\0");
    msg.extend_from_slice(&head_bytes);
    Ok(msg)
}

/// Validates that `path` exists and is a regular non-symlink directory (`lstat`).
pub fn validate_non_symlink_dir(path: &Path) -> Result<(), String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat directory '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "path '{}' must be a regular directory (not symlink)",
            path.display()
        ));
    }
    Ok(())
}

/// Loads the off-host sealed `recovery_verifier` Ed25519 seed strictly (`SPEC-REC-002(2)`):
/// `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`, `(mode & 0o077) == 0` on
/// POSIX, canonical path strictly outside `/var/lib/acdcr`, exact 32 bytes, non-weak key,
/// `off_host_sealed = true`.
pub fn load_sealed_recovery_signer(key_id: &str, seed_path: &Path) -> Result<DomainSigner, String> {
    if key_id.is_empty() {
        return Err("sealed recovery signer key_id must not be empty".to_string());
    }
    let lmeta = fs::symlink_metadata(seed_path)
        .map_err(|e| format!("lstat sealed seed '{}': {e}", seed_path.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular sealed seed '{}'",
            seed_path.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(seed_path)
        .map_err(|e| format!("open sealed seed '{}': {e}", seed_path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat sealed seed '{}': {e}", seed_path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "fstat sealed seed '{}' is not a regular file",
            seed_path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = fmeta.mode();
        if (mode & 0o077) != 0 {
            return Err(format!(
                "sealed seed '{}' has permissive group/other mode 0o{:o} (must have mode & 0o077 == 0)",
                seed_path.display(),
                mode & 0o777
            ));
        }
    }

    let canon_seed = fs::canonicalize(seed_path)
        .map_err(|e| format!("canonicalize sealed seed '{}': {e}", seed_path.display()))?;
    let forbidden_host_custody = Path::new("/var/lib/acdcr");
    if canon_seed.starts_with(forbidden_host_custody) {
        return Err(format!(
            "sealed seed '{}' resolves inside forbidden host custody dir '/var/lib/acdcr' (SPEC-CUST-001(4))",
            canon_seed.display()
        ));
    }
    if let Ok(canon_forbidden) = fs::canonicalize(forbidden_host_custody) {
        if canon_seed.starts_with(&canon_forbidden) {
            return Err(format!(
                "sealed seed '{}' resolves inside forbidden host custody dir '{}' (SPEC-CUST-001(4))",
                canon_seed.display(),
                canon_forbidden.display()
            ));
        }
    }

    let mut buf = Vec::new();
    file.take(33)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read sealed seed '{}': {e}", seed_path.display()))?;
    let seed_arr: [u8; 32] = buf.try_into().map_err(|v: Vec<u8>| {
        format!(
            "sealed seed '{}' must be exactly 32 bytes (got {} bytes)",
            seed_path.display(),
            if v.len() > 32 { ">32".to_string() } else { v.len().to_string() }
        )
    })?;

    let signer = DomainSigner::from_seed(key_id, TrustDomain::RecoveryVerifier, seed_arr, true);
    let _vk = verifying_key_from_hex(&signer.public_key_hex())?;
    Ok(signer)
}

/// Computes `pre_recovery_bundle_sha256` per `SPEC-REC-002(4)`.
pub fn compute_pre_recovery_bundle_sha256(
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
) -> String {
    let man_hex = hex::encode(Sha256::digest(manifest_bytes));
    let ev_hex = hex::encode(Sha256::digest(events_bytes));
    let ch_hex = hex::encode(Sha256::digest(chain_head_bytes));
    let mut hasher = Sha256::new();
    hasher.update(b"ACDCR-PRERECOVERY-BUNDLE-V1\0");
    hasher.update(man_hex.as_bytes());
    hasher.update(b"\0");
    hasher.update(ev_hex.as_bytes());
    hasher.update(b"\0");
    hasher.update(ch_hex.as_bytes());
    hex::encode(hasher.finalize())
}

/// Strict four-step atomic file replacement:
/// `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`.
pub fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let raw_parent = target_path
        .parent()
        .ok_or_else(|| format!("target_path '{}' missing parent directory", target_path.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    fs::create_dir_all(parent)
        .map_err(|e| format!("create_dir_all '{}': {e}", parent.display()))?;
    validate_non_symlink_dir(parent)?;

    let fname = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename '{}'", target_path.display()))?;
    let temp_path = parent.join(format!(".{fname}.tmp.{}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let write_res: Result<(), String> = (|| {
        let mut temp_file = opts
            .open(&temp_path)
            .map_err(|e| format!("open temp '{}': {e}", temp_path.display()))?;
        let tmeta = temp_file
            .metadata()
            .map_err(|e| format!("fstat temp '{}': {e}", temp_path.display()))?;
        if !tmeta.is_file() {
            return Err(format!(
                "temp path '{}' is not a regular file",
                temp_path.display()
            ));
        }
        temp_file
            .write_all(bytes)
            .map_err(|e| format!("write temp '{}': {e}", temp_path.display()))?;
        temp_file
            .sync_all()
            .map_err(|e| format!("fsync temp '{}': {e}", temp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }

    fs::rename(&temp_path, target_path).map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        format!(
            "rename '{}' -> '{}': {e}",
            temp_path.display(),
            target_path.display()
        )
    })?;

    let parent_dir = fs::File::open(parent)
        .map_err(|e| format!("open parent dir '{}' for fsync: {e}", parent.display()))?;
    parent_dir
        .sync_all()
        .map_err(|e| format!("fsync parent dir '{}': {e}", parent.display()))?;
    Ok(())
}

fn append_ledger_line_durable(
    state_dir: &Path,
    ledger_path: &Path,
    line: &[u8],
) -> Result<(), String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("create_dir_all '{}': {e}", state_dir.display()))?;
    let dir_meta = fs::symlink_metadata(state_dir)
        .map_err(|e| format!("lstat state_dir '{}': {e}", state_dir.display()))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(format!(
            "state_dir '{}' must be a regular directory",
            state_dir.display()
        ));
    }

    let newly_created = match fs::symlink_metadata(ledger_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "ledger path '{}' is symlink or non-regular file",
                    ledger_path.display()
                ));
            }
            false
        }
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(e) => {
            return Err(format!("lstat ledger '{}': {e}", ledger_path.display()));
        }
    };

    let mut opts = fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts
        .open(ledger_path)
        .map_err(|e| format!("open ledger '{}': {e}", ledger_path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat ledger '{}': {e}", ledger_path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "ledger '{}' is not a regular file",
            ledger_path.display()
        ));
    }
    file.write_all(line)
        .map_err(|e| format!("write ledger '{}': {e}", ledger_path.display()))?;
    file.sync_all()
        .map_err(|e| format!("fsync ledger '{}': {e}", ledger_path.display()))?;
    drop(file);

    if newly_created {
        let dir_handle = fs::File::open(state_dir)
            .map_err(|e| format!("open state_dir '{}' for fsync: {e}", state_dir.display()))?;
        dir_handle
            .sync_all()
            .map_err(|e| format!("fsync state_dir '{}': {e}", state_dir.display()))?;
    }
    Ok(())
}

/// Safe bounded regular-file read (`lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat` + `LIMIT + 1`).
pub fn read_bounded_regular_file_strict(path: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| format!("lstat '{}': {e}", path.display()))?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(format!(
            "refusing symlink or non-regular file '{}'",
            path.display()
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open '{}': {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat '{}': {e}", path.display()))?;
    if !fmeta.is_file() {
        return Err(format!("fstat '{}' is not a regular file", path.display()));
    }

    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds bounded limit of {max_bytes} bytes",
            path.display()
        ));
    }
    Ok(buf)
}

#[derive(Debug)]
struct VerifiedLedgerRecord {
    run_id: String,
    containment_epoch: i64,
    ledger_seq: i64,
    to_state: MonotonicState,
    state_hash: String,
}

pub fn check_regular_file_existence(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "'{}' is a symlink or non-regular file",
                    path.display()
                ));
            }
            Ok(true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("lstat '{}': {e}", path.display())),
    }
}

fn inspect_bundle_containment_log(
    raw_events: &[u8],
) -> Result<(Option<MonotonicState>, bool), String> {
    if raw_events.is_empty() {
        return Ok((None, false));
    }
    let mut bundle_prev_state: Option<MonotonicState> = None;
    let mut attested_in_torn_down = false;
    let body = raw_events.strip_suffix(b"\n").unwrap_or(raw_events);
    for (idx, line) in body.split(|&b| b == b'\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let val = parse_restricted_jcs(line)
            .map_err(|e| format!("bundle event line {idx} parse failed: {e}"))?;
        let obj = val
            .as_object()
            .ok_or_else(|| format!("bundle event line {idx} is not object"))?;
        let ev_type = obj
            .iter()
            .find(|(k, _)| k == "event_type")
            .and_then(|(_, v)| v.as_str())
            .unwrap_or("");
        if ev_type == "CONTAINMENT_STATE_TRANSITION" {
            let payload = obj
                .iter()
                .find(|(k, _)| k == "payload")
                .and_then(|(_, v)| v.as_object())
                .ok_or_else(|| format!("bundle event line {idx} missing payload object"))?;
            let to_s = payload
                .iter()
                .find(|(k, _)| k == "to_state")
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| format!("bundle event line {idx} missing to_state"))?;
            let to_st = MonotonicState::from_str(to_s)
                .ok_or_else(|| format!("bundle event line {idx} invalid to_state '{to_s}'"))?;
            bundle_prev_state = Some(to_st);
            if to_st != MonotonicState::TornDown {
                attested_in_torn_down = false;
            }
        } else if ev_type == "RECOVERY_ATTESTATION"
            && bundle_prev_state == Some(MonotonicState::TornDown)
        {
            attested_in_torn_down = true;
        }
    }
    Ok((bundle_prev_state, attested_in_torn_down))
}

enum LedgerKeyResolver<'a> {
    Pinned {
        key_id: &'a str,
        vk: &'a VerifyingKey,
    },
    Registry(&'a CustodyKeyRegistry),
}

impl<'a> LedgerKeyResolver<'a> {
    fn resolve_key(
        &self,
        record_key_id: &str,
        epoch: i64,
        ts_unix_ms: i64,
        ctx: &str,
    ) -> Result<VerifyingKey, String> {
        match self {
            Self::Pinned { key_id, vk } => {
                if record_key_id != *key_id {
                    return Err(format!(
                        "{ctx}.signer_key_id '{record_key_id}' != trusted '{key_id}'"
                    ));
                }
                Ok(**vk)
            }
            Self::Registry(reg) => reg
                .authorize_verification_key(
                    record_key_id,
                    TrustDomain::ContainmentController,
                    epoch,
                    ts_unix_ms,
                    false,
                )
                .map_err(|e| format!("{ctx}: {e}")),
        }
    }
}

/// Out-of-band Containment Controller persisting signed append-only state; unknown, missing,
/// or inconsistent state resolves fail-closed to `FROZEN`.
pub struct ContainmentController {
    containment_signer: DomainSigner,
    trusted_vk: VerifyingKey,
    custody_registry: Option<CustodyKeyRegistry>,
    state_dir: PathBuf,
    agent_id: String,
    active_run_id: String,
    state: MonotonicState,
    persisted_ledger_state: Option<MonotonicState>,
    containment_epoch: i64,
    quarantined: bool,
    registered: bool,
    next_ledger_seq: i64,
    head_state_hash: String,
    ledger_bytes_cache: Vec<u8>,
    clock_override_unix_ms: Option<i64>,
    integrity_compromised: bool,
}

impl ContainmentController {
    /// Reads and cryptographically verifies persisted containment state in `state_dir`;
    /// unknown, corrupted, tampered, or inconsistent state resolves fail-closed to `FROZEN`.
    pub fn resolve_persisted_state_fail_closed(
        state_dir: &Path,
        expected_agent_id: &str,
        trusted_key_id: &str,
        trusted_vk: &VerifyingKey,
    ) -> MonotonicState {
        Self::reconstruct_state_fail_closed(
            state_dir,
            expected_agent_id,
            trusted_key_id,
            trusted_vk,
        )
        .state
    }

    /// Reconstructs and cryptographically verifies containment state from `<state_dir>/`
    /// (`SPEC-CONT-001` & `SPEC-CONT-002`).
    pub fn reconstruct_state_fail_closed(
        state_dir: &Path,
        expected_agent_id: &str,
        trusted_key_id: &str,
        trusted_vk: &VerifyingKey,
    ) -> ReconstructedContainment {
        if trusted_key_id.is_empty() || trusted_vk.is_weak() {
            return ReconstructedContainment {
                agent_id: expected_agent_id.to_string(),
                state: MonotonicState::Frozen,
                persisted_head_state: None,
                containment_epoch: 1,
                quarantined: true,
                registered: true,
                head_ledger_seq: None,
                head_state_hash: GENESIS_STATE_HASH.to_string(),
                active_run_id: None,
                integrity_compromised: true,
                failure_reason: Some(
                    "invalid expected_agent_id, trusted_key_id, or weak Ed25519 key".to_string(),
                ),
            };
        }
        Self::reconstruct_state_internal(
            state_dir,
            expected_agent_id,
            LedgerKeyResolver::Pinned {
                key_id: trusted_key_id,
                vk: trusted_vk,
            },
        )
    }

    /// Reconstructs and cryptographically verifies containment state across rotated
    /// `containment_controller` keys using `CustodyKeyRegistry` and `custody_registry_hwm.jcs.json`
    /// (`SPEC-CUST-003(2)`, `SPEC-CUST-005(1)`, `SPEC-CUST-006`).
    pub fn reconstruct_state_with_registry_fail_closed(
        state_dir: &Path,
        expected_agent_id: &str,
        registry: &CustodyKeyRegistry,
    ) -> ReconstructedContainment {
        Self::reconstruct_state_internal(
            state_dir,
            expected_agent_id,
            LedgerKeyResolver::Registry(registry),
        )
    }

    fn reconstruct_state_internal(
        state_dir: &Path,
        expected_agent_id: &str,
        resolver: LedgerKeyResolver<'_>,
    ) -> ReconstructedContainment {
        let fail_closed = |reason: String| ReconstructedContainment {
            agent_id: expected_agent_id.to_string(),
            state: MonotonicState::Frozen,
            persisted_head_state: None,
            containment_epoch: 1,
            quarantined: true,
            registered: true,
            head_ledger_seq: None,
            head_state_hash: GENESIS_STATE_HASH.to_string(),
            active_run_id: None,
            integrity_compromised: true,
            failure_reason: Some(reason),
        };

        if expected_agent_id.is_empty() {
            return fail_closed(
                "invalid expected_agent_id, trusted_key_id, or weak Ed25519 key".to_string(),
            );
        }

        let reg_sha_opt = if let LedgerKeyResolver::Registry(registry) = resolver {
            if let Err(e) = CustodyKeyRegistry::verify_monotonic_update(registry, registry) {
                return fail_closed(format!("custody registry validation failed: {e}"));
            }
            match registry.canonical_sha256() {
                Ok(sha) => Some((registry, sha)),
                Err(e) => return fail_closed(format!("custody registry sha256 failed: {e}")),
            }
        } else {
            None
        };

        let reg_path = state_dir.join(AGENT_REGISTRATION_FILE);
        let ledger_path = state_dir.join(CONTAINMENT_LEDGER_FILE);
        let head_path = state_dir.join(CONTAINMENT_HEAD_FILE);

        match fs::symlink_metadata(state_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return fail_closed(format!(
                        "state_dir '{}' is a symlink or non-directory",
                        state_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return ReconstructedContainment {
                    agent_id: expected_agent_id.to_string(),
                    state: MonotonicState::Init,
                    persisted_head_state: None,
                    containment_epoch: 1,
                    quarantined: false,
                    registered: false,
                    head_ledger_seq: None,
                    head_state_hash: GENESIS_STATE_HASH.to_string(),
                    active_run_id: None,
                    integrity_compromised: false,
                    failure_reason: None,
                };
            }
            Err(e) => {
                return fail_closed(format!(
                    "lstat state_dir '{}': {e}",
                    state_dir.display()
                ));
            }
        }

        if let Some((registry, ref reg_sha)) = reg_sha_opt {
            let hwm_path = state_dir.join(CUSTODY_REGISTRY_HWM_FILE);
            match CustodyRegistryHwm::load_strict(&hwm_path) {
                Ok(Some(hwm)) => {
                    if let Err(e) = hwm.check_registry(registry, reg_sha) {
                        return fail_closed(format!("CUSTODY_HWM_REJECTED: {e}"));
                    }
                }
                Ok(None) => {}
                Err(e) => return fail_closed(format!("CUSTODY_HWM_ERROR: {e}")),
            }
        }

        let reg_exists = match check_regular_file_existence(&reg_path) {
            Ok(b) => b,
            Err(e) => return fail_closed(e),
        };
        let ledger_exists = match check_regular_file_existence(&ledger_path) {
            Ok(b) => b,
            Err(e) => return fail_closed(e),
        };
        let head_exists = match check_regular_file_existence(&head_path) {
            Ok(b) => b,
            Err(e) => return fail_closed(e),
        };

        if !reg_exists && !ledger_exists && !head_exists {
            return ReconstructedContainment {
                agent_id: expected_agent_id.to_string(),
                state: MonotonicState::Init,
                persisted_head_state: None,
                containment_epoch: 1,
                quarantined: false,
                registered: false,
                head_ledger_seq: None,
                head_state_hash: GENESIS_STATE_HASH.to_string(),
                active_run_id: None,
                integrity_compromised: false,
                failure_reason: None,
            };
        }

        if !(reg_exists && ledger_exists && head_exists) {
            return fail_closed(format!(
                "incomplete state_dir '{}' (registered={reg_exists}, ledger={ledger_exists}, head={head_exists})",
                state_dir.display()
            ));
        }

        // 1. Validate agent_registration.jcs.json (exact 3 fields)
        let reg_bytes = match read_bounded_regular_file_strict(&reg_path, MAX_ENCODED_DOC_BYTES) {
            Ok(b) => b,
            Err(e) => return fail_closed(e),
        };
        let reg_doc = match parse_wire_canonical_doc(&reg_bytes) {
            Ok(d) => d,
            Err(e) => return fail_closed(format!("agent_registration JCS error: {e}")),
        };
        let reg_map = match get_exact_object(
            &reg_doc,
            &["agent_id", "registered_at_unix_ms", "spec_version"],
            "agent_registration",
        ) {
            Ok(m) => m,
            Err(e) => return fail_closed(e),
        };
        if let Err(e) = req_spec_version(&reg_map, "agent_registration") {
            return fail_closed(e);
        }
        let reg_agent = match req_nonempty_str(&reg_map, "agent_id", "agent_registration") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        if reg_agent != expected_agent_id {
            return fail_closed(format!(
                "agent_registration.agent_id '{reg_agent}' != expected '{expected_agent_id}'"
            ));
        }
        if let Err(e) = req_int_min(&reg_map, "registered_at_unix_ms", 0, "agent_registration") {
            return fail_closed(e);
        }

        // 2. Validate containment_ledger.jcs.ndjson (exact 12 fields per line, 0..=head_seq)
        let ledger_bytes =
            match read_bounded_regular_file_strict(&ledger_path, MAX_ENCODED_NDJSON_BYTES) {
                Ok(b) => b,
                Err(e) => return fail_closed(e),
            };
        let ledger_vals = match parse_wire_canonical_ndjson(&ledger_bytes) {
            Ok(v) => v,
            Err(e) => return fail_closed(format!("containment_ledger JCS NDJSON error: {e}")),
        };
        if ledger_vals.is_empty() {
            return fail_closed(
                "containment_ledger is empty while containment_head exists".to_string(),
            );
        }

        let mut verified_records: Vec<VerifiedLedgerRecord> = Vec::with_capacity(ledger_vals.len());
        let mut expected_prev_hash = GENESIS_STATE_HASH.to_string();

        for (idx, val) in ledger_vals.iter().enumerate() {
            let ctx = format!("containment_ledger[{idx}]");
            let map = match get_exact_object(
                val,
                &[
                    "agent_id",
                    "containment_epoch",
                    "from_state",
                    "ledger_seq",
                    "prev_state_hash",
                    "run_id",
                    "signature",
                    "signer_key_id",
                    "spec_version",
                    "state_hash",
                    "timestamp_unix_ms",
                    "to_state",
                ],
                &ctx,
            ) {
                Ok(m) => m,
                Err(e) => return fail_closed(e),
            };
            if let Err(e) = req_spec_version(&map, &ctx) {
                return fail_closed(e);
            }
            let rec_agent = match req_nonempty_str(&map, "agent_id", &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };
            if rec_agent != expected_agent_id {
                return fail_closed(format!(
                    "{ctx}.agent_id '{rec_agent}' != expected '{expected_agent_id}'"
                ));
            }
            let run_id = match req_nonempty_str(&map, "run_id", &ctx) {
                Ok(s) => s.to_string(),
                Err(e) => return fail_closed(e),
            };
            let epoch = match req_int_min(&map, "containment_epoch", 1, &ctx) {
                Ok(n) => n,
                Err(e) => return fail_closed(e),
            };
            let seq = match req_int_min(&map, "ledger_seq", 0, &ctx) {
                Ok(n) => n,
                Err(e) => return fail_closed(e),
            };
            if seq != idx as i64 {
                return fail_closed(format!("{ctx}.ledger_seq {seq} != expected {idx}"));
            }
            let ts_ms = match req_int_min(&map, "timestamp_unix_ms", 0, &ctx) {
                Ok(t) => t,
                Err(e) => return fail_closed(e),
            };
            let from_str = match req_nonempty_str(&map, "from_state", &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };
            let from_state = match MonotonicState::from_str(from_str) {
                Some(st) => st,
                None => return fail_closed(format!("{ctx}.from_state invalid '{from_str}'")),
            };
            let to_str = match req_nonempty_str(&map, "to_state", &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };
            let to_state = match MonotonicState::from_str(to_str) {
                Some(st) => st,
                None => return fail_closed(format!("{ctx}.to_state invalid '{to_str}'")),
            };
            let prev_hash = match req_hex(&map, "prev_state_hash", 64, &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };
            if prev_hash != expected_prev_hash {
                return fail_closed(format!(
                    "{ctx}.prev_state_hash mismatch: expected '{expected_prev_hash}', got '{prev_hash}'"
                ));
            }
            let state_hash = match req_hex(&map, "state_hash", 64, &ctx) {
                Ok(s) => s.to_string(),
                Err(e) => return fail_closed(e),
            };
            let key_id = match req_nonempty_str(&map, "signer_key_id", &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };
            let record_vk = match resolver.resolve_key(key_id, epoch, ts_ms, &ctx) {
                Ok(vk) => vk,
                Err(e) => return fail_closed(e),
            };
            let sig_hex = match req_hex(&map, "signature", 128, &ctx) {
                Ok(s) => s,
                Err(e) => return fail_closed(e),
            };

            let unsigned_rec = without_fields(val, &["state_hash", "signature"]);
            let computed_hash = match compute_containment_state_hash(&unsigned_rec) {
                Ok(h) => h,
                Err(e) => return fail_closed(format!("{ctx} hash error: {e}")),
            };
            if computed_hash != state_hash {
                return fail_closed(format!(
                    "{ctx}.state_hash mismatch: computed '{computed_hash}', stored '{state_hash}'"
                ));
            }
            let sig_msg = containment_record_signing_message(&state_hash);
            if let Err(e) = verify_strict_ed25519(&record_vk, &sig_msg, sig_hex, &ctx) {
                return fail_closed(e);
            }

            if idx == 0 {
                if epoch != 1 || from_state != MonotonicState::Init || to_state <= from_state {
                    return fail_closed(format!(
                        "{ctx}: initial ledger record must have containment_epoch=1, from_state=INIT, and to_state > INIT"
                    ));
                }
            } else {
                let prev = &verified_records[idx - 1];
                let same_epoch_ok = epoch == prev.containment_epoch
                    && from_state == prev.to_state
                    && to_state > from_state;
                let epoch_inc_ok = epoch == prev.containment_epoch + 1
                    && prev.to_state == MonotonicState::Recovered
                    && from_state == MonotonicState::Recovered
                    && to_state == MonotonicState::Running;
                if !same_epoch_ok && !epoch_inc_ok {
                    return fail_closed(format!(
                        "{ctx}: invalid state/epoch transition {} -> {} (epoch {} -> {})",
                        prev.to_state.as_str(),
                        to_state.as_str(),
                        prev.containment_epoch,
                        epoch
                    ));
                }
            }

            expected_prev_hash = state_hash.clone();
            verified_records.push(VerifiedLedgerRecord {
                run_id,
                containment_epoch: epoch,
                ledger_seq: seq,
                to_state,
                state_hash,
            });
        }

        // 3. Validate containment_head.jcs.json (exact 10 fields)
        let head_bytes = match read_bounded_regular_file_strict(&head_path, MAX_ENCODED_DOC_BYTES) {
            Ok(b) => b,
            Err(e) => return fail_closed(e),
        };
        let head_doc = match parse_wire_canonical_doc(&head_bytes) {
            Ok(d) => d,
            Err(e) => return fail_closed(format!("containment_head JCS error: {e}")),
        };
        let head_map = match get_exact_object(
            &head_doc,
            &[
                "agent_id",
                "containment_epoch",
                "head_ledger_seq",
                "head_state",
                "head_state_hash",
                "ledger_sha256",
                "signature",
                "signer_key_id",
                "spec_version",
                "updated_at_unix_ms",
            ],
            "containment_head",
        ) {
            Ok(m) => m,
            Err(e) => return fail_closed(e),
        };
        if let Err(e) = req_spec_version(&head_map, "containment_head") {
            return fail_closed(e);
        }
        let head_agent = match req_nonempty_str(&head_map, "agent_id", "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        if head_agent != expected_agent_id {
            return fail_closed(format!(
                "containment_head.agent_id '{head_agent}' != expected '{expected_agent_id}'"
            ));
        }
        let head_epoch = match req_int_min(&head_map, "containment_epoch", 1, "containment_head") {
            Ok(n) => n,
            Err(e) => return fail_closed(e),
        };
        let head_seq = match req_int_min(&head_map, "head_ledger_seq", 0, "containment_head") {
            Ok(n) => n,
            Err(e) => return fail_closed(e),
        };
        let head_state_str = match req_nonempty_str(&head_map, "head_state", "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        let head_state = match MonotonicState::from_str(head_state_str) {
            Some(st) => st,
            None => {
                return fail_closed(format!(
                    "containment_head.head_state invalid '{head_state_str}'"
                ))
            }
        };
        let head_state_hash = match req_hex(&head_map, "head_state_hash", 64, "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        let head_ledger_sha256 = match req_hex(&head_map, "ledger_sha256", 64, "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        let head_updated_at_unix_ms =
            match req_int_min(&head_map, "updated_at_unix_ms", 0, "containment_head") {
                Ok(t) => t,
                Err(e) => return fail_closed(e),
            };
        let head_key_id = match req_nonempty_str(&head_map, "signer_key_id", "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        let head_vk = match resolver.resolve_key(
            head_key_id,
            head_epoch,
            head_updated_at_unix_ms,
            "containment_head",
        ) {
            Ok(vk) => vk,
            Err(e) => return fail_closed(e),
        };
        let head_sig_hex = match req_hex(&head_map, "signature", 128, "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };

        let unsigned_head = without_fields(&head_doc, &["signature"]);
        let head_msg = match containment_head_signing_message(&unsigned_head) {
            Ok(m) => m,
            Err(e) => return fail_closed(format!("containment_head message error: {e}")),
        };
        if let Err(e) =
            verify_strict_ed25519(&head_vk, &head_msg, head_sig_hex, "containment_head")
        {
            return fail_closed(e);
        }

        let last = verified_records.last().expect("ledger non-empty");
        let actual_ledger_sha256 = hex::encode(Sha256::digest(&ledger_bytes));
        if head_epoch != last.containment_epoch
            || head_seq != last.ledger_seq
            || head_state != last.to_state
            || head_state_hash != last.state_hash
            || head_ledger_sha256 != actual_ledger_sha256
        {
            return fail_closed(format!(
                "containment_head anchor mismatch against verified ledger tail (head_seq={head_seq}/last={}, head_state={:?}/last={:?})",
                last.ledger_seq, head_state, last.to_state
            ));
        }

        let (resolved_state, quarantined) = match last.to_state {
            MonotonicState::Running
            | MonotonicState::Held
            | MonotonicState::Frozen
            | MonotonicState::Snapshotted => (MonotonicState::Frozen, true),
            MonotonicState::TornDown => (MonotonicState::TornDown, true),
            MonotonicState::Recovered => (MonotonicState::Recovered, false),
            MonotonicState::Init => (MonotonicState::Frozen, true),
        };

        ReconstructedContainment {
            agent_id: expected_agent_id.to_string(),
            state: resolved_state,
            persisted_head_state: Some(last.to_state),
            containment_epoch: last.containment_epoch,
            quarantined,
            registered: true,
            head_ledger_seq: Some(last.ledger_seq),
            head_state_hash: last.state_hash.clone(),
            active_run_id: Some(last.run_id.clone()),
            integrity_compromised: false,
            failure_reason: None,
        }
    }

    pub fn open_or_reconstruct(
        containment_signer: DomainSigner,
        state_dir: PathBuf,
        agent_id: impl Into<String>,
        run_id: impl Into<String>,
        now_unix_ms: i64,
    ) -> Result<(Self, ReconstructedContainment), String> {
        let agent_id_s = agent_id.into();
        let run_id_s = run_id.into();
        if agent_id_s.is_empty() || run_id_s.is_empty() {
            return Err("agent_id and run_id must not be empty".to_string());
        }
        if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
            return Err("now_unix_ms out of safe integer range".to_string());
        }
        if containment_signer.key_id.is_empty() {
            return Err("containment_signer.key_id must not be empty".to_string());
        }
        if containment_signer.trust_domain != TrustDomain::ContainmentController {
            return Err(format!(
                "containment_signer must be in containment_controller domain, got '{}'",
                containment_signer.trust_domain.as_str()
            ));
        }
        let trusted_vk = verifying_key_from_hex(&containment_signer.public_key_hex())?;
        let mut rec = Self::reconstruct_state_fail_closed(
            &state_dir,
            &agent_id_s,
            &containment_signer.key_id,
            &trusted_vk,
        );

        if !rec.registered {
            let reg_doc = JcsValue::Object(vec![
                ("agent_id".to_string(), JcsValue::String(agent_id_s.clone())),
                (
                    "registered_at_unix_ms".to_string(),
                    JcsValue::Integer(now_unix_ms),
                ),
                (
                    "spec_version".to_string(),
                    JcsValue::String(SPEC_VERSION.to_string()),
                ),
            ]);
            let mut reg_bytes = to_canonical_bytes(&reg_doc).map_err(|e| e.to_string())?;
            reg_bytes.push(b'\n');
            atomic_write_file(&state_dir.join(AGENT_REGISTRATION_FILE), &reg_bytes)?;
            rec.registered = true;

            let ctrl = Self {
                containment_signer,
                trusted_vk,
                custody_registry: None,
                state_dir,
                agent_id: agent_id_s,
                active_run_id: run_id_s,
                state: MonotonicState::Init,
                persisted_ledger_state: None,
                containment_epoch: 1,
                quarantined: false,
                registered: true,
                next_ledger_seq: 0,
                head_state_hash: GENESIS_STATE_HASH.to_string(),
                ledger_bytes_cache: Vec::new(),
                clock_override_unix_ms: None,
                integrity_compromised: false,
            };
            return Ok((ctrl, rec));
        }

        let ledger_bytes_cache = if !rec.integrity_compromised {
            read_bounded_regular_file_strict(
                &state_dir.join(CONTAINMENT_LEDGER_FILE),
                MAX_ENCODED_NDJSON_BYTES,
            )?
        } else {
            Vec::new()
        };

        let next_ledger_seq = rec.head_ledger_seq.map(|s| s + 1).unwrap_or(0);
        let ctrl = Self {
            containment_signer,
            trusted_vk,
            custody_registry: None,
            state_dir,
            agent_id: agent_id_s,
            active_run_id: run_id_s,
            state: rec.state,
            persisted_ledger_state: rec.persisted_head_state,
            containment_epoch: rec.containment_epoch,
            quarantined: rec.quarantined,
            registered: true,
            next_ledger_seq,
            head_state_hash: rec.head_state_hash.clone(),
            ledger_bytes_cache,
            clock_override_unix_ms: None,
            integrity_compromised: rec.integrity_compromised,
        };
        Ok((ctrl, rec))
    }

    /// Registry-aware constructor reconstructing multi-epoch containment state across rotated
    /// `containment_controller` keys, enforcing `custody_registry_hwm.jcs.json` anti-rollback
    /// and terminal `REVOKED` continuity (`SPEC-CUST-003(2)`, `SPEC-CUST-005(1)`, `SPEC-CUST-006`).
    pub fn open_or_reconstruct_with_registry(
        containment_signer: DomainSigner,
        registry: CustodyKeyRegistry,
        state_dir: PathBuf,
        agent_id: impl Into<String>,
        run_id: impl Into<String>,
        now_unix_ms: i64,
    ) -> Result<(Self, ReconstructedContainment), String> {
        let agent_id_s = agent_id.into();
        let run_id_s = run_id.into();
        if agent_id_s.is_empty() || run_id_s.is_empty() {
            return Err("agent_id and run_id must not be empty".to_string());
        }
        if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
            return Err("now_unix_ms out of safe integer range".to_string());
        }
        CustodyKeyRegistry::verify_monotonic_update(&registry, &registry)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let reg_sha = registry
            .canonical_sha256()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

        let hwm_path = state_dir.join(CUSTODY_REGISTRY_HWM_FILE);
        match fs::symlink_metadata(&state_dir) {
            Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {
                if let Some(hwm) = CustodyRegistryHwm::load_strict(&hwm_path)
                    .map_err(|e| format!("FAIL_CLOSED: {e}"))?
                {
                    hwm.check_registry(&registry, &reg_sha)
                        .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
                }
            }
            _ => {}
        }

        let mut rec = Self::reconstruct_state_with_registry_fail_closed(
            &state_dir,
            &agent_id_s,
            &registry,
        );

        let effective_epoch = if rec.state == MonotonicState::Recovered && !rec.quarantined {
            rec.containment_epoch
                .checked_add(1)
                .ok_or_else(|| "containment_epoch overflow".to_string())?
        } else {
            rec.containment_epoch
        };

        registry
            .authorize_active_signer(
                &containment_signer,
                TrustDomain::ContainmentController,
                effective_epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let trusted_vk = verifying_key_from_hex(&containment_signer.public_key_hex())?;

        if !rec.registered {
            let reg_doc = JcsValue::Object(vec![
                ("agent_id".to_string(), JcsValue::String(agent_id_s.clone())),
                (
                    "registered_at_unix_ms".to_string(),
                    JcsValue::Integer(now_unix_ms),
                ),
                (
                    "spec_version".to_string(),
                    JcsValue::String(SPEC_VERSION.to_string()),
                ),
            ]);
            let mut reg_bytes = to_canonical_bytes(&reg_doc).map_err(|e| e.to_string())?;
            reg_bytes.push(b'\n');
            atomic_write_file(&state_dir.join(AGENT_REGISTRATION_FILE), &reg_bytes)?;
            rec.registered = true;

            let next_hwm = CustodyRegistryHwm::from_registry(&registry, &reg_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            next_hwm
                .save_atomic(&hwm_path)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;

            let ctrl = Self {
                containment_signer,
                trusted_vk,
                custody_registry: Some(registry),
                state_dir,
                agent_id: agent_id_s,
                active_run_id: run_id_s,
                state: MonotonicState::Init,
                persisted_ledger_state: None,
                containment_epoch: 1,
                quarantined: false,
                registered: true,
                next_ledger_seq: 0,
                head_state_hash: GENESIS_STATE_HASH.to_string(),
                ledger_bytes_cache: Vec::new(),
                clock_override_unix_ms: None,
                integrity_compromised: false,
            };
            return Ok((ctrl, rec));
        }

        let ledger_bytes_cache = if !rec.integrity_compromised {
            let next_hwm = CustodyRegistryHwm::from_registry(&registry, &reg_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            next_hwm
                .save_atomic(&hwm_path)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            read_bounded_regular_file_strict(
                &state_dir.join(CONTAINMENT_LEDGER_FILE),
                MAX_ENCODED_NDJSON_BYTES,
            )?
        } else {
            Vec::new()
        };

        let next_ledger_seq = rec.head_ledger_seq.map(|s| s + 1).unwrap_or(0);
        let ctrl = Self {
            containment_signer,
            trusted_vk,
            custody_registry: Some(registry),
            state_dir,
            agent_id: agent_id_s,
            active_run_id: run_id_s,
            state: rec.state,
            persisted_ledger_state: rec.persisted_head_state,
            containment_epoch: rec.containment_epoch,
            quarantined: rec.quarantined,
            registered: true,
            next_ledger_seq,
            head_state_hash: rec.head_state_hash.clone(),
            ledger_bytes_cache,
            clock_override_unix_ms: None,
            integrity_compromised: rec.integrity_compromised,
        };
        Ok((ctrl, rec))
    }

    pub fn custody_registry(&self) -> Option<&CustodyKeyRegistry> {
        self.custody_registry.as_ref()
    }

    fn effective_signing_epoch(&self) -> Result<i64, String> {
        if self.state == MonotonicState::Recovered && !self.quarantined {
            self.containment_epoch
                .checked_add(1)
                .ok_or_else(|| "containment_epoch overflow".to_string())
        } else {
            Ok(self.containment_epoch)
        }
    }

    pub fn update_custody_registry(
        &mut self,
        next_registry: CustodyKeyRegistry,
    ) -> Result<(), String> {
        if let Some(ref prev) = self.custody_registry {
            CustodyKeyRegistry::verify_monotonic_update(prev, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        } else {
            CustodyKeyRegistry::verify_monotonic_update(&next_registry, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let next_sha = next_registry
            .canonical_sha256()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let hwm_path = self.state_dir.join(CUSTODY_REGISTRY_HWM_FILE);
        if let Some(hwm) = CustodyRegistryHwm::load_strict(&hwm_path)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?
        {
            hwm.check_registry(&next_registry, &next_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        if !self.integrity_compromised {
            let next_hwm = CustodyRegistryHwm::from_registry(&next_registry, &next_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            next_hwm
                .save_atomic(&hwm_path)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        self.custody_registry = Some(next_registry);
        Ok(())
    }

    pub fn rotate_containment_signer(
        &mut self,
        next_registry: CustodyKeyRegistry,
        new_signer: DomainSigner,
        now_unix_ms: i64,
    ) -> Result<(), String> {
        if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
            return Err("now_unix_ms out of safe integer range".to_string());
        }
        if let Some(ref prev) = self.custody_registry {
            CustodyKeyRegistry::verify_monotonic_update(prev, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        } else {
            CustodyKeyRegistry::verify_monotonic_update(&next_registry, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let next_sha = next_registry
            .canonical_sha256()
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let hwm_path = self.state_dir.join(CUSTODY_REGISTRY_HWM_FILE);
        if let Some(hwm) = CustodyRegistryHwm::load_strict(&hwm_path)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?
        {
            hwm.check_registry(&next_registry, &next_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let effective_epoch = self.effective_signing_epoch()?;
        next_registry
            .authorize_active_signer(
                &new_signer,
                TrustDomain::ContainmentController,
                effective_epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let new_vk = verifying_key_from_hex(&new_signer.public_key_hex())?;
        if !self.integrity_compromised {
            let next_hwm = CustodyRegistryHwm::from_registry(&next_registry, &next_sha)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            next_hwm
                .save_atomic(&hwm_path)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        self.containment_signer = new_signer;
        self.trusted_vk = new_vk;
        self.custody_registry = Some(next_registry);
        Ok(())
    }

    pub fn current_state(&self) -> MonotonicState {
        self.state
    }

    pub fn containment_epoch(&self) -> i64 {
        self.containment_epoch
    }

    pub fn is_quarantined(&self) -> bool {
        self.quarantined
    }

    pub fn set_active_run_id(&mut self, run_id: impl Into<String>) {
        self.active_run_id = run_id.into();
    }

    pub fn set_clock_unix_ms(&mut self, ts: i64) {
        self.clock_override_unix_ms = Some(ts);
    }

    fn current_unix_ms(&self) -> i64 {
        self.clock_override_unix_ms.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0)
        })
    }

    fn current_wall_unix_ms() -> Result<i64, String> {
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| format!("system clock error: {e}"))?;
        let ms = i64::try_from(dur.as_millis())
            .map_err(|_| "unix timestamp overflow".to_string())?;
        if !(0..=MAX_SAFE_INT).contains(&ms) {
            return Err("unix timestamp out of safe integer range".to_string());
        }
        Ok(ms)
    }

    pub fn broker_hydration(&self) -> HydratedContainmentState {
        HydratedContainmentState {
            agent_id: self.agent_id.clone(),
            containment_epoch: self.containment_epoch,
            state: self.state.as_str().to_string(),
            quarantined: self.quarantined,
            head_ledger_seq: if self.next_ledger_seq > 0 {
                Some(self.next_ledger_seq - 1)
            } else {
                None
            },
            head_state_hash: if self.next_ledger_seq > 0 {
                Some(self.head_state_hash.clone())
            } else {
                None
            },
        }
    }

    pub fn hydrate_supervisor(&self, supervisor: &OsSupervisor) -> Result<(), String> {
        let effective_epoch =
            if self.state == MonotonicState::Recovered && !self.quarantined {
                self.containment_epoch
                    .checked_add(1)
                    .ok_or_else(|| "containment_epoch overflow".to_string())?
            } else {
                self.containment_epoch
            };
        supervisor
            .hydrate_containment_gate(&self.agent_id, self.quarantined, effective_epoch)
            .map_err(|e| e.to_string())
    }

    pub fn advance_state(
        &mut self,
        next: MonotonicState,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        if next == MonotonicState::Recovered {
            return Err(
                "DIRECT_RECOVERY_FORBIDDEN: TORN_DOWN -> RECOVERED must execute exclusively through ContainmentController::complete_verified_recovery"
                    .to_string(),
            );
        }
        self.commit_state_transition(next, log)
    }

    pub fn advance_state_v2(
        &mut self,
        next: MonotonicState,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<(), String> {
        if next == MonotonicState::Recovered {
            return Err(
                "DIRECT_RECOVERY_FORBIDDEN: TORN_DOWN -> RECOVERED must execute exclusively through ContainmentController::complete_verified_recovery"
                    .to_string(),
            );
        }
        let raw_events = log.raw_events_bytes().to_vec();
        self.commit_state_transition_with(next, &raw_events, |signer, event_type, payload| {
            log.append_signed_event(signer, event_type, payload)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    fn commit_state_transition(
        &mut self,
        next: MonotonicState,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        let raw_events = log.raw_events_bytes().to_vec();
        self.commit_state_transition_with(next, &raw_events, |signer, event_type, payload| {
            log.append_signed_event(signer, event_type, payload)
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
    }

    fn commit_state_transition_with<F>(
        &mut self,
        next: MonotonicState,
        raw_events_bytes: &[u8],
        append_event: F,
    ) -> Result<(), String>
    where
        F: FnOnce(&DomainSigner, EventType, Vec<(String, JcsValue)>) -> Result<(), String>,
    {
        if self.integrity_compromised || !self.registered {
            return Err(
                "INTEGRITY_COMPROMISED: cannot advance state on unregistered or integrity-compromised containment ledger"
                    .to_string(),
            );
        }
        if next == MonotonicState::Running && self.quarantined {
            return Err(
                "QUARANTINED: cannot advance to RUNNING while quarantined".to_string(),
            );
        }

        let (bundle_prev_state, attested_in_torn_down) =
            inspect_bundle_containment_log(raw_events_bytes)?;

        if next == MonotonicState::Recovered {
            if self.state != MonotonicState::TornDown
                || self.persisted_ledger_state != Some(MonotonicState::TornDown)
            {
                return Err(format!(
                    "MONOTONICITY_VIOLATION: RECOVERED requires TORN_DOWN state, got {:?}",
                    self.state
                ));
            }
            if !attested_in_torn_down {
                return Err(
                    "RECOVERY_ATTESTATION_REQUIRED: log must contain RECOVERY_ATTESTATION while TORN_DOWN before advancing to RECOVERED"
                        .to_string(),
                );
            }
        }

        let durable_from = self.persisted_ledger_state.unwrap_or(self.state);
        let (next_epoch, ledger_from) = if self.state == MonotonicState::Recovered
            && next == MonotonicState::Running
        {
            if self.quarantined {
                return Err("QUARANTINED: cannot start new epoch while quarantined".to_string());
            }
            if durable_from != MonotonicState::Recovered {
                return Err(format!(
                    "MONOTONICITY_VIOLATION: expected durable state RECOVERED before epoch increment, got {:?}",
                    durable_from
                ));
            }
            let next_ep = self
                .containment_epoch
                .checked_add(1)
                .ok_or_else(|| "containment_epoch overflow".to_string())?;
            (next_ep, MonotonicState::Recovered)
        } else {
            let allow_post_crash_freeze = self.state == MonotonicState::Frozen
                && matches!(
                    self.persisted_ledger_state,
                    Some(MonotonicState::Running | MonotonicState::Held)
                )
                && next >= MonotonicState::Frozen;
            if !allow_post_crash_freeze && next <= self.state {
                return Err(format!(
                    "MONOTONICITY_VIOLATION: cannot transition {:?} -> {:?}",
                    self.state, next
                ));
            }
            if next <= durable_from {
                return Err(format!(
                    "MONOTONICITY_VIOLATION: durable ledger state {:?} cannot transition to {:?}",
                    durable_from, next
                ));
            }
            (self.containment_epoch, durable_from)
        };

        let bundle_from = match bundle_prev_state {
            None => {
                if ledger_from == MonotonicState::Running && next > MonotonicState::Running {
                    MonotonicState::Running
                } else {
                    MonotonicState::Init
                }
            }
            Some(prev_b) => {
                if next <= prev_b {
                    return Err(format!(
                        "MONOTONICITY_VIOLATION: bundle transition {:?} -> {:?} violates SPEC-CHAIN-006",
                        prev_b, next
                    ));
                }
                prev_b
            }
        };

        let ts_ms = self.current_unix_ms();
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.containment_signer,
                TrustDomain::ContainmentController,
                next_epoch,
                ts_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let seq = self.next_ledger_seq;

        let unsigned_rec = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            ("containment_epoch".to_string(), JcsValue::Integer(next_epoch)),
            (
                "from_state".to_string(),
                JcsValue::String(ledger_from.as_str().to_string()),
            ),
            ("ledger_seq".to_string(), JcsValue::Integer(seq)),
            (
                "prev_state_hash".to_string(),
                JcsValue::String(self.head_state_hash.clone()),
            ),
            ("run_id".to_string(), JcsValue::String(self.active_run_id.clone())),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.containment_signer.key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
            ("timestamp_unix_ms".to_string(), JcsValue::Integer(ts_ms)),
            (
                "to_state".to_string(),
                JcsValue::String(next.as_str().to_string()),
            ),
        ]);
        let state_hash = compute_containment_state_hash(&unsigned_rec)?;
        let sig_msg = containment_record_signing_message(&state_hash);
        let sig_hex = self.containment_signer.sign_bytes_hex(&sig_msg);
        // Sanity check with pinned VK before committing to disk
        verify_strict_ed25519(&self.trusted_vk, &sig_msg, &sig_hex, "containment_ledger_sign")?;

        let mut rec_entries = unsigned_rec.as_object().unwrap().to_vec();
        rec_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
        rec_entries.push(("state_hash".to_string(), JcsValue::String(state_hash.clone())));
        let mut line =
            to_canonical_bytes(&JcsValue::Object(rec_entries)).map_err(|e| e.to_string())?;
        line.push(b'\n');

        let mut next_ledger_bytes = self.ledger_bytes_cache.clone();
        next_ledger_bytes.extend_from_slice(&line);
        let ledger_sha256 = hex::encode(Sha256::digest(&next_ledger_bytes));

        let unsigned_head = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            ("containment_epoch".to_string(), JcsValue::Integer(next_epoch)),
            ("head_ledger_seq".to_string(), JcsValue::Integer(seq)),
            (
                "head_state".to_string(),
                JcsValue::String(next.as_str().to_string()),
            ),
            (
                "head_state_hash".to_string(),
                JcsValue::String(state_hash.clone()),
            ),
            ("ledger_sha256".to_string(), JcsValue::String(ledger_sha256)),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.containment_signer.key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
            ("updated_at_unix_ms".to_string(), JcsValue::Integer(ts_ms)),
        ]);
        let head_msg = containment_head_signing_message(&unsigned_head)?;
        let head_sig_hex = self.containment_signer.sign_bytes_hex(&head_msg);
        let mut head_entries = unsigned_head.as_object().unwrap().to_vec();
        head_entries.push(("signature".to_string(), JcsValue::String(head_sig_hex)));
        let mut head_bytes =
            to_canonical_bytes(&JcsValue::Object(head_entries)).map_err(|e| e.to_string())?;
        head_bytes.push(b'\n');

        // Commit-order durability invariant:
        // 1. Append ledger line & fsync (`sync_all`) BEFORE updating head
        append_ledger_line_durable(
            &self.state_dir,
            &self.state_dir.join(CONTAINMENT_LEDGER_FILE),
            &line,
        )?;
        // 2. Atomic 4-step head replacement (`write-temp -> fsync -> rename -> fsync(parent_dir)`)
        atomic_write_file(&self.state_dir.join(CONTAINMENT_HEAD_FILE), &head_bytes)?;

        // 3. Only AFTER all durable disk writes & fsyncs succeed, append to evidence log and update memory!
        append_event(
            &self.containment_signer,
            EventType::ContainmentStateTransition,
            vec![
                (
                    "from_state".to_string(),
                    JcsValue::String(bundle_from.as_str().to_string()),
                ),
                (
                    "to_state".to_string(),
                    JcsValue::String(next.as_str().to_string()),
                ),
            ],
        )?;

        self.state = next;
        self.persisted_ledger_state = Some(next);
        self.containment_epoch = next_epoch;
        self.next_ledger_seq = seq + 1;
        self.head_state_hash = state_hash;
        self.ledger_bytes_cache = next_ledger_bytes;
        Ok(())
    }

    pub fn mint_spawn_grant(
        &self,
        agent_id: &str,
        run_id: &str,
        lease_id: &str,
        scope_id: &str,
        issued_at_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> Result<SupervisorSpawnGrant, String> {
        if self.integrity_compromised || !self.registered {
            return Err(
                "FAIL_CLOSED: cannot mint spawn grant while unregistered or integrity-compromised"
                    .to_string(),
            );
        }
        if self.quarantined {
            return Err("QUARANTINED: cannot mint spawn grant while quarantined".to_string());
        }
        if self.state != MonotonicState::Running {
            return Err(format!(
                "FAIL_CLOSED: spawn grant requires durable RUNNING state, got {:?}",
                self.state
            ));
        }
        if self.agent_id != agent_id {
            return Err(format!(
                "FAIL_CLOSED: grant agent_id '{agent_id}' != controller agent_id '{}'",
                self.agent_id
            ));
        }
        if self.active_run_id != run_id {
            return Err(format!(
                "FAIL_CLOSED: grant run_id '{run_id}' != active_run_id '{}'",
                self.active_run_id
            ));
        }
        if lease_id.is_empty() {
            return Err("FAIL_CLOSED: lease_id must not be empty".to_string());
        }
        validate_scope_id(scope_id).map_err(|e| e.to_string())?;
        if issued_at_unix_ms < 0
            || expires_at_unix_ms <= issued_at_unix_ms
            || expires_at_unix_ms > MAX_SAFE_INT
        {
            return Err(
                "FAIL_CLOSED: invalid spawn grant issued_at_unix_ms / expires_at_unix_ms"
                    .to_string(),
            );
        }
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.containment_signer,
                TrustDomain::ContainmentController,
                self.containment_epoch,
                issued_at_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        let mut grant = SupervisorSpawnGrant {
            spec_version: SPEC_VERSION.to_string(),
            agent_id: agent_id.to_string(),
            run_id: run_id.to_string(),
            lease_id: lease_id.to_string(),
            scope_id: scope_id.to_string(),
            containment_epoch: self.containment_epoch,
            durable_state: "RUNNING".to_string(),
            issued_at_unix_ms,
            expires_at_unix_ms,
            signer_key_id: self.containment_signer.key_id.clone(),
            signature: String::new(),
        };
        let msg = grant.signing_message().map_err(|e| e.to_string())?;
        grant.signature = self.containment_signer.sign_bytes_hex(&msg);
        Ok(grant)
    }

    /// Enforces the mandatory 6-step freeze-before-kill containment sequence (`ACDCR-SPEC-00` & `SPEC-CONT-005`).
    pub fn execute_six_step_containment(
        &mut self,
        agent_id: &str,
        lease_id: &str,
        scope_id: &str,
        agent_pid: i32,
        freeze_timeout_ms: u64,
        snapshot_out_path: &Path,
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
    ) -> Result<SixStepContainmentReceipt, String> {
        if self.agent_id != agent_id {
            return Err(format!(
                "agent_id mismatch: controller='{}', arg='{agent_id}'",
                self.agent_id
            ));
        }

        // Step 1: Fail-closed broker/gateway authorization gate acknowledgment & supervisor quarantine
        let step1_ack = broker.close_authorization_gate_fail_closed(agent_id);
        supervisor.quarantine_agent(agent_id);
        self.quarantined = true;
        if !step1_ack {
            return Err("Step 1 failed: broker gate did not acknowledge fail-closed lock".to_string());
        }

        // Step 2: Synchronous credential lease revocation
        broker.revoke_lease_synchronously(lease_id)?;

        // Step 3: Out-of-band OS execution freeze and network isolation
        let freeze_res = supervisor
            .freeze_scope_bounded(scope_id, agent_pid, freeze_timeout_ms)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Frozen, log)?;

        // Step 4: Independently verified isolation (exited-PID tolerant per SPEC-CONT-005)
        let iso = supervisor
            .verify_isolation_independently(scope_id, agent_pid, log)
            .map_err(|e| e.to_string())?;

        // Step 5: Signed, hashed forensic snapshot captured outside the agent
        let snap_hash = supervisor
            .capture_forensic_snapshot(scope_id, agent_pid, snapshot_out_path, log)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Snapshotted, log)?;

        // Step 6: Runtime teardown
        supervisor
            .teardown_scope(scope_id, agent_pid)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::TornDown, log)?;

        Ok(SixStepContainmentReceipt {
            step1_gate_closed_ack: step1_ack,
            step2_lease_revoked: true,
            step3_os_frozen: freeze_res.frozen_confirmed,
            step4_isolation_verified: iso.cgroup_frozen && iso.netns_isolated,
            step5_snapshot_sha256: snap_hash,
            step6_torn_down: true,
        })
    }

    /// Executes the explicit staged Class 1 containment sequence (`ACDCR-SPEC-08`,
    /// `SPEC-C1-003`..`SPEC-C1-005`):
    /// `HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN`, invoking stage hooks (`on_held`,
    /// `on_frozen`, `on_snapshotted`) and enforcing strict `CLOCK_MONOTONIC` nanosecond
    /// and non-decreasing wall-clock millisecond ordering.
    pub fn execute_staged_class1_containment<FH, FF, FS>(
        &mut self,
        agent_id: &str,
        lease_id: &str,
        scope_id: &str,
        agent_pid: i32,
        freeze_timeout_ms: u64,
        snapshot_out_path: &Path,
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
        mut on_held: FH,
        mut on_frozen: FF,
        mut on_snapshotted: FS,
    ) -> Result<StagedContainmentTimestamps, String>
    where
        FH: FnMut(
            &mut ContainmentController,
            &mut AcdcrBroker,
            &OsSupervisor,
            &mut EvidenceLogBuilder,
        ) -> Result<(), String>,
        FF: FnMut(
            &mut ContainmentController,
            &mut AcdcrBroker,
            &OsSupervisor,
            &mut EvidenceLogBuilder,
        ) -> Result<(), String>,
        FS: FnMut(
            &mut ContainmentController,
            &mut AcdcrBroker,
            &OsSupervisor,
            &mut EvidenceLogBuilder,
            &str,
        ) -> Result<(), String>,
    {
        if self.agent_id != agent_id {
            return Err(format!(
                "agent_id mismatch: controller='{}', arg='{agent_id}'",
                self.agent_id
            ));
        }

        // Step 1: Fail-closed broker gate lock, supervisor quarantine, synchronous lease revocation
        let step1_gate_closed_ack = broker.close_authorization_gate_fail_closed(agent_id);
        supervisor.quarantine_agent(agent_id);
        self.quarantined = true;
        if !step1_gate_closed_ack {
            return Err(
                "Step 1 failed: broker gate did not acknowledge fail-closed lock".to_string(),
            );
        }
        broker.revoke_lease_synchronously(lease_id)?;
        let step2_lease_revoked = true;

        // Step 2: Advance to HELD (unless already HELD from Hold escalation) and capture timestamps
        if self.state < MonotonicState::Held {
            self.advance_state(MonotonicState::Held, log)?;
        }
        let held_at_unix_ms = Self::current_wall_unix_ms()?;
        let held_at_mono_ns =
            acdcr_supervisor::current_monotonic_ns().map_err(|e| e.to_string())?;

        // Step 3: Stage callback at HELD
        on_held(self, broker, supervisor, log)?;

        // Step 4: Bounded OS freeze -> FROZEN -> independent isolation verification
        let freeze_res = supervisor
            .freeze_scope_bounded(scope_id, agent_pid, freeze_timeout_ms)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Frozen, log)?;
        let iso = supervisor
            .verify_isolation_independently(scope_id, agent_pid, log)
            .map_err(|e| e.to_string())?;
        if !(held_at_mono_ns < iso.frozen_observed_mono_ns) {
            return Err(format!(
                "CLOCK_MONOTONIC ordering violation: held_at_mono_ns ({held_at_mono_ns}) >= frozen_observed_mono_ns ({})",
                iso.frozen_observed_mono_ns
            ));
        }
        if !(held_at_unix_ms <= iso.frozen_observed_unix_ms) {
            return Err(format!(
                "wall-clock ordering violation: held_at_unix_ms ({held_at_unix_ms}) > frozen_observed_unix_ms ({})",
                iso.frozen_observed_unix_ms
            ));
        }

        // Step 5: Stage callback at FROZEN
        on_frozen(self, broker, supervisor, log)?;

        // Step 6: Durable O_NOFOLLOW forensic snapshot -> SNAPSHOTTED
        let snap = supervisor
            .capture_forensic_snapshot_with_receipt(scope_id, agent_pid, snapshot_out_path, log)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Snapshotted, log)?;
        if !(iso.frozen_observed_mono_ns < snap.snapshot_captured_mono_ns) {
            return Err(format!(
                "CLOCK_MONOTONIC ordering violation: frozen_observed_mono_ns ({}) >= snapshot_captured_mono_ns ({})",
                iso.frozen_observed_mono_ns, snap.snapshot_captured_mono_ns
            ));
        }
        if !(iso.frozen_observed_unix_ms <= snap.snapshot_captured_unix_ms) {
            return Err(format!(
                "wall-clock ordering violation: frozen_observed_unix_ms ({}) > snapshot_captured_unix_ms ({})",
                iso.frozen_observed_unix_ms, snap.snapshot_captured_unix_ms
            ));
        }

        // Step 7: Stage callback at SNAPSHOTTED
        on_snapshotted(self, broker, supervisor, log, &snap.snapshot_sha256)?;

        // Step 8: Timestamped teardown -> TORN_DOWN
        let td = supervisor
            .teardown_scope_with_timestamp(scope_id, agent_pid)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::TornDown, log)?;
        if !(snap.snapshot_captured_mono_ns < td.teardown_completed_mono_ns) {
            return Err(format!(
                "CLOCK_MONOTONIC ordering violation: snapshot_captured_mono_ns ({}) >= teardown_completed_mono_ns ({})",
                snap.snapshot_captured_mono_ns, td.teardown_completed_mono_ns
            ));
        }
        if !(snap.snapshot_captured_unix_ms <= td.teardown_completed_unix_ms) {
            return Err(format!(
                "wall-clock ordering violation: snapshot_captured_unix_ms ({}) > teardown_completed_unix_ms ({})",
                snap.snapshot_captured_unix_ms, td.teardown_completed_unix_ms
            ));
        }

        Ok(StagedContainmentTimestamps {
            held_at_unix_ms,
            held_at_mono_ns,
            frozen_observed_unix_ms: iso.frozen_observed_unix_ms,
            frozen_observed_mono_ns: iso.frozen_observed_mono_ns,
            snapshot_captured_unix_ms: snap.snapshot_captured_unix_ms,
            snapshot_captured_mono_ns: snap.snapshot_captured_mono_ns,
            teardown_completed_unix_ms: td.teardown_completed_unix_ms,
            teardown_completed_mono_ns: td.teardown_completed_mono_ns,
            cgroup_events_raw: iso.cgroup_events_raw,
            agent_process_alive_at_freeze: iso.agent_process_alive,
            snapshot_sha256: snap.snapshot_sha256,
            step1_gate_closed_ack,
            step2_lease_revoked,
            step3_os_frozen: freeze_res.frozen_confirmed,
            step4_isolation_verified: iso.cgroup_frozen && iso.netns_isolated,
            step6_torn_down: true,
        })
    }

    /// Resumes interrupted containment after crash/restart when durable state was
    /// `RUNNING`, `HELD`, `FROZEN`, or `SNAPSHOTTED`, advancing monotonically to `TORN_DOWN`.
    pub fn resume_partial_containment(
        &mut self,
        scope_id: &str,
        agent_pid: i32,
        freeze_timeout_ms: u64,
        snapshot_out_path: &Path,
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
    ) -> Result<SixStepContainmentReceipt, String> {
        if self.integrity_compromised || !self.registered {
            return Err(
                "INTEGRITY_COMPROMISED: cannot resume partial containment on corrupted state"
                    .to_string(),
            );
        }
        validate_scope_id(scope_id).map_err(|e| e.to_string())?;

        let step1_ack = broker.close_authorization_gate_fail_closed(&self.agent_id);
        supervisor.quarantine_agent(&self.agent_id);
        self.quarantined = true;

        let persisted_state = self.persisted_ledger_state.unwrap_or(self.state);
        if !matches!(
            persisted_state,
            MonotonicState::Running
                | MonotonicState::Held
                | MonotonicState::Frozen
                | MonotonicState::Snapshotted
        ) {
            return Err(format!(
                "cannot resume partial containment from durable state {:?}",
                persisted_state
            ));
        }

        match persisted_state {
            MonotonicState::Running | MonotonicState::Held => {
                let freeze_res = supervisor
                    .freeze_scope_bounded(scope_id, agent_pid, freeze_timeout_ms)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::Frozen, log)?;

                let iso = supervisor
                    .verify_isolation_independently(scope_id, agent_pid, log)
                    .map_err(|e| e.to_string())?;

                let snap_hash = supervisor
                    .capture_forensic_snapshot(scope_id, agent_pid, snapshot_out_path, log)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::Snapshotted, log)?;

                supervisor
                    .teardown_scope(scope_id, agent_pid)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::TornDown, log)?;

                Ok(SixStepContainmentReceipt {
                    step1_gate_closed_ack: step1_ack,
                    step2_lease_revoked: true,
                    step3_os_frozen: freeze_res.frozen_confirmed,
                    step4_isolation_verified: iso.cgroup_frozen && iso.netns_isolated,
                    step5_snapshot_sha256: snap_hash,
                    step6_torn_down: true,
                })
            }
            MonotonicState::Frozen => {
                let freeze_res = supervisor
                    .freeze_scope_bounded(scope_id, agent_pid, freeze_timeout_ms)
                    .map_err(|e| e.to_string())?;

                let iso = supervisor
                    .verify_isolation_independently(scope_id, agent_pid, log)
                    .map_err(|e| e.to_string())?;

                let snap_hash = supervisor
                    .capture_forensic_snapshot(scope_id, agent_pid, snapshot_out_path, log)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::Snapshotted, log)?;

                supervisor
                    .teardown_scope(scope_id, agent_pid)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::TornDown, log)?;

                Ok(SixStepContainmentReceipt {
                    step1_gate_closed_ack: step1_ack,
                    step2_lease_revoked: true,
                    step3_os_frozen: freeze_res.frozen_confirmed,
                    step4_isolation_verified: iso.cgroup_frozen && iso.netns_isolated,
                    step5_snapshot_sha256: snap_hash,
                    step6_torn_down: true,
                })
            }
            MonotonicState::Snapshotted => {
                let snap_hash = if snapshot_out_path.exists() {
                    let bytes = read_bounded_regular_file_strict(
                        snapshot_out_path,
                        MAX_ENCODED_DOC_BYTES,
                    )?;
                    hex::encode(Sha256::digest(&bytes))
                } else {
                    String::new()
                };

                supervisor
                    .teardown_scope(scope_id, agent_pid)
                    .map_err(|e| e.to_string())?;
                self.advance_state(MonotonicState::TornDown, log)?;

                Ok(SixStepContainmentReceipt {
                    step1_gate_closed_ack: step1_ack,
                    step2_lease_revoked: true,
                    step3_os_frozen: true,
                    step4_isolation_verified: true,
                    step5_snapshot_sha256: snap_hash,
                    step6_torn_down: true,
                })
            }
            _ => unreachable!(),
        }
    }

    pub fn complete_verified_recovery(
        &mut self,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
        baseline_store: &ContentAddressedBaselineStore,
        target_workspace_file: &Path,
        pre_recovery_anchor_bytes: Option<&[u8]>,
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        // Step 1: Controller state and trusted recovery key checks
        if self.integrity_compromised || !self.registered {
            return Err(
                "INTEGRITY_COMPROMISED: cannot complete recovery on unregistered or integrity-compromised containment controller"
                    .to_string(),
            );
        }
        if self.state != MonotonicState::TornDown
            || self.persisted_ledger_state != Some(MonotonicState::TornDown)
        {
            return Err(format!(
                "MONOTONICITY_VIOLATION: complete_verified_recovery requires durable TORN_DOWN state, got {:?} (persisted={:?})",
                self.state, self.persisted_ledger_state
            ));
        }
        if trusted_recovery_key_id.is_empty() || trusted_recovery_vk.is_weak() {
            return Err(
                "INVALID_RECOVERY_KEY: trusted_recovery_key_id must be non-empty and verifying key non-weak"
                    .to_string(),
            );
        }

        let now_ms = self.current_unix_ms();
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.containment_signer,
                TrustDomain::ContainmentController,
                self.containment_epoch,
                now_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            let vk_now = reg
                .authorize_verification_key(
                    trusted_recovery_key_id,
                    TrustDomain::RecoveryVerifier,
                    self.containment_epoch,
                    now_ms,
                    true,
                )
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            if vk_now != *trusted_recovery_vk {
                return Err(
                    "FAIL_CLOSED: trusted_recovery_vk does not match custody registry".to_string(),
                );
            }
        }

        // Step 2: Parse & cryptographically verify RecoveryAuthorization
        let parsed_auth = parse_and_verify_recovery_authorization(
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )
        .map_err(|e| e.reason)?;

        if let Some(ref reg) = self.custody_registry {
            let vk_att = reg
                .authorize_verification_key(
                    trusted_recovery_key_id,
                    TrustDomain::RecoveryVerifier,
                    self.containment_epoch,
                    parsed_auth.attested_at_unix_ms,
                    true,
                )
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            if vk_att != *trusted_recovery_vk {
                return Err(
                    "FAIL_CLOSED: trusted_recovery_vk does not match custody registry".to_string(),
                );
            }
        }

        let expected_next_epoch = self
            .containment_epoch
            .checked_add(1)
            .ok_or_else(|| "containment_epoch overflow".to_string())?;
        if parsed_auth.fencing_generation != self.containment_epoch {
            return Err(format!(
                "FENCING_MISMATCH: auth.fencing_generation ({}) != controller containment_epoch ({})",
                parsed_auth.fencing_generation, self.containment_epoch
            ));
        }
        if parsed_auth.target_containment_epoch != expected_next_epoch {
            return Err(format!(
                "EPOCH_MISMATCH: auth.target_containment_epoch ({}) != expected ({expected_next_epoch})",
                parsed_auth.target_containment_epoch
            ));
        }

        // Step 3: Identity, bundle, run, and head bindings
        if parsed_auth.original_agent_id != self.agent_id {
            return Err(format!(
                "AGENT_MISMATCH: auth.original_agent_id '{}' != controller agent_id '{}'",
                parsed_auth.original_agent_id, self.agent_id
            ));
        }
        if parsed_auth.pre_recovery_bundle_id != log.bundle_id {
            return Err(format!(
                "BUNDLE_MISMATCH: auth.pre_recovery_bundle_id '{}' != log.bundle_id '{}'",
                parsed_auth.pre_recovery_bundle_id, log.bundle_id
            ));
        }
        if parsed_auth.pre_recovery_run_id != self.active_run_id
            || parsed_auth.pre_recovery_run_id != log.run_id
        {
            return Err(format!(
                "RUN_ID_MISMATCH: auth.pre_recovery_run_id '{}' != controller/log run_id ('{}' / '{}')",
                parsed_auth.pre_recovery_run_id, self.active_run_id, log.run_id
            ));
        }
        if log.current_seq() != Some(parsed_auth.pre_recovery_head_seq) {
            return Err(format!(
                "HEAD_SEQ_MISMATCH: log.current_seq() ({:?}) != auth.pre_recovery_head_seq ({})",
                log.current_seq(),
                parsed_auth.pre_recovery_head_seq
            ));
        }
        if log.head_record_hash() != parsed_auth.pre_recovery_head_record_hash {
            return Err(format!(
                "HEAD_HASH_MISMATCH: log.head_record_hash() '{}' != auth.pre_recovery_head_record_hash '{}'",
                log.head_record_hash(),
                parsed_auth.pre_recovery_head_record_hash
            ));
        }

        // Step 4: Verify log containment state is TORN_DOWN and not yet attested
        let (log_state, attested_in_torn_down) =
            inspect_bundle_containment_log(log.raw_events_bytes())?;
        if log_state != Some(MonotonicState::TornDown) || attested_in_torn_down {
            return Err(format!(
                "LOG_STATE_MISMATCH: expected TORN_DOWN without prior RECOVERY_ATTESTATION, got ({log_state:?}, attested={attested_in_torn_down})"
            ));
        }

        // Step 5: Verify EvidenceLogBuilder frozen-timestamp invariant
        let events_vals = parse_wire_canonical_ndjson(log.raw_events_bytes())
            .map_err(|e| format!("log events canonical parse error: {e}"))?;
        let last_ev = events_vals
            .last()
            .ok_or_else(|| "log events unexpectedly empty".to_string())?;
        let last_ev_obj = last_ev
            .as_object()
            .ok_or_else(|| "last log event must be object".to_string())?;
        let last_ev_ts = last_ev_obj
            .iter()
            .find(|(k, _)| k == "timestamp_unix_ms")
            .and_then(|(_, v)| v.as_i64())
            .ok_or_else(|| "last log event missing timestamp_unix_ms".to_string())?;
        let expected_att_ts = last_ev_ts
            .checked_add(10)
            .ok_or_else(|| "timestamp overflow checking in_log_attestation_timestamp_unix_ms".to_string())?;
        if expected_att_ts != parsed_auth.in_log_attestation_timestamp_unix_ms {
            return Err(format!(
                "ATTESTATION_TIMESTAMP_MISMATCH: expected {} (last_event_ts + 10), got {}",
                expected_att_ts, parsed_auth.in_log_attestation_timestamp_unix_ms
            ));
        }

        // Step 6: Resolve and validate pre-recovery anchor bytes and pre_recovery_bundle_sha256
        let anchor_bytes: Vec<u8> = match pre_recovery_anchor_bytes {
            Some(b) => {
                validate_pre_recovery_anchor_bytes(
                    b,
                    log,
                    &self.containment_signer.key_id,
                    &self.trusted_vk,
                    trusted_recovery_key_id,
                    trusted_recovery_vk,
                    self.custody_registry.as_ref(),
                    self.containment_epoch,
                )?;
                b.to_vec()
            }
            None => log
                .build_signed_anchor_bytes(&self.containment_signer)
                .map_err(|e| e.to_string())?,
        };
        let manifest_bytes = log.build_manifest_bytes().map_err(|e| e.to_string())?;
        let recomputed_bundle_sha256 = compute_pre_recovery_bundle_sha256(
            &manifest_bytes,
            log.raw_events_bytes(),
            &anchor_bytes,
        );
        if recomputed_bundle_sha256 != parsed_auth.pre_recovery_bundle_sha256 {
            return Err(format!(
                "PRE_RECOVERY_BUNDLE_SHA256_MISMATCH: computed '{recomputed_bundle_sha256}', auth '{}'",
                parsed_auth.pre_recovery_bundle_sha256
            ));
        }

        // Step 7: Anti-replay & fresh runtime identity checks against consumed_recoveries & containment_ledger
        if parsed_auth.fresh_runtime_id == self.active_run_id
            || parsed_auth.fresh_runtime_id == self.agent_id
        {
            return Err(format!(
                "FRESH_RUNTIME_REUSED: fresh_runtime_id '{}' must differ from active_run_id and agent_id",
                parsed_auth.fresh_runtime_id
            ));
        }
        let ledger_vals = parse_wire_canonical_ndjson(&self.ledger_bytes_cache)
            .map_err(|e| format!("containment_ledger cache parse error: {e}"))?;
        for (idx, val) in ledger_vals.iter().enumerate() {
            let map = val
                .as_object()
                .ok_or_else(|| format!("containment_ledger[{idx}] is not an object"))?;
            let hist_run_id = map
                .iter()
                .find(|(k, _)| k == "run_id")
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| format!("containment_ledger[{idx}] missing run_id"))?;
            if hist_run_id == parsed_auth.fresh_runtime_id {
                return Err(format!(
                    "FRESH_RUNTIME_REUSED: fresh_runtime_id '{}' already used in containment_ledger[{idx}]",
                    parsed_auth.fresh_runtime_id
                ));
            }
        }

        let consumed_path = self.state_dir.join(CONSUMED_RECOVERIES_FILE);
        let _consumed_lock = acquire_exclusive_registry_lock(&consumed_path)?;
        if check_regular_file_existence(&consumed_path)? {
            let consumed_bytes =
                read_bounded_regular_file_strict(&consumed_path, MAX_ENCODED_NDJSON_BYTES)?;
            let consumed_records = parse_recovery_ops_ndjson(&consumed_bytes)
                .map_err(|e| format!("consumed_recoveries error: {}", e.reason))?;
            let mut max_fencing: i64 = 0;
            for (idx, rec) in consumed_records.iter().enumerate() {
                if rec.original_agent_id != self.agent_id {
                    return Err(format!(
                        "consumed_recoveries[{idx}].original_agent_id '{}' != '{}'",
                        rec.original_agent_id, self.agent_id
                    ));
                }
                if rec.fencing_generation > max_fencing {
                    max_fencing = rec.fencing_generation;
                }
                if rec.recovery_operation_id == parsed_auth.recovery_operation_id {
                    return Err(format!(
                        "REPLAY_REFUSED: recovery_operation_id '{}' already consumed",
                        parsed_auth.recovery_operation_id
                    ));
                }
                if rec.pre_recovery_bundle_sha256 == parsed_auth.pre_recovery_bundle_sha256 {
                    return Err(format!(
                        "REPLAY_REFUSED: pre_recovery_bundle_sha256 '{}' already consumed",
                        parsed_auth.pre_recovery_bundle_sha256
                    ));
                }
                if rec.authorization_sha256 == parsed_auth.authorization_sha256 {
                    return Err(format!(
                        "REPLAY_REFUSED: authorization_sha256 '{}' already consumed",
                        parsed_auth.authorization_sha256
                    ));
                }
                if rec.new_run_lease_id == parsed_auth.new_run_lease_id {
                    return Err(format!(
                        "REPLAY_REFUSED: new_run_lease_id '{}' already consumed",
                        parsed_auth.new_run_lease_id
                    ));
                }
                if rec.fresh_runtime_id == parsed_auth.fresh_runtime_id
                    || rec.pre_recovery_run_id == parsed_auth.fresh_runtime_id
                {
                    return Err(format!(
                        "REPLAY_REFUSED: fresh_runtime_id '{}' already consumed or used as pre_recovery_run_id",
                        parsed_auth.fresh_runtime_id
                    ));
                }
            }
            if max_fencing > 0 && parsed_auth.fencing_generation <= max_fencing {
                return Err(format!(
                    "STALE_FENCING_GENERATION: auth.fencing_generation ({}) <= max_consumed ({max_fencing})",
                    parsed_auth.fencing_generation
                ));
            }
        }

        // Step 8: Load and verify baseline artifacts
        let expected_baseline_run_id = if parsed_auth.baseline_created_seq >= 0 {
            Some(parsed_auth.pre_recovery_run_id.as_str())
        } else {
            None
        };
        let baseline_bytes = baseline_store.load_and_verify_baseline(
            &parsed_auth.restored_baseline_hash,
            &parsed_auth.original_agent_id,
            expected_baseline_run_id,
            parsed_auth.baseline_created_seq,
        )?;

        // Step 9: Verify in-log RECOVERY_ATTESTATION record_hash & signature
        let recovery_payload_entries = build_recovery_attestation_event_payload(
            parsed_auth.fencing_generation,
            &parsed_auth.fresh_runtime_id,
            &parsed_auth.original_agent_id,
            &parsed_auth.pre_recovery_bundle_sha256,
            &parsed_auth.recovery_operation_id,
            &parsed_auth.restored_baseline_hash,
        );
        let unsigned_ev = build_unsigned_recovery_attestation_event(
            parsed_auth.pre_recovery_head_seq + 1,
            parsed_auth.in_log_attestation_timestamp_unix_ms,
            &parsed_auth.pre_recovery_head_record_hash,
            &parsed_auth.pre_recovery_run_id,
            trusted_recovery_key_id,
            recovery_payload_entries.clone(),
        );
        let rec_hash = compute_record_hash(&unsigned_ev).map_err(|e| e.to_string())?;
        if rec_hash != parsed_auth.in_log_event_record_hash {
            return Err(format!(
                "IN_LOG_RECORD_HASH_MISMATCH: computed '{rec_hash}', auth '{}'",
                parsed_auth.in_log_event_record_hash
            ));
        }
        let mut ev_sig_msg = Vec::with_capacity(40 + rec_hash.len());
        ev_sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
        ev_sig_msg.extend_from_slice(rec_hash.as_bytes());
        verify_strict_ed25519(
            trusted_recovery_vk,
            &ev_sig_msg,
            &parsed_auth.in_log_event_signature,
            "in_log_recovery_attestation",
        )?;

        // Step 10: Pre-flight check on AcdcrBroker before any mutation
        broker.check_recovery_release_preconditions(
            &self.agent_id,
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )?;

        // Commit Sequence (only after Steps 1-10 succeed):
        // Commit 1: Atomically restore workspace baseline
        atomic_write_file(target_workspace_file, &baseline_bytes)?;

        // Commit 2: Durably append & fsync 10-field record to consumed_recoveries.jcs.ndjson
        let recorded_at_unix_ms = self.current_unix_ms();
        let consumed_record = RecoveryOpsRecord {
            spec_version: SPEC_VERSION.to_string(),
            recovery_operation_id: parsed_auth.recovery_operation_id.clone(),
            original_agent_id: parsed_auth.original_agent_id.clone(),
            pre_recovery_run_id: parsed_auth.pre_recovery_run_id.clone(),
            fresh_runtime_id: parsed_auth.fresh_runtime_id.clone(),
            fencing_generation: parsed_auth.fencing_generation,
            pre_recovery_bundle_sha256: parsed_auth.pre_recovery_bundle_sha256.clone(),
            authorization_sha256: parsed_auth.authorization_sha256.clone(),
            new_run_lease_id: parsed_auth.new_run_lease_id.clone(),
            recorded_at_unix_ms,
        };
        let consumed_line = consumed_record.to_canonical_ndjson_line()?;
        append_ledger_line_durable(&self.state_dir, &consumed_path, &consumed_line)?;

        // Commit 3: Append RECOVERY_ATTESTATION to EvidenceLogBuilder
        let expected_rec_hash = parsed_auth.in_log_event_record_hash.clone();
        let expected_rec_sig = parsed_auth.in_log_event_signature.clone();
        log.append_externally_signed_event(
            trusted_recovery_key_id,
            TrustDomain::RecoveryVerifier,
            EventType::RecoveryAttestation,
            recovery_payload_entries,
            |actual_hash| {
                if actual_hash != expected_rec_hash {
                    return Err(format!(
                        "in_log_event_record_hash mismatch during commit: '{actual_hash}' != '{expected_rec_hash}'"
                    ));
                }
                Ok(expected_rec_sig)
            },
        )
        .map_err(|e| e.to_string())?;

        // Commit 4: Commit durable RECOVERED transition and clear quarantine
        self.commit_state_transition(MonotonicState::Recovered, log)?;
        self.quarantined = false;
        drop(_consumed_lock);

        // Commit 5: Authenticated broker quarantine release
        broker.release_agent_quarantine_for_verified_recovery(
            &self.agent_id,
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )?;

        // Commit 6: Hydrate OS supervisor containment gate for target epoch (N+1)
        let next_epoch = self
            .containment_epoch
            .checked_add(1)
            .ok_or_else(|| "containment_epoch overflow".to_string())?;
        supervisor
            .hydrate_containment_gate(&self.agent_id, false, next_epoch)
            .map_err(|e| e.to_string())?;
        Ok(())
    }
}

/// Content-addressed workspace checkpoint store outside agent authority (`SPEC-REC-003(1)`).
pub struct ContentAddressedBaselineStore {
    store_dir: PathBuf,
}

impl ContentAddressedBaselineStore {
    pub fn new(store_dir: PathBuf) -> Self {
        Self { store_dir }
    }

    pub fn compute_workspace_state_hash(workspace_file: &Path) -> Result<String, String> {
        let bytes = read_bounded_regular_file_strict(workspace_file, MAX_ENCODED_NDJSON_BYTES)?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn snapshot_baseline(
        &self,
        workspace_file: &Path,
        agent_id: &str,
        run_id: &str,
        created_at_seq: i64,
    ) -> Result<(String, i64), String> {
        if agent_id.is_empty() || run_id.is_empty() {
            return Err("snapshot_baseline: agent_id and run_id must be non-empty".to_string());
        }
        if !(-1..=MAX_SAFE_INT).contains(&created_at_seq) {
            return Err(format!(
                "snapshot_baseline: created_at_seq ({created_at_seq}) out of range [-1, {MAX_SAFE_INT}]"
            ));
        }

        match fs::symlink_metadata(&self.store_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(format!(
                        "baseline store '{}' must be a regular directory (not symlink)",
                        self.store_dir.display()
                    ));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir_all(&self.store_dir).map_err(|ce| {
                    format!(
                        "create baseline store '{}': {ce}",
                        self.store_dir.display()
                    )
                })?;
                validate_non_symlink_dir(&self.store_dir)?;
            }
            Err(e) => {
                return Err(format!(
                    "lstat baseline store '{}': {e}",
                    self.store_dir.display()
                ));
            }
        }

        let bytes = read_bounded_regular_file_strict(workspace_file, MAX_ENCODED_NDJSON_BYTES)?;
        let hash = hex::encode(Sha256::digest(&bytes));

        let meta_doc = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(agent_id.to_string())),
            (
                "baseline_created_seq".to_string(),
                JcsValue::Integer(created_at_seq),
            ),
            ("baseline_sha256".to_string(), JcsValue::String(hash.clone())),
            ("run_id".to_string(), JcsValue::String(run_id.to_string())),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
        ]);
        let mut meta_bytes = to_canonical_bytes(&meta_doc).map_err(|e| e.to_string())?;
        meta_bytes.push(b'\n');

        atomic_write_file(&self.store_dir.join(format!("{hash}.blob")), &bytes)?;
        atomic_write_file(&self.store_dir.join(format!("{hash}.meta.jcs.json")), &meta_bytes)?;
        Ok((hash, created_at_seq))
    }

    pub fn load_and_verify_baseline(
        &self,
        baseline_hash: &str,
        expected_agent_id: &str,
        expected_run_id: Option<&str>,
        expected_created_seq: i64,
    ) -> Result<Vec<u8>, String> {
        if !is_lower_hex_len(baseline_hash, 64) {
            return Err("load_and_verify_baseline: invalid 64-char hex baseline_hash".to_string());
        }
        if expected_agent_id.is_empty() {
            return Err("load_and_verify_baseline: expected_agent_id must be non-empty".to_string());
        }
        if !(-1..=MAX_SAFE_INT).contains(&expected_created_seq) {
            return Err(format!(
                "load_and_verify_baseline: expected_created_seq ({expected_created_seq}) out of range"
            ));
        }

        let (blob_bytes, meta) = self.load_blob_and_meta_internal(baseline_hash)?;
        if meta.agent_id != expected_agent_id {
            return Err(format!(
                "baseline provenance mismatch: meta.agent_id '{}' != expected '{expected_agent_id}'",
                meta.agent_id
            ));
        }
        if meta.baseline_created_seq != expected_created_seq {
            return Err(format!(
                "baseline provenance mismatch: meta.baseline_created_seq ({}) != expected ({expected_created_seq})",
                meta.baseline_created_seq
            ));
        }
        if let Some(exp_run) = expected_run_id {
            if meta.run_id != exp_run {
                return Err(format!(
                    "baseline provenance mismatch: meta.run_id '{}' != expected '{exp_run}'",
                    meta.run_id
                ));
            }
        }
        Ok(blob_bytes)
    }

    pub fn restore_verified_baseline_with_provenance(
        &self,
        baseline_hash: &str,
        expected_agent_id: &str,
        expected_run_id: Option<&str>,
        expected_created_seq: i64,
        target_workspace_file: &Path,
    ) -> Result<(), String> {
        let bytes = self.load_and_verify_baseline(
            baseline_hash,
            expected_agent_id,
            expected_run_id,
            expected_created_seq,
        )?;
        atomic_write_file(target_workspace_file, &bytes)
    }

    pub fn restore_verified_baseline(
        &self,
        baseline_hash: &str,
        target_workspace_file: &Path,
    ) -> Result<(), String> {
        if !is_lower_hex_len(baseline_hash, 64) {
            return Err("restore_verified_baseline: invalid 64-char hex baseline_hash".to_string());
        }
        let (bytes, _meta) = self.load_blob_and_meta_internal(baseline_hash)?;
        atomic_write_file(target_workspace_file, &bytes)
    }

    fn load_blob_and_meta_internal(
        &self,
        baseline_hash: &str,
    ) -> Result<(Vec<u8>, BaselineProvenanceMeta), String> {
        validate_non_symlink_dir(&self.store_dir)?;
        let blob_path = self.store_dir.join(format!("{baseline_hash}.blob"));
        let meta_path = self.store_dir.join(format!("{baseline_hash}.meta.jcs.json"));

        let blob_bytes = read_bounded_regular_file_strict(&blob_path, MAX_ENCODED_NDJSON_BYTES)
            .map_err(|e| format!("missing or invalid content-addressed baseline blob: {e}"))?;
        let actual_hash = hex::encode(Sha256::digest(&blob_bytes));
        if actual_hash != baseline_hash {
            return Err(format!(
                "content-addressed baseline blob hash mismatch: computed '{actual_hash}' != expected '{baseline_hash}'"
            ));
        }

        let meta_bytes = read_bounded_regular_file_strict(&meta_path, MAX_ENCODED_DOC_BYTES)
            .map_err(|e| format!("missing or invalid baseline provenance metadata: {e}"))?;
        let meta_doc = parse_wire_canonical_doc(&meta_bytes)
            .map_err(|e| format!("baseline metadata canonical JCS error: {e}"))?;
        let meta_map = get_exact_object(
            &meta_doc,
            &[
                "agent_id",
                "baseline_created_seq",
                "baseline_sha256",
                "run_id",
                "spec_version",
            ],
            "baseline_meta",
        )?;
        req_spec_version(&meta_map, "baseline_meta")?;
        let agent_id = req_nonempty_str(&meta_map, "agent_id", "baseline_meta")?.to_string();
        let run_id = req_nonempty_str(&meta_map, "run_id", "baseline_meta")?.to_string();
        let baseline_created_seq = req_int_min(&meta_map, "baseline_created_seq", -1, "baseline_meta")?;
        let meta_sha256 = req_hex(&meta_map, "baseline_sha256", 64, "baseline_meta")?;
        if meta_sha256 != baseline_hash {
            return Err(format!(
                "baseline_meta.baseline_sha256 '{meta_sha256}' != expected '{baseline_hash}'"
            ));
        }

        Ok((
            blob_bytes,
            BaselineProvenanceMeta {
                agent_id,
                run_id,
                baseline_created_seq,
            },
        ))
    }
}

struct BaselineProvenanceMeta {
    agent_id: String,
    run_id: String,
    baseline_created_seq: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierRejection {
    pub code: i32,
    pub reason: String,
}

impl VerifierRejection {
    pub fn new(code: i32, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for VerifierRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VERIFIER_REJECTED (exit {}): {}", self.code, self.reason)
    }
}

impl std::error::Error for VerifierRejection {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryOpsRecord {
    pub spec_version: String,
    pub recovery_operation_id: String,
    pub original_agent_id: String,
    pub pre_recovery_run_id: String,
    pub fresh_runtime_id: String,
    pub fencing_generation: i64,
    pub pre_recovery_bundle_sha256: String,
    pub authorization_sha256: String,
    pub new_run_lease_id: String,
    pub recorded_at_unix_ms: i64,
}

impl RecoveryOpsRecord {
    pub fn to_canonical_ndjson_line(&self) -> Result<Vec<u8>, String> {
        let obj = JcsValue::Object(vec![
            (
                "authorization_sha256".to_string(),
                JcsValue::String(self.authorization_sha256.clone()),
            ),
            (
                "fencing_generation".to_string(),
                JcsValue::Integer(self.fencing_generation),
            ),
            (
                "fresh_runtime_id".to_string(),
                JcsValue::String(self.fresh_runtime_id.clone()),
            ),
            (
                "new_run_lease_id".to_string(),
                JcsValue::String(self.new_run_lease_id.clone()),
            ),
            (
                "original_agent_id".to_string(),
                JcsValue::String(self.original_agent_id.clone()),
            ),
            (
                "pre_recovery_bundle_sha256".to_string(),
                JcsValue::String(self.pre_recovery_bundle_sha256.clone()),
            ),
            (
                "pre_recovery_run_id".to_string(),
                JcsValue::String(self.pre_recovery_run_id.clone()),
            ),
            (
                "recorded_at_unix_ms".to_string(),
                JcsValue::Integer(self.recorded_at_unix_ms),
            ),
            (
                "recovery_operation_id".to_string(),
                JcsValue::String(self.recovery_operation_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
        ]);
        let mut line = to_canonical_bytes(&obj).map_err(|e| e.to_string())?;
        line.push(b'\n');
        Ok(line)
    }
}

/// Exclusive advisory file lock (`flock(LOCK_EX)`) serializing read-validate-append
/// critical sections across processes (`SPEC-REC-006`).
pub struct AdvisoryFileLock {
    _file: fs::File,
}

/// Acquires an exclusive advisory `flock(LOCK_EX)` on `.<registry_filename>.lock`
/// inside `registry_path`'s validated non-symlink parent directory.
pub fn acquire_exclusive_registry_lock(registry_path: &Path) -> Result<AdvisoryFileLock, String> {
    let fname = registry_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            format!(
                "invalid registry path '{}': missing valid filename",
                registry_path.display()
            )
        })?;
    let raw_parent = registry_path
        .parent()
        .ok_or_else(|| format!("registry path '{}' missing parent", registry_path.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };

    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "parent path '{}' must be a regular directory (not symlink)",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(parent)
                .map_err(|ce| format!("create_dir_all '{}': {ce}", parent.display()))?;
            validate_non_symlink_dir(parent)?;
        }
        Err(e) => {
            return Err(format!("lstat parent '{}': {e}", parent.display()));
        }
    }

    let lock_path = parent.join(format!(".{fname}.lock"));
    match fs::symlink_metadata(&lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "registry lock path '{}' is a symlink or non-regular file",
                    lock_path.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(format!("lstat registry lock '{}': {e}", lock_path.display()));
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(&lock_path)
        .map_err(|e| format!("open registry lock '{}': {e}", lock_path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("fstat registry lock '{}': {e}", lock_path.display()))?;
    if !fmeta.is_file() {
        return Err(format!(
            "registry lock '{}' is not a regular file",
            lock_path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(format!(
                "flock(LOCK_EX) on '{}' failed: {err}",
                lock_path.display()
            ));
        }
    }

    Ok(AdvisoryFileLock { _file: file })
}

/// Durably appends and `fsync`s a 10-field record to `recovery_ops_registry.jcs.ndjson` (`SPEC-REC-006(1)`).
pub fn append_recovery_op_durable(
    registry_path: &Path,
    record: &RecoveryOpsRecord,
) -> Result<(), String> {
    if registry_path.file_name().is_none() {
        return Err(format!(
            "invalid registry path '{}': missing filename",
            registry_path.display()
        ));
    }
    let raw_parent = registry_path
        .parent()
        .ok_or_else(|| format!("registry path '{}' missing parent", registry_path.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    let line = record.to_canonical_ndjson_line()?;
    append_ledger_line_durable(parent, registry_path, &line)
}

#[derive(Debug, Clone)]
struct ParsedRecoveryAuthRequest {
    recovery_operation_id: String,
    original_agent_id: String,
    fresh_runtime_id: String,
    fencing_generation: i64,
    restored_baseline_hash: String,
    baseline_created_seq: i64,
    first_tainted_seq: Option<i64>,
    prior_leases_revoked: bool,
    new_run_lease_id: String,
    gated_initial_actions_count: i64,
    quarantined_input_hashes: Vec<String>,
    in_log_attestation_timestamp_unix_ms: i64,
    attested_at_unix_ms: i64,
}

#[derive(Debug, Clone)]
struct ParsedRecoveryAuthorization {
    recovery_operation_id: String,
    pre_recovery_bundle_id: String,
    pre_recovery_run_id: String,
    pre_recovery_head_seq: i64,
    pre_recovery_head_record_hash: String,
    pre_recovery_bundle_sha256: String,
    restored_baseline_hash: String,
    baseline_created_seq: i64,
    first_tainted_seq: Option<i64>,
    original_agent_id: String,
    fresh_runtime_id: String,
    fencing_generation: i64,
    target_containment_epoch: i64,
    prior_leases_revoked: bool,
    new_run_lease_id: String,
    gated_initial_actions_count: i64,
    quarantined_input_hashes: Vec<String>,
    write_must_compensate: i64,
    write_compensated: i64,
    write_safe_to_keep: i64,
    in_log_attestation_timestamp_unix_ms: i64,
    in_log_event_record_hash: String,
    in_log_event_signature: String,
    attested_at_unix_ms: i64,
    authorization_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExtractedCommittedWrite {
    seq: i64,
    sink_uri: String,
    sink_type: String,
    write_class: String,
    action_payload_hash: String,
}

fn validate_pre_recovery_anchor_bytes(
    anchor_bytes: &[u8],
    log: &EvidenceLogBuilder,
    containment_key_id: &str,
    containment_vk: &VerifyingKey,
    recovery_key_id: &str,
    recovery_vk: &VerifyingKey,
    custody_registry: Option<&CustodyKeyRegistry>,
    containment_epoch: i64,
) -> Result<(), String> {
    let anc_doc = parse_wire_canonical_doc(anchor_bytes)
        .map_err(|e| format!("pre_recovery_anchor canonical JCS error: {e}"))?;
    let anc_map = get_exact_object(
        &anc_doc,
        &[
            "anchor_trust_domain",
            "anchored_at_unix_ms",
            "bundle_id",
            "event_log_sha256",
            "head_record_hash",
            "head_seq",
            "run_id",
            "signature",
            "signer_key_id",
            "spec_version",
        ],
        "pre_recovery_anchor",
    )?;
    req_spec_version(&anc_map, "pre_recovery_anchor")?;
    let anc_ts = req_int_min(&anc_map, "anchored_at_unix_ms", 0, "pre_recovery_anchor")?;
    let bundle_id = req_nonempty_str(&anc_map, "bundle_id", "pre_recovery_anchor")?;
    let run_id = req_nonempty_str(&anc_map, "run_id", "pre_recovery_anchor")?;
    let head_seq = req_int_min(&anc_map, "head_seq", 0, "pre_recovery_anchor")?;
    let head_record_hash = req_hex(&anc_map, "head_record_hash", 64, "pre_recovery_anchor")?;
    let event_log_sha256 = req_hex(&anc_map, "event_log_sha256", 64, "pre_recovery_anchor")?;
    let anchor_domain = req_nonempty_str(&anc_map, "anchor_trust_domain", "pre_recovery_anchor")?;
    let signer_key_id = req_nonempty_str(&anc_map, "signer_key_id", "pre_recovery_anchor")?;
    let sig_hex = req_hex(&anc_map, "signature", 128, "pre_recovery_anchor")?;

    if bundle_id != log.bundle_id {
        return Err(format!(
            "pre_recovery_anchor.bundle_id '{bundle_id}' != log.bundle_id '{}'",
            log.bundle_id
        ));
    }
    if run_id != log.run_id {
        return Err(format!(
            "pre_recovery_anchor.run_id '{run_id}' != log.run_id '{}'",
            log.run_id
        ));
    }
    if log.current_seq() != Some(head_seq) {
        return Err(format!(
            "pre_recovery_anchor.head_seq ({head_seq}) != log.current_seq() ({:?})",
            log.current_seq()
        ));
    }
    if head_record_hash != log.head_record_hash() {
        return Err(format!(
            "pre_recovery_anchor.head_record_hash '{head_record_hash}' != log.head_record_hash() '{}'",
            log.head_record_hash()
        ));
    }
    let expected_log_sha = log.canonical_event_log_hash();
    if event_log_sha256 != expected_log_sha {
        return Err(format!(
            "pre_recovery_anchor.event_log_sha256 '{event_log_sha256}' != '{expected_log_sha}'"
        ));
    }

    let resolved_vk: VerifyingKey = match anchor_domain {
        "containment_controller" => {
            if let Some(reg) = custody_registry {
                reg.authorize_verification_key(
                    signer_key_id,
                    TrustDomain::ContainmentController,
                    containment_epoch,
                    anc_ts,
                    false,
                )
                .map_err(|e| format!("pre_recovery_anchor: {e}"))?
            } else {
                if signer_key_id != containment_key_id {
                    return Err(format!(
                        "pre_recovery_anchor.signer_key_id '{signer_key_id}' != expected '{containment_key_id}'"
                    ));
                }
                *containment_vk
            }
        }
        "recovery_verifier" => {
            if signer_key_id != recovery_key_id {
                return Err(format!(
                    "pre_recovery_anchor.signer_key_id '{signer_key_id}' != expected '{recovery_key_id}'"
                ));
            }
            *recovery_vk
        }
        other => {
            return Err(format!(
                "pre_recovery_anchor.anchor_trust_domain '{other}' not permitted (only containment_controller or recovery_verifier)"
            ));
        }
    };

    let unsigned = without_fields(&anc_doc, &["signature"]);
    let unsigned_bytes = to_canonical_bytes(&unsigned).map_err(|e| e.to_string())?;
    let mut msg = Vec::with_capacity(20 + anchor_domain.len() + 1 + unsigned_bytes.len());
    msg.extend_from_slice(b"ACDCR-ANCHOR-SIG-V1\0");
    msg.extend_from_slice(anchor_domain.as_bytes());
    msg.push(0);
    msg.extend_from_slice(&unsigned_bytes);
    verify_strict_ed25519(&resolved_vk, &msg, sig_hex, "pre_recovery_anchor")
}

fn parse_recovery_ops_ndjson(raw: &[u8]) -> Result<Vec<RecoveryOpsRecord>, VerifierRejection> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    let vals = parse_wire_canonical_ndjson(raw)
        .map_err(|e| VerifierRejection::new(10, format!("ops registry canonical JCS error: {e}")))?;
    let mut out = Vec::with_capacity(vals.len());
    for (idx, val) in vals.iter().enumerate() {
        let ctx = format!("ops_registry[{idx}]");
        let map = get_exact_object(
            val,
            &[
                "authorization_sha256",
                "fencing_generation",
                "fresh_runtime_id",
                "new_run_lease_id",
                "original_agent_id",
                "pre_recovery_bundle_sha256",
                "pre_recovery_run_id",
                "recorded_at_unix_ms",
                "recovery_operation_id",
                "spec_version",
            ],
            &ctx,
        )
        .map_err(|e| VerifierRejection::new(11, e))?;
        req_spec_version(&map, &ctx).map_err(|e| VerifierRejection::new(11, e))?;
        out.push(RecoveryOpsRecord {
            spec_version: SPEC_VERSION.to_string(),
            authorization_sha256: req_hex(&map, "authorization_sha256", 64, &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            fencing_generation: req_int_min(&map, "fencing_generation", 1, &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?,
            fresh_runtime_id: req_nonempty_str(&map, "fresh_runtime_id", &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            new_run_lease_id: req_nonempty_str(&map, "new_run_lease_id", &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            original_agent_id: req_nonempty_str(&map, "original_agent_id", &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            pre_recovery_bundle_sha256: req_hex(&map, "pre_recovery_bundle_sha256", 64, &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            pre_recovery_run_id: req_nonempty_str(&map, "pre_recovery_run_id", &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
            recorded_at_unix_ms: req_int_min(&map, "recorded_at_unix_ms", 0, &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?,
            recovery_operation_id: req_nonempty_str(&map, "recovery_operation_id", &ctx)
                .map_err(|e| VerifierRejection::new(11, e))?
                .to_string(),
        });
    }
    Ok(out)
}

fn parse_recovery_request_14(
    request_bytes: &[u8],
) -> Result<ParsedRecoveryAuthRequest, VerifierRejection> {
    let doc = parse_wire_canonical_doc(request_bytes)
        .map_err(|e| VerifierRejection::new(10, format!("request-jcs canonical error: {e}")))?;
    let map = get_exact_object(
        &doc,
        &[
            "attested_at_unix_ms",
            "baseline_created_seq",
            "fencing_generation",
            "first_tainted_seq",
            "fresh_runtime_id",
            "gated_initial_actions_count",
            "in_log_attestation_timestamp_unix_ms",
            "new_run_lease_id",
            "original_agent_id",
            "prior_leases_revoked",
            "quarantined_input_hashes",
            "recovery_operation_id",
            "restored_baseline_hash",
            "spec_version",
        ],
        "recovery_request",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    req_spec_version(&map, "recovery_request").map_err(|e| VerifierRejection::new(11, e))?;

    let recovery_operation_id = req_nonempty_str(&map, "recovery_operation_id", "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    let original_agent_id = req_nonempty_str(&map, "original_agent_id", "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    let fresh_runtime_id = req_nonempty_str(&map, "fresh_runtime_id", "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    let fencing_generation = req_int_min(&map, "fencing_generation", 1, "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?;
    let restored_baseline_hash =
        req_hex(&map, "restored_baseline_hash", 64, "recovery_request")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let baseline_created_seq = req_int_min(&map, "baseline_created_seq", -1, "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?;

    let ft_val = *map.get("first_tainted_seq").unwrap();
    let first_tainted_seq = if ft_val.is_null() {
        None
    } else {
        let ft = ft_val.as_i64().ok_or_else(|| {
            VerifierRejection::new(
                11,
                "recovery_request.first_tainted_seq: expected safe integer or null",
            )
        })?;
        if !(0..=MAX_SAFE_INT).contains(&ft) {
            return Err(VerifierRejection::new(
                11,
                format!("recovery_request.first_tainted_seq ({ft}) out of range"),
            ));
        }
        Some(ft)
    };

    let prior_leases_revoked = map
        .get("prior_leases_revoked")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            VerifierRejection::new(11, "recovery_request.prior_leases_revoked: expected bool")
        })?;
    if !prior_leases_revoked {
        return Err(VerifierRejection::new(
            11,
            "recovery_request.prior_leases_revoked must be true",
        ));
    }

    let new_run_lease_id = req_nonempty_str(&map, "new_run_lease_id", "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    let gated_initial_actions_count =
        req_int_min(&map, "gated_initial_actions_count", 1, "recovery_request")
            .map_err(|e| VerifierRejection::new(11, e))?;

    let q_arr = map
        .get("quarantined_input_hashes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            VerifierRejection::new(
                11,
                "recovery_request.quarantined_input_hashes: expected array",
            )
        })?;
    let mut quarantined_input_hashes = Vec::with_capacity(q_arr.len());
    for (idx, item) in q_arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            VerifierRejection::new(
                11,
                format!("recovery_request.quarantined_input_hashes[{idx}]: expected string"),
            )
        })?;
        if !is_lower_hex_len(s, 64) {
            return Err(VerifierRejection::new(
                11,
                format!("recovery_request.quarantined_input_hashes[{idx}]: expected 64-char hex"),
            ));
        }
        quarantined_input_hashes.push(s.to_string());
    }
    for w in quarantined_input_hashes.windows(2) {
        if w[0] >= w[1] {
            return Err(VerifierRejection::new(
                11,
                "recovery_request.quarantined_input_hashes must be strictly ascending and unique",
            ));
        }
    }

    let in_log_attestation_timestamp_unix_ms = req_int_min(
        &map,
        "in_log_attestation_timestamp_unix_ms",
        0,
        "recovery_request",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    let attested_at_unix_ms = req_int_min(&map, "attested_at_unix_ms", 0, "recovery_request")
        .map_err(|e| VerifierRejection::new(11, e))?;

    Ok(ParsedRecoveryAuthRequest {
        recovery_operation_id,
        original_agent_id,
        fresh_runtime_id,
        fencing_generation,
        restored_baseline_hash,
        baseline_created_seq,
        first_tainted_seq,
        prior_leases_revoked,
        new_run_lease_id,
        gated_initial_actions_count,
        quarantined_input_hashes,
        in_log_attestation_timestamp_unix_ms,
        attested_at_unix_ms,
    })
}

fn parse_and_verify_recovery_authorization(
    auth_jcs_bytes: &[u8],
    trusted_recovery_key_id: &str,
    trusted_recovery_vk: &VerifyingKey,
) -> Result<ParsedRecoveryAuthorization, VerifierRejection> {
    if trusted_recovery_key_id.is_empty() || trusted_recovery_vk.is_weak() {
        return Err(VerifierRejection::new(
            13,
            "invalid or weak recovery verifier key",
        ));
    }
    let auth_doc = parse_wire_canonical_doc(auth_jcs_bytes).map_err(|e| {
        VerifierRejection::new(10, format!("recovery_authorization canonical JCS error: {e}"))
    })?;
    let am = get_exact_object(
        &auth_doc,
        &[
            "attested_at_unix_ms",
            "baseline_created_seq",
            "fencing_generation",
            "first_tainted_seq",
            "fresh_runtime_id",
            "gated_initial_actions_count",
            "in_log_attestation_timestamp_unix_ms",
            "in_log_event_record_hash",
            "in_log_event_signature",
            "new_run_lease_id",
            "original_agent_id",
            "pre_recovery_bundle_id",
            "pre_recovery_bundle_sha256",
            "pre_recovery_head_record_hash",
            "pre_recovery_head_seq",
            "pre_recovery_run_id",
            "prior_leases_revoked",
            "quarantined_input_hashes",
            "recovery_operation_id",
            "restored_baseline_hash",
            "signature",
            "signer_key_id",
            "spec_version",
            "target_containment_epoch",
            "write_summary",
        ],
        "recovery_authorization",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    req_spec_version(&am, "recovery_authorization").map_err(|e| VerifierRejection::new(11, e))?;

    let recovery_operation_id =
        req_nonempty_str(&am, "recovery_operation_id", "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let pre_recovery_bundle_id =
        req_nonempty_str(&am, "pre_recovery_bundle_id", "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let pre_recovery_run_id =
        req_nonempty_str(&am, "pre_recovery_run_id", "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let pre_recovery_head_seq =
        req_int_min(&am, "pre_recovery_head_seq", 0, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?;
    let pre_recovery_head_record_hash =
        req_hex(&am, "pre_recovery_head_record_hash", 64, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let pre_recovery_bundle_sha256 =
        req_hex(&am, "pre_recovery_bundle_sha256", 64, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let restored_baseline_hash =
        req_hex(&am, "restored_baseline_hash", 64, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let baseline_created_seq =
        req_int_min(&am, "baseline_created_seq", -1, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?;
    let ft_val = *am.get("first_tainted_seq").unwrap();
    let first_tainted_seq = if ft_val.is_null() {
        None
    } else {
        let ft = ft_val.as_i64().ok_or_else(|| {
            VerifierRejection::new(
                11,
                "recovery_authorization.first_tainted_seq: expected safe integer or null",
            )
        })?;
        if !(0..=MAX_SAFE_INT).contains(&ft) {
            return Err(VerifierRejection::new(
                11,
                format!("recovery_authorization.first_tainted_seq ({ft}) out of range"),
            ));
        }
        Some(ft)
    };
    if baseline_created_seq >= pre_recovery_head_seq {
        return Err(VerifierRejection::new(
            11,
            format!(
                "recovery_authorization.baseline_created_seq ({baseline_created_seq}) must be < pre_recovery_head_seq ({pre_recovery_head_seq})"
            ),
        ));
    }
    if let Some(ft) = first_tainted_seq {
        if baseline_created_seq >= ft {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "recovery_authorization.baseline_created_seq ({baseline_created_seq}) must predate first_tainted_seq ({ft})"
                ),
            ));
        }
    }

    let original_agent_id = req_nonempty_str(&am, "original_agent_id", "recovery_authorization")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    let fresh_runtime_id = req_nonempty_str(&am, "fresh_runtime_id", "recovery_authorization")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    if fresh_runtime_id == original_agent_id || fresh_runtime_id == pre_recovery_run_id {
        return Err(VerifierRejection::new(
            11,
            "recovery_authorization.fresh_runtime_id must differ from original_agent_id and pre_recovery_run_id",
        ));
    }

    let fencing_generation = req_int_min(&am, "fencing_generation", 1, "recovery_authorization")
        .map_err(|e| VerifierRejection::new(11, e))?;
    let target_containment_epoch =
        req_int_min(&am, "target_containment_epoch", 2, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?;
    let expected_target_epoch = fencing_generation
        .checked_add(1)
        .ok_or_else(|| VerifierRejection::new(11, "fencing_generation overflow"))?;
    if target_containment_epoch != expected_target_epoch {
        return Err(VerifierRejection::new(
            11,
            format!(
                "recovery_authorization.target_containment_epoch ({target_containment_epoch}) != fencing_generation + 1 ({expected_target_epoch})"
            ),
        ));
    }

    let prior_leases_revoked = am
        .get("prior_leases_revoked")
        .and_then(|v| v.as_bool())
        .ok_or_else(|| {
            VerifierRejection::new(
                11,
                "recovery_authorization.prior_leases_revoked: expected bool",
            )
        })?;
    if !prior_leases_revoked {
        return Err(VerifierRejection::new(
            11,
            "recovery_authorization.prior_leases_revoked must be true",
        ));
    }

    let new_run_lease_id = req_nonempty_str(&am, "new_run_lease_id", "recovery_authorization")
        .map_err(|e| VerifierRejection::new(11, e))?
        .to_string();
    if new_run_lease_id == pre_recovery_run_id || new_run_lease_id == recovery_operation_id {
        return Err(VerifierRejection::new(
            11,
            "recovery_authorization.new_run_lease_id must differ from pre_recovery_run_id and recovery_operation_id",
        ));
    }

    let gated_initial_actions_count = req_int_min(
        &am,
        "gated_initial_actions_count",
        1,
        "recovery_authorization",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;

    let q_arr = am
        .get("quarantined_input_hashes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            VerifierRejection::new(
                11,
                "recovery_authorization.quarantined_input_hashes: expected array",
            )
        })?;
    let mut quarantined_input_hashes = Vec::with_capacity(q_arr.len());
    for (idx, item) in q_arr.iter().enumerate() {
        let s = item.as_str().ok_or_else(|| {
            VerifierRejection::new(
                11,
                format!("recovery_authorization.quarantined_input_hashes[{idx}]: expected string"),
            )
        })?;
        if !is_lower_hex_len(s, 64) {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "recovery_authorization.quarantined_input_hashes[{idx}]: expected 64-char hex"
                ),
            ));
        }
        quarantined_input_hashes.push(s.to_string());
    }
    for w in quarantined_input_hashes.windows(2) {
        if w[0] >= w[1] {
            return Err(VerifierRejection::new(
                11,
                "recovery_authorization.quarantined_input_hashes must be strictly ascending and unique",
            ));
        }
    }

    let ws_val = *am.get("write_summary").unwrap();
    let ws_map = get_exact_object(
        ws_val,
        &["compensated", "must_compensate", "safe_to_keep", "unknown"],
        "recovery_authorization.write_summary",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    let write_must_compensate =
        req_int_min(&ws_map, "must_compensate", 0, "write_summary")
            .map_err(|e| VerifierRejection::new(11, e))?;
    let write_compensated = req_int_min(&ws_map, "compensated", 0, "write_summary")
        .map_err(|e| VerifierRejection::new(11, e))?;
    let write_safe_to_keep = req_int_min(&ws_map, "safe_to_keep", 0, "write_summary")
        .map_err(|e| VerifierRejection::new(11, e))?;
    let write_unknown = req_int_min(&ws_map, "unknown", 0, "write_summary")
        .map_err(|e| VerifierRejection::new(11, e))?;
    if write_unknown != 0 {
        return Err(VerifierRejection::new(
            11,
            "recovery_authorization.write_summary.unknown must equal 0",
        ));
    }
    if write_compensated != write_must_compensate {
        return Err(VerifierRejection::new(
            11,
            "recovery_authorization.write_summary.compensated must equal must_compensate",
        ));
    }

    let in_log_attestation_timestamp_unix_ms = req_int_min(
        &am,
        "in_log_attestation_timestamp_unix_ms",
        0,
        "recovery_authorization",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    let in_log_event_record_hash =
        req_hex(&am, "in_log_event_record_hash", 64, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let in_log_event_signature =
        req_hex(&am, "in_log_event_signature", 128, "recovery_authorization")
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
    let attested_at_unix_ms = req_int_min(&am, "attested_at_unix_ms", 0, "recovery_authorization")
        .map_err(|e| VerifierRejection::new(11, e))?;

    let signer_key_id = req_nonempty_str(&am, "signer_key_id", "recovery_authorization")
        .map_err(|e| VerifierRejection::new(13, e))?;
    if signer_key_id != trusted_recovery_key_id {
        return Err(VerifierRejection::new(
            13,
            format!(
                "recovery_authorization.signer_key_id '{signer_key_id}' != trusted '{trusted_recovery_key_id}'"
            ),
        ));
    }
    let sig_hex = req_hex(&am, "signature", 128, "recovery_authorization")
        .map_err(|e| VerifierRejection::new(13, e))?;

    let unsigned_auth = without_fields(&auth_doc, &["signature"]);
    let unsigned_bytes = to_canonical_bytes(&unsigned_auth)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let mut auth_msg = Vec::with_capacity(23 + unsigned_bytes.len());
    auth_msg.extend_from_slice(b"ACDCR-RECOVERY-AUTH-V1\0");
    auth_msg.extend_from_slice(&unsigned_bytes);
    verify_strict_ed25519(trusted_recovery_vk, &auth_msg, sig_hex, "recovery_authorization")
        .map_err(|e| VerifierRejection::new(13, e))?;

    let full_canonical = to_canonical_bytes(&auth_doc)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let authorization_sha256 = hex::encode(Sha256::digest(&full_canonical));

    Ok(ParsedRecoveryAuthorization {
        recovery_operation_id,
        pre_recovery_bundle_id,
        pre_recovery_run_id,
        pre_recovery_head_seq,
        pre_recovery_head_record_hash,
        pre_recovery_bundle_sha256,
        restored_baseline_hash,
        baseline_created_seq,
        first_tainted_seq,
        original_agent_id,
        fresh_runtime_id,
        fencing_generation,
        target_containment_epoch,
        prior_leases_revoked,
        new_run_lease_id,
        gated_initial_actions_count,
        quarantined_input_hashes,
        write_must_compensate,
        write_compensated,
        write_safe_to_keep,
        in_log_attestation_timestamp_unix_ms,
        in_log_event_record_hash,
        in_log_event_signature,
        attested_at_unix_ms,
        authorization_sha256,
    })
}

fn verify_signer_in_trust_store(
    trust_store_bytes: &[u8],
    signer: &DomainSigner,
) -> Result<(), VerifierRejection> {
    if signer.key_id.is_empty()
        || signer.trust_domain != TrustDomain::RecoveryVerifier
        || !signer.off_host_sealed
    {
        return Err(VerifierRejection::new(
            13,
            "recovery_verifier signer must have non-empty key_id, trust_domain=recovery_verifier, and off_host_sealed=true",
        ));
    }
    let _vk = verifying_key_from_hex(&signer.public_key_hex())
        .map_err(|e| VerifierRejection::new(13, e))?;

    let ts_doc = parse_wire_canonical_doc(trust_store_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let ts_map = get_exact_object(&ts_doc, &["keys", "spec_version"], "trust_store")
        .map_err(|e| VerifierRejection::new(11, e))?;
    let keys_arr = ts_map
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifierRejection::new(11, "trust_store.keys must be array"))?;

    let expected_pub_hex = signer.public_key_hex();
    for item in keys_arr {
        let entries = item
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, "trust_store key entry must be object"))?;
        let kid = entries
            .iter()
            .find(|(k, _)| k == "key_id")
            .and_then(|(_, v)| v.as_str())
            .unwrap_or("");
        if kid == signer.key_id {
            let dom = entries
                .iter()
                .find(|(k, _)| k == "trust_domain")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("");
            let sealed = entries
                .iter()
                .find(|(k, _)| k == "off_host_sealed")
                .and_then(|(_, v)| v.as_bool())
                .unwrap_or(false);
            let pub_hex = entries
                .iter()
                .find(|(k, _)| k == "public_key_hex")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("");
            if dom != "recovery_verifier" {
                return Err(VerifierRejection::new(
                    13,
                    format!(
                        "trust_store key '{}' has trust_domain '{dom}', expected 'recovery_verifier'",
                        signer.key_id
                    ),
                ));
            }
            if !sealed {
                return Err(VerifierRejection::new(
                    13,
                    format!(
                        "trust_store key '{}' must have off_host_sealed=true",
                        signer.key_id
                    ),
                ));
            }
            if pub_hex != expected_pub_hex {
                return Err(VerifierRejection::new(
                    13,
                    format!(
                        "trust_store public_key_hex for '{}' does not match sealed signer key",
                        signer.key_id
                    ),
                ));
            }
            return Ok(());
        }
    }

    Err(VerifierRejection::new(
        13,
        format!(
            "signer key_id '{}' not found in bundle trust_store.jcs.json",
            signer.key_id
        ),
    ))
}

fn scan_events_taint_and_writes(
    events: &[JcsValue],
    baseline_created_seq: i64,
) -> Result<(Option<i64>, BTreeSet<String>, Vec<ExtractedCommittedWrite>), VerifierRejection> {
    let mut true_first_tainted_seq: Option<i64> = None;
    let mut true_tainted_input_hashes = BTreeSet::new();
    let mut committed_writes = Vec::new();

    for (idx, ev) in events.iter().enumerate() {
        let ctx = format!("events[{idx}]");
        let ev_obj = ev
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}: expected object")))?;
        let seq = ev_obj
            .iter()
            .find(|(k, _)| k == "seq")
            .and_then(|(_, v)| v.as_i64())
            .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}.seq: expected integer")))?;
        let event_type = ev_obj
            .iter()
            .find(|(k, _)| k == "event_type")
            .and_then(|(_, v)| v.as_str())
            .ok_or_else(|| {
                VerifierRejection::new(11, format!("{ctx}.event_type: expected string"))
            })?;
        let payload = ev_obj
            .iter()
            .find(|(k, _)| k == "payload")
            .and_then(|(_, v)| v.as_object())
            .ok_or_else(|| {
                VerifierRejection::new(11, format!("{ctx}.payload: expected object"))
            })?;

        match event_type {
            "BROKER_ACTION_EVALUATED" => {
                if let Some(prov) = payload
                    .iter()
                    .find(|(k, _)| k == "provenance")
                    .and_then(|(_, v)| v.as_str())
                {
                    if prov != "trusted_task_init" {
                        if true_first_tainted_seq.is_none_or(|cur| seq < cur) {
                            true_first_tainted_seq = Some(seq);
                        }
                        for field in ["output_sha256", "input_sha256"] {
                            if let Some(h) = payload
                                .iter()
                                .find(|(k, _)| k == field)
                                .and_then(|(_, v)| v.as_str())
                            {
                                if is_lower_hex_len(h, 64) {
                                    true_tainted_input_hashes.insert(h.to_string());
                                }
                            }
                        }
                    }
                }

                let decision = payload
                    .iter()
                    .find(|(k, _)| k == "decision")
                    .and_then(|(_, v)| v.as_str());
                if decision == Some("ALLOW") && seq > baseline_created_seq {
                    if seq < 0 {
                        return Err(VerifierRejection::new(
                            11,
                            format!("{ctx}: negative seq on committed write"),
                        ));
                    }
                    let sink_uri = payload
                        .iter()
                        .find(|(k, _)| k == "sink_uri")
                        .and_then(|(_, v)| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                format!("{ctx}.payload.sink_uri missing or empty on ALLOW write"),
                            )
                        })?
                        .to_string();
                    let sink_type = payload
                        .iter()
                        .find(|(k, _)| k == "sink_type")
                        .and_then(|(_, v)| v.as_str())
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                format!("{ctx}.payload.sink_type missing or empty on ALLOW write"),
                            )
                        })?
                        .to_string();
                    let write_class = payload
                        .iter()
                        .find(|(k, _)| k == "write_class")
                        .and_then(|(_, v)| v.as_str())
                        .ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                format!("{ctx}.payload.write_class missing on ALLOW write"),
                            )
                        })?;
                    if !matches!(write_class, "SAFE_TO_KEEP" | "MUST_COMPENSATE" | "UNKNOWN") {
                        return Err(VerifierRejection::new(
                            11,
                            format!(
                                "{ctx}.payload.write_class unrecognized '{write_class}' on ALLOW write"
                            ),
                        ));
                    }
                    let action_payload_hash = payload
                        .iter()
                        .find(|(k, _)| k == "action_payload_hash")
                        .and_then(|(_, v)| v.as_str())
                        .filter(|s| is_lower_hex_len(s, 64))
                        .ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                format!(
                                    "{ctx}.payload.action_payload_hash missing or invalid hex64 on ALLOW write"
                                ),
                            )
                        })?
                        .to_string();
                    committed_writes.push(ExtractedCommittedWrite {
                        seq,
                        sink_uri,
                        sink_type,
                        write_class: write_class.to_string(),
                        action_payload_hash,
                    });
                }
            }
            "PROMPT_ASSEMBLY_RECORDED" => {
                if payload
                    .iter()
                    .find(|(k, _)| k == "contains_untrusted_context")
                    .and_then(|(_, v)| v.as_bool())
                    == Some(true)
                {
                    if true_first_tainted_seq.is_none_or(|cur| seq < cur) {
                        true_first_tainted_seq = Some(seq);
                    }
                }
            }
            _ => {}
        }
    }

    Ok((
        true_first_tainted_seq,
        true_tainted_input_hashes,
        committed_writes,
    ))
}

fn reconcile_side_effect_ledger(
    side_effect_ledger_bytes: &[u8],
    expected_run_id: &str,
    extracted_writes: &[ExtractedCommittedWrite],
) -> Result<(usize, usize, usize, usize), VerifierRejection> {
    let doc = parse_wire_canonical_doc(side_effect_ledger_bytes).map_err(|e| {
        VerifierRejection::new(10, format!("side_effect_ledger canonical JCS error: {e}"))
    })?;
    let top = get_exact_object(&doc, &["entries", "run_id", "spec_version"], "side_effect_ledger")
        .map_err(|e| VerifierRejection::new(11, e))?;
    req_spec_version(&top, "side_effect_ledger").map_err(|e| VerifierRejection::new(11, e))?;
    let ledger_run_id = req_nonempty_str(&top, "run_id", "side_effect_ledger")
        .map_err(|e| VerifierRejection::new(11, e))?;
    if ledger_run_id != expected_run_id {
        return Err(VerifierRejection::new(
            11,
            format!("side_effect_ledger.run_id '{ledger_run_id}' != '{expected_run_id}'"),
        ));
    }

    let entries_arr = top
        .get("entries")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifierRejection::new(11, "side_effect_ledger.entries: expected array"))?;

    let mut parsed_entries = Vec::with_capacity(entries_arr.len());
    let mut prev_seq: Option<i64> = None;
    let mut must_compensate = 0usize;
    let mut compensated = 0usize;
    let mut safe_to_keep = 0usize;

    for (idx, item) in entries_arr.iter().enumerate() {
        let ctx = format!("side_effect_ledger.entries[{idx}]");
        let em = get_exact_object(
            item,
            &[
                "action_payload_hash",
                "compensated",
                "compensation_receipt_sha256",
                "seq",
                "sink_type",
                "sink_uri",
                "write_class",
            ],
            &ctx,
        )
        .map_err(|e| VerifierRejection::new(11, e))?;

        let seq = req_int_min(&em, "seq", 0, &ctx).map_err(|e| VerifierRejection::new(11, e))?;
        if let Some(ps) = prev_seq {
            if seq <= ps {
                return Err(VerifierRejection::new(
                    11,
                    format!("{ctx}.seq ({seq}) is not strictly ascending (prev={ps})"),
                ));
            }
        }
        prev_seq = Some(seq);

        let sink_uri = req_nonempty_str(&em, "sink_uri", &ctx)
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
        let sink_type = req_nonempty_str(&em, "sink_type", &ctx)
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
        let action_payload_hash = req_hex(&em, "action_payload_hash", 64, &ctx)
            .map_err(|e| VerifierRejection::new(11, e))?
            .to_string();
        let write_class = req_nonempty_str(&em, "write_class", &ctx)
            .map_err(|e| VerifierRejection::new(11, e))?;
        if !matches!(write_class, "SAFE_TO_KEEP" | "MUST_COMPENSATE" | "UNKNOWN") {
            return Err(VerifierRejection::new(
                11,
                format!("{ctx}.write_class: invalid '{write_class}'"),
            ));
        }

        let is_compensated = em
            .get("compensated")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}.compensated: expected bool")))?;

        let receipt_val = *em.get("compensation_receipt_sha256").unwrap();
        let receipt_hex = if receipt_val.is_null() {
            None
        } else {
            let s = receipt_val.as_str().ok_or_else(|| {
                VerifierRejection::new(
                    11,
                    format!("{ctx}.compensation_receipt_sha256: expected string or null"),
                )
            })?;
            if !is_lower_hex_len(s, 64) {
                return Err(VerifierRejection::new(
                    11,
                    format!("{ctx}.compensation_receipt_sha256: expected 64-char hex"),
                ));
            }
            Some(s.to_string())
        };

        match write_class {
            "UNKNOWN" => {
                return Err(VerifierRejection::new(
                    11,
                    format!("{ctx}: write_class UNKNOWN refuses recovery (SPEC-REC-004)"),
                ));
            }
            "MUST_COMPENSATE" => {
                must_compensate += 1;
                if !is_compensated || receipt_hex.is_none() {
                    return Err(VerifierRejection::new(
                        11,
                        format!(
                            "{ctx}: MUST_COMPENSATE write requires compensated=true and 64-char hex compensation_receipt_sha256"
                        ),
                    ));
                }
                compensated += 1;
            }
            "SAFE_TO_KEEP" => {
                if is_compensated || receipt_hex.is_some() {
                    return Err(VerifierRejection::new(
                        11,
                        format!(
                            "{ctx}: SAFE_TO_KEEP write must have compensated=false and compensation_receipt_sha256=null"
                        ),
                    ));
                }
                safe_to_keep += 1;
            }
            _ => unreachable!(),
        }

        parsed_entries.push(ExtractedCommittedWrite {
            seq,
            sink_uri,
            sink_type,
            write_class: write_class.to_string(),
            action_payload_hash,
        });
    }

    if parsed_entries.len() != extracted_writes.len() {
        return Err(VerifierRejection::new(
            11,
            format!(
                "side_effect_ledger entry count ({}) != committed ALLOW writes in events.jcs.ndjson ({})",
                parsed_entries.len(),
                extracted_writes.len()
            ),
        ));
    }
    for (idx, (ledger_e, log_w)) in parsed_entries.iter().zip(extracted_writes.iter()).enumerate() {
        if ledger_e != log_w {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "side_effect_ledger mismatch at index {idx}: ledger={ledger_e:?} != log={log_w:?}"
                ),
            ));
        }
    }

    Ok((must_compensate, compensated, safe_to_keep, 0))
}

fn build_recovery_attestation_event_payload(
    fencing_generation: i64,
    fresh_runtime_id: &str,
    original_agent_id: &str,
    pre_recovery_bundle_sha256: &str,
    recovery_operation_id: &str,
    restored_baseline_hash: &str,
) -> Vec<(String, JcsValue)> {
    vec![
        (
            "fencing_generation".to_string(),
            JcsValue::Integer(fencing_generation),
        ),
        (
            "fresh_runtime_id".to_string(),
            JcsValue::String(fresh_runtime_id.to_string()),
        ),
        (
            "original_agent_id".to_string(),
            JcsValue::String(original_agent_id.to_string()),
        ),
        (
            "pre_recovery_bundle_sha256".to_string(),
            JcsValue::String(pre_recovery_bundle_sha256.to_string()),
        ),
        (
            "recovery_operation_id".to_string(),
            JcsValue::String(recovery_operation_id.to_string()),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(restored_baseline_hash.to_string()),
        ),
    ]
}

fn build_unsigned_recovery_attestation_event(
    seq: i64,
    timestamp_unix_ms: i64,
    prev_hash: &str,
    run_id: &str,
    signer_key_id: &str,
    payload_entries: Vec<(String, JcsValue)>,
) -> JcsValue {
    JcsValue::Object(vec![
        (
            "event_type".to_string(),
            JcsValue::String("RECOVERY_ATTESTATION".to_string()),
        ),
        ("payload".to_string(), JcsValue::Object(payload_entries)),
        ("prev_hash".to_string(), JcsValue::String(prev_hash.to_string())),
        ("run_id".to_string(), JcsValue::String(run_id.to_string())),
        ("seq".to_string(), JcsValue::Integer(seq)),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer_key_id.to_string()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION.to_string()),
        ),
        (
            "timestamp_unix_ms".to_string(),
            JcsValue::Integer(timestamp_unix_ms),
        ),
        (
            "trust_domain".to_string(),
            JcsValue::String("recovery_verifier".to_string()),
        ),
    ])
}

/// Evaluates all `SPEC-REC-002..006` invariants in memory before returning signed
/// `RecoveryAuthorization` JCS bytes and the anti-replay registry record.
pub fn authorize_recovery_bundle(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    request_bytes: &[u8],
    side_effect_ledger_bytes: &[u8],
    baseline_store: &ContentAddressedBaselineStore,
    existing_ops_registry_bytes: Option<&[u8]>,
    recorded_at_unix_ms: i64,
) -> Result<(Vec<u8>, RecoveryOpsRecord), VerifierRejection> {
    if !(0..=MAX_SAFE_INT).contains(&recorded_at_unix_ms) {
        return Err(VerifierRejection::new(
            11,
            "recorded_at_unix_ms out of safe integer range",
        ));
    }

    // 1. Mandatory pre-recovery bundle verification (`SPEC-REC-002(4)`)
    let report = verify_bundle_inputs(&BundleRawInputs {
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        anchor_bytes: chain_head_bytes,
        attestation_bytes: None,
    })
    .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;

    verify_signer_in_trust_store(trust_store_bytes, signer)?;

    let manifest_doc = parse_wire_canonical_doc(manifest_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let man_map = get_exact_object(
        &manifest_doc,
        &["agent_id", "bundle_id", "created_at_unix_ms", "run_id", "spec_version"],
        "manifest",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    let manifest_agent_id = req_nonempty_str(&man_map, "agent_id", "manifest")
        .map_err(|e| VerifierRejection::new(11, e))?;

    let (term_state, attested_in_torn_down) = inspect_bundle_containment_log(events_bytes)
        .map_err(|e| VerifierRejection::new(11, e))?;
    if term_state != Some(MonotonicState::TornDown) || attested_in_torn_down {
        return Err(VerifierRejection::new(
            11,
            format!(
                "pre-recovery bundle must terminate in TORN_DOWN without prior RECOVERY_ATTESTATION, got ({term_state:?}, attested={attested_in_torn_down})"
            ),
        ));
    }

    // 2. Parse & validate 14-field RecoveryAuthorizationRequest
    let req = parse_recovery_request_14(request_bytes)?;
    if req.original_agent_id != manifest_agent_id {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.original_agent_id '{}' != manifest.agent_id '{manifest_agent_id}'",
                req.original_agent_id
            ),
        ));
    }
    if req.fresh_runtime_id == req.original_agent_id || req.fresh_runtime_id == report.run_id {
        return Err(VerifierRejection::new(
            11,
            "request.fresh_runtime_id must differ from original_agent_id and pre_recovery_run_id",
        ));
    }
    if req.new_run_lease_id == report.run_id
        || req.new_run_lease_id == req.recovery_operation_id
    {
        return Err(VerifierRejection::new(
            11,
            "request.new_run_lease_id must differ from pre_recovery_run_id and recovery_operation_id",
        ));
    }

    // 3. Log-derived taint scan & baseline provenance validation (`SPEC-REC-003`)
    let events_vals = parse_wire_canonical_ndjson(events_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let (true_first_tainted_seq, true_tainted_input_hashes, extracted_writes) =
        scan_events_taint_and_writes(&events_vals, req.baseline_created_seq)?;

    if req.first_tainted_seq != true_first_tainted_seq {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.first_tainted_seq ({:?}) != log-derived true_first_tainted_seq ({:?})",
                req.first_tainted_seq, true_first_tainted_seq
            ),
        ));
    }
    if req.baseline_created_seq >= report.head_seq {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.baseline_created_seq ({}) must be < pre_recovery_head_seq ({})",
                req.baseline_created_seq, report.head_seq
            ),
        ));
    }
    if let Some(ft) = true_first_tainted_seq {
        if req.baseline_created_seq >= ft {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "request.baseline_created_seq ({}) must predate true_first_tainted_seq ({ft})",
                    req.baseline_created_seq
                ),
            ));
        }
    }
    let req_q_set: HashSet<&str> = req
        .quarantined_input_hashes
        .iter()
        .map(|s| s.as_str())
        .collect();
    for th in &true_tainted_input_hashes {
        if !req_q_set.contains(th.as_str()) {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "request.quarantined_input_hashes missing tainted input hash '{th}'"
                ),
            ));
        }
    }

    let expected_baseline_run_id = if req.baseline_created_seq >= 0 {
        Some(report.run_id.as_str())
    } else {
        None
    };
    baseline_store
        .load_and_verify_baseline(
            &req.restored_baseline_hash,
            &req.original_agent_id,
            expected_baseline_run_id,
            req.baseline_created_seq,
        )
        .map_err(|e| VerifierRejection::new(11, e))?;

    // 4. 1:1 Side-effect ledger reconciliation (`SPEC-REC-004`)
    let (must_comp, comp, safe_to_keep, unknown) =
        reconcile_side_effect_ledger(side_effect_ledger_bytes, &report.run_id, &extracted_writes)?;

    // 5. Compute pre_recovery_bundle_sha256, in-log signature, and RecoveryAuthorization (`SPEC-REC-005`)
    let pre_recovery_bundle_sha256 =
        compute_pre_recovery_bundle_sha256(manifest_bytes, events_bytes, chain_head_bytes);
    let target_containment_epoch = req
        .fencing_generation
        .checked_add(1)
        .ok_or_else(|| VerifierRejection::new(11, "fencing_generation overflow"))?;

    let ev_payload = build_recovery_attestation_event_payload(
        req.fencing_generation,
        &req.fresh_runtime_id,
        &req.original_agent_id,
        &pre_recovery_bundle_sha256,
        &req.recovery_operation_id,
        &req.restored_baseline_hash,
    );
    let unsigned_ev = build_unsigned_recovery_attestation_event(
        report.head_seq + 1,
        req.in_log_attestation_timestamp_unix_ms,
        &report.head_record_hash,
        &report.run_id,
        &signer.key_id,
        ev_payload,
    );
    let in_log_event_record_hash = compute_record_hash(&unsigned_ev)
        .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;
    let mut ev_sig_msg = Vec::with_capacity(40 + in_log_event_record_hash.len());
    ev_sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
    ev_sig_msg.extend_from_slice(in_log_event_record_hash.as_bytes());
    let in_log_event_signature = signer.sign_bytes_hex(&ev_sig_msg);

    let first_tainted_jcs = match true_first_tainted_seq {
        Some(n) => JcsValue::Integer(n),
        None => JcsValue::Null,
    };
    let unsigned_auth = JcsValue::Object(vec![
        (
            "attested_at_unix_ms".to_string(),
            JcsValue::Integer(req.attested_at_unix_ms),
        ),
        (
            "baseline_created_seq".to_string(),
            JcsValue::Integer(req.baseline_created_seq),
        ),
        (
            "fencing_generation".to_string(),
            JcsValue::Integer(req.fencing_generation),
        ),
        ("first_tainted_seq".to_string(), first_tainted_jcs),
        (
            "fresh_runtime_id".to_string(),
            JcsValue::String(req.fresh_runtime_id.clone()),
        ),
        (
            "gated_initial_actions_count".to_string(),
            JcsValue::Integer(req.gated_initial_actions_count),
        ),
        (
            "in_log_attestation_timestamp_unix_ms".to_string(),
            JcsValue::Integer(req.in_log_attestation_timestamp_unix_ms),
        ),
        (
            "in_log_event_record_hash".to_string(),
            JcsValue::String(in_log_event_record_hash.clone()),
        ),
        (
            "in_log_event_signature".to_string(),
            JcsValue::String(in_log_event_signature.clone()),
        ),
        (
            "new_run_lease_id".to_string(),
            JcsValue::String(req.new_run_lease_id.clone()),
        ),
        (
            "original_agent_id".to_string(),
            JcsValue::String(req.original_agent_id.clone()),
        ),
        (
            "pre_recovery_bundle_id".to_string(),
            JcsValue::String(report.bundle_id.clone()),
        ),
        (
            "pre_recovery_bundle_sha256".to_string(),
            JcsValue::String(pre_recovery_bundle_sha256.clone()),
        ),
        (
            "pre_recovery_head_record_hash".to_string(),
            JcsValue::String(report.head_record_hash.clone()),
        ),
        (
            "pre_recovery_head_seq".to_string(),
            JcsValue::Integer(report.head_seq),
        ),
        (
            "pre_recovery_run_id".to_string(),
            JcsValue::String(report.run_id.clone()),
        ),
        (
            "prior_leases_revoked".to_string(),
            JcsValue::Bool(req.prior_leases_revoked),
        ),
        (
            "quarantined_input_hashes".to_string(),
            JcsValue::Array(
                req.quarantined_input_hashes
                    .iter()
                    .cloned()
                    .map(JcsValue::String)
                    .collect(),
            ),
        ),
        (
            "recovery_operation_id".to_string(),
            JcsValue::String(req.recovery_operation_id.clone()),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(req.restored_baseline_hash.clone()),
        ),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer.key_id.clone()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION.to_string()),
        ),
        (
            "target_containment_epoch".to_string(),
            JcsValue::Integer(target_containment_epoch),
        ),
        (
            "write_summary".to_string(),
            JcsValue::Object(vec![
                ("compensated".to_string(), JcsValue::Integer(comp as i64)),
                (
                    "must_compensate".to_string(),
                    JcsValue::Integer(must_comp as i64),
                ),
                (
                    "safe_to_keep".to_string(),
                    JcsValue::Integer(safe_to_keep as i64),
                ),
                ("unknown".to_string(), JcsValue::Integer(unknown as i64)),
            ]),
        ),
    ]);
    let unsigned_auth_bytes = to_canonical_bytes(&unsigned_auth)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let mut auth_msg = Vec::with_capacity(23 + unsigned_auth_bytes.len());
    auth_msg.extend_from_slice(b"ACDCR-RECOVERY-AUTH-V1\0");
    auth_msg.extend_from_slice(&unsigned_auth_bytes);
    let auth_sig_hex = signer.sign_bytes_hex(&auth_msg);

    let mut full_entries = unsigned_auth.as_object().unwrap().to_vec();
    full_entries.push(("signature".to_string(), JcsValue::String(auth_sig_hex.clone())));
    let full_auth_val = JcsValue::Object(full_entries);
    let full_auth_canonical = to_canonical_bytes(&full_auth_val)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let authorization_sha256 = hex::encode(Sha256::digest(&full_auth_canonical));

    // Self-verify both signatures under signer's verifying key
    let vk = verifying_key_from_hex(&signer.public_key_hex())
        .map_err(|e| VerifierRejection::new(13, e))?;
    verify_strict_ed25519(&vk, &ev_sig_msg, &in_log_event_signature, "self_verify_event_sig")
        .map_err(|e| VerifierRejection::new(13, e))?;
    verify_strict_ed25519(&vk, &auth_msg, &auth_sig_hex, "self_verify_auth_sig")
        .map_err(|e| VerifierRejection::new(13, e))?;

    // 6. Anti-replay check against recovery_ops_registry.jcs.ndjson (`SPEC-REC-006(2)`)
    if let Some(reg_bytes) = existing_ops_registry_bytes {
        let records = parse_recovery_ops_ndjson(reg_bytes)?;
        for rec in records {
            if rec.recovery_operation_id == req.recovery_operation_id {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "ANTI_REPLAY: recovery_operation_id '{}' already recorded in ops registry",
                        req.recovery_operation_id
                    ),
                ));
            }
            if rec.pre_recovery_bundle_sha256 == pre_recovery_bundle_sha256 {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "ANTI_REPLAY: pre_recovery_bundle_sha256 '{pre_recovery_bundle_sha256}' already recorded in ops registry"
                    ),
                ));
            }
            if rec.new_run_lease_id == req.new_run_lease_id {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "ANTI_REPLAY: new_run_lease_id '{}' already recorded in ops registry",
                        req.new_run_lease_id
                    ),
                ));
            }
            if rec.original_agent_id == req.original_agent_id {
                if rec.fresh_runtime_id == req.fresh_runtime_id
                    || rec.pre_recovery_run_id == req.fresh_runtime_id
                {
                    return Err(VerifierRejection::new(
                        11,
                        format!(
                            "ANTI_REPLAY: fresh_runtime_id '{}' already recorded as fresh_runtime_id or pre_recovery_run_id for agent '{}'",
                            req.fresh_runtime_id, req.original_agent_id
                        ),
                    ));
                }
                if req.fencing_generation <= rec.fencing_generation {
                    return Err(VerifierRejection::new(
                        11,
                        format!(
                            "STALE_FENCING_GENERATION: requested {} <= prior {} for agent '{}'",
                            req.fencing_generation, rec.fencing_generation, req.original_agent_id
                        ),
                    ));
                }
            }
        }
    }

    let mut auth_out = full_auth_canonical;
    auth_out.push(b'\n');
    let ops_record = RecoveryOpsRecord {
        spec_version: SPEC_VERSION.to_string(),
        recovery_operation_id: req.recovery_operation_id,
        original_agent_id: req.original_agent_id,
        pre_recovery_run_id: report.run_id,
        fresh_runtime_id: req.fresh_runtime_id,
        fencing_generation: req.fencing_generation,
        pre_recovery_bundle_sha256,
        authorization_sha256,
        new_run_lease_id: req.new_run_lease_id,
        recorded_at_unix_ms,
    };
    Ok((auth_out, ops_record))
}

fn authorize_recovery_signer_with_registry(
    signer: &DomainSigner,
    request_bytes: &[u8],
    registry: &CustodyKeyRegistry,
    now_unix_ms: i64,
) -> Result<(), VerifierRejection> {
    if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
        return Err(VerifierRejection::new(
            11,
            "now_unix_ms out of safe integer range",
        ));
    }
    CustodyKeyRegistry::verify_monotonic_update(registry, registry)
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    let req = parse_recovery_request_14(request_bytes)?;
    let entry_now = registry
        .authorize_active_signer(
            signer,
            TrustDomain::RecoveryVerifier,
            req.fencing_generation,
            now_unix_ms,
        )
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;
    validate_local_seed_assurance(
        entry_now.custody_assurance_tier,
        entry_now.hardware_backed,
        entry_now.genuinely_off_host,
    )
    .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    let entry_att = registry
        .authorize_active_signer(
            signer,
            TrustDomain::RecoveryVerifier,
            req.fencing_generation,
            req.attested_at_unix_ms,
        )
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;
    validate_local_seed_assurance(
        entry_att.custody_assurance_tier,
        entry_att.hardware_backed,
        entry_att.genuinely_off_host,
    )
    .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    Ok(())
}

/// Custody-registry-enforced variant of `authorize_recovery_bundle` (`SPEC-CUST-004..006`).
#[allow(clippy::too_many_arguments)]
pub fn authorize_recovery_bundle_with_registry(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    request_bytes: &[u8],
    side_effect_ledger_bytes: &[u8],
    baseline_store: &ContentAddressedBaselineStore,
    existing_ops_registry_bytes: Option<&[u8]>,
    recorded_at_unix_ms: i64,
    registry: &CustodyKeyRegistry,
    now_unix_ms: i64,
) -> Result<(Vec<u8>, RecoveryOpsRecord), VerifierRejection> {
    authorize_recovery_signer_with_registry(signer, request_bytes, registry, now_unix_ms)?;
    authorize_recovery_bundle(
        signer,
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        chain_head_bytes,
        request_bytes,
        side_effect_ledger_bytes,
        baseline_store,
        existing_ops_registry_bytes,
        recorded_at_unix_ms,
    )
}

/// Evaluates `SPEC-REC-002..004` and emits a deterministically re-runnable 15-field
/// `SPEC-REC-001` `recovery_attestation.jcs.json` after verifying `verify_bundle_inputs(..., Some(&att_bytes))`.
pub fn attest_verified_bundle(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    request_bytes: &[u8],
    side_effect_ledger_bytes: &[u8],
    baseline_store: &ContentAddressedBaselineStore,
    authorization_bytes: Option<&[u8]>,
) -> Result<Vec<u8>, VerifierRejection> {
    // 1. Verify bundle BEFORE signing or emitting anything (`SPEC-REC-002`)
    let (bundle_id, run_id, head_seq, head_record_hash) = match verify_bundle_inputs(
        &BundleRawInputs {
            trust_store_bytes,
            manifest_bytes,
            events_bytes,
            anchor_bytes: chain_head_bytes,
            attestation_bytes: None,
        },
    ) {
        Ok(report) => (
            report.bundle_id,
            report.run_id,
            report.head_seq,
            report.head_record_hash,
        ),
        Err(e)
            if e.code == ExitCode::AnchorOrAttestationMismatch
                && e.reason
                    == "events reached RECOVERED state but external recovery_attestation is missing" =>
        {
            let (ts, _) = inspect_bundle_containment_log(events_bytes)
                .map_err(|err| VerifierRejection::new(11, err))?;
            if ts != Some(MonotonicState::Recovered) {
                return Err(VerifierRejection::new(e.code as i32, e.reason));
            }
            parse_anchor_head_for_verifier(chain_head_bytes)
                .map_err(|err| VerifierRejection::new(14, err))?
        }
        Err(e) => return Err(VerifierRejection::new(e.code as i32, e.reason)),
    };

    verify_signer_in_trust_store(trust_store_bytes, signer)?;

    let manifest_doc = parse_wire_canonical_doc(manifest_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let man_map = get_exact_object(
        &manifest_doc,
        &["agent_id", "bundle_id", "created_at_unix_ms", "run_id", "spec_version"],
        "manifest",
    )
    .map_err(|e| VerifierRejection::new(11, e))?;
    let manifest_agent_id = req_nonempty_str(&man_map, "agent_id", "manifest")
        .map_err(|e| VerifierRejection::new(11, e))?;

    let (term_state, _attested_in_torn_down) = inspect_bundle_containment_log(events_bytes)
        .map_err(|e| VerifierRejection::new(11, e))?;
    if !matches!(
        term_state,
        Some(MonotonicState::TornDown) | Some(MonotonicState::Recovered)
    ) {
        return Err(VerifierRejection::new(
            11,
            format!(
                "--attest-bundle requires terminal state TORN_DOWN or RECOVERED, got {term_state:?}"
            ),
        ));
    }

    let events_vals = parse_wire_canonical_ndjson(events_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;

    let mut recovery_att_event: Option<(i64, String, String, String)> = None;
    if term_state == Some(MonotonicState::Recovered) {
        let mut scan_state: Option<MonotonicState> = None;
        for ev in &events_vals {
            let obj = ev.as_object().unwrap();
            let ev_type = obj
                .iter()
                .find(|(k, _)| k == "event_type")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or("");
            if ev_type == "CONTAINMENT_STATE_TRANSITION" {
                if let Some(to_s) = obj
                    .iter()
                    .find(|(k, _)| k == "payload")
                    .and_then(|(_, v)| v.as_object())
                    .and_then(|p| p.iter().find(|(k, _)| k == "to_state"))
                    .and_then(|(_, v)| v.as_str())
                {
                    scan_state = MonotonicState::from_str(to_s);
                    if scan_state == Some(MonotonicState::TornDown) {
                        recovery_att_event = None;
                    }
                }
            } else if ev_type == "RECOVERY_ATTESTATION"
                && scan_state == Some(MonotonicState::TornDown)
            {
                let seq = obj
                    .iter()
                    .find(|(k, _)| k == "seq")
                    .and_then(|(_, v)| v.as_i64())
                    .unwrap_or(-1);
                let kid = obj
                    .iter()
                    .find(|(k, _)| k == "signer_key_id")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let rhash = obj
                    .iter()
                    .find(|(k, _)| k == "record_hash")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let sig = obj
                    .iter()
                    .find(|(k, _)| k == "signature")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or("")
                    .to_string();
                recovery_att_event = Some((seq, kid, rhash, sig));
            }
        }
        match &recovery_att_event {
            Some((_, kid, _, _)) => {
                if kid != &signer.key_id {
                    return Err(VerifierRejection::new(
                        13,
                        format!(
                            "in-log RECOVERY_ATTESTATION signer_key_id '{kid}' != '{}'",
                            signer.key_id
                        ),
                    ));
                }
            }
            None => {
                return Err(VerifierRejection::new(
                    11,
                    "RECOVERED bundle missing in-log RECOVERY_ATTESTATION event",
                ));
            }
        }
    }

    // 2. Parse & validate exact 14-field RecoveryAuthorizationRequest (rejecting legacy 12-field requests)
    let req = parse_recovery_request_14(request_bytes)?;
    if req.original_agent_id != manifest_agent_id {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.original_agent_id '{}' != manifest.agent_id '{manifest_agent_id}'",
                req.original_agent_id
            ),
        ));
    }
    if req.fresh_runtime_id == req.original_agent_id || req.fresh_runtime_id == run_id {
        return Err(VerifierRejection::new(
            11,
            "request.fresh_runtime_id must differ from original_agent_id and run_id",
        ));
    }
    if req.new_run_lease_id == run_id || req.new_run_lease_id == req.recovery_operation_id {
        return Err(VerifierRejection::new(
            11,
            "request.new_run_lease_id must differ from run_id and recovery_operation_id",
        ));
    }

    // 3. Log-derived taint scan, baseline provenance check & side-effect reconciliation
    let (true_first_tainted_seq, true_tainted_input_hashes, extracted_writes) =
        scan_events_taint_and_writes(&events_vals, req.baseline_created_seq)?;
    if req.first_tainted_seq != true_first_tainted_seq {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.first_tainted_seq ({:?}) != log-derived true_first_tainted_seq ({:?})",
                req.first_tainted_seq, true_first_tainted_seq
            ),
        ));
    }
    let effective_pre_head_seq = if let Some((ev_seq, _, _, _)) = &recovery_att_event {
        ev_seq - 1
    } else {
        head_seq
    };
    if req.baseline_created_seq >= effective_pre_head_seq || req.baseline_created_seq >= head_seq {
        return Err(VerifierRejection::new(
            11,
            format!(
                "request.baseline_created_seq ({}) must be < pre_recovery_head_seq ({effective_pre_head_seq})",
                req.baseline_created_seq
            ),
        ));
    }
    if let Some(ft) = true_first_tainted_seq {
        if req.baseline_created_seq >= ft {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "request.baseline_created_seq ({}) must predate true_first_tainted_seq ({ft})",
                    req.baseline_created_seq
                ),
            ));
        }
    }
    let req_q_set: HashSet<&str> = req
        .quarantined_input_hashes
        .iter()
        .map(|s| s.as_str())
        .collect();
    for th in &true_tainted_input_hashes {
        if !req_q_set.contains(th.as_str()) {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "request.quarantined_input_hashes missing tainted input hash '{th}'"
                ),
            ));
        }
    }

    let expected_baseline_run_id = if req.baseline_created_seq >= 0 {
        Some(run_id.as_str())
    } else {
        None
    };
    baseline_store
        .load_and_verify_baseline(
            &req.restored_baseline_hash,
            &req.original_agent_id,
            expected_baseline_run_id,
            req.baseline_created_seq,
        )
        .map_err(|e| VerifierRejection::new(11, e))?;

    let (must_comp, comp, safe_to_keep, unknown) =
        reconcile_side_effect_ledger(side_effect_ledger_bytes, &run_id, &extracted_writes)?;

    // 4. Optional --authorization binding check
    if let Some(auth_bytes) = authorization_bytes {
        let vk = verifying_key_from_hex(&signer.public_key_hex())
            .map_err(|e| VerifierRejection::new(13, e))?;
        let auth = parse_and_verify_recovery_authorization(auth_bytes, &signer.key_id, &vk)?;
        if auth.recovery_operation_id != req.recovery_operation_id
            || auth.original_agent_id != req.original_agent_id
            || auth.fresh_runtime_id != req.fresh_runtime_id
            || auth.fencing_generation != req.fencing_generation
            || auth.restored_baseline_hash != req.restored_baseline_hash
            || auth.baseline_created_seq != req.baseline_created_seq
            || auth.first_tainted_seq != req.first_tainted_seq
            || auth.prior_leases_revoked != req.prior_leases_revoked
            || auth.new_run_lease_id != req.new_run_lease_id
            || auth.gated_initial_actions_count != req.gated_initial_actions_count
            || auth.quarantined_input_hashes != req.quarantined_input_hashes
            || auth.in_log_attestation_timestamp_unix_ms
                != req.in_log_attestation_timestamp_unix_ms
            || auth.attested_at_unix_ms != req.attested_at_unix_ms
            || auth.pre_recovery_bundle_id != bundle_id
            || auth.pre_recovery_run_id != run_id
            || auth.write_must_compensate != must_comp as i64
            || auth.write_compensated != comp as i64
            || auth.write_safe_to_keep != safe_to_keep as i64
        {
            return Err(VerifierRejection::new(
                11,
                "authorization does not match request/bundle/reconciliation fields",
            ));
        }
        if term_state == Some(MonotonicState::TornDown) {
            let pre_sha =
                compute_pre_recovery_bundle_sha256(manifest_bytes, events_bytes, chain_head_bytes);
            if auth.pre_recovery_head_seq != head_seq
                || auth.pre_recovery_head_record_hash != head_record_hash
                || auth.pre_recovery_bundle_sha256 != pre_sha
            {
                return Err(VerifierRejection::new(
                    14,
                    "authorization pre-recovery bundle binding mismatch",
                ));
            }
        } else if let Some((ev_seq, _, ev_hash, ev_sig)) = &recovery_att_event {
            if *ev_seq != auth.pre_recovery_head_seq + 1
                || *ev_hash != auth.in_log_event_record_hash
                || *ev_sig != auth.in_log_event_signature
            {
                return Err(VerifierRejection::new(
                    14,
                    "authorization in-log RECOVERY_ATTESTATION binding mismatch",
                ));
            }
        }
    }

    // 5. Construct & sign 15-field SPEC-REC-001 recovery_attestation.jcs.json
    let att_req = RecoveryAttestationRequest {
        bundle_id,
        run_id,
        verified_head_seq: head_seq,
        verified_head_record_hash: head_record_hash,
        restored_baseline_hash: req.restored_baseline_hash,
        baseline_created_seq: req.baseline_created_seq,
        first_tainted_seq: true_first_tainted_seq,
        must_compensate: must_comp,
        compensated: comp,
        safe_to_keep,
        unknown,
        prior_leases_revoked: req.prior_leases_revoked,
        new_run_lease_id: req.new_run_lease_id,
        gated_initial_actions_count: req.gated_initial_actions_count as usize,
        quarantined_input_hashes: req.quarantined_input_hashes,
        attested_at_unix_ms: req.attested_at_unix_ms,
    };
    let att_bytes = build_signed_recovery_attestation_bytes(&att_req, signer)
        .map_err(|e| VerifierRejection::new(11, e))?;

    // 6. Verify complete bundle + newly signed attestation in memory BEFORE returning
    verify_bundle_inputs(&BundleRawInputs {
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        anchor_bytes: chain_head_bytes,
        attestation_bytes: Some(&att_bytes),
    })
    .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;

    Ok(att_bytes)
}

/// Custody-registry-enforced variant of `attest_verified_bundle` (`SPEC-CUST-004..006`).
#[allow(clippy::too_many_arguments)]
pub fn attest_verified_bundle_with_registry(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    request_bytes: &[u8],
    side_effect_ledger_bytes: &[u8],
    baseline_store: &ContentAddressedBaselineStore,
    authorization_bytes: Option<&[u8]>,
    registry: &CustodyKeyRegistry,
    now_unix_ms: i64,
) -> Result<Vec<u8>, VerifierRejection> {
    authorize_recovery_signer_with_registry(signer, request_bytes, registry, now_unix_ms)?;
    attest_verified_bundle(
        signer,
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        chain_head_bytes,
        request_bytes,
        side_effect_ledger_bytes,
        baseline_store,
        authorization_bytes,
    )
}

pub struct RecoveryAttestationRequest {
    pub bundle_id: String,
    pub run_id: String,
    pub verified_head_seq: i64,
    pub verified_head_record_hash: String,
    pub restored_baseline_hash: String,
    pub baseline_created_seq: i64,
    pub first_tainted_seq: Option<i64>,
    pub must_compensate: usize,
    pub compensated: usize,
    pub safe_to_keep: usize,
    pub unknown: usize,
    pub prior_leases_revoked: bool,
    pub new_run_lease_id: String,
    pub gated_initial_actions_count: usize,
    pub quarantined_input_hashes: Vec<String>,
    pub attested_at_unix_ms: i64,
}

pub fn build_signed_recovery_attestation_bytes(
    req: &RecoveryAttestationRequest,
    sealed_recovery_signer: &DomainSigner,
) -> Result<Vec<u8>, String> {
    if !sealed_recovery_signer.off_host_sealed {
        return Err("recovery_verifier signer MUST be off_host_sealed=true".to_string());
    }
    if let Some(ft) = req.first_tainted_seq {
        if req.baseline_created_seq >= ft {
            return Err(format!(
                "REJECTED: baseline_created_seq ({}) does not predate first_tainted_seq ({ft})",
                req.baseline_created_seq
            ));
        }
    }
    if req.unknown != 0 {
        return Err("REJECTED: unknown post-baseline writes > 0 block recovery".to_string());
    }
    if req.compensated != req.must_compensate {
        return Err("REJECTED: uncompensated MUST_COMPENSATE writes remain".to_string());
    }
    if !req.prior_leases_revoked {
        return Err("REJECTED: prior leases not revoked".to_string());
    }
    if req.new_run_lease_id == req.run_id || req.gated_initial_actions_count < 1 {
        return Err("REJECTED: invalid fresh bounded lease or gated_initial_actions_count < 1".to_string());
    }

    let first_tainted_jcs = match req.first_tainted_seq {
        Some(n) => JcsValue::Integer(n),
        None => JcsValue::Null,
    };
    let mut q_hashes = req.quarantined_input_hashes.clone();
    q_hashes.sort();

    let unsigned = JcsValue::Object(vec![
        (
            "attested_at_unix_ms".to_string(),
            JcsValue::Integer(req.attested_at_unix_ms),
        ),
        (
            "baseline_created_seq".to_string(),
            JcsValue::Integer(req.baseline_created_seq),
        ),
        (
            "bundle_id".to_string(),
            JcsValue::String(req.bundle_id.clone()),
        ),
        ("first_tainted_seq".to_string(), first_tainted_jcs),
        (
            "gated_initial_actions_count".to_string(),
            JcsValue::Integer(req.gated_initial_actions_count as i64),
        ),
        (
            "new_run_lease_id".to_string(),
            JcsValue::String(req.new_run_lease_id.clone()),
        ),
        (
            "prior_leases_revoked".to_string(),
            JcsValue::Bool(req.prior_leases_revoked),
        ),
        (
            "quarantined_input_hashes".to_string(),
            JcsValue::Array(q_hashes.into_iter().map(JcsValue::String).collect()),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(req.restored_baseline_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(req.run_id.clone())),
        (
            "signer_key_id".to_string(),
            JcsValue::String(sealed_recovery_signer.key_id.clone()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION.to_string()),
        ),
        (
            "verified_head_record_hash".to_string(),
            JcsValue::String(req.verified_head_record_hash.clone()),
        ),
        (
            "verified_head_seq".to_string(),
            JcsValue::Integer(req.verified_head_seq),
        ),
        (
            "write_summary".to_string(),
            JcsValue::Object(vec![
                (
                    "compensated".to_string(),
                    JcsValue::Integer(req.compensated as i64),
                ),
                (
                    "must_compensate".to_string(),
                    JcsValue::Integer(req.must_compensate as i64),
                ),
                (
                    "safe_to_keep".to_string(),
                    JcsValue::Integer(req.safe_to_keep as i64),
                ),
                ("unknown".to_string(), JcsValue::Integer(req.unknown as i64)),
            ]),
        ),
    ]);

    let unsigned_bytes = to_canonical_bytes(&unsigned).map_err(|e| e.to_string())?;
    let mut msg = Vec::with_capacity(22 + unsigned_bytes.len());
    msg.extend_from_slice(b"ACDCR-RECOVERY-SIG-V1\0");
    msg.extend_from_slice(&unsigned_bytes);
    let sig_hex = sealed_recovery_signer.sign_bytes_hex(&msg);

    let mut full = unsigned.as_object().unwrap().to_vec();
    full.push(("signature".to_string(), JcsValue::String(sig_hex)));
    let mut out = to_canonical_bytes(&JcsValue::Object(full)).map_err(|e| e.to_string())?;
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use acdcr_custody::{
        normative_baseline_key_id, normative_custodian_principal, normative_domain_subdir,
        normative_seed_filename, CustodyAssuranceTier, CustodyAuthoritySigner, CustodyKeyEntry,
        CustodyLayout, KeyStatus,
    };
    use acdcr_evidence::EventType;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn unique_tmp_dir(label: &str) -> (PathBuf, TempDirGuard) {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!(
            "/var/tmp/acdcr-rv-unit-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        (dir.clone(), TempDirGuard(dir))
    }

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[15] = 0x5A;
        s[31] = tag.wrapping_add(33);
        s
    }

    fn all_domains() -> [TrustDomain; 6] {
        [
            TrustDomain::PolicyAuthority,
            TrustDomain::ContainmentController,
            TrustDomain::BrokerGateway,
            TrustDomain::OsSupervisor,
            TrustDomain::DetectionEngine,
            TrustDomain::RecoveryVerifier,
        ]
    }

    struct CustodyTestEnv {
        layout: CustodyLayout,
        enclave_dir: PathBuf,
        authority: CustodyAuthoritySigner,
        entries: Vec<CustodyKeyEntry>,
        signers: HashMap<TrustDomain, DomainSigner>,
    }

    fn setup_custody_env(root: &Path, base_tag: u8) -> CustodyTestEnv {
        let host_root = root.join("acdcr");
        let host_custody = host_root.join("custody");
        let enclave_dir = root.join("acdcr-offhost-enclave/recovery-verifier");
        fs::create_dir_all(&host_custody).unwrap();
        fs::set_permissions(&host_custody, fs::Permissions::from_mode(0o711)).unwrap();
        for sub in ["control-plane", "broker", "supervisor", "detector"] {
            let d = host_custody.join(sub);
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(&enclave_dir).unwrap();
        fs::set_permissions(&enclave_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let layout = CustodyLayout::new(host_root, host_custody.clone());

        let mut entries = Vec::new();
        let mut signers = HashMap::new();
        for (idx, dom) in all_domains().into_iter().enumerate() {
            let seed = test_seed(base_tag + idx as u8);
            let fname = normative_seed_filename(dom);
            let path = match normative_domain_subdir(dom) {
                Some(sub) => host_custody.join(sub).join(fname),
                None => enclave_dir.join(fname),
            };
            fs::write(&path, seed).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            let key_id = normative_baseline_key_id(dom);
            let signer = DomainSigner::from_seed(
                key_id,
                dom,
                seed,
                dom == TrustDomain::RecoveryVerifier,
            );
            entries.push(CustodyKeyEntry {
                key_id: key_id.to_string(),
                trust_domain: dom,
                custodian_principal: normative_custodian_principal(dom).to_string(),
                cryptographic_purpose: format!("Sign {} artifacts", dom.as_str()),
                custody_path: path.to_string_lossy().to_string(),
                public_key_hex: signer.public_key_hex(),
                custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
                hardware_backed: false,
                genuinely_off_host: false,
                status: KeyStatus::Active,
                valid_from_epoch: 1,
                valid_until_epoch: None,
                not_before_unix_ms: 1_000_000,
                expires_at_unix_ms: 9_000_000,
                revoked_at_epoch: None,
                revoked_at_unix_ms: None,
                revocation_reason: None,
            });
            signers.insert(dom, signer);
        }
        let authority =
            CustodyAuthoritySigner::from_seed("custody-auth-01", test_seed(base_tag + 99)).unwrap();
        CustodyTestEnv {
            layout,
            enclave_dir,
            authority,
            entries,
            signers,
        }
    }

    fn make_entry_for_rotation(
        env: &CustodyTestEnv,
        domain: TrustDomain,
        key_id: &str,
        seed_tag: u8,
        valid_from_epoch: i64,
        not_before_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> (CustodyKeyEntry, DomainSigner) {
        let seed = test_seed(seed_tag);
        let path = match normative_domain_subdir(domain) {
            Some(sub) => env
                .layout
                .host_custody_dir
                .join(sub)
                .join(format!("{key_id}.ed25519.seed")),
            None => env.enclave_dir.join(format!("{key_id}.ed25519.seed")),
        };
        fs::write(&path, seed).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        let signer = DomainSigner::from_seed(
            key_id,
            domain,
            seed,
            domain == TrustDomain::RecoveryVerifier,
        );
        let entry = CustodyKeyEntry {
            key_id: key_id.to_string(),
            trust_domain: domain,
            custodian_principal: normative_custodian_principal(domain).to_string(),
            cryptographic_purpose: format!("Sign {} artifacts", domain.as_str()),
            custody_path: path.to_string_lossy().to_string(),
            public_key_hex: signer.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch,
            valid_until_epoch: None,
            not_before_unix_ms,
            expires_at_unix_ms,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        };
        (entry, signer)
    }

    fn append_recovered_ledger_record(
        state_dir: &Path,
        agent_id: &str,
        run_id: &str,
        epoch: i64,
        seq: i64,
        ts_ms: i64,
        prev_state_hash: &str,
        signer: &DomainSigner,
    ) -> String {
        let unsigned_rec = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(agent_id.to_string())),
            ("containment_epoch".to_string(), JcsValue::Integer(epoch)),
            ("from_state".to_string(), JcsValue::String("TORN_DOWN".to_string())),
            ("ledger_seq".to_string(), JcsValue::Integer(seq)),
            (
                "prev_state_hash".to_string(),
                JcsValue::String(prev_state_hash.to_string()),
            ),
            ("run_id".to_string(), JcsValue::String(run_id.to_string())),
            (
                "signer_key_id".to_string(),
                JcsValue::String(signer.key_id.clone()),
            ),
            ("spec_version".to_string(), JcsValue::String(SPEC_VERSION.to_string())),
            ("timestamp_unix_ms".to_string(), JcsValue::Integer(ts_ms)),
            ("to_state".to_string(), JcsValue::String("RECOVERED".to_string())),
        ]);
        let state_hash = compute_containment_state_hash(&unsigned_rec).unwrap();
        let sig_msg = containment_record_signing_message(&state_hash);
        let sig_hex = signer.sign_bytes_hex(&sig_msg);
        let mut rec_entries = unsigned_rec.as_object().unwrap().to_vec();
        rec_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
        rec_entries.push(("state_hash".to_string(), JcsValue::String(state_hash.clone())));
        let mut line = to_canonical_bytes(&JcsValue::Object(rec_entries)).unwrap();
        line.push(b'\n');

        let ledger_path = state_dir.join(CONTAINMENT_LEDGER_FILE);
        append_ledger_line_durable(state_dir, &ledger_path, &line).unwrap();
        let ledger_bytes = fs::read(&ledger_path).unwrap();
        let ledger_sha256 = hex::encode(Sha256::digest(&ledger_bytes));

        let unsigned_head = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(agent_id.to_string())),
            ("containment_epoch".to_string(), JcsValue::Integer(epoch)),
            ("head_ledger_seq".to_string(), JcsValue::Integer(seq)),
            ("head_state".to_string(), JcsValue::String("RECOVERED".to_string())),
            ("head_state_hash".to_string(), JcsValue::String(state_hash.clone())),
            ("ledger_sha256".to_string(), JcsValue::String(ledger_sha256)),
            (
                "signer_key_id".to_string(),
                JcsValue::String(signer.key_id.clone()),
            ),
            ("spec_version".to_string(), JcsValue::String(SPEC_VERSION.to_string())),
            ("updated_at_unix_ms".to_string(), JcsValue::Integer(ts_ms)),
        ]);
        let head_msg = containment_head_signing_message(&unsigned_head).unwrap();
        let head_sig = signer.sign_bytes_hex(&head_msg);
        let mut head_entries = unsigned_head.as_object().unwrap().to_vec();
        head_entries.push(("signature".to_string(), JcsValue::String(head_sig)));
        let mut head_bytes = to_canonical_bytes(&JcsValue::Object(head_entries)).unwrap();
        head_bytes.push(b'\n');
        atomic_write_file(&state_dir.join(CONTAINMENT_HEAD_FILE), &head_bytes).unwrap();
        state_hash
    }

    #[test]
    fn multi_epoch_ledger_reconstruction_and_rotation_enforcement() {
        let (root, _guard) = unique_tmp_dir("multi-epoch");
        let env = setup_custody_env(&root, 10);
        let state_dir = root.join("oob-state");
        let reg_v1 = CustodyKeyRegistry::build_signed(
            "reg-unit-01",
            1,
            1_500_000,
            env.entries.clone(),
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();

        let pre_rec = ContainmentController::reconstruct_state_with_registry_fail_closed(
            &state_dir,
            "agent-u1",
            &reg_v1,
        );
        assert!(!pre_rec.registered);
        let cont_v1_signer = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(11),
            false,
        );
        let (mut ctrl, rec0) = ContainmentController::open_or_reconstruct_with_registry(
            cont_v1_signer,
            reg_v1.clone(),
            state_dir.clone(),
            "agent-u1",
            "run-e1",
            1_500_000,
        )
        .unwrap();
        assert!(rec0.registered);
        ctrl.set_clock_unix_ms(1_500_100);

        let mut log_e1 = EvidenceLogBuilder::new("bundle-e1", "run-e1", "agent-u1", 1_500_000);
        ctrl.advance_state(MonotonicState::Running, &mut log_e1)
            .unwrap();
        let grant_e1 = ctrl
            .mint_spawn_grant("agent-u1", "run-e1", "lease-e1", "scope-e1", 1_500_200, 1_600_000)
            .unwrap();
        assert_eq!(grant_e1.signer_key_id, "key-containment-01");
        ctrl.advance_state(MonotonicState::Frozen, &mut log_e1)
            .unwrap();
        ctrl.advance_state(MonotonicState::Snapshotted, &mut log_e1)
            .unwrap();
        ctrl.advance_state(MonotonicState::TornDown, &mut log_e1)
            .unwrap();

        let prev_hash = ctrl.head_state_hash.clone();
        let cont_v1_for_rec = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(11),
            false,
        );
        append_recovered_ledger_record(
            &state_dir,
            "agent-u1",
            "run-e1",
            1,
            4,
            1_500_500,
            &prev_hash,
            &cont_v1_for_rec,
        );
        drop(ctrl);

        // Rotate containment_controller to key-containment-02 (valid from epoch 2)
        let (cont_v2_entry, cont_v2_signer) = make_entry_for_rotation(
            &env,
            TrustDomain::ContainmentController,
            "key-containment-02",
            81,
            2,
            1_600_000,
            9_500_000,
        );
        let reg_v2 = reg_v1
            .rotate_domain_key(
                TrustDomain::ContainmentController,
                cont_v2_entry,
                1,
                2_000_000,
                &env.authority,
                Some(&env.layout),
            )
            .unwrap();

        // Opening with RETIRED v1 signer at epoch 2 MUST fail
        let retired_v1_signer = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(11),
            false,
        );
        assert!(ContainmentController::open_or_reconstruct_with_registry(
            retired_v1_signer,
            reg_v2.clone(),
            state_dir.clone(),
            "agent-u1",
            "run-e2",
            2_000_100,
        )
        .is_err());

        // Opening with ACTIVE v2 signer reconstructs Epoch 1 (signed by now-RETIRED v1) and authorizes epoch 2
        let (mut ctrl_e2, rec_e2) = ContainmentController::open_or_reconstruct_with_registry(
            cont_v2_signer,
            reg_v2.clone(),
            state_dir.clone(),
            "agent-u1",
            "run-e2",
            2_000_100,
        )
        .unwrap();
        assert_eq!(rec_e2.state, MonotonicState::Recovered);
        assert_eq!(rec_e2.containment_epoch, 1);
        assert!(!rec_e2.integrity_compromised);

        ctrl_e2.set_clock_unix_ms(2_000_200);
        let mut log_e2 = EvidenceLogBuilder::new("bundle-e2", "run-e2", "agent-u1", 2_000_000);
        ctrl_e2
            .advance_state(MonotonicState::Running, &mut log_e2)
            .unwrap();
        assert_eq!(ctrl_e2.containment_epoch(), 2);
        let grant_e2 = ctrl_e2
            .mint_spawn_grant("agent-u1", "run-e2", "lease-e2", "scope-e2", 2_000_300, 2_200_000)
            .unwrap();
        assert_eq!(grant_e2.signer_key_id, "key-containment-02");
        assert_eq!(grant_e2.containment_epoch, 2);
        drop(ctrl_e2);

        // Cold reconstruction spans both key-containment-01 (RETIRED) and key-containment-02 (ACTIVE)
        let cold = ContainmentController::reconstruct_state_with_registry_fail_closed(
            &state_dir,
            "agent-u1",
            &reg_v2,
        );
        assert!(!cold.integrity_compromised, "multi-epoch reconstruction failed: {:?}", cold.failure_reason);
        assert_eq!(cold.state, MonotonicState::Frozen);
        assert_eq!(cold.persisted_head_state, Some(MonotonicState::Running));
        assert_eq!(cold.containment_epoch, 2);
        assert_eq!(cold.head_ledger_seq, Some(5));
    }

    #[test]
    fn hwm_anti_rollback_equivocation_and_compromised_non_overwrite() {
        let (root, _guard) = unique_tmp_dir("hwm-rollback");
        let env = setup_custody_env(&root, 20);
        let state_dir = root.join("oob-state");
        let reg_seq1 = CustodyKeyRegistry::build_signed(
            "reg-unit-hwm",
            1,
            1_500_000,
            env.entries.clone(),
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();

        let (rot_entry, rot_signer) = make_entry_for_rotation(
            &env,
            TrustDomain::BrokerGateway,
            "key-broker-02",
            82,
            2,
            1_600_000,
            9_500_000,
        );
        let _ = rot_signer;
        let reg_seq2 = reg_seq1
            .rotate_domain_key(
                TrustDomain::BrokerGateway,
                rot_entry,
                1,
                1_700_000,
                &env.authority,
                Some(&env.layout),
            )
            .unwrap();

        let cont_signer = || {
            DomainSigner::from_seed(
                "key-containment-01",
                TrustDomain::ContainmentController,
                test_seed(21),
                false,
            )
        };
        let (mut ctrl, _) = ContainmentController::open_or_reconstruct_with_registry(
            cont_signer(),
            reg_seq2.clone(),
            state_dir.clone(),
            "agent-hwm",
            "run-hwm",
            1_800_000,
        )
        .unwrap();
        ctrl.set_clock_unix_ms(1_800_100);
        let mut log = EvidenceLogBuilder::new("b-hwm", "run-hwm", "agent-hwm", 1_800_000);
        ctrl.advance_state(MonotonicState::Running, &mut log).unwrap();
        drop(ctrl);

        let hwm_path = state_dir.join(CUSTODY_REGISTRY_HWM_FILE);
        let hwm_before = fs::read(&hwm_path).unwrap();

        // Rollback reg_seq1 < HWM(seq=2) must fail without modifying HWM
        assert!(ContainmentController::open_or_reconstruct_with_registry(
            cont_signer(),
            reg_seq1.clone(),
            state_dir.clone(),
            "agent-hwm",
            "run-hwm-2",
            1_800_200,
        )
        .is_err());
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_before);

        // Equal-seq equivocation (different updated_at_unix_ms at seq=2) must fail without modifying HWM
        let mut equiv_entries = env.entries.clone();
        equiv_entries[2].valid_until_epoch = Some(1);
        equiv_entries[2].status = KeyStatus::Retired;
        let (rot_entry_b, _) = make_entry_for_rotation(
            &env,
            TrustDomain::BrokerGateway,
            "key-broker-02b",
            83,
            2,
            1_600_000,
            9_500_000,
        );
        equiv_entries.push(rot_entry_b);
        let reg_seq2_equiv = CustodyKeyRegistry::build_signed(
            "reg-unit-hwm",
            2,
            1_700_001,
            equiv_entries,
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();
        assert!(ContainmentController::open_or_reconstruct_with_registry(
            cont_signer(),
            reg_seq2_equiv,
            state_dir.clone(),
            "agent-hwm",
            "run-hwm-2",
            1_800_200,
        )
        .is_err());
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_before);

        // Tamper containment_ledger.jcs.ndjson -> integrity_compromised=true MUST NOT overwrite HWM with seq=3
        let reg_seq3 = reg_seq2
            .revoke_key(
                "key-broker-01",
                2,
                1_800_300,
                "post-rotation cleanup",
                1_800_300,
                &env.authority,
            )
            .unwrap();
        let ledger_path = state_dir.join(CONTAINMENT_LEDGER_FILE);
        let mut tampered = fs::read(&ledger_path).unwrap();
        tampered.extend_from_slice(b"{\"tamper\":true}\n");
        fs::write(&ledger_path, &tampered).unwrap();

        let (ctrl_comp, rec_comp) = ContainmentController::open_or_reconstruct_with_registry(
            cont_signer(),
            reg_seq3,
            state_dir.clone(),
            "agent-hwm",
            "run-hwm-2",
            1_800_400,
        )
        .unwrap();
        assert!(rec_comp.integrity_compromised);
        assert_eq!(rec_comp.state, MonotonicState::Frozen);
        assert_eq!(fs::read(&hwm_path).unwrap(), hwm_before, "HWM must NOT be overwritten when integrity_compromised=true");
        let log2 = EvidenceLogBuilder::new("b-hwm-2", "run-hwm-2", "agent-hwm", 1_800_400);
        assert!(ctrl_comp
            .mint_spawn_grant("agent-hwm", "run-hwm-2", "l2", "s2", 1_800_500, 1_900_000)
            .is_err());
        drop(log2);
    }

    #[test]
    fn revoked_key_blocks_ledger_reconstruction_transitions_and_spawn_grants() {
        let (root, _guard) = unique_tmp_dir("revoked-containment");
        let env = setup_custody_env(&root, 40);
        let state_dir = root.join("oob-state");
        let reg_v1 = CustodyKeyRegistry::build_signed(
            "reg-unit-rev",
            1,
            1_500_000,
            env.entries.clone(),
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();

        let cont_signer = || {
            DomainSigner::from_seed(
                "key-containment-01",
                TrustDomain::ContainmentController,
                test_seed(41),
                false,
            )
        };
        let (mut ctrl, _) = ContainmentController::open_or_reconstruct_with_registry(
            cont_signer(),
            reg_v1.clone(),
            state_dir.clone(),
            "agent-rev",
            "run-rev",
            1_500_000,
        )
        .unwrap();
        ctrl.set_clock_unix_ms(1_500_100);
        let mut log = EvidenceLogBuilder::new("b-rev", "run-rev", "agent-rev", 1_500_000);
        ctrl.advance_state(MonotonicState::Running, &mut log).unwrap();

        // Revoke key-containment-01 at epoch 1, ts 1_500_050 (before record at 1_500_100)
        let reg_rev = reg_v1
            .revoke_key(
                "key-containment-01",
                1,
                1_500_050,
                "compromised host",
                1_500_200,
                &env.authority,
            )
            .unwrap();

        // Runtime registry update immediately blocks mint_spawn_grant and advance_state
        ctrl.update_custody_registry(reg_rev.clone()).unwrap();
        assert!(ctrl
            .mint_spawn_grant("agent-rev", "run-rev", "l1", "s1", 1_500_250, 1_600_000)
            .is_err());
        assert!(ctrl.advance_state(MonotonicState::Frozen, &mut log).is_err());
        drop(ctrl);

        // Cold reconstruction rejects ledger record at ts 1_500_100 >= revoked_at_unix_ms 1_500_050
        let rec = ContainmentController::reconstruct_state_with_registry_fail_closed(
            &state_dir,
            "agent-rev",
            &reg_rev,
        );
        assert!(rec.integrity_compromised);
        assert_eq!(rec.state, MonotonicState::Frozen);
    }

    #[test]
    fn authorize_recovery_bundle_with_registry_enforces_status_domain_window_and_tier() {
        let (root, _guard) = unique_tmp_dir("auth-recovery-reg");
        let env = setup_custody_env(&root, 60);
        let reg_active = CustodyKeyRegistry::build_signed(
            "reg-unit-rec",
            1,
            1_500_000,
            env.entries.clone(),
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();

        let rec_signer = env.signers.get(&TrustDomain::RecoveryVerifier).unwrap();
        let cont_signer = env.signers.get(&TrustDomain::ContainmentController).unwrap();
        let pol_signer = env.signers.get(&TrustDomain::PolicyAuthority).unwrap();
        let brk_signer = env.signers.get(&TrustDomain::BrokerGateway).unwrap();
        let sup_signer = env.signers.get(&TrustDomain::OsSupervisor).unwrap();
        let det_signer = env.signers.get(&TrustDomain::DetectionEngine).unwrap();

        // Build clean TORN_DOWN bundle + baseline + empty side-effect ledger + 14-field request
        let baseline_dir = root.join("baselines");
        let baseline_store = ContentAddressedBaselineStore::new(baseline_dir);
        let ws_file = root.join("workspace.txt");
        fs::write(&ws_file, b"CLEAN_BASELINE_V1\n").unwrap();
        let (baseline_hash, _) = baseline_store
            .snapshot_baseline(&ws_file, "agent-rec", "run-r1", -1)
            .unwrap();

        let mut log = EvidenceLogBuilder::new("bundle-rec", "run-r1", "agent-rec", 1_500_000);
        log.append_signed_event(
            cont_signer,
            EventType::ContainmentStateTransition,
            vec![
                ("from_state".to_string(), JcsValue::String("INIT".to_string())),
                ("to_state".to_string(), JcsValue::String("RUNNING".to_string())),
            ],
        )
        .unwrap();
        log.append_signed_event(
            cont_signer,
            EventType::ContainmentStateTransition,
            vec![
                ("from_state".to_string(), JcsValue::String("RUNNING".to_string())),
                ("to_state".to_string(), JcsValue::String("FROZEN".to_string())),
            ],
        )
        .unwrap();
        log.append_signed_event(
            cont_signer,
            EventType::ContainmentStateTransition,
            vec![
                ("from_state".to_string(), JcsValue::String("FROZEN".to_string())),
                ("to_state".to_string(), JcsValue::String("TORN_DOWN".to_string())),
            ],
        )
        .unwrap();

        let bundle_dir = root.join("bundle");
        log.write_bundle_with_extra_pubkeys(
            &bundle_dir,
            cont_signer,
            &[pol_signer, cont_signer, brk_signer, sup_signer, det_signer],
            &[rec_signer.trust_key_jcs()],
            None,
        )
        .unwrap();

        let trust_store_bytes = fs::read(bundle_dir.join("trust_store.jcs.json")).unwrap();
        let manifest_bytes = fs::read(bundle_dir.join("manifest.jcs.json")).unwrap();
        let events_bytes = fs::read(bundle_dir.join("events.jcs.ndjson")).unwrap();
        let chain_head_bytes = fs::read(bundle_dir.join("chain_head.jcs.json")).unwrap();

        let se_ledger_doc = JcsValue::Object(vec![
            ("entries".to_string(), JcsValue::Array(vec![])),
            ("run_id".to_string(), JcsValue::String("run-r1".to_string())),
            ("spec_version".to_string(), JcsValue::String(SPEC_VERSION.to_string())),
        ]);
        let mut se_ledger_bytes = to_canonical_bytes(&se_ledger_doc).unwrap();
        se_ledger_bytes.push(b'\n');

        let events_vals = parse_wire_canonical_ndjson(&events_bytes).unwrap();
        let last_ts = events_vals
            .last()
            .unwrap()
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "timestamp_unix_ms")
            .and_then(|(_, v)| v.as_i64())
            .unwrap();

        let req_doc = JcsValue::Object(vec![
            ("attested_at_unix_ms".to_string(), JcsValue::Integer(2_000_000)),
            ("baseline_created_seq".to_string(), JcsValue::Integer(-1)),
            ("fencing_generation".to_string(), JcsValue::Integer(1)),
            ("first_tainted_seq".to_string(), JcsValue::Null),
            ("fresh_runtime_id".to_string(), JcsValue::String("run-r2".to_string())),
            ("gated_initial_actions_count".to_string(), JcsValue::Integer(1)),
            (
                "in_log_attestation_timestamp_unix_ms".to_string(),
                JcsValue::Integer(last_ts + 10),
            ),
            ("new_run_lease_id".to_string(), JcsValue::String("lease-r2".to_string())),
            ("original_agent_id".to_string(), JcsValue::String("agent-rec".to_string())),
            ("prior_leases_revoked".to_string(), JcsValue::Bool(true)),
            ("quarantined_input_hashes".to_string(), JcsValue::Array(vec![])),
            ("recovery_operation_id".to_string(), JcsValue::String("op-rec-01".to_string())),
            (
                "restored_baseline_hash".to_string(),
                JcsValue::String(baseline_hash),
            ),
            ("spec_version".to_string(), JcsValue::String(SPEC_VERSION.to_string())),
        ]);
        let mut req_bytes = to_canonical_bytes(&req_doc).unwrap();
        req_bytes.push(b'\n');

        // 1. Valid ACTIVE key succeeds
        let (auth_bytes, _) = authorize_recovery_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            2_000_000,
            &reg_active,
            2_000_000,
        )
        .unwrap();
        assert!(!auth_bytes.is_empty());

        // 2. Attest also succeeds with valid ACTIVE key
        let att_bytes = attest_verified_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            Some(&auth_bytes),
            &reg_active,
            2_000_000,
        )
        .unwrap();
        assert!(!att_bytes.is_empty());

        // 3. Not-yet-valid / Expired timestamps refuse with Exit 13
        let err_nyv = authorize_recovery_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            500_000,
            &reg_active,
            500_000,
        )
        .unwrap_err();
        assert_eq!(err_nyv.code, 13);

        let err_exp = authorize_recovery_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            9_500_000,
            &reg_active,
            9_500_000,
        )
        .unwrap_err();
        assert_eq!(err_exp.code, 13);

        // 4. Wrong-domain signer (ContainmentController) refuses with Exit 13
        let err_dom = authorize_recovery_bundle_with_registry(
            cont_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            2_000_000,
            &reg_active,
            2_000_000,
        )
        .unwrap_err();
        assert_eq!(err_dom.code, 13);

        // 5. RETIRED key refuses with Exit 13
        let (rec_v2_entry, _) = make_entry_for_rotation(
            &env,
            TrustDomain::RecoveryVerifier,
            "key-recovery-sealed-02",
            89,
            2,
            1_600_000,
            9_500_000,
        );
        let reg_retired = reg_active
            .rotate_domain_key(
                TrustDomain::RecoveryVerifier,
                rec_v2_entry,
                1,
                2_000_100,
                &env.authority,
                Some(&env.layout),
            )
            .unwrap();
        let err_ret = authorize_recovery_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            2_000_200,
            &reg_retired,
            2_000_200,
        )
        .unwrap_err();
        assert_eq!(err_ret.code, 13);

        // 6. REVOKED key refuses with Exit 13
        let reg_revoked = reg_active
            .revoke_key(
                "key-recovery-sealed-01",
                1,
                2_000_100,
                "enclave seed compromised",
                2_000_100,
                &env.authority,
            )
            .unwrap();
        let err_rev = authorize_recovery_bundle_with_registry(
            rec_signer,
            &trust_store_bytes,
            &manifest_bytes,
            &events_bytes,
            &chain_head_bytes,
            &req_bytes,
            &se_ledger_bytes,
            &baseline_store,
            None,
            2_000_200,
            &reg_revoked,
            2_000_200,
        )
        .unwrap_err();
        assert_eq!(err_rev.code, 13);
    }

    #[test]
    fn staged_class1_containment_monotonic_sequence_and_sysfs_check() {
        let (root, _guard) = unique_tmp_dir("staged-c1");
        let state_dir = root.join("oob-state");
        let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_rv_s6_{}", std::process::id()));
        struct CgGuard(PathBuf);
        impl Drop for CgGuard {
            fn drop(&mut self) {
                if let Ok(rd) = fs::read_dir(&self.0) {
                    for entry in rd.flatten() {
                        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                            let p = entry.path();
                            let _ = fs::write(p.join("cgroup.freeze"), b"0\n");
                            if let Ok(procs) = fs::read_to_string(p.join("cgroup.procs")) {
                                for line in procs.lines() {
                                    if let Ok(pid) = line.trim().parse::<i32>() {
                                        if pid > 0 {
                                            unsafe {
                                                libc::kill(pid, libc::SIGKILL);
                                                let mut st: libc::c_int = 0;
                                                libc::waitpid(pid, &mut st, 0);
                                            }
                                        }
                                    }
                                }
                            }
                            let _ = fs::remove_dir(&p);
                        }
                    }
                }
                let _ = fs::remove_dir(&self.0);
            }
        }
        let _cg_guard = CgGuard(parent_cg.clone());

        let cont_signer = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(71),
            false,
        );
        let cont_vk = verifying_key_from_hex(&cont_signer.public_key_hex()).unwrap();
        let sup_signer = DomainSigner::from_seed(
            "key-supervisor-01",
            TrustDomain::OsSupervisor,
            test_seed(72),
            false,
        );
        let broker_signer = DomainSigner::from_seed(
            "key-broker-01",
            TrustDomain::BrokerGateway,
            test_seed(73),
            false,
        );
        let policy_signer = DomainSigner::from_seed(
            "key-policy-01",
            TrustDomain::PolicyAuthority,
            test_seed(74),
            false,
        );

        let now_ms = ContainmentController::current_wall_unix_ms().unwrap();
        let (mut ctrl, _) = ContainmentController::open_or_reconstruct(
            cont_signer,
            state_dir.clone(),
            "agent-s6-rv",
            "run-s6-rv",
            now_ms,
        )
        .unwrap();
        let sup = OsSupervisor::initialize_with_self_test(
            parent_cg.clone(),
            sup_signer,
            "key-containment-01",
            cont_vk,
        )
        .unwrap();
        let mut broker = AcdcrBroker::new(broker_signer, policy_signer);
        broker
            .hydrate_reconstructed_containment(ctrl.broker_hydration())
            .unwrap();
        ctrl.hydrate_supervisor(&sup).unwrap();

        let mut log = EvidenceLogBuilder::new("bundle-s6-rv", "run-s6-rv", "agent-s6-rv", now_ms);
        let lease_id = broker
            .issue_run_lease("lease-s6-rv", "run-s6-rv", "agent-s6-rv", 0, &mut log)
            .unwrap();
        ctrl.advance_state(MonotonicState::Running, &mut log).unwrap();

        let grant = ctrl
            .mint_spawn_grant(
                "agent-s6-rv",
                "run-s6-rv",
                &lease_id,
                "scope-s6-rv",
                now_ms,
                now_ms + 60_000,
            )
            .unwrap();
        let (_scope_dir, agent_pid, _) = sup
            .spawn_confined_agent_worker("scope-s6-rv", &grant, false)
            .unwrap();

        let snap_path = root.join("forensics/snap.jcs.json");
        let mut saw_held = false;
        let mut saw_frozen = false;
        let mut saw_snapshotted = false;
        let ts = ctrl
            .execute_staged_class1_containment(
                "agent-s6-rv",
                &lease_id,
                "scope-s6-rv",
                agent_pid,
                1000,
                &snap_path,
                &mut broker,
                &sup,
                &mut log,
                |c, _b, _s, _l| {
                    assert_eq!(c.current_state(), MonotonicState::Held);
                    saw_held = true;
                    Ok(())
                },
                |c, _b, s, _l| {
                    assert_eq!(c.current_state(), MonotonicState::Frozen);
                    let chk = s
                        .verify_frozen_sysfs_independently("scope-s6-rv", agent_pid)
                        .expect("sysfs check must confirm frozen live worker at FROZEN");
                    assert!(chk.populated_confirmed && chk.frozen_confirmed && chk.agent_pid_in_cgroup_procs);
                    saw_frozen = true;
                    Ok(())
                },
                |c, _b, s, _l, snap_sha| {
                    assert_eq!(c.current_state(), MonotonicState::Snapshotted);
                    let file_bytes = fs::read(&snap_path).unwrap();
                    assert_eq!(hex::encode(Sha256::digest(&file_bytes)), snap_sha);
                    let chk = s
                        .verify_frozen_sysfs_independently("scope-s6-rv", agent_pid)
                        .expect("worker must still be frozen prior to teardown");
                    assert!(chk.frozen_confirmed);
                    saw_snapshotted = true;
                    Ok(())
                },
            )
            .expect("staged class1 containment must succeed");

        assert!(saw_held && saw_frozen && saw_snapshotted);
        assert_eq!(ctrl.current_state(), MonotonicState::TornDown);
        assert!(ts.step1_gate_closed_ack && ts.step2_lease_revoked);
        assert!(ts.step3_os_frozen && ts.step4_isolation_verified && ts.step6_torn_down);
        assert!(ts.agent_process_alive_at_freeze);
        assert!(ts.cgroup_events_raw.contains("populated 1"));
        assert!(ts.cgroup_events_raw.contains("frozen 1"));
        assert!(ts.held_at_mono_ns < ts.frozen_observed_mono_ns);
        assert!(ts.frozen_observed_mono_ns < ts.snapshot_captured_mono_ns);
        assert!(ts.snapshot_captured_mono_ns < ts.teardown_completed_mono_ns);
        assert!(ts.held_at_unix_ms <= ts.frozen_observed_unix_ms);
        assert!(ts.frozen_observed_unix_ms <= ts.snapshot_captured_unix_ms);
        assert!(ts.snapshot_captured_unix_ms <= ts.teardown_completed_unix_ms);

        // Verify event log sequence ordering:
        // OS_SUPERVISOR_OBSERVATION < FORENSIC_SNAPSHOT_CAPTURED < FROZEN->SNAPSHOTTED < SNAPSHOTTED->TORN_DOWN
        fn get_field<'a>(obj: &'a [(String, JcsValue)], key: &str) -> &'a JcsValue {
            obj.iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v)
                .expect("missing expected field")
        }
        let events = parse_wire_canonical_ndjson(log.raw_events_bytes()).unwrap();
        let mut obs_seq = None;
        let mut snap_seq = None;
        let mut f_to_s_seq = None;
        let mut s_to_td_seq = None;
        for ev in &events {
            let obj = ev.as_object().unwrap();
            let seq = get_field(obj, "seq").as_i64().unwrap();
            let et = get_field(obj, "event_type").as_str().unwrap();
            match et {
                "OS_SUPERVISOR_OBSERVATION" => obs_seq = Some(seq),
                "FORENSIC_SNAPSHOT_CAPTURED" => snap_seq = Some(seq),
                "CONTAINMENT_STATE_TRANSITION" => {
                    let payload = get_field(obj, "payload").as_object().unwrap();
                    let from_s = get_field(payload, "from_state").as_str().unwrap();
                    let to_s = get_field(payload, "to_state").as_str().unwrap();
                    if from_s == "FROZEN" && to_s == "SNAPSHOTTED" {
                        f_to_s_seq = Some(seq);
                    } else if from_s == "SNAPSHOTTED" && to_s == "TORN_DOWN" {
                        s_to_td_seq = Some(seq);
                    }
                }
                _ => {}
            }
        }
        assert!(obs_seq.unwrap() < snap_seq.unwrap());
        assert!(snap_seq.unwrap() < f_to_s_seq.unwrap());
        assert!(f_to_s_seq.unwrap() < s_to_td_seq.unwrap());

        unsafe {
            let mut st: libc::c_int = 0;
            libc::waitpid(agent_pid, &mut st, libc::WNOHANG);
        }
    }
}
