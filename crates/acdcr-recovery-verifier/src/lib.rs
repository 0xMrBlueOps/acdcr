// SPDX-License-Identifier: Apache-2.0
//! Monotonic Out-of-Band Containment State Machine (`ACDCR-SPEC-00`, `ACDCR-SPEC-05`,
//! & `SPEC-CHAIN-006`) and Content-Addressed Pre-Taint Recovery Primitives (`SPEC-REC-001`).

use acdcr_broker::{AcdcrBroker, HydratedContainmentState};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{EventType, TrustDomain, SPEC_VERSION};
use acdcr_jcs::{
    parse_restricted_jcs, parse_wire_canonical_doc, parse_wire_canonical_ndjson,
    to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES, MAX_SAFE_INT,
};
use acdcr_supervisor::{validate_scope_id, OsSupervisor, SupervisorSpawnGrant};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const GENESIS_STATE_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
const AGENT_REGISTRATION_FILE: &str = "agent_registration.jcs.json";
const CONTAINMENT_LEDGER_FILE: &str = "containment_ledger.jcs.ndjson";
const CONTAINMENT_HEAD_FILE: &str = "containment_head.jcs.json";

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

/// Strict four-step atomic file replacement:
/// `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`.
pub fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target_path
        .parent()
        .ok_or_else(|| format!("target_path '{}' missing parent directory", target_path.display()))?;
    fs::create_dir_all(parent)
        .map_err(|e| format!("create_dir_all '{}': {e}", parent.display()))?;
    let parent_meta = fs::symlink_metadata(parent)
        .map_err(|e| format!("lstat parent '{}': {e}", parent.display()))?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err(format!(
            "parent path '{}' must be a regular directory (not symlink)",
            parent.display()
        ));
    }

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

    {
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

fn check_regular_file_existence(path: &Path) -> Result<bool, String> {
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

/// Out-of-band Containment Controller persisting signed append-only state; unknown, missing,
/// or inconsistent state resolves fail-closed to `FROZEN`.
pub struct ContainmentController {
    containment_signer: DomainSigner,
    trusted_vk: VerifyingKey,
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

        if expected_agent_id.is_empty() || trusted_key_id.is_empty() || trusted_vk.is_weak() {
            return fail_closed(
                "invalid expected_agent_id, trusted_key_id, or weak Ed25519 key".to_string(),
            );
        }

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
            if let Err(e) = req_int_min(&map, "timestamp_unix_ms", 0, &ctx) {
                return fail_closed(e);
            }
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
            if key_id != trusted_key_id {
                return fail_closed(format!(
                    "{ctx}.signer_key_id '{key_id}' != trusted '{trusted_key_id}'"
                ));
            }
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
            if let Err(e) = verify_strict_ed25519(trusted_vk, &sig_msg, sig_hex, &ctx) {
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
        if let Err(e) = req_int_min(&head_map, "updated_at_unix_ms", 0, "containment_head") {
            return fail_closed(e);
        }
        let head_key_id = match req_nonempty_str(&head_map, "signer_key_id", "containment_head") {
            Ok(s) => s,
            Err(e) => return fail_closed(e),
        };
        if head_key_id != trusted_key_id {
            return fail_closed(format!(
                "containment_head.signer_key_id '{head_key_id}' != trusted '{trusted_key_id}'"
            ));
        }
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
            verify_strict_ed25519(trusted_vk, &head_msg, head_sig_hex, "containment_head")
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
            inspect_bundle_containment_log(log.raw_events_bytes())?;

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

        // 3. Only AFTER all durable disk writes & fsyncs succeed, append to EvidenceLogBuilder and update memory!
        log.append_signed_event(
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
        )
        .map_err(|e| e.to_string())?;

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
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        self.advance_state(MonotonicState::Recovered, log)?;
        self.quarantined = false;
        broker.release_agent_quarantine_for_verified_recovery(&self.agent_id);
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

/// Content-addressed workspace checkpoint store outside agent authority.
pub struct ContentAddressedBaselineStore {
    store_dir: PathBuf,
}

impl ContentAddressedBaselineStore {
    pub fn new(store_dir: PathBuf) -> Self {
        Self { store_dir }
    }

    pub fn compute_workspace_state_hash(workspace_file: &Path) -> Result<String, String> {
        let bytes = fs::read(workspace_file).map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn snapshot_baseline(
        &self,
        workspace_file: &Path,
        created_at_seq: i64,
    ) -> Result<(String, i64), String> {
        fs::create_dir_all(&self.store_dir).map_err(|e| e.to_string())?;
        let bytes = fs::read(workspace_file).map_err(|e| e.to_string())?;
        let hash = hex::encode(Sha256::digest(&bytes));
        fs::write(self.store_dir.join(format!("{hash}.blob")), &bytes)
            .map_err(|e| e.to_string())?;
        Ok((hash, created_at_seq))
    }

    pub fn restore_verified_baseline(
        &self,
        baseline_hash: &str,
        target_workspace_file: &Path,
    ) -> Result<(), String> {
        let blob_path = self.store_dir.join(format!("{baseline_hash}.blob"));
        let bytes = fs::read(&blob_path)
            .map_err(|e| format!("missing content-addressed baseline {}: {e}", blob_path.display()))?;
        let actual_hash = hex::encode(Sha256::digest(&bytes));
        if actual_hash != baseline_hash {
            return Err("content-addressed baseline blob hash mismatch".to_string());
        }
        fs::write(target_workspace_file, &bytes).map_err(|e| e.to_string())?;
        Ok(())
    }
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
