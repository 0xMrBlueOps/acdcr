// SPDX-License-Identifier: Apache-2.0
//! V2.0 Single-Command Live Orchestrator (`RFC-0010`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12`):
//! - `acdcr init --v2`: provisions 5 host custody domains + off-host recovery enclave seed
//! - `acdcr run --v2`: compiles 1-slot `SessionSpec`, verifies durable containment & crash-window
//!   state, loads declarative zero-authority `--profile`, runs 7-probe `OsSupervisor` self-test,
//!   starts per-slot UDS `SlotBrokerGatewayServerV2` with `SO_PEERPIDFD` + `SO_PEERCRED` +
//!   strict RFC 9112 + host-only credential vault, spawns confined OverlayFS + `CLONE_NEWNET` +
//!   `cgroup v2` + `seccomp` slot, and executes either acyclic `K -> K + 1 -> K + 2`
//!   `VERIFIED_COMMIT` or 6-step monotonic containment + `ATOMIC_DISCARD`
//! - `acdcr recover --v2`: invokes separate-process `acdcr-recovery-verifier` for verified
//!   `TORN_DOWN -> RECOVERED` transition and 19-field V2 `recovery_attestation.jcs.json`
//! - `acdcr status`: inspects durable containment state & `K + 1` crash-window diagnostics.

use crate::{
    clone_signer, custody_layout_from_dir, parse_flag_map_exact, recovery_pub_jcs, req_map_flag,
    wall_unix_ms, DEFAULT_AGENT_GID, DEFAULT_AGENT_UID, DEFAULT_GATED_ACTIONS,
};
use acdcr_broker::v2_gateway::{
    DeclaredMcpToolSpec, DeclaredStateSinkSpec, PersistentTaintLedger, SlotBrokerGatewayServerV2,
    SlotBrokerGatewayV2,
};
use acdcr_broker::v2_llm_proxy::{
    zeroize_bytes_volatile, LiveEvidenceSinkV2, UpstreamEndpointPolicy, UpstreamScheme,
    DEFAULT_MAX_STREAM_TOTAL_BYTES, DEFAULT_STREAM_SEAL_BARRIER_MAX_WAIT_MS,
};
use acdcr_broker::v2_peer::SlotPeerBindingConfig;
use acdcr_broker::{ProvenanceSource, V2WriteClass};
use acdcr_custody::{
    load_domain_signer_strict, normative_baseline_key_id, normative_custodian_principal,
    normative_domain_subdir, normative_seed_filename, verifying_key_from_hex as custody_vk_from_hex,
    CustodyAssuranceTier, CustodyAuthoritySigner, CustodyKeyEntry, CustodyKeyRegistry,
    CustodyLayout, CustodyRegistryVerifier, KeyStatus,
};
use acdcr_detector::{DeterministicDetector, TaskProvenanceSinkContract};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::{EventType, TrustDomain, SPEC_VERSION_V2, SPEC_VERSION_V3};
use acdcr_jcs::{
    parse_restricted_jcs, parse_wire_canonical_doc, parse_wire_canonical_ndjson,
    to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES, MAX_SAFE_INT,
};
use acdcr_recovery_verifier::{
    append_v2_containment_transition, atomic_write_file, check_regular_file_existence,
    inspect_and_enforce_v2_commit_crash_window, parse_and_verify_v2_recovery_authorization,
    read_bounded_regular_file_strict, validate_non_symlink_dir, verifying_key_from_hex,
    ContainmentController, MonotonicState, V2RecoveryRequest,
};
use acdcr_supervisor::{
    compute_canonical_staged_changeset_v3, format_rfc3339_utc_ms,
    inspect_upperdir_for_commit_with_lowerdir, render_pinned_staged_diff_for_terminal,
    walk_lowerdir_canonical_tree_v2, walk_lowerdir_pinned_fd_canonical_tree_v2, ActiveOverlaySlot,
    OsSupervisor, OverlaySlotConfig, V3PreCommitReviewRecord, WorkspaceCommitPolicy,
    DEFAULT_SLOT_MEMORY_MAX_BYTES, DEFAULT_SLOT_PIDS_MAX, MAX_RENDERED_DIFF_BYTES,
    MAX_RENDERED_FILE_LINES,
};
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::env;
use std::ffi::CString;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const PROFILE_SCHEMA_V2: &str = "acdcr-runtime-profile/v0.2-draft";
const DEFAULT_V2_AGENT_ID: &str = "acdcr-v2-runtime-slot";
const DEFAULT_SLOT_ID: &str = "primary";
const MAX_PROFILE_DOC_BYTES: usize = 65_536;
const MAX_SAFE_UDS_PATH_BYTES: usize = 100;
const V2_OOB_QUARANTINE_FILENAME: &str = "v2_ingress_quarantine.jcs.json";
const V2_OOB_QUARANTINE_SIG_DOMAIN: &[u8] =
    b"ACDCR-V2-OOB-QUARANTINE-V1\0containment_controller\0";

// ---------------------------------------------------------------------------
// Signed Out-of-Band V2 Ingress Quarantine & Re-Entry Action Gating State
// (`Master Plan §4.3 #3–#4`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct V2OobQuarantineState {
    spec_version: String,
    agent_id: String,
    source_containment_epoch: i64,
    target_containment_epoch: i64,
    recovery_operation_id: String,
    pre_recovery_run_id: String,
    new_run_lease_id: String,
    gated_initial_actions_remaining: i64,
    quarantined_input_hashes: Vec<String>,
    latest_recovery_auth_raw_jcs: JcsValue,
    attested_at_unix_ms: i64,
    signer_key_id: String,
}

impl V2OobQuarantineState {
    fn unsigned_jcs_fields(&self) -> Vec<(String, JcsValue)> {
        vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "attested_at_unix_ms".to_string(),
                JcsValue::Integer(self.attested_at_unix_ms),
            ),
            (
                "gated_initial_actions_remaining".to_string(),
                JcsValue::Integer(self.gated_initial_actions_remaining),
            ),
            (
                "latest_recovery_auth_raw_jcs".to_string(),
                self.latest_recovery_auth_raw_jcs.clone(),
            ),
            (
                "new_run_lease_id".to_string(),
                JcsValue::String(self.new_run_lease_id.clone()),
            ),
            (
                "pre_recovery_run_id".to_string(),
                JcsValue::String(self.pre_recovery_run_id.clone()),
            ),
            (
                "quarantined_input_hashes".to_string(),
                JcsValue::Array(
                    self.quarantined_input_hashes
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
            (
                "recovery_operation_id".to_string(),
                JcsValue::String(self.recovery_operation_id.clone()),
            ),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.signer_key_id.clone()),
            ),
            (
                "source_containment_epoch".to_string(),
                JcsValue::Integer(self.source_containment_epoch),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
            (
                "target_containment_epoch".to_string(),
                JcsValue::Integer(self.target_containment_epoch),
            ),
        ]
    }

    fn sign_and_encode(&self, containment_signer: &DomainSigner) -> Result<Vec<u8>, String> {
        if containment_signer.trust_domain != TrustDomain::ContainmentController {
            return Err("OOB quarantine signer must be containment_controller".to_string());
        }
        if containment_signer.key_id != self.signer_key_id {
            return Err(format!(
                "OOB quarantine signer_key_id '{}' != '{}'",
                self.signer_key_id, containment_signer.key_id
            ));
        }
        let mut fields = self.unsigned_jcs_fields();
        let unsigned_bytes =
            to_canonical_bytes(&JcsValue::Object(fields.clone())).map_err(|e| e.to_string())?;
        let mut msg = Vec::with_capacity(V2_OOB_QUARANTINE_SIG_DOMAIN.len() + unsigned_bytes.len());
        msg.extend_from_slice(V2_OOB_QUARANTINE_SIG_DOMAIN);
        msg.extend_from_slice(&unsigned_bytes);
        let sig_hex = containment_signer.sign_bytes_hex(&msg);
        fields.push(("signature".to_string(), JcsValue::String(sig_hex)));
        let mut out = to_canonical_bytes(&JcsValue::Object(fields)).map_err(|e| e.to_string())?;
        out.push(b'\n');
        Ok(out)
    }
}

fn is_lower_hex_n(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_quarantine_hash_flag(raw: &str) -> Result<Vec<String>, String> {
    let mut set = BTreeSet::new();
    for part in raw.split(',') {
        let h = part.trim().to_ascii_lowercase();
        if h.is_empty() {
            continue;
        }
        if !is_lower_hex_n(&h, 64) {
            return Err(format!(
                "invalid --quarantine-input-hash entry '{part}': expected 64-char hex SHA-256"
            ));
        }
        set.insert(h);
    }
    Ok(set.into_iter().collect())
}

fn persist_v2_oob_quarantine_state(
    oob_state_dir: &Path,
    state: &V2OobQuarantineState,
    containment_signer: &DomainSigner,
) -> Result<PathBuf, String> {
    validate_non_symlink_dir(oob_state_dir)?;
    let encoded = state.sign_and_encode(containment_signer)?;
    let path = oob_state_dir.join(V2_OOB_QUARANTINE_FILENAME);
    write_atomic_mode_0600(&path, &encoded)?;
    Ok(path)
}

fn load_and_verify_v2_oob_quarantine_state(
    oob_state_dir: &Path,
    expected_agent_id: &str,
    durable_state: MonotonicState,
    durable_epoch: i64,
    expected_cc_key_id: &str,
    trusted_cc_vk: &VerifyingKey,
    expected_recovery_key_id: &str,
    trusted_recovery_vk: &VerifyingKey,
) -> Result<Option<V2OobQuarantineState>, String> {
    if oob_state_dir.exists() {
        validate_non_symlink_dir(oob_state_dir)
            .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: {e}"))?;
    }
    let q_path = oob_state_dir.join(V2_OOB_QUARANTINE_FILENAME);
    let require_present = durable_state == MonotonicState::Recovered || durable_epoch > 1;

    match fs::symlink_metadata(&q_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if require_present {
                return Err(format!(
                    "OOB_QUARANTINE_STATE_MISSING: durable containment state={} epoch={durable_epoch} requires verified {}",
                    durable_state.as_str(),
                    q_path.display()
                ));
            }
            return Ok(None);
        }
        Err(e) => {
            return Err(format!(
                "OOB_QUARANTINE_STATE_INVALID: lstat {}: {e}",
                q_path.display()
            ));
        }
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "OOB_QUARANTINE_STATE_INVALID: {} must be a regular non-symlink file",
                    q_path.display()
                ));
            }
        }
    }

    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(&q_path)
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: open O_NOFOLLOW {}: {e}", q_path.display()))?;
    let meta = f
        .metadata()
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: fstat {}: {e}", q_path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: {} is not a regular file",
            q_path.display()
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: {} has overly permissive mode 0o{mode:03o} (expected 0o600)",
            q_path.display()
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_ENCODED_DOC_BYTES as u64 {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: {} length {} out of bounds (1..={MAX_ENCODED_DOC_BYTES})",
            q_path.display(),
            meta.len()
        ));
    }
    let mut raw = Vec::new();
    f.take(MAX_ENCODED_DOC_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: read {}: {e}", q_path.display()))?;
    if raw.is_empty() || raw.len() > MAX_ENCODED_DOC_BYTES {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: {} read size {} out of bounds",
            q_path.display(),
            raw.len()
        ));
    }
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let doc = parse_wire_canonical_doc(trimmed)
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: wire-canonical JCS parse failed: {e}"))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| "OOB_QUARANTINE_STATE_INVALID: root must be JSON object".to_string())?;

    const EXPECTED_KEYS: [&str; 13] = [
        "agent_id",
        "attested_at_unix_ms",
        "gated_initial_actions_remaining",
        "latest_recovery_auth_raw_jcs",
        "new_run_lease_id",
        "pre_recovery_run_id",
        "quarantined_input_hashes",
        "recovery_operation_id",
        "signature",
        "signer_key_id",
        "source_containment_epoch",
        "spec_version",
        "target_containment_epoch",
    ];
    if obj.len() != EXPECTED_KEYS.len()
        || !obj
            .iter()
            .zip(EXPECTED_KEYS.iter())
            .all(|((k, _), ek)| k == ek)
    {
        return Err(
            "OOB_QUARANTINE_STATE_INVALID: unexpected, missing, or out-of-order keys".to_string(),
        );
    }

    let get_str = |k: &str| -> Result<String, String> {
        obj.iter()
            .find(|(ek, _)| ek == k)
            .and_then(|(_, v)| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("OOB_QUARANTINE_STATE_INVALID: missing non-empty string '{k}'"))
    };
    let get_i64 = |k: &str| -> Result<i64, String> {
        obj.iter()
            .find(|(ek, _)| ek == k)
            .and_then(|(_, v)| v.as_i64())
            .ok_or_else(|| format!("OOB_QUARANTINE_STATE_INVALID: missing integer '{k}'"))
    };

    let spec_version = get_str("spec_version")?;
    if spec_version != SPEC_VERSION_V2 && spec_version != SPEC_VERSION_V3 {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: spec_version '{spec_version}' must be '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}'"
        ));
    }
    let agent_id = get_str("agent_id")?;
    let attested_at_unix_ms = get_i64("attested_at_unix_ms")?;
    if attested_at_unix_ms < 0 {
        return Err("OOB_QUARANTINE_STATE_INVALID: attested_at_unix_ms < 0".to_string());
    }
    let gated_initial_actions_remaining = get_i64("gated_initial_actions_remaining")?;
    if gated_initial_actions_remaining < 0 {
        return Err("OOB_QUARANTINE_STATE_INVALID: gated_initial_actions_remaining < 0".to_string());
    }
    let new_run_lease_id = get_str("new_run_lease_id")?;
    let pre_recovery_run_id = get_str("pre_recovery_run_id")?;
    let recovery_operation_id = get_str("recovery_operation_id")?;
    let signer_key_id = get_str("signer_key_id")?;
    let signature_hex = get_str("signature")?;
    let source_containment_epoch = get_i64("source_containment_epoch")?;
    let target_containment_epoch = get_i64("target_containment_epoch")?;

    if !is_lower_hex_n(&signature_hex, 128) {
        return Err("OOB_QUARANTINE_STATE_INVALID: signature must be 128-char lowercase hex".to_string());
    }
    if signer_key_id != expected_cc_key_id {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: signer_key_id '{signer_key_id}' != expected '{expected_cc_key_id}'"
        ));
    }

    let hashes_arr = obj
        .iter()
        .find(|(ek, _)| ek == "quarantined_input_hashes")
        .and_then(|(_, v)| v.as_array())
        .ok_or_else(|| "OOB_QUARANTINE_STATE_INVALID: quarantined_input_hashes must be array".to_string())?;
    let mut quarantined_input_hashes: Vec<String> = Vec::with_capacity(hashes_arr.len());
    for item in hashes_arr {
        let h = item
            .as_str()
            .ok_or_else(|| "OOB_QUARANTINE_STATE_INVALID: quarantined_input_hashes item must be string".to_string())?;
        if !is_lower_hex_n(h, 64) {
            return Err(format!(
                "OOB_QUARANTINE_STATE_INVALID: invalid hash '{h}' in quarantined_input_hashes"
            ));
        }
        if let Some(prev) = quarantined_input_hashes.last() {
            if prev.as_str() >= h {
                return Err(
                    "OOB_QUARANTINE_STATE_INVALID: quarantined_input_hashes must be strictly sorted and deduplicated"
                        .to_string(),
                );
            }
        }
        quarantined_input_hashes.push(h.to_string());
    }

    let latest_recovery_auth_raw_jcs = obj
        .iter()
        .find(|(ek, _)| ek == "latest_recovery_auth_raw_jcs")
        .map(|(_, v)| v.clone())
        .ok_or_else(|| "OOB_QUARANTINE_STATE_INVALID: missing latest_recovery_auth_raw_jcs".to_string())?;
    if latest_recovery_auth_raw_jcs.as_object().is_none() {
        return Err(
            "OOB_QUARANTINE_STATE_INVALID: latest_recovery_auth_raw_jcs must be object".to_string(),
        );
    }

    let state = V2OobQuarantineState {
        spec_version,
        agent_id,
        source_containment_epoch,
        target_containment_epoch,
        recovery_operation_id,
        pre_recovery_run_id,
        new_run_lease_id,
        gated_initial_actions_remaining,
        quarantined_input_hashes,
        latest_recovery_auth_raw_jcs,
        attested_at_unix_ms,
        signer_key_id,
    };

    // 1. Verify containment_controller strict Ed25519 signature over unsigned canonical body
    let unsigned_bytes = to_canonical_bytes(&JcsValue::Object(state.unsigned_jcs_fields()))
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: canonicalize unsigned: {e}"))?;
    let mut msg = Vec::with_capacity(V2_OOB_QUARANTINE_SIG_DOMAIN.len() + unsigned_bytes.len());
    msg.extend_from_slice(V2_OOB_QUARANTINE_SIG_DOMAIN);
    msg.extend_from_slice(&unsigned_bytes);
    let sig_bytes = hex::decode(&signature_hex)
        .map_err(|_| "OOB_QUARANTINE_STATE_INVALID: invalid signature hex".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "OOB_QUARANTINE_STATE_INVALID: signature length != 64".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    trusted_cc_vk.verify_strict(&msg, &sig).map_err(|e| {
        format!("OOB_QUARANTINE_STATE_INVALID: containment_controller Ed25519 signature invalid: {e}")
    })?;

    // 2. Cryptographically verify embedded recovery_verifier V2RecoveryAuthorization
    let auth_bytes = to_canonical_bytes(&state.latest_recovery_auth_raw_jcs)
        .map_err(|e| format!("OOB_QUARANTINE_STATE_INVALID: canonicalize embedded auth: {e}"))?;
    let verified_auth = parse_and_verify_v2_recovery_authorization(
        &auth_bytes,
        expected_recovery_key_id,
        trusted_recovery_vk,
    )
    .map_err(|e| {
        format!(
            "OOB_QUARANTINE_STATE_INVALID: embedded recovery_verifier authorization invalid: {}",
            e.reason
        )
    })?;

    // 3. Cross-bind envelope fields against verified off-host recovery authorization
    if state.agent_id != expected_agent_id || verified_auth.original_agent_id != expected_agent_id {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: agent_id mismatch (state='{}', auth='{}', expected='{expected_agent_id}')",
            state.agent_id, verified_auth.original_agent_id
        ));
    }
    if state.recovery_operation_id != verified_auth.recovery_operation_id
        || state.pre_recovery_run_id != verified_auth.run_id
        || state.new_run_lease_id != verified_auth.new_run_lease_id
    {
        return Err(
            "OOB_QUARANTINE_STATE_INVALID: recovery_operation_id / run_id / lease_id binding mismatch"
                .to_string(),
        );
    }
    if state.source_containment_epoch != verified_auth.containment_epoch
        || state.target_containment_epoch != verified_auth.containment_epoch.saturating_add(1)
    {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: epoch mismatch (state={}->{}, auth={})",
            state.source_containment_epoch,
            state.target_containment_epoch,
            verified_auth.containment_epoch
        ));
    }
    if state.gated_initial_actions_remaining > verified_auth.gated_initial_actions_count {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: gated_initial_actions_remaining ({}) exceeds authorized count ({})",
            state.gated_initial_actions_remaining, verified_auth.gated_initial_actions_count
        ));
    }
    let state_hash_set: HashSet<&str> = state
        .quarantined_input_hashes
        .iter()
        .map(String::as_str)
        .collect();
    for required_h in &verified_auth.quarantined_input_hashes {
        if !state_hash_set.contains(required_h.as_str()) {
            return Err(format!(
                "OOB_QUARANTINE_STATE_INVALID: missing recovery-authorized quarantined hash '{required_h}'"
            ));
        }
    }

    // 4. Verify durable containment state / epoch coherence
    let epoch_coherent = match durable_state {
        MonotonicState::Recovered => {
            state.source_containment_epoch == durable_epoch
                && state.target_containment_epoch == durable_epoch.saturating_add(1)
        }
        MonotonicState::Running | MonotonicState::TornDown => {
            state.target_containment_epoch == durable_epoch
        }
        _ => false,
    };
    if !epoch_coherent {
        return Err(format!(
            "OOB_QUARANTINE_STATE_INVALID: epoch coherence failed (durable state={} epoch={}, oob={}->{})",
            durable_state.as_str(),
            durable_epoch,
            state.source_containment_epoch,
            state.target_containment_epoch
        ));
    }

    Ok(Some(state))
}

/// RAII cleanup guard ensuring the short host UDS directory, per-slot scratch directory
/// (including `guest-home`), and empty single-shot supervisor parent cgroup are unconditionally
/// removed on every return, error, signal, or panic path.
struct V2SlotScratchGuard {
    short_uds_dir: PathBuf,
    run_scratch: PathBuf,
    parent_cgroup: PathBuf,
    preserve_run_scratch: Arc<AtomicBool>,
}

impl Drop for V2SlotScratchGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.short_uds_dir);
        if !self.preserve_run_scratch.load(Ordering::Acquire) {
            let _ = fs::remove_dir_all(&self.run_scratch);
        }
        // Best-effort single-shot empty parent cgroup cleanup (silently ignores ENOTEMPTY/EBUSY/ENOENT)
        let _ = fs::remove_dir(&self.parent_cgroup);
    }
}

/// Allocates a short, host-owned `0700` runtime directory for the slot broker UDS so Linux's
/// 108-byte `SUN_LEN` limit can never be exceeded by long `--scratch-dir` or `--run-id` values.
/// Tries `/run/as-<12hex>/b.sock` first and falls back to `/var/tmp/as-<12hex>/b.sock`.
fn allocate_short_slot_uds_path() -> Result<(PathBuf, PathBuf), String> {
    let seed = generate_csprng_seed_32()?;
    let hex12 = hex::encode(&seed[..6]);
    let candidates = [
        PathBuf::from(format!("/run/as-{hex12}")),
        PathBuf::from(format!("/var/tmp/as-{hex12}")),
    ];

    let mut last_err = String::new();
    for dir in candidates {
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                let meta = fs::symlink_metadata(&dir)
                    .map_err(|e| format!("lstat short UDS dir {}: {e}", dir.display()))?;
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(format!(
                        "short UDS dir {} is not a real directory",
                        dir.display()
                    ));
                }
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
                let sock_path = dir.join("b.sock");
                let sock_len = sock_path.as_os_str().as_bytes().len();
                if sock_len >= MAX_SAFE_UDS_PATH_BYTES {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(format!(
                        "UDS path '{}' length {sock_len} exceeds safe limit {MAX_SAFE_UDS_PATH_BYTES}",
                        sock_path.display()
                    ));
                }
                return Ok((dir, sock_path));
            }
            Err(e) => {
                last_err = format!("create {}: {e}", dir.display());
            }
        }
    }
    Err(format!(
        "failed to allocate short host UDS directory under /run or /var/tmp: {last_err}"
    ))
}

/// RAII wrapper guaranteeing volatile zeroization of transient host upstream API keys on EVERY
/// return/error/panic path (`SPEC-WRAP-004`).
struct ZeroizingSecret(String);

impl ZeroizingSecret {
    fn new(s: String) -> Self {
        Self(s)
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for ZeroizingSecret {
    fn drop(&mut self) {
        zeroize_bytes_volatile(unsafe { self.0.as_bytes_mut() });
        self.0.clear();
    }
}

/// Zeroizes the host-only upstream credential inside `SlotBrokerGatewayV2` before stopping the UDS
/// server with a bounded worker-join deadline (`SPEC-WRAP-004`). Returns `true` if all gateway
/// worker threads joined cleanly within `timeout`, or `false` on timeout.
fn stop_gateway_server_zeroized_bounded(
    server: SlotBrokerGatewayServerV2,
    timeout: Duration,
) -> bool {
    if let Ok(mut gw) = server.gateway.lock() {
        zeroize_bytes_volatile(unsafe { gw.upstream_api_key.as_bytes_mut() });
        gw.upstream_api_key.clear();
    }
    server.stop_bounded(timeout)
}

fn stop_gateway_server_zeroized(server: SlotBrokerGatewayServerV2) {
    let _ = stop_gateway_server_zeroized_bounded(server, Duration::from_secs(5));
}

/// Async-signal-safe `SIGINT` / `SIGTERM` / `SIGHUP` trap so active slots and interactive review
/// prompts route cleanly through 6-step containment + `ATOMIC_DISCARD` + cgroup/OverlayFS teardown
/// instead of leaking live guests (`SPEC-REV-003(5)`).
static RECEIVED_TERM_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn v2_host_term_signal_handler(sig: libc::c_int) {
    RECEIVED_TERM_SIGNAL.store(sig, Ordering::SeqCst);
}

struct HostSignalTrapGuard {
    prev_sigint: libc::sigaction,
    prev_sigterm: libc::sigaction,
    prev_sighup: libc::sigaction,
    installed: bool,
}

impl HostSignalTrapGuard {
    fn install() -> Self {
        RECEIVED_TERM_SIGNAL.store(0, Ordering::SeqCst);
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = v2_host_term_signal_handler as *const () as usize;
            libc::sigemptyset(&mut sa.sa_mask);
            sa.sa_flags = 0;

            let mut prev_sigint: libc::sigaction = std::mem::zeroed();
            let mut prev_sigterm: libc::sigaction = std::mem::zeroed();
            let mut prev_sighup: libc::sigaction = std::mem::zeroed();
            let ok_int = libc::sigaction(libc::SIGINT, &sa, &mut prev_sigint) == 0;
            let ok_term = libc::sigaction(libc::SIGTERM, &sa, &mut prev_sigterm) == 0;
            let ok_hup = libc::sigaction(libc::SIGHUP, &sa, &mut prev_sighup) == 0;
            Self {
                prev_sigint,
                prev_sigterm,
                prev_sighup,
                installed: ok_int && ok_term && ok_hup,
            }
        }
    }
}

impl Drop for HostSignalTrapGuard {
    fn drop(&mut self) {
        if self.installed {
            unsafe {
                let _ = libc::sigaction(libc::SIGINT, &self.prev_sigint, std::ptr::null_mut());
                let _ = libc::sigaction(libc::SIGTERM, &self.prev_sigterm, std::ptr::null_mut());
                let _ = libc::sigaction(libc::SIGHUP, &self.prev_sighup, std::ptr::null_mut());
            }
        }
        RECEIVED_TERM_SIGNAL.store(0, Ordering::SeqCst);
    }
}

/// Loads an optional trusted host-global review policy configuration file (`SPEC-REV-001(2..3)`).
/// Rejects any path inside `workspace_lowerdir`, symlinks, non-regular files, overly permissive
/// permissions (`mode & 0o077 != 0`), wrong ownership, or unknown fields fail-closed.
fn load_trusted_host_global_review_config(
    cfg_path: &Path,
    workspace_lowerdir: &Path,
) -> Result<bool, (i32, String)> {
    let ws_canon = fs::canonicalize(workspace_lowerdir)
        .map_err(|e| (2, format!("canonicalize workspace {}: {e}", workspace_lowerdir.display())))?;

    if cfg_path.starts_with(workspace_lowerdir) || cfg_path.starts_with(&ws_canon) {
        return Err((
            2,
            format!(
                "WORKSPACE_LOCAL_REVIEW_CONFIG_FORBIDDEN: '{}' resides inside workspace '{}'",
                cfg_path.display(),
                ws_canon.display()
            ),
        ));
    }
    if let Some(parent) = cfg_path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(parent_canon) = fs::canonicalize(parent) {
                if parent_canon.starts_with(&ws_canon) {
                    return Err((
                        2,
                        format!(
                            "WORKSPACE_LOCAL_REVIEW_CONFIG_FORBIDDEN: '{}' resides inside workspace '{}'",
                            cfg_path.display(),
                            ws_canon.display()
                        ),
                    ));
                }
            }
        }
    }

    let lmeta = fs::symlink_metadata(cfg_path).map_err(|e| {
        (
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: lstat '{}': {e}",
                cfg_path.display()
            ),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' must be a regular non-symlink file",
                cfg_path.display()
            ),
        ));
    }
    let cfg_canon = fs::canonicalize(cfg_path).map_err(|e| {
        (
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: canonicalize '{}': {e}",
                cfg_path.display()
            ),
        )
    })?;
    if cfg_canon.starts_with(&ws_canon) {
        return Err((
            2,
            format!(
                "WORKSPACE_LOCAL_REVIEW_CONFIG_FORBIDDEN: '{}' resolves inside workspace '{}'",
                cfg_path.display(),
                ws_canon.display()
            ),
        ));
    }

    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(cfg_path)
        .map_err(|e| {
            (
                2,
                format!(
                    "HOST_GLOBAL_REVIEW_CONFIG_INVALID: open O_NOFOLLOW '{}': {e}",
                    cfg_path.display()
                ),
            )
        })?;
    let meta = f.metadata().map_err(|e| {
        (
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: fstat '{}': {e}",
                cfg_path.display()
            ),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' is not a regular file",
                cfg_path.display()
            ),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' has overly permissive mode 0o{mode:03o} (must satisfy mode & 0o077 == 0)",
                cfg_path.display()
            ),
        ));
    }
    use std::os::unix::fs::MetadataExt;
    let cur_uid = unsafe { libc::geteuid() };
    if meta.uid() != 0 && meta.uid() != cur_uid {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' owned by uid {} (expected 0 or {cur_uid})",
                cfg_path.display(),
                meta.uid()
            ),
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_PROFILE_DOC_BYTES as u64 {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' length {} out of bounds",
                cfg_path.display(),
                meta.len()
            ),
        ));
    }
    let mut raw = Vec::new();
    f.take(MAX_PROFILE_DOC_BYTES as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| {
            (
                2,
                format!(
                    "HOST_GLOBAL_REVIEW_CONFIG_INVALID: read '{}': {e}",
                    cfg_path.display()
                ),
            )
        })?;
    if raw.is_empty() || raw.len() > MAX_PROFILE_DOC_BYTES {
        return Err((
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: '{}' read length {} out of bounds",
                cfg_path.display(),
                raw.len()
            ),
        ));
    }
    let trimmed = raw.strip_suffix(b"\n").unwrap_or(&raw);
    let doc = parse_restricted_jcs(trimmed).map_err(|e| {
        (
            2,
            format!(
                "HOST_GLOBAL_REVIEW_CONFIG_INVALID: JCS parse '{}': {e}",
                cfg_path.display()
            ),
        )
    })?;
    let obj = doc.as_object().ok_or_else(|| {
        (
            2,
            "HOST_GLOBAL_REVIEW_CONFIG_INVALID: root must be JSON object".to_string(),
        )
    })?;
    if obj.len() != 1 || obj[0].0 != "auto_commit" {
        return Err((
            2,
            "HOST_GLOBAL_REVIEW_CONFIG_INVALID: object must contain exactly {\"auto_commit\": bool}"
                .to_string(),
        ));
    }
    let auto_commit = obj[0].1.as_bool().ok_or_else(|| {
        (
            2,
            "HOST_GLOBAL_REVIEW_CONFIG_INVALID: 'auto_commit' must be boolean".to_string(),
        )
    })?;
    Ok(auto_commit)
}

/// Renders the sanitized staged diff on `stderr` and reads a single `[y/N]` line from `stdin`
/// using non-restarting `poll` + `read` while the slot cgroup stays `FROZEN` (`SPEC-REV-002..003`).
/// Returns `"HUMAN_APPROVED"` strictly on `y` / `yes` (case-insensitive); any other input, empty
/// Enter, `EOF`, I/O error, or `SIGINT`/`SIGTERM`/`SIGHUP` returns `"HUMAN_REJECTED"`.
fn prompt_interactive_diff_review_while_frozen(rendered_diff: &str) -> &'static str {
    let mut err = std::io::stderr();
    if err.write_all(rendered_diff.as_bytes()).is_err()
        || err
            .write_all(b"Apply staged changes to workspace? [y/N]: ")
            .is_err()
        || err.flush().is_err()
    {
        return "HUMAN_REJECTED";
    }

    let mut line: Vec<u8> = Vec::with_capacity(32);
    loop {
        if RECEIVED_TERM_SIGNAL.load(Ordering::SeqCst) != 0 {
            let _ = err.write_all(b"\n");
            let _ = err.flush();
            return "HUMAN_REJECTED";
        }
        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc == 0 {
            continue;
        }
        if rc < 0 {
            let errno = unsafe { *libc::__errno_location() };
            if errno == libc::EINTR {
                if RECEIVED_TERM_SIGNAL.load(Ordering::SeqCst) != 0 {
                    let _ = err.write_all(b"\n");
                    let _ = err.flush();
                    return "HUMAN_REJECTED";
                }
                continue;
            }
            return "HUMAN_REJECTED";
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
            let mut b = 0u8;
            let n = unsafe {
                libc::read(
                    libc::STDIN_FILENO,
                    &mut b as *mut u8 as *mut libc::c_void,
                    1,
                )
            };
            if n == 0 {
                let _ = err.write_all(b"\n");
                let _ = err.flush();
                return "HUMAN_REJECTED";
            }
            if n < 0 {
                let errno = unsafe { *libc::__errno_location() };
                if errno == libc::EINTR {
                    if RECEIVED_TERM_SIGNAL.load(Ordering::SeqCst) != 0 {
                        let _ = err.write_all(b"\n");
                        let _ = err.flush();
                        return "HUMAN_REJECTED";
                    }
                    continue;
                }
                return "HUMAN_REJECTED";
            }
            if b == b'\n' {
                break;
            }
            if b == 0x04 {
                let _ = err.write_all(b"\n");
                let _ = err.flush();
                return "HUMAN_REJECTED";
            }
            if line.len() >= 64 {
                return "HUMAN_REJECTED";
            }
            line.push(b);
        }
    }

    if RECEIVED_TERM_SIGNAL.load(Ordering::SeqCst) != 0 {
        return "HUMAN_REJECTED";
    }
    let trimmed = std::str::from_utf8(&line)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if trimmed == "y" || trimmed == "yes" {
        "HUMAN_APPROVED"
    } else {
        "HUMAN_REJECTED"
    }
}

/// Resolves the separate-process `acdcr-recovery-verifier` binary strictly relative to
/// `std::env::current_exe()` (or an explicit path containing `/`, NEVER via untrusted `PATH`),
/// verifying via `lstat` (`symlink_metadata`) that it is a non-symlink regular executable file.
fn resolve_verified_recovery_verifier_bin(explicit: Option<&str>) -> Result<PathBuf, String> {
    let candidate = match explicit {
        Some(raw) => {
            if raw.is_empty() || !raw.contains('/') {
                return Err(format!(
                    "VERIFIER_BIN_REJECTED: --recovery-verifier-bin '{raw}' must be an explicit filesystem path (PATH lookup prohibited)"
                ));
            }
            PathBuf::from(raw)
        }
        None => {
            let exe = env::current_exe().map_err(|e| format!("current_exe(): {e}"))?;
            let exe_dir = exe
                .parent()
                .ok_or_else(|| "current_exe() has no parent directory".to_string())?;
            exe_dir.join("acdcr-recovery-verifier")
        }
    };

    let lmeta = fs::symlink_metadata(&candidate).map_err(|e| {
        format!(
            "VERIFIER_BIN_REJECTED: lstat '{}' failed: {e}",
            candidate.display()
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(format!(
            "VERIFIER_BIN_REJECTED: '{}' must not be a symlink",
            candidate.display()
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(format!(
            "VERIFIER_BIN_REJECTED: '{}' must be a regular file",
            candidate.display()
        ));
    }
    if (lmeta.permissions().mode() & 0o111) == 0 {
        return Err(format!(
            "VERIFIER_BIN_REJECTED: '{}' is not executable",
            candidate.display()
        ));
    }
    Ok(candidate)
}

/// Forward-compatible 1-slot `SessionSpec` (`RFC-0010` / `RFC-0011` ready).
#[derive(Debug, Clone)]
pub struct SessionSpec {
    pub session_id: String,
    pub run_id: String,
    pub bundle_id: String,
    pub slot_id: String,
    pub agent_id: String,
    pub scope_id: String,
    pub lease_id: String,
}

#[derive(Debug, Clone)]
struct V2StateConfig {
    agent_id: String,
    custody_authority_key_id: String,
    custody_authority_pubkey: String,
    custody_dir: PathBuf,
    custody_registry_path: PathBuf,
    enclave_seed_path: PathBuf,
    recovery_key_id: String,
    recovery_public_key_hex: String,
}

impl V2StateConfig {
    fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let doc = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "custody_authority_key_id".to_string(),
                JcsValue::String(self.custody_authority_key_id.clone()),
            ),
            (
                "custody_authority_pubkey".to_string(),
                JcsValue::String(self.custody_authority_pubkey.clone()),
            ),
            (
                "custody_dir".to_string(),
                JcsValue::String(self.custody_dir.to_string_lossy().to_string()),
            ),
            (
                "custody_registry_path".to_string(),
                JcsValue::String(self.custody_registry_path.to_string_lossy().to_string()),
            ),
            (
                "enclave_seed_path".to_string(),
                JcsValue::String(self.enclave_seed_path.to_string_lossy().to_string()),
            ),
            (
                "recovery_key_id".to_string(),
                JcsValue::String(self.recovery_key_id.clone()),
            ),
            (
                "recovery_public_key_hex".to_string(),
                JcsValue::String(self.recovery_public_key_hex.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION_V2.to_string()),
            ),
        ]);
        let mut out = to_canonical_bytes(&doc).map_err(|e| e.to_string())?;
        out.push(b'\n');
        Ok(out)
    }

    fn load_strict(path: &Path) -> Result<Self, String> {
        let raw = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)?;
        let doc = parse_wire_canonical_doc(&raw).map_err(|e| format!("v2_state_config JCS: {e}"))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "v2_state_config must be JSON object".to_string())?;
        let req = |k: &str| -> Result<String, String> {
            obj.iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("v2_state_config missing '{k}'"))
        };
        let sv = req("spec_version")?;
        if sv != SPEC_VERSION_V2 && sv != SPEC_VERSION_V3 {
            return Err(format!("v2_state_config spec_version mismatch '{sv}'"));
        }
        Ok(Self {
            agent_id: req("agent_id")?,
            custody_authority_key_id: req("custody_authority_key_id")?,
            custody_authority_pubkey: req("custody_authority_pubkey")?,
            custody_dir: PathBuf::from(req("custody_dir")?),
            custody_registry_path: PathBuf::from(req("custody_registry_path")?),
            enclave_seed_path: PathBuf::from(req("enclave_seed_path")?),
            recovery_key_id: req("recovery_key_id")?,
            recovery_public_key_hex: req("recovery_public_key_hex")?,
        })
    }
}

/// Declarative zero-authority runtime wrapper profile (`acdcr-runtime-profile/v0.2-draft`).
#[derive(Debug, Clone)]
pub struct DeclarativeRuntimeProfile {
    pub profile_id: String,
    pub wire_format: String,
    pub default_upstream_secret_env: String,
    pub passthrough_host_env: Vec<String>,
    pub scrub_host_env_patterns: Vec<String>,
    pub guest_env: BTreeMap<String, String>,
}

impl DeclarativeRuntimeProfile {
    pub fn default_generic() -> Self {
        let mut guest_env = BTreeMap::new();
        guest_env.insert(
            "OPENAI_BASE_URL".to_string(),
            "http://127.0.0.1:${ACDCR_LOOPBACK_PORT}/v1".to_string(),
        );
        guest_env.insert(
            "OPENAI_API_KEY".to_string(),
            "${ACDCR_SLOT_DUMMY_TOKEN}".to_string(),
        );
        guest_env.insert(
            "ACDCR_BROKER_URL".to_string(),
            "http://127.0.0.1:${ACDCR_LOOPBACK_PORT}".to_string(),
        );
        guest_env.insert(
            "ACDCR_MCP_URL".to_string(),
            "http://127.0.0.1:${ACDCR_LOOPBACK_PORT}/mcp".to_string(),
        );
        guest_env.insert(
            "ACDCR_STATE_MUTATE_URL".to_string(),
            "http://127.0.0.1:${ACDCR_LOOPBACK_PORT}/v2/state/mutate".to_string(),
        );
        guest_env.insert(
            "ACDCR_SHELL_EXEC_URL".to_string(),
            "http://127.0.0.1:${ACDCR_LOOPBACK_PORT}/v2/shell/exec".to_string(),
        );
        guest_env.insert("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string());
        Self {
            profile_id: "default-generic".to_string(),
            wire_format: "openai_chat_completions".to_string(),
            default_upstream_secret_env: "OPENAI_API_KEY".to_string(),
            passthrough_host_env: vec![
                "LANG".to_string(),
                "LC_ALL".to_string(),
                "PATH".to_string(),
            ],
            scrub_host_env_patterns: vec![
                "*_API_KEY".to_string(),
                "*_SECRET*".to_string(),
                "*_TOKEN*".to_string(),
                "OPENAI_*".to_string(),
                "ANTHROPIC_*".to_string(),
                "AWS_*".to_string(),
            ],
            guest_env,
        }
    }

    pub fn load_strict(path: &Path) -> Result<Self, String> {
        let raw = read_bounded_regular_file_strict(path, MAX_PROFILE_DOC_BYTES)?;
        let doc = parse_wire_canonical_doc(&raw)
            .map_err(|e| format!("profile '{}' canonical JCS error: {e}", path.display()))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "profile must be JSON object".to_string())?;
        let get_str = |k: &str| -> Result<String, String> {
            obj.iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("profile missing/empty string '{k}'"))
        };
        let schema = get_str("profile_schema")?;
        if schema != PROFILE_SCHEMA_V2 {
            return Err(format!(
                "unsupported profile_schema '{schema}' (expected '{PROFILE_SCHEMA_V2}')"
            ));
        }
        let sv = get_str("spec_version")?;
        if sv != SPEC_VERSION_V2 && sv != SPEC_VERSION_V3 {
            return Err(format!(
                "unsupported profile spec_version '{sv}' (expected '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}')"
            ));
        }
        let wire_format = get_str("wire_format")?;
        if !matches!(
            wire_format.as_str(),
            "openai_chat_completions" | "openai_responses" | "anthropic_messages"
        ) {
            return Err(format!("unsupported wire_format '{wire_format}'"));
        }
        let profile_id = get_str("profile_id")?;
        let default_upstream_secret_env = get_str("default_upstream_secret_env")?;

        let get_str_arr = |k: &str| -> Result<Vec<String>, String> {
            let arr = obj
                .iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_array())
                .ok_or_else(|| format!("profile missing array '{k}'"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("profile.{k} item must be string"))?;
                if s.is_empty() || s.bytes().any(|b| b < 0x20 || b == 0x7F) {
                    return Err(format!("profile.{k} contains empty or control-char entry"));
                }
                out.push(s.to_string());
            }
            Ok(out)
        };
        let passthrough_host_env = get_str_arr("passthrough_host_env")?;
        let scrub_host_env_patterns = get_str_arr("scrub_host_env_patterns")?;

        // Zero-authority invariant: profiles may NEVER pass through secret-like, hijack-capable,
        // or non-allowlisted host env vars
        for k in &passthrough_host_env {
            if is_forbidden_hijack_env_name(k) {
                return Err(format!(
                    "PROFILE_HIJACK_ENV_FORBIDDEN: passthrough_host_env may not include loader/shell variable '{k}'"
                ));
            }
            if is_secret_env_name(k, &scrub_host_env_patterns)
                || !is_safe_passthrough_host_env(k)
            {
                return Err(format!(
                    "PROFILE_AUTHORITY_VIOLATION: passthrough_host_env variable '{k}' is outside safe non-secret allowlist"
                ));
            }
        }

        let guest_obj = obj
            .iter()
            .find(|(ek, _)| ek == "guest_env")
            .and_then(|(_, v)| v.as_object())
            .ok_or_else(|| "profile missing 'guest_env' object".to_string())?;
        let mut guest_env = BTreeMap::new();
        for (k, v) in guest_obj {
            let val = v
                .as_str()
                .ok_or_else(|| format!("profile.guest_env.{k} must be string"))?;
            if k.is_empty()
                || k.contains('=')
                || k.bytes().any(|b| b < 0x20 || b == 0x7F)
                || val.bytes().any(|b| b < 0x20 || b == 0x7F)
            {
                return Err(format!("profile.guest_env.{k} has invalid characters"));
            }
            if is_forbidden_hijack_env_name(k) {
                return Err(format!(
                    "PROFILE_HIJACK_ENV_FORBIDDEN: guest_env may not set loader/shell variable '{k}'"
                ));
            }
            validate_profile_template_placeholders(val)?;
            guest_env.insert(k.clone(), val.to_string());
        }

        Ok(Self {
            profile_id,
            wire_format,
            default_upstream_secret_env,
            passthrough_host_env,
            scrub_host_env_patterns,
            guest_env,
        })
    }

    pub fn render_scrubbed_guest_env(
        &self,
        dummy_bearer_token: &str,
        merged_dir: &Path,
        guest_home_dir: &Path,
        session_id: &str,
        slot_id: &str,
    ) -> Result<Vec<(String, String)>, String> {
        let mut env_map: BTreeMap<String, String> = BTreeMap::new();
        // Safe non-secret baseline defaults: HOME points to an isolated per-slot ephemeral
        // directory outside merged_dir and lowerdir so runtime caches/SQLite state never
        // pollute VERIFIED_COMMIT diffs. Explicit overrides (via profile guest_env or
        // `/usr/bin/env HOME=...`) remain respected.
        env_map.insert(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        );
        env_map.insert(
            "HOME".to_string(),
            guest_home_dir.to_string_lossy().to_string(),
        );
        env_map.insert("TMPDIR".to_string(), "/tmp".to_string());

        for key in &self.passthrough_host_env {
            if is_forbidden_hijack_env_name(key)
                || is_secret_env_name(key, &self.scrub_host_env_patterns)
                || !is_safe_passthrough_host_env(key)
            {
                return Err(format!("refusing disallowed passthrough '{key}'"));
            }
            if let Ok(v) = env::var(key) {
                env_map.insert(key.clone(), v);
            }
        }

        for (k, tmpl) in &self.guest_env {
            if is_forbidden_hijack_env_name(k) {
                return Err(format!("PROFILE_HIJACK_ENV_FORBIDDEN: '{k}'"));
            }
            validate_profile_template_placeholders(tmpl)?;
            let rendered = tmpl
                .replace("${ACDCR_LOOPBACK_PORT}", "{IN_NETNS_PORT}")
                .replace("${ACDCR_SLOT_DUMMY_TOKEN}", dummy_bearer_token)
                .replace(
                    "${ACDCR_WORKSPACE_MERGED}",
                    &merged_dir.to_string_lossy(),
                )
                .replace(
                    "${ACDCR_GUEST_HOME}",
                    &guest_home_dir.to_string_lossy(),
                )
                .replace("${ACDCR_SESSION_ID}", session_id)
                .replace("${ACDCR_SLOT_ID}", slot_id);
            env_map.insert(k.clone(), rendered);
        }

        Ok(env_map.into_iter().collect())
    }
}

fn validate_profile_template_placeholders(val: &str) -> Result<(), String> {
    let mut rest = val;
    while let Some(pos) = rest.find("${") {
        let after = &rest[pos + 2..];
        let Some(end) = after.find('}') else {
            return Err(format!("unclosed template placeholder in '{val}'"));
        };
        let name = &after[..end];
        if !matches!(
            name,
            "ACDCR_LOOPBACK_PORT"
                | "ACDCR_SLOT_DUMMY_TOKEN"
                | "ACDCR_WORKSPACE_MERGED"
                | "ACDCR_GUEST_HOME"
                | "ACDCR_SESSION_ID"
                | "ACDCR_SLOT_ID"
        ) {
            return Err(format!(
                "FAIL_CLOSED: unknown profile template placeholder '${{{name}}}'"
            ));
        }
        rest = &after[end + 1..];
    }
    Ok(())
}

fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_safe_passthrough_host_env(name: &str) -> bool {
    matches!(
        name,
        "LANG" | "LC_ALL" | "LC_CTYPE" | "PATH" | "TERM" | "TZ"
    )
}

fn is_forbidden_hijack_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") {
        return true;
    }
    matches!(
        upper.as_str(),
        "BASH_ENV"
            | "ENV"
            | "PROMPT_COMMAND"
            | "IFS"
            | "CDPATH"
            | "SHELLOPTS"
            | "BASHOPTS"
            | "GLOBIGNORE"
            | "PS4"
            | "PYTHONPATH"
            | "PYTHONSTARTUP"
            | "PYTHONINSPECT"
            | "PYTHONHOME"
            | "NODE_OPTIONS"
            | "NODE_PATH"
            | "PERL5OPT"
            | "PERL5LIB"
            | "RUBYOPT"
            | "GCONV_PATH"
            | "HOSTALIASES"
            | "LOCPATH"
            | "NLSPATH"
    )
}

fn is_secret_env_name(name: &str, scrub_patterns: &[String]) -> bool {
    let upper = name.to_ascii_uppercase();
    for builtin in [
        "*_API_KEY",
        "*_SECRET*",
        "*_TOKEN*",
        "*_PASSWORD*",
        "*_CREDENTIAL*",
        "OPENAI_*",
        "ANTHROPIC_*",
        "OPENROUTER_*",
        "DEEPSEEK_*",
        "AWS_*",
        "AZURE_*",
        "GEMINI_*",
        "GOOGLE_*",
        "GITHUB_*",
        "HF_*",
    ] {
        if wildcard_match(builtin, &upper) {
            return true;
        }
    }
    for pat in scrub_patterns {
        if wildcard_match(&pat.to_ascii_uppercase(), &upper) {
            return true;
        }
    }
    false
}

fn resolve_profile_path(name_or_path: &str, profiles_dir: Option<&Path>) -> Result<PathBuf, String> {
    let direct = PathBuf::from(name_or_path);
    let check_regular_non_symlink = |p: &Path| -> Result<PathBuf, String> {
        let meta = fs::symlink_metadata(p)
            .map_err(|e| format!("profile '{}' lstat failed: {e}", p.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "PROFILE_HYGIENE_ERROR: '{}' must be a regular non-symlink file",
                p.display()
            ));
        }
        Ok(p.to_path_buf())
    };

    if name_or_path.contains('/') || name_or_path.ends_with(".json") {
        if profiles_dir.is_some()
            && direct
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(format!(
                "PROFILE_TRAVERSAL_FORBIDDEN: path traversal '..' prohibited in '{name_or_path}'"
            ));
        }
        return check_regular_non_symlink(&direct);
    }
    if name_or_path.is_empty()
        || name_or_path
            .bytes()
            .any(|b| !matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_'))
    {
        return Err(format!(
            "PROFILE_TRAVERSAL_FORBIDDEN: invalid profile name '{name_or_path}'"
        ));
    }
    let fname = format!("{name_or_path}.profile.json");
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(d) = profiles_dir {
        candidates.push(d.join(&fname));
    }
    if let Ok(env_dir) = env::var("ACDCR_PROFILES_DIR") {
        if !env_dir.is_empty() {
            candidates.push(PathBuf::from(env_dir).join(&fname));
        }
    }
    candidates.push(PathBuf::from("profiles").join(&fname));
    candidates.push(PathBuf::from("../acdcr-adapters/profiles").join(&fname));

    for cand in &candidates {
        if fs::symlink_metadata(cand).is_ok() {
            return check_regular_non_symlink(cand);
        }
    }
    Err(format!(
        "profile '{name_or_path}' not found in search paths: {:?}",
        candidates
    ))
}

// ---------------------------------------------------------------------------
// V2 Policy File Loader
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct V3CommitReviewPolicy {
    allow_auto_commit: bool,
    require_human_approval_above_bytes: Option<i64>,
    require_human_approval_above_files: Option<i64>,
}

struct V2RunPolicy {
    contract: TaskProvenanceSinkContract,
    commit_review_policy: Option<V3CommitReviewPolicy>,
    allowed_shell_interpreters: Vec<String>,
    shell_privileged: bool,
    shell_write_class: V2WriteClass,
    declared_mcp_sinks: Vec<DeclaredMcpToolSpec>,
    declared_state_sinks: Vec<DeclaredStateSinkSpec>,
    workspace_commit_policy: WorkspaceCommitPolicy,
    upstream_policy: UpstreamEndpointPolicy,
    slot_pids_max: u64,
    slot_memory_max_bytes: u64,
}

fn parse_write_class(s: &str) -> Result<V2WriteClass, String> {
    match s {
        "READ_ONLY" => Ok(V2WriteClass::ReadOnly),
        "SAFE_TO_KEEP" => Ok(V2WriteClass::SafeToKeep),
        "MUST_COMPENSATE" => Ok(V2WriteClass::MustCompensate),
        "UNKNOWN" => Ok(V2WriteClass::Unknown),
        other => Err(format!("invalid write_class '{other}'")),
    }
}

fn parse_provenance(s: &str) -> Result<ProvenanceSource, String> {
    match s {
        "trusted_user" | "trusted_system" | "trusted_task_init" => {
            Ok(ProvenanceSource::TrustedTaskInit)
        }
        "untrusted_rag" | "untrusted_external_rag" => Ok(ProvenanceSource::UntrustedExternalRag),
        "untrusted_mcp" | "untrusted_external" | "untrusted_external_mcp_tool" | "untrusted_web" => {
            Ok(ProvenanceSource::UntrustedExternalMcpTool)
        }
        other => Err(format!("invalid result_provenance '{other}'")),
    }
}

fn parse_upstream_url(
    url: &str,
    allow_plaintext_http: bool,
    allow_local_endpoints: bool,
    max_stream_bytes: usize,
    secret_ref: &str,
    allowed_endpoint_paths: HashSet<String>,
) -> Result<UpstreamEndpointPolicy, String> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        (UpstreamScheme::Https, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        if !allow_plaintext_http {
            return Err(
                "SPEC-STREAM-001 FAIL_CLOSED: plaintext http:// upstream requires allow_plaintext_http=true in policy"
                    .to_string(),
            );
        }
        (UpstreamScheme::Http, r)
    } else {
        return Err(format!("invalid upstream URL scheme in '{url}'"));
    };

    let (authority, path_prefix) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].trim_end_matches('/').to_string()),
        None => (rest, String::new()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port: u16 = p
            .parse()
            .map_err(|_| format!("invalid upstream port '{p}' in '{url}'"))?;
        (h.to_string(), port)
    } else {
        let default_port = if scheme == UpstreamScheme::Https { 443 } else { 80 };
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return Err(format!("empty upstream host in '{url}'"));
    }

    let mut pinned = HashSet::new();
    if allow_local_endpoints {
        if let Ok(ip) = host.parse::<IpAddr>() {
            pinned.insert(SocketAddr::new(ip, port));
        } else if let Ok(addrs) = (host.as_str(), port).to_socket_addrs() {
            for a in addrs {
                pinned.insert(a);
            }
        }
    }

    Ok(UpstreamEndpointPolicy {
        scheme,
        host,
        port,
        base_path_prefix: path_prefix,
        allowed_endpoint_paths,
        upstream_secret_ref: secret_ref.to_string(),
        allow_local_upstream_endpoints: allow_local_endpoints,
        pinned_local_endpoints: pinned,
        allow_plaintext_http_for_pinned_local: allow_plaintext_http,
        custom_ca_cert_pem: None,
        connect_timeout_ms: 3_000,
        stream_timeout_ms: 15_000,
        max_stream_bytes,
        stage_request_blobs: true,
    })
}

fn load_v2_policy_strict(
    path: &Path,
    upstream_url_override: Option<&str>,
    secret_env_name: &str,
    default_wire_format: &str,
) -> Result<V2RunPolicy, String> {
    let raw = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)?;
    let doc = parse_restricted_jcs(&raw)
        .map_err(|e| format!("policy '{}' parse error: {e}", path.display()))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| "policy must be JSON object".to_string())?;
    let find = |k: &str| obj.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
    let get_str_opt = |k: &str| find(k).and_then(|v| v.as_str()).map(|s| s.to_string());
    let get_str_arr_opt = |k: &str| -> Result<Vec<String>, String> {
        let Some(v) = find(k) else {
            return Ok(Vec::new());
        };
        let arr = v
            .as_array()
            .ok_or_else(|| format!("policy.{k} must be array"))?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| format!("policy.{k} entry must be string"))?;
            out.push(s.to_string());
        }
        Ok(out)
    };

    let contract_id = get_str_opt("contract_id").unwrap_or_else(|| "v2-default-contract".to_string());
    let allowed_untainted = get_str_arr_opt("allowed_untainted_sinks")?;
    let allowed_tainted = get_str_arr_opt("allowed_when_tainted_sinks")?;
    let hold_tainted = get_str_arr_opt("hold_when_tainted_sinks")?;
    let contract_bytes = TaskProvenanceSinkContract::to_canonical_file_bytes(
        &contract_id,
        allowed_untainted,
        allowed_tainted,
        hold_tainted,
    )?;
    let contract = TaskProvenanceSinkContract::from_canonical_bytes(&contract_bytes)?;

    let commit_review_policy = if let Some(crp_val) = find("commit_review_policy") {
        let crp_obj = crp_val
            .as_object()
            .ok_or_else(|| "policy.commit_review_policy must be JSON object".to_string())?;
        for (k, _) in crp_obj {
            if !matches!(
                k.as_str(),
                "allow_auto_commit"
                    | "require_human_approval_above_bytes"
                    | "require_human_approval_above_files"
            ) {
                return Err(format!(
                    "policy.commit_review_policy contains unknown key '{k}'"
                ));
            }
        }
        let allow_auto_commit = crp_obj
            .iter()
            .find(|(k, _)| k == "allow_auto_commit")
            .and_then(|(_, v)| v.as_bool())
            .ok_or_else(|| {
                "policy.commit_review_policy.allow_auto_commit must be boolean".to_string()
            })?;
        let parse_opt_nonneg_i64 = |field: &str| -> Result<Option<i64>, String> {
            match crp_obj.iter().find(|(k, _)| k == field).map(|(_, v)| v) {
                None | Some(JcsValue::Null) => Ok(None),
                Some(JcsValue::Integer(n)) if *n >= 0 && *n <= MAX_SAFE_INT => Ok(Some(*n)),
                Some(_) => Err(format!(
                    "policy.commit_review_policy.{field} must be non-negative safe integer or null"
                )),
            }
        };
        let require_human_approval_above_bytes =
            parse_opt_nonneg_i64("require_human_approval_above_bytes")?;
        let require_human_approval_above_files =
            parse_opt_nonneg_i64("require_human_approval_above_files")?;
        Some(V3CommitReviewPolicy {
            allow_auto_commit,
            require_human_approval_above_bytes,
            require_human_approval_above_files,
        })
    } else {
        None
    };

    let allowed_shell_interpreters = get_str_arr_opt("allowed_shell_interpreters")?;
    let mut shell_privileged = true;
    // Audit (`ACDCR-SPEC-12` / `SPEC-C2-006`): `WORKSPACE_COMMIT_ATTESTED` enforces
    // `write_summary.compensated == write_summary.must_compensate` (checked in both frozen
    // `acdcr-evidence` and clean-room Python verifier). Because V2 in-slot `shell_exec` executes
    // strictly inside `CLONE_NEWNET` + isolated `/tmp` & `/dev/shm` `tmpfs` + OverlayFS CoW
    // (zero external side effects, 0-byte rollback on `ATOMIC_DISCARD`, full `upperdir` sanitizer
    // + protected-path + blast-radius gating before `VERIFIED_COMMIT`), defaulting to `SafeToKeep`
    // keeps clean `VERIFIED_COMMIT` runs with allowlisted shell tools working. Operators requiring
    // shell execution to block `VERIFIED_COMMIT` unless compensated can explicitly set
    // `policy.shell_exec.write_class = "MUST_COMPENSATE"` (or `"UNKNOWN"`).
    let mut shell_write_class = V2WriteClass::SafeToKeep;
    if let Some(sh_obj) = find("shell_exec").and_then(|v| v.as_object()) {
        if let Some(p) = sh_obj
            .iter()
            .find(|(k, _)| k == "privileged")
            .and_then(|(_, v)| v.as_bool())
        {
            shell_privileged = p;
        }
        if let Some(wc) = sh_obj
            .iter()
            .find(|(k, _)| k == "write_class")
            .and_then(|(_, v)| v.as_str())
        {
            shell_write_class = parse_write_class(wc)?;
        }
    }

    let mut declared_mcp_sinks = Vec::new();
    if let Some(mcp_arr) = find("declared_mcp_sinks").and_then(|v| v.as_array()) {
        for (idx, item) in mcp_arr.iter().enumerate() {
            let m = item
                .as_object()
                .ok_or_else(|| format!("policy.declared_mcp_sinks[{idx}] must be object"))?;
            let req_s = |k: &str| -> Result<String, String> {
                m.iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| format!("declared_mcp_sinks[{idx}] missing '{k}'"))
            };
            let privileged = m
                .iter()
                .find(|(ek, _)| ek == "privileged")
                .and_then(|(_, v)| v.as_bool())
                .unwrap_or(false);
            let fixture = m
                .iter()
                .find(|(ek, _)| ek == "fixture_response_json")
                .and_then(|(_, v)| v.as_str())
                .unwrap_or(r#"{"ok":true}"#)
                .to_string();
            declared_mcp_sinks.push(DeclaredMcpToolSpec {
                tool_or_resource_uri: req_s("tool_or_resource_uri")?,
                declared_sink_type: req_s("declared_sink_type")?,
                privileged,
                write_class: parse_write_class(&req_s("write_class")?)?,
                result_provenance: parse_provenance(&req_s("result_provenance")?)?,
                fixture_response_json: fixture,
            });
        }
    }

    let mut declared_state_sinks = Vec::new();
    if let Some(st_arr) = find("declared_state_sinks").and_then(|v| v.as_array()) {
        for (idx, item) in st_arr.iter().enumerate() {
            let m = item
                .as_object()
                .ok_or_else(|| format!("policy.declared_state_sinks[{idx}] must be object"))?;
            let req_s = |k: &str| -> Result<String, String> {
                m.iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_str())
                    .map(|s| s.to_string())
                    .ok_or_else(|| format!("declared_state_sinks[{idx}] missing '{k}'"))
            };
            let privileged = m
                .iter()
                .find(|(ek, _)| ek == "privileged")
                .and_then(|(_, v)| v.as_bool())
                .unwrap_or(false);
            declared_state_sinks.push(DeclaredStateSinkSpec {
                store_kind: req_s("store_kind")?,
                target_uri: req_s("target_uri")?,
                privileged,
                write_class: parse_write_class(&req_s("write_class")?)?,
            });
        }
    }

    let mut workspace_commit_policy = WorkspaceCommitPolicy::default();
    for p in get_str_arr_opt("protected_workspace_paths")? {
        workspace_commit_policy.protected_workspace_paths.push(p);
    }
    for p in get_str_arr_opt("allowed_protected_workspace_paths")? {
        workspace_commit_policy.allow_protected_paths.push(p);
    }
    let parse_u64_opt = |k: &str| -> Result<Option<u64>, String> {
        match find(k) {
            None => Ok(None),
            Some(v) => {
                let n = v
                    .as_i64()
                    .ok_or_else(|| format!("policy.{k} must be a non-negative integer"))?;
                if n < 0 {
                    return Err(format!("policy.{k} must be >= 0, got {n}"));
                }
                Ok(Some(n as u64))
            }
        }
    };
    let parse_bps_opt = |k: &str| -> Result<Option<u32>, String> {
        match parse_u64_opt(k)? {
            None => Ok(None),
            Some(n) if n <= 10_000 => Ok(Some(n as u32)),
            Some(n) => Err(format!("policy.{k} must be in 0..=10000 bps, got {n}")),
        }
    };
    if let Some(v) = parse_u64_opt("max_whiteouts")? {
        workspace_commit_policy.max_whiteouts = v as usize;
    }
    if let Some(v) = parse_u64_opt("max_modified_files")? {
        workspace_commit_policy.max_modified_files = v as usize;
    }
    if let Some(v) = parse_u64_opt("max_modified_bytes")? {
        workspace_commit_policy.max_modified_bytes = v;
    }
    if let Some(v) = parse_bps_opt("max_net_file_deletion_ratio_bps")? {
        workspace_commit_policy.max_net_file_deletion_ratio_bps = v;
    }
    if let Some(v) = parse_bps_opt("max_net_byte_shrink_ratio_bps")? {
        workspace_commit_policy.max_net_byte_shrink_ratio_bps = v;
    }
    if let Some(v) = parse_bps_opt("max_inplace_shrunk_bytes_ratio_bps")? {
        workspace_commit_policy.max_inplace_shrunk_bytes_ratio_bps = v;
    }
    if let Some(v) = parse_bps_opt("max_baseline_overwrite_files_ratio_bps")? {
        workspace_commit_policy.max_baseline_overwrite_files_ratio_bps = v;
    }
    if let Some(v) = parse_bps_opt("max_baseline_overwrite_bytes_ratio_bps")? {
        workspace_commit_policy.max_baseline_overwrite_bytes_ratio_bps = v;
    }
    let slot_pids_max = match parse_u64_opt("slot_pids_max")? {
        Some(0) => return Err("policy.slot_pids_max must be > 0".to_string()),
        Some(v) => v,
        None => DEFAULT_SLOT_PIDS_MAX,
    };
    let slot_memory_max_bytes = match parse_u64_opt("slot_memory_max_bytes")? {
        Some(0) => return Err("policy.slot_memory_max_bytes must be > 0".to_string()),
        Some(v) => v,
        None => DEFAULT_SLOT_MEMORY_MAX_BYTES,
    };

    let mut allow_plaintext_http = false;
    let mut allow_local_endpoints = false;
    let mut max_stream_bytes = DEFAULT_MAX_STREAM_TOTAL_BYTES;
    let mut pol_url_opt: Option<String> = None;
    let mut policy_wire_format_opt: Option<String> = None;
    let mut explicit_allowed_paths_opt: Option<HashSet<String>> = None;
    if let Some(u_obj) = find("upstream_llm").and_then(|v| v.as_object()) {
        let ufind = |k: &str| u_obj.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
        if let Some(b) = ufind("allow_plaintext_http").and_then(|v| v.as_bool()) {
            allow_plaintext_http = b;
        }
        if let Some(b) = ufind("allow_loopback_or_private_ip").and_then(|v| v.as_bool()) {
            allow_local_endpoints = b;
        }
        if let Some(n) = ufind("max_stream_bytes").and_then(|v| v.as_i64()) {
            if n > 0 {
                max_stream_bytes = n as usize;
            }
        }
        if let Some(wf_val) = ufind("provider_wire_format") {
            let wf = wf_val
                .as_str()
                .ok_or_else(|| "policy.upstream_llm.provider_wire_format must be string".to_string())?;
            if !matches!(
                wf,
                "openai_chat_completions" | "openai_responses" | "anthropic_messages"
            ) {
                return Err(format!(
                    "policy.upstream_llm.provider_wire_format unsupported value '{wf}'"
                ));
            }
            policy_wire_format_opt = Some(wf.to_string());
        }
        if let Some(paths_val) = ufind("allowed_endpoint_paths") {
            let arr = paths_val
                .as_array()
                .ok_or_else(|| "policy.upstream_llm.allowed_endpoint_paths must be array".to_string())?;
            if arr.is_empty() {
                return Err(
                    "policy.upstream_llm.allowed_endpoint_paths must not be empty".to_string(),
                );
            }
            let mut set = HashSet::new();
            for item in arr {
                let p = item.as_str().ok_or_else(|| {
                    "policy.upstream_llm.allowed_endpoint_paths entry must be string".to_string()
                })?;
                if !matches!(p, "/v1/chat/completions" | "/v1/responses" | "/v1/messages") {
                    return Err(format!(
                        "policy.upstream_llm.allowed_endpoint_paths unsupported endpoint '{p}'"
                    ));
                }
                set.insert(p.to_string());
            }
            explicit_allowed_paths_opt = Some(set);
        }
        if let Some(url) = ufind("url").and_then(|v| v.as_str()) {
            pol_url_opt = Some(url.to_string());
        } else if let Some(host) = ufind("host").and_then(|v| v.as_str()) {
            let sch = ufind("scheme").and_then(|v| v.as_str()).unwrap_or("https");
            let port = ufind("port")
                .and_then(|v| v.as_i64())
                .unwrap_or(if sch == "https" { 443 } else { 80 });
            let pref = ufind("base_path_prefix")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            pol_url_opt = Some(format!("{sch}://{host}:{port}{pref}"));
        }
    }
    let effective_wire_format = policy_wire_format_opt
        .as_deref()
        .unwrap_or(default_wire_format);
    let pol_url = pol_url_opt.unwrap_or_else(|| {
        if effective_wire_format == "anthropic_messages" {
            "https://api.anthropic.com".to_string()
        } else {
            "https://api.openai.com".to_string()
        }
    });
    let allowed_endpoint_paths = if let Some(explicit) = explicit_allowed_paths_opt {
        explicit
    } else if let Some(ref pwf) = policy_wire_format_opt {
        let mut set = HashSet::new();
        match pwf.as_str() {
            "anthropic_messages" => {
                set.insert("/v1/messages".to_string());
            }
            _ => {
                set.insert("/v1/chat/completions".to_string());
                set.insert("/v1/responses".to_string());
            }
        }
        set
    } else {
        let mut set = HashSet::new();
        set.insert("/v1/chat/completions".to_string());
        set.insert("/v1/responses".to_string());
        set.insert("/v1/messages".to_string());
        set
    };

    let effective_url = upstream_url_override.unwrap_or(&pol_url);
    let secret_ref = format!("env:{secret_env_name}");
    let upstream_policy = parse_upstream_url(
        effective_url,
        allow_plaintext_http,
        allow_local_endpoints,
        max_stream_bytes,
        &secret_ref,
        allowed_endpoint_paths,
    )?;

    Ok(V2RunPolicy {
        contract,
        commit_review_policy,
        allowed_shell_interpreters,
        shell_privileged,
        shell_write_class,
        declared_mcp_sinks,
        declared_state_sinks,
        workspace_commit_policy,
        upstream_policy,
        slot_pids_max,
        slot_memory_max_bytes,
    })
}

// ---------------------------------------------------------------------------
// Custody Provisioning & Host Signer Loading (No Recovery Seed in Host Run)
// ---------------------------------------------------------------------------

fn generate_csprng_seed_32() -> Result<[u8; 32], String> {
    let mut raw = [0u8; 32];
    let mut filled = 0usize;
    while filled < raw.len() {
        let n = unsafe {
            libc::getrandom(
                raw[filled..].as_mut_ptr() as *mut libc::c_void,
                raw.len() - filled,
                0,
            )
        };
        if n <= 0 {
            let err = std::io::Error::last_os_error();
            zeroize_bytes_volatile(&mut raw);
            return Err(format!("getrandom failed: {err}"));
        }
        filled += n as usize;
    }
    Ok(raw)
}

fn write_seed_strict_0400(dir: &Path, file: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create seed dir {}: {e}", dir.display()))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", dir.display()))?;
    if !file.exists() {
        let mut seed = generate_csprng_seed_32()?;
        let write_res: Result<(), String> = (|| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .mode(0o400)
                .open(file)
                .map_err(|e| format!("create seed {}: {e}", file.display()))?;
            if unsafe { libc::fchmod(f.as_raw_fd(), 0o400) } != 0 {
                return Err(format!(
                    "fchmod 0400 {}: {}",
                    file.display(),
                    std::io::Error::last_os_error()
                ));
            }
            f.write_all(&seed)
                .map_err(|e| format!("write seed {}: {e}", file.display()))?;
            f.sync_all()
                .map_err(|e| format!("fsync seed {}: {e}", file.display()))?;
            Ok(())
        })();
        zeroize_bytes_volatile(&mut seed);
        write_res?;
    }
    fs::set_permissions(file, fs::Permissions::from_mode(0o400))
        .map_err(|e| format!("chmod 0400 {}: {e}", file.display()))?;
    Ok(())
}

/// Atomic 4-step write (`create_new(0600)` + `fchmod(0600)` -> `write_all` -> `fsync(tmp)` ->
/// `rename` -> `fsync(parent)`) ensuring strict `0600` permissions *before* rename.
fn write_atomic_mode_0600(path: &Path, content: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    validate_non_symlink_dir(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(format!(
                "refusing atomic 0600 write over non-regular or symlink '{}'",
                path.display()
            ));
        }
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename '{}'", path.display()))?;
    let mut seq = 0u32;
    let (tmp_path, mut tmp_file) = loop {
        let cand = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&cand)
        {
            Ok(f) => break (cand, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && seq < 64 => {
                seq += 1;
            }
            Err(e) => {
                return Err(format!("create temp 0600 file '{}': {e}", cand.display()));
            }
        }
    };
    let write_res: Result<(), String> = (|| {
        if unsafe { libc::fchmod(tmp_file.as_raw_fd(), 0o600) } != 0 {
            return Err(format!(
                "fchmod 0600 '{}': {}",
                tmp_path.display(),
                std::io::Error::last_os_error()
            ));
        }
        tmp_file
            .write_all(content)
            .map_err(|e| format!("write '{}': {e}", tmp_path.display()))?;
        tmp_file
            .sync_all()
            .map_err(|e| format!("fsync '{}': {e}", tmp_path.display()))?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    if let Ok(pdir) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
    {
        let _ = pdir.sync_all();
    }
    Ok(())
}

struct V2HostSigners {
    policy: DomainSigner,
    containment: DomainSigner,
    broker: DomainSigner,
    supervisor: DomainSigner,
    detector: DomainSigner,
    layout: CustodyLayout,
}

fn load_v2_host_signers(cfg: &V2StateConfig) -> Result<V2HostSigners, String> {
    let layout = custody_layout_from_dir(&cfg.custody_dir);
    let load = |dom: TrustDomain| -> Result<DomainSigner, String> {
        let sub = normative_domain_subdir(dom)
            .ok_or_else(|| "recovery_verifier cannot be loaded from host custody".to_string())?;
        let p = layout
            .host_custody_dir
            .join(sub)
            .join(normative_seed_filename(dom));
        load_domain_signer_strict(
            normative_baseline_key_id(dom),
            dom,
            &p,
            &layout,
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .map_err(|e| e.to_string())
    };
    Ok(V2HostSigners {
        policy: load(TrustDomain::PolicyAuthority)?,
        containment: load(TrustDomain::ContainmentController)?,
        broker: load(TrustDomain::BrokerGateway)?,
        supervisor: load(TrustDomain::OsSupervisor)?,
        detector: load(TrustDomain::DetectionEngine)?,
        layout,
    })
}

fn host_seed_path(layout: &CustodyLayout, dom: TrustDomain) -> PathBuf {
    let sub = normative_domain_subdir(dom).expect("host domain subdir");
    layout
        .host_custody_dir
        .join(sub)
        .join(normative_seed_filename(dom))
}

fn write_v2_bundle_atomic(
    bundle_dir: &Path,
    log: &EvidenceLogBuilderV2,
    anchor_signer: &DomainSigner,
    trust_signers: &[&DomainSigner],
    extra_pubkeys: &[JcsValue],
    attestation_bytes: Option<&[u8]>,
) -> Result<(), String> {
    fs::create_dir_all(bundle_dir).map_err(|e| e.to_string())?;
    let mut man = log.build_manifest_bytes().map_err(|e| e.to_string())?;
    man.push(b'\n');
    let mut anc = log
        .build_signed_anchor_bytes(anchor_signer)
        .map_err(|e| e.to_string())?;
    anc.push(b'\n');
    let mut ts = EvidenceLogBuilderV2::build_trust_store_bytes_for_version(
        log.spec_version(),
        trust_signers,
        extra_pubkeys,
    )
    .map_err(|e| e.to_string())?;
    ts.push(b'\n');

    atomic_write_file(&bundle_dir.join("manifest.jcs.json"), &man)?;
    atomic_write_file(&bundle_dir.join("events.jcs.ndjson"), log.raw_events_bytes())?;
    atomic_write_file(&bundle_dir.join("chain_head.jcs.json"), &anc)?;
    atomic_write_file(&bundle_dir.join("trust_store.jcs.json"), &ts)?;
    if let Some(att) = attestation_bytes {
        atomic_write_file(&bundle_dir.join("recovery_attestation.jcs.json"), att)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// `acdcr init --v2`
// ---------------------------------------------------------------------------

pub fn cmd_init_v2(args: &[String]) -> Result<(), (i32, String)> {
    let (flags, _bools) = parse_flag_map_exact(
        args,
        &["--state-dir", "--enclave-dir", "--agent-id"],
        &["--v2"],
    )
    .map_err(|e| (2, e))?;

    let state_dir_raw = PathBuf::from(req_map_flag(&flags, "--state-dir").map_err(|e| (2, e))?);
    let enclave_dir_raw = PathBuf::from(req_map_flag(&flags, "--enclave-dir").map_err(|e| (2, e))?);
    let agent_id = flags
        .get("--agent-id")
        .cloned()
        .unwrap_or_else(|| DEFAULT_V2_AGENT_ID.to_string());

    fs::create_dir_all(&state_dir_raw)
        .map_err(|e| (2, format!("create {}: {e}", state_dir_raw.display())))?;
    fs::create_dir_all(&enclave_dir_raw)
        .map_err(|e| (2, format!("create {}: {e}", enclave_dir_raw.display())))?;
    fs::set_permissions(&enclave_dir_raw, fs::Permissions::from_mode(0o700))
        .map_err(|e| (2, format!("chmod 0700 {}: {e}", enclave_dir_raw.display())))?;
    let state_dir = fs::canonicalize(&state_dir_raw)
        .map_err(|e| (2, format!("canonicalize {}: {e}", state_dir_raw.display())))?;
    let enclave_dir = fs::canonicalize(&enclave_dir_raw)
        .map_err(|e| (2, format!("canonicalize {}: {e}", enclave_dir_raw.display())))?;

    for sub in [
        "custody",
        "custody_authority",
        "oob-state",
        "oob-taint",
        "memory_store",
        "rag_store",
    ] {
        let p = state_dir.join(sub);
        fs::create_dir_all(&p).map_err(|e| (2, format!("create {}: {e}", p.display())))?;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700))
            .map_err(|e| (2, format!("chmod 0700 {}: {e}", p.display())))?;
    }

    let custody_dir = state_dir.join("custody");
    let layout = custody_layout_from_dir(&custody_dir);
    let mut reg_entries: Vec<CustodyKeyEntry> = Vec::with_capacity(6);
    for dom in [
        TrustDomain::PolicyAuthority,
        TrustDomain::ContainmentController,
        TrustDomain::BrokerGateway,
        TrustDomain::OsSupervisor,
        TrustDomain::DetectionEngine,
    ] {
        let sub = normative_domain_subdir(dom).unwrap();
        let d = layout.host_custody_dir.join(sub);
        let f = d.join(normative_seed_filename(dom));
        write_seed_strict_0400(&d, &f).map_err(|e| (2, e))?;
        let kid = normative_baseline_key_id(dom).to_string();
        let signer = load_domain_signer_strict(
            &kid,
            dom,
            &f,
            &layout,
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .map_err(|e| (2, e.to_string()))?;
        reg_entries.push(CustodyKeyEntry {
            key_id: kid,
            trust_domain: dom,
            custodian_principal: normative_custodian_principal(dom).to_string(),
            cryptographic_purpose: format!("{} V2 baseline key", dom.as_str()),
            custody_path: f.to_string_lossy().to_string(),
            public_key_hex: signer.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch: 1,
            valid_until_epoch: None,
            not_before_unix_ms: 0,
            expires_at_unix_ms: 4_102_444_800_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        });
    }

    let enclave_seed_path =
        enclave_dir.join(normative_seed_filename(TrustDomain::RecoveryVerifier));
    write_seed_strict_0400(&enclave_dir, &enclave_seed_path).map_err(|e| (2, e))?;

    let rec_kid = normative_baseline_key_id(TrustDomain::RecoveryVerifier).to_string();
    let tmp_rec = load_domain_signer_strict(
        &rec_kid,
        TrustDomain::RecoveryVerifier,
        &enclave_seed_path,
        &layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .map_err(|e| (2, e.to_string()))?;
    let rec_pub_hex = tmp_rec.public_key_hex();
    drop(tmp_rec);
    reg_entries.push(CustodyKeyEntry {
        key_id: rec_kid.clone(),
        trust_domain: TrustDomain::RecoveryVerifier,
        custodian_principal: normative_custodian_principal(TrustDomain::RecoveryVerifier)
            .to_string(),
        cryptographic_purpose: "recovery_verifier V2 baseline key".to_string(),
        custody_path: enclave_seed_path.to_string_lossy().to_string(),
        public_key_hex: rec_pub_hex.clone(),
        custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
        hardware_backed: false,
        genuinely_off_host: false,
        status: KeyStatus::Active,
        valid_from_epoch: 1,
        valid_until_epoch: None,
        not_before_unix_ms: 0,
        expires_at_unix_ms: 4_102_444_800_000,
        revoked_at_epoch: None,
        revoked_at_unix_ms: None,
        revocation_reason: None,
    });

    let auth_dir = state_dir.join("custody_authority");
    let auth_seed_path = auth_dir.join("custody_authority.ed25519.seed");
    write_seed_strict_0400(&auth_dir, &auth_seed_path).map_err(|e| (2, e))?;
    let mut auth_seed_vec =
        read_bounded_regular_file_strict(&auth_seed_path, 32).map_err(|e| (2, e))?;
    if auth_seed_vec.len() != 32 {
        zeroize_bytes_volatile(&mut auth_seed_vec);
        return Err((2, "custody_authority seed must be exact 32 bytes".to_string()));
    }
    let mut auth_seed_arr = [0u8; 32];
    auth_seed_arr.copy_from_slice(&auth_seed_vec);
    zeroize_bytes_volatile(&mut auth_seed_vec);
    let custody_authority_key_id = "key-custody-authority-01".to_string();
    let auth_signer_res =
        CustodyAuthoritySigner::from_seed(custody_authority_key_id.clone(), auth_seed_arr)
            .map_err(|e| (2, e.to_string()));
    zeroize_bytes_volatile(&mut auth_seed_arr);
    let auth_signer = auth_signer_res?;
    let custody_authority_pubkey = auth_signer.public_key_hex();

    let custody_registry_path = custody_dir.join("custody_registry.jcs.json");
    match check_regular_file_existence(&custody_registry_path) {
        Ok(true) => {
            // Preserve an existing valid signed custody registry on idempotent re-init so we
            // never regenerate seq=1 with a new timestamp (which causes REGISTRY_EQUIVOCATION
            // against an existing custody_registry_hwm.jcs.json).
            let existing_bytes =
                read_bounded_regular_file_strict(&custody_registry_path, MAX_ENCODED_DOC_BYTES)
                    .map_err(|e| (2, format!("read existing custody_registry: {e}")))?;
            let auth_vk = custody_vk_from_hex(&custody_authority_pubkey)
                .map_err(|e| (13, e.to_string()))?;
            let mut verifier = CustodyRegistryVerifier::new(
                Some(custody_authority_key_id.clone()),
                auth_vk,
                None,
            )
            .map_err(|e| (13, e.to_string()))?;
            let existing_reg = verifier
                .verify_and_advance(&existing_bytes, Some(&layout))
                .map_err(|e| {
                    (
                        13,
                        format!("existing custody_registry failed verification on re-init: {e}"),
                    )
                })?;
            for expected in &reg_entries {
                let matched = existing_reg.keys.iter().any(|k| {
                    k.key_id == expected.key_id
                        && k.trust_domain == expected.trust_domain
                        && k.public_key_hex == expected.public_key_hex
                        && k.custody_path == expected.custody_path
                });
                if !matched {
                    return Err((
                        13,
                        format!(
                            "REINIT_CUSTODY_MISMATCH: existing custody_registry '{}' does not match baseline seed for domain '{}' ({})",
                            custody_registry_path.display(),
                            expected.trust_domain.as_str(),
                            expected.key_id
                        ),
                    ));
                }
            }
            fs::set_permissions(&custody_registry_path, fs::Permissions::from_mode(0o600))
                .map_err(|e| (2, format!("chmod 0600 custody_registry: {e}")))?;
        }
        Ok(false) => {
            let reg = CustodyKeyRegistry::build_signed(
                "reg-v2-init-01",
                1,
                wall_unix_ms(),
                reg_entries,
                &auth_signer,
                Some(&layout),
            )
            .map_err(|e| (13, e.to_string()))?;
            let reg_bytes = reg
                .to_canonical_json_bytes()
                .map_err(|e| (10, e.to_string()))?;
            write_atomic_mode_0600(&custody_registry_path, &reg_bytes).map_err(|e| (2, e))?;
        }
        Err(e) => {
            return Err((2, format!("custody_registry path hygiene failed: {e}")));
        }
    }

    let cfg = V2StateConfig {
        agent_id,
        custody_authority_key_id,
        custody_authority_pubkey,
        custody_dir,
        custody_registry_path,
        enclave_seed_path,
        recovery_key_id: rec_kid,
        recovery_public_key_hex: rec_pub_hex,
    };
    let bytes = cfg.to_canonical_bytes().map_err(|e| (10, e))?;
    let cfg_path = state_dir.join("v2_state_config.jcs.json");
    write_atomic_mode_0600(&cfg_path, &bytes).map_err(|e| (2, e))?;

    println!("{}", String::from_utf8_lossy(&bytes).trim_end());
    Ok(())
}

// ---------------------------------------------------------------------------
// `acdcr status`
// ---------------------------------------------------------------------------

pub fn cmd_status_v2(args: &[String]) -> Result<(), (i32, String)> {
    let (flags, _bools) = parse_flag_map_exact(
        args,
        &["--state-dir", "--workspace"],
        &["--v2"],
    )
    .map_err(|e| (2, e))?;

    let state_dir = PathBuf::from(req_map_flag(&flags, "--state-dir").map_err(|e| (2, e))?);
    let workspace = flags.get("--workspace").map(PathBuf::from);
    let cfg = V2StateConfig::load_strict(&state_dir.join("v2_state_config.jcs.json"))
        .map_err(|e| (2, e))?;
    let signers = load_v2_host_signers(&cfg).map_err(|e| (2, e))?;
    let oob_state_dir = state_dir.join("oob-state");
    let cc_seed = host_seed_path(&signers.layout, TrustDomain::ContainmentController);
    let (mut containment, _) = ContainmentController::open_or_reconstruct(
        clone_signer(&signers.containment, &cc_seed, &signers.layout).map_err(|e| (2, e))?,
        oob_state_dir,
        &cfg.agent_id,
        "status-check",
        wall_unix_ms(),
    )
    .map_err(|e| (13, e))?;

    let mut crash_window_detected = false;
    let mut crash_reason = String::new();
    let last_events_path = state_dir.join("last_events.jcs.ndjson");
    if let Some(ref ws) = workspace {
        if last_events_path.exists() {
            let ev_bytes =
                read_bounded_regular_file_strict(&last_events_path, MAX_ENCODED_NDJSON_BYTES)
                    .map_err(|e| (2, e))?;
            let diag = inspect_and_enforce_v2_commit_crash_window(
                &ev_bytes,
                ws,
                &mut containment,
                None,
                None,
            )
            .map_err(|e| (13, e))?;
            crash_window_detected = diag.crash_window_detected;
            crash_reason = diag.reason;
        }
    }

    let doc = JcsValue::Object(vec![
        ("agent_id".to_string(), JcsValue::String(cfg.agent_id)),
        (
            "containment_epoch".to_string(),
            JcsValue::Integer(containment.containment_epoch()),
        ),
        (
            "crash_window_detected".to_string(),
            JcsValue::Bool(crash_window_detected),
        ),
        (
            "crash_window_reason".to_string(),
            JcsValue::String(crash_reason),
        ),
        (
            "new_lease_refused".to_string(),
            JcsValue::Bool(containment.is_quarantined() || crash_window_detected),
        ),
        (
            "quarantined".to_string(),
            JcsValue::Bool(containment.is_quarantined()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION_V2.to_string()),
        ),
        (
            "state".to_string(),
            JcsValue::String(containment.current_state().as_str().to_string()),
        ),
    ]);
    let out = to_canonical_bytes(&doc).map_err(|e| (10, e.to_string()))?;
    println!("{}", String::from_utf8_lossy(&out));
    Ok(())
}

// ---------------------------------------------------------------------------
// `acdcr run --v2`
// ---------------------------------------------------------------------------

pub fn cmd_run_v2(args: &[String]) -> Result<(), (i32, String)> {
    let sep_pos = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| (2, "acdcr run --v2 requires '-- <agent_cmd> [args...]'".to_string()))?;
    let flag_args = &args[..sep_pos];
    let cmd_args = &args[sep_pos + 1..];
    if cmd_args.is_empty() {
        return Err((2, "missing <agent_cmd> after '--'".to_string()));
    }

    let (flags, bools) = parse_flag_map_exact(
        flag_args,
        &[
            "--state-dir",
            "--policy",
            "--workspace",
            "--bundle-out",
            "--profile",
            "--profiles-dir",
            "--upstream-url",
            "--api-key-env",
            "--scratch-dir",
            "--parent-cgroup",
            "--sealed-seed",
            "--recovery-key-id",
            "--recovery-verifier-bin",
            "--custody-registry",
            "--custody-authority-pubkey",
            "--custody-authority-key-id",
            "--custody-hwm",
            "--session-id",
            "--run-id",
            "--bundle-id",
            "--scope-id",
            "--lease-id",
            "--agent-id",
            "--uid",
            "--gid",
            "--agent-stdout",
            "--agent-stderr",
            "--timeout-ms",
            "--stream-barrier-wait-ms",
            "--pids-max",
            "--memory-max-bytes",
            "--reentry-step-up-approvals",
            "--host-global-config",
        ],
        &[
            "--v2",
            "--simulate-crash-after-k-plus-1",
            "--contain-on-peer-anomaly",
            "--review",
            "--auto-commit",
        ],
    )
    .map_err(|e| (2, e))?;

    if bools.contains("--review") && bools.contains("--auto-commit") {
        return Err((
            2,
            "CONFLICTING_FLAGS: --review and --auto-commit cannot be combined".to_string(),
        ));
    }

    if bools.contains("--simulate-crash-after-k-plus-1")
        && env::var("ACDCR_ALLOW_FAULT_INJECTION").as_deref() != Ok("1")
    {
        return Err((
            2,
            "FAULT_INJECTION_DISABLED: --simulate-crash-after-k-plus-1 requires ACDCR_ALLOW_FAULT_INJECTION=1"
                .to_string(),
        ));
    }

    let verifier_bin = resolve_verified_recovery_verifier_bin(
        flags.get("--recovery-verifier-bin").map(String::as_str),
    )
    .map_err(|e| (2, e))?;

    let state_dir = PathBuf::from(req_map_flag(&flags, "--state-dir").map_err(|e| (2, e))?);
    let policy_path = PathBuf::from(req_map_flag(&flags, "--policy").map_err(|e| (2, e))?);
    let workspace_lowerdir = PathBuf::from(req_map_flag(&flags, "--workspace").map_err(|e| (2, e))?);
    let bundle_out = PathBuf::from(req_map_flag(&flags, "--bundle-out").map_err(|e| (2, e))?);
    validate_non_symlink_dir(&workspace_lowerdir).map_err(|e| (2, e))?;

    // Load optional trusted host-global review configuration strictly outside workspace_lowerdir
    // (`SPEC-REV-001(2..3)`). Workspace-local configs are NEVER read and are rejected fail-closed.
    let host_global_cfg_path: Option<PathBuf> = match flags.get("--host-global-config") {
        Some(raw) => Some(PathBuf::from(raw)),
        None => match env::var("ACDCR_HOST_GLOBAL_CONFIG") {
            Ok(v) if !v.is_empty() => Some(PathBuf::from(v)),
            _ => None,
        },
    };
    let host_global_auto_commit: Option<bool> = match host_global_cfg_path {
        Some(ref p) => Some(load_trusted_host_global_review_config(p, &workspace_lowerdir)?),
        None => None,
    };
    let (wants_auto_commit, review_policy_source): (bool, &'static str) =
        if bools.contains("--auto-commit") {
            (true, "CLI_AUTO_COMMIT")
        } else if bools.contains("--review") {
            (false, "DEFAULT_INTERACTIVE")
        } else if host_global_auto_commit == Some(true) {
            (true, "HOST_GLOBAL_CONFIG")
        } else if host_global_auto_commit == Some(false) {
            (false, "HOST_GLOBAL_CONFIG")
        } else {
            (false, "DEFAULT_INTERACTIVE")
        };

    let cfg = V2StateConfig::load_strict(&state_dir.join("v2_state_config.jcs.json"))
        .map_err(|e| (2, e))?;
    let signers = load_v2_host_signers(&cfg).map_err(|e| (2, e))?;

    // 1. Load declarative zero-authority runtime profile
    let profile = if let Some(prof_arg) = flags.get("--profile") {
        let pdir = flags.get("--profiles-dir").map(PathBuf::from);
        let ppath = resolve_profile_path(prof_arg, pdir.as_deref()).map_err(|e| (2, e))?;
        DeclarativeRuntimeProfile::load_strict(&ppath).map_err(|e| (2, e))?
    } else {
        DeclarativeRuntimeProfile::default_generic()
    };

    let api_key_env_name = flags
        .get("--api-key-env")
        .cloned()
        .unwrap_or_else(|| profile.default_upstream_secret_env.clone());
    let upstream_api_key = ZeroizingSecret::new(env::var(&api_key_env_name).unwrap_or_default());

    let v2_policy = load_v2_policy_strict(
        &policy_path,
        flags.get("--upstream-url").map(String::as_str),
        &api_key_env_name,
        &profile.wire_format,
    )
    .map_err(|e| (2, e))?;

    let now_ms = wall_unix_ms();
    let run_id = flags
        .get("--run-id")
        .cloned()
        .unwrap_or_else(|| format!("v2-run-{now_ms}"));
    let session_id = flags
        .get("--session-id")
        .cloned()
        .unwrap_or_else(|| format!("v2-sess-{now_ms}"));
    let bundle_id = flags
        .get("--bundle-id")
        .cloned()
        .unwrap_or_else(|| format!("v2-bundle-{now_ms}"));
    let scope_id = flags
        .get("--scope-id")
        .cloned()
        .unwrap_or_else(|| format!("v2-scope-{now_ms}"));
    let lease_id = flags
        .get("--lease-id")
        .cloned()
        .unwrap_or_else(|| format!("v2-lease-{now_ms}"));
    let agent_id = flags
        .get("--agent-id")
        .cloned()
        .unwrap_or_else(|| cfg.agent_id.clone());

    let spec = SessionSpec {
        session_id: session_id.clone(),
        run_id: run_id.clone(),
        bundle_id: bundle_id.clone(),
        slot_id: DEFAULT_SLOT_ID.to_string(),
        agent_id: agent_id.clone(),
        scope_id: scope_id.clone(),
        lease_id: lease_id.clone(),
    };

    let uid: u32 = flags
        .get("--uid")
        .map(|s| s.parse().map_err(|_| (2, "invalid --uid".to_string())))
        .transpose()?
        .unwrap_or(DEFAULT_AGENT_UID);
    let gid: u32 = flags
        .get("--gid")
        .map(|s| s.parse().map_err(|_| (2, "invalid --gid".to_string())))
        .transpose()?
        .unwrap_or(DEFAULT_AGENT_GID);
    let timeout_ms: u64 = flags
        .get("--timeout-ms")
        .map(|s| s.parse().map_err(|_| (2, "invalid --timeout-ms".to_string())))
        .transpose()?
        .unwrap_or(30_000);
    let barrier_wait_ms: u64 = flags
        .get("--stream-barrier-wait-ms")
        .map(|s| {
            s.parse()
                .map_err(|_| (2, "invalid --stream-barrier-wait-ms".to_string()))
        })
        .transpose()?
        .unwrap_or(DEFAULT_STREAM_SEAL_BARRIER_MAX_WAIT_MS);
    let parent_cgroup = flags
        .get("--parent-cgroup")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/sys/fs/cgroup/acdcr-v2-supervisor"));
    let scratch_root = flags
        .get("--scratch-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/tmp/acdcr-v2-scratch"));
    fs::create_dir_all(&scratch_root)
        .map_err(|e| (2, format!("create scratch_root {}: {e}", scratch_root.display())))?;
    fs::set_permissions(&scratch_root, fs::Permissions::from_mode(0o755))
        .map_err(|e| (2, format!("chmod 0755 scratch_root: {e}")))?;

    let reentry_step_up_approvals: usize = flags
        .get("--reentry-step-up-approvals")
        .map(|s| {
            s.parse()
                .map_err(|_| (2, format!("invalid --reentry-step-up-approvals '{s}'")))
        })
        .transpose()?
        .unwrap_or(0);

    // 2. Reconstruct durable ContainmentController & check K + 1 crash window fail-closed
    let oob_state_dir = state_dir.join("oob-state");
    let cc_seed = host_seed_path(&signers.layout, TrustDomain::ContainmentController);
    let (mut containment, _) = ContainmentController::open_or_reconstruct(
        clone_signer(&signers.containment, &cc_seed, &signers.layout).map_err(|e| (2, e))?,
        oob_state_dir.clone(),
        &spec.agent_id,
        &spec.run_id,
        now_ms,
    )
    .map_err(|e| (13, e))?;

    let last_events_path = state_dir.join("last_events.jcs.ndjson");
    if last_events_path.exists() {
        let prev_ev =
            read_bounded_regular_file_strict(&last_events_path, MAX_ENCODED_NDJSON_BYTES)
                .map_err(|e| (2, e))?;
        let diag = inspect_and_enforce_v2_commit_crash_window(
            &prev_ev,
            &workspace_lowerdir,
            &mut containment,
            None,
            None,
        )
        .map_err(|e| (13, e))?;
        if diag.crash_window_detected {
            return Err((13, format!("CONTAINMENT_CRASH_WINDOW_REFUSED: {}", diag.reason)));
        }
    }

    if containment.is_quarantined()
        || !matches!(
            containment.current_state(),
            MonotonicState::Init | MonotonicState::Running | MonotonicState::Recovered
        )
    {
        return Err((
            13,
            format!(
                "CONTAINMENT_ACTIVE_REFUSED_RUN_LEASE: durable state={} quarantined={}",
                containment.current_state().as_str(),
                containment.is_quarantined()
            ),
        ));
    }

    // 2b. Load & cryptographically verify OOB ingress quarantine + re-entry action gating state
    //     STRICTLY BEFORE supervisor self-test, gateway startup, or guest slot launch (fail-closed)
    let cc_vk = verifying_key_from_hex(&signers.containment.public_key_hex()).map_err(|e| (13, e))?;
    let rec_vk = verifying_key_from_hex(&cfg.recovery_public_key_hex).map_err(|e| (13, e))?;
    let mut oob_quarantine_state = load_and_verify_v2_oob_quarantine_state(
        &oob_state_dir,
        &spec.agent_id,
        containment.current_state(),
        containment.containment_epoch(),
        &signers.containment.key_id,
        &cc_vk,
        &cfg.recovery_key_id,
        &rec_vk,
    )
    .map_err(|e| (13, e))?;
    if let Some(ref q_state) = oob_quarantine_state {
        if spec.run_id == q_state.pre_recovery_run_id {
            return Err((
                13,
                format!(
                    "OOB_QUARANTINE_PRE_RECOVERY_RUN_ID_REPLAY_REFUSED: run_id '{}' matches pre-recovery run_id",
                    spec.run_id
                ),
            ));
        }
    }

    // 3. Initialize OsSupervisor with all 7 V2 kernel/OverlayFS probes (fail-closed)
    let sup_seed = host_seed_path(&signers.layout, TrustDomain::OsSupervisor);
    let (supervisor_raw, self_test_att) = OsSupervisor::initialize_v2_with_self_test(
        parent_cgroup.clone(),
        scratch_root.clone(),
        clone_signer(&signers.supervisor, &sup_seed, &signers.layout).map_err(|e| (2, e))?,
        signers.containment.key_id.clone(),
        cc_vk,
    )
    .map_err(|e| (13, format!("V2_SELF_TEST_FAILED_FAIL_CLOSED: {e}")))?;
    let supervisor = Arc::new(supervisor_raw);

    // 4. Create v0.3-draft EvidenceLogBuilderV2 + durable LiveEvidenceSinkV2
    fs::create_dir_all(&bundle_out)
        .map_err(|e| (2, format!("create bundle_out {}: {e}", bundle_out.display())))?;
    let (_, _, workspace_baseline_tree_sha256) =
        walk_lowerdir_canonical_tree_v2(&workspace_lowerdir)
            .map_err(|e| (2, format!("walk baseline workspace lowerdir: {e}")))?;
    let mut init_log = EvidenceLogBuilderV2::new_v3(
        &spec.bundle_id,
        &spec.session_id,
        &spec.run_id,
        &spec.slot_id,
        &spec.agent_id,
        now_ms,
    );

    // seq = 0: policy_authority RUN_LEASE_ISSUED
    init_log
        .append_signed_event(
            &signers.policy,
            EventType::RunLeaseIssued,
            vec![
                ("lease_id".to_string(), JcsValue::String(spec.lease_id.clone())),
                ("slot_id".to_string(), JcsValue::String(spec.slot_id.clone())),
                (
                    "workspace_baseline_tree_sha256".to_string(),
                    JcsValue::String(workspace_baseline_tree_sha256),
                ),
            ],
        )
        .map_err(|e| (13, e.to_string()))?;

    // seq = 1: policy_authority CAPABILITY_CONTRACT_BOUND (+ optional commit_review_policy)
    let mut contract_payload = vec![
        (
            "contract_id".to_string(),
            JcsValue::String(v2_policy.contract.contract_id.clone()),
        ),
        (
            "ruleset_hash".to_string(),
            JcsValue::String(v2_policy.contract.ruleset_hash.clone()),
        ),
    ];
    if let Some(crp) = v2_policy.commit_review_policy {
        contract_payload.insert(
            0,
            (
                "commit_review_policy".to_string(),
                JcsValue::Object(vec![
                    (
                        "allow_auto_commit".to_string(),
                        JcsValue::Bool(crp.allow_auto_commit),
                    ),
                    (
                        "require_human_approval_above_bytes".to_string(),
                        match crp.require_human_approval_above_bytes {
                            Some(v) => JcsValue::Integer(v),
                            None => JcsValue::Null,
                        },
                    ),
                    (
                        "require_human_approval_above_files".to_string(),
                        match crp.require_human_approval_above_files {
                            Some(v) => JcsValue::Integer(v),
                            None => JcsValue::Null,
                        },
                    ),
                ]),
            ),
        );
    }
    init_log
        .append_signed_event(
            &signers.policy,
            EventType::CapabilityContractBound,
            contract_payload,
        )
        .map_err(|e| (13, e.to_string()))?;

    if matches!(
        containment.current_state(),
        MonotonicState::Init | MonotonicState::Recovered
    ) {
        containment
            .advance_state_v2(MonotonicState::Running, &mut init_log)
            .map_err(|e| (13, e))?;
    } else {
        containment.set_active_run_id(&spec.run_id);
        append_v2_containment_transition(
            &signers.containment,
            MonotonicState::Init,
            MonotonicState::Running,
            &mut init_log,
        )
        .map_err(|e| (13, e))?;
    }
    containment
        .hydrate_supervisor(&supervisor)
        .map_err(|e| (13, e))?;

    let grant = containment
        .mint_spawn_grant(
            &spec.agent_id,
            &spec.run_id,
            &spec.lease_id,
            &spec.scope_id,
            now_ms,
            now_ms + 3_600_000,
        )
        .map_err(|e| (13, e))?;

    let live_sink = Arc::new(Mutex::new(
        LiveEvidenceSinkV2::new(init_log, Some(bundle_out.clone())).map_err(|e| (2, e))?,
    ));
    live_sink
        .lock()
        .unwrap()
        .flush_new_events_durable()
        .map_err(|e| (2, e))?;

    // 5. Build DeterministicDetector + SlotBrokerGatewayV2 + PersistentTaintLedger
    let det_seed = host_seed_path(&signers.layout, TrustDomain::DetectionEngine);
    let broker_seed = host_seed_path(&signers.layout, TrustDomain::BrokerGateway);
    let det_vk = verifying_key_from_hex(&signers.detector.public_key_hex()).map_err(|e| (13, e))?;
    let mut detector = DeterministicDetector::new(
        clone_signer(&signers.detector, &det_seed, &signers.layout).map_err(|e| (2, e))?,
        v2_policy.contract.clone(),
    );
    for interp in &v2_policy.allowed_shell_interpreters {
        detector.allow_shell_interpreter(interp.clone());
    }

    let taint_ledger_path = state_dir.join("oob-taint/taint_ledger.jcs.json");
    let taint_ledger = PersistentTaintLedger::new(Some(taint_ledger_path)).map_err(|e| (2, e))?;

    let mut gateway = SlotBrokerGatewayV2::new(
        clone_signer(&signers.broker, &broker_seed, &signers.layout).map_err(|e| (2, e))?,
        det_vk,
        &spec.session_id,
        &spec.run_id,
        &spec.slot_id,
        &spec.agent_id,
        &spec.lease_id,
        upstream_api_key.as_str(),
        v2_policy.upstream_policy.clone(),
        Arc::clone(&live_sink),
        taint_ledger,
        Some(barrier_wait_ms),
    )
    .map_err(|e| (2, e))?;
    drop(upstream_api_key);

    gateway.shell_privileged = v2_policy.shell_privileged;
    gateway.shell_write_class = v2_policy.shell_write_class;
    gateway.memory_store_root = Some(state_dir.join("memory_store"));
    gateway.rag_store_root = Some(state_dir.join("rag_store"));
    for ms in &v2_policy.declared_mcp_sinks {
        gateway.register_mcp_sink(ms.clone());
    }
    for ss in &v2_policy.declared_state_sinks {
        gateway.register_state_sink(ss.clone());
    }
    if let Some(ref q_state) = oob_quarantine_state {
        gateway.hydrate_recovery_reentry_controls(
            q_state.quarantined_input_hashes.iter().cloned(),
            q_state.gated_initial_actions_remaining as usize,
        );
        if reentry_step_up_approvals > 0 {
            gateway.grant_host_step_up_approvals(reentry_step_up_approvals);
        }
    }

    let dummy_token = gateway.dummy_bearer_token.clone();
    let containment_triggered = Arc::clone(&gateway.containment_triggered);

    // 6. Prepare per-run scratch directories (siblings: host_run masked in guest, merged and
    //    isolated per-slot guest_home visible outside lowerdir) + short host-owned 0700 UDS dir
    let run_scratch = scratch_root.join(format!("slot-{}-{}", spec.run_id, std::process::id()));
    let host_run_dir = run_scratch.join("host-run");
    let merged_dir = run_scratch.join("merged");
    let guest_home_dir = run_scratch.join("guest-home");
    let _ = fs::remove_dir_all(&run_scratch);
    fs::create_dir_all(&host_run_dir).map_err(|e| (2, format!("create host_run_dir: {e}")))?;
    fs::create_dir_all(&merged_dir).map_err(|e| (2, format!("create merged_dir: {e}")))?;
    fs::create_dir_all(&guest_home_dir)
        .map_err(|e| (2, format!("create guest_home_dir: {e}")))?;
    fs::set_permissions(&run_scratch, fs::Permissions::from_mode(0o755))
        .map_err(|e| (2, format!("chmod 0755 run_scratch: {e}")))?;
    fs::set_permissions(&merged_dir, fs::Permissions::from_mode(0o755))
        .map_err(|e| (2, format!("chmod 0755 merged_dir: {e}")))?;
    fs::set_permissions(&guest_home_dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| (2, format!("chmod 0700 guest_home_dir: {e}")))?;
    if unsafe { libc::geteuid() == 0 } {
        let c_guest_home = CString::new(guest_home_dir.as_os_str().as_bytes())
            .map_err(|_| (2, "guest_home_dir path contains NUL".to_string()))?;
        if unsafe { libc::lchown(c_guest_home.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) }
            != 0
        {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_dir_all(&run_scratch);
            return Err((
                2,
                format!("lchown guest_home_dir {}: {err}", guest_home_dir.display()),
            ));
        }
    }

    let (short_uds_dir, sock_path) = allocate_short_slot_uds_path().map_err(|e| {
        let _ = fs::remove_dir_all(&run_scratch);
        (2, e)
    })?;
    let preserve_run_scratch = Arc::new(AtomicBool::new(false));
    let _scratch_guard = V2SlotScratchGuard {
        short_uds_dir: short_uds_dir.clone(),
        run_scratch: run_scratch.clone(),
        parent_cgroup: parent_cgroup.clone(),
        preserve_run_scratch: Arc::clone(&preserve_run_scratch),
    };

    // Convenience host-only symlink inside masked host_run_dir (never constrained by SUN_LEN)
    let legacy_slot_dir = host_run_dir.join("slots").join(&spec.slot_id);
    if fs::create_dir_all(&legacy_slot_dir).is_ok() {
        let _ = fs::set_permissions(&legacy_slot_dir, fs::Permissions::from_mode(0o700));
        let _ = std::os::unix::fs::symlink(&sock_path, legacy_slot_dir.join("broker.sock"));
    }

    let expected_scope_dir = parent_cgroup.join(&spec.scope_id);

    let peer_cfg = SlotPeerBindingConfig {
        session_id: spec.session_id.clone(),
        run_id: spec.run_id.clone(),
        slot_id: spec.slot_id.clone(),
        agent_id: spec.agent_id.clone(),
        expected_uid: uid,
        expected_gid: gid,
        expected_scope_dir: expected_scope_dir.clone(),
        require_peer_pidfd: self_test_att.peer_pidfd_supported,
    };

    let server = SlotBrokerGatewayServerV2::start(
        sock_path.clone(),
        peer_cfg,
        gateway,
        Box::new(detector),
    )
    .map_err(|e| (2, e))?;

    // 7. Install async-signal-safe SIGINT/SIGTERM trap, render scrubbed guest env, and spawn slot
    let _signal_guard = HostSignalTrapGuard::install();

    let scrubbed_env = match profile.render_scrubbed_guest_env(
        &dummy_token,
        &merged_dir,
        &guest_home_dir,
        &spec.session_id,
        &spec.slot_id,
    ) {
        Ok(env_vec) => env_vec,
        Err(e) => {
            stop_gateway_server_zeroized(server);
            return Err((2, e));
        }
    };

    let pids_max: u64 = match flags.get("--pids-max") {
        Some(raw) => {
            let v: u64 = raw
                .parse()
                .map_err(|_| (2, format!("invalid --pids-max '{raw}'")))?;
            if v == 0 {
                return Err((2, "--pids-max must be > 0".to_string()));
            }
            v
        }
        None => v2_policy.slot_pids_max,
    };
    let memory_max_bytes: u64 = match flags.get("--memory-max-bytes") {
        Some(raw) => {
            let v: u64 = raw
                .parse()
                .map_err(|_| (2, format!("invalid --memory-max-bytes '{raw}'")))?;
            if v == 0 {
                return Err((2, "--memory-max-bytes must be > 0".to_string()));
            }
            v
        }
        None => v2_policy.slot_memory_max_bytes,
    };

    let slot_cfg = OverlaySlotConfig {
        slot_id: spec.slot_id.clone(),
        lowerdir: workspace_lowerdir.clone(),
        host_run_dir: host_run_dir.clone(),
        merged_dir: merged_dir.clone(),
        host_slot_uds: Some(sock_path.clone()),
        mask_lowerdir_in_guest: true,
        program: PathBuf::from(&cmd_args[0]),
        args: cmd_args[1..].to_vec(),
        scrubbed_env,
        in_netns_bind_port: 0,
        uid,
        gid,
        stdout_path: flags.get("--agent-stdout").map(PathBuf::from),
        stderr_path: flags.get("--agent-stderr").map(PathBuf::from),
        pids_max,
        memory_max_bytes,
    };

    let spawned_slot = match supervisor.spawn_confined_overlay_slot(&spec.scope_id, &grant, &slot_cfg)
    {
        Ok(s) => s,
        Err(e) => {
            stop_gateway_server_zeroized(server);
            let _ = fs::remove_dir_all(&run_scratch);
            return Err((13, format!("SPAWN_CONFINED_SLOT_FAILED: {e}")));
        }
    };

    // Point broker's openat2 workspace_root to slot.upperdir (strictly outside taint_ledger)
    {
        let mut gw = server.gateway.lock().unwrap();
        gw.workspace_root = Some(spawned_slot.upperdir.clone());
        if let Err(e) = gw.validate_taint_ledger_outside_guest_mounts() {
            drop(gw);
            let mut slot_mut = spawned_slot;
            let _ = supervisor.quiesce_and_unmount_overlay_slot(&mut slot_mut, true);
            stop_gateway_server_zeroized(server);
            let _ = fs::remove_dir_all(&run_scratch);
            return Err((13, e));
        }
    }

    let slot_arc = Arc::new(spawned_slot);
    server.attach_live_supervisor_slot(Arc::clone(&supervisor), Arc::clone(&slot_arc));
    let agent_pid = slot_arc.agent_pid;

    // 8. Monitor confined slot until exit, containment trigger, host SIGINT/SIGTERM, or timeout
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut exit_code_opt: Option<i32> = None;
    let mut timed_out = false;
    let mut host_signaled: Option<i32> = None;
    loop {
        let sig = RECEIVED_TERM_SIGNAL.load(Ordering::SeqCst);
        if sig != 0 {
            host_signaled = Some(sig);
            break;
        }
        if containment_triggered.load(Ordering::SeqCst) {
            break;
        }
        let mut st: libc::c_int = 0;
        let w = unsafe { libc::waitpid(agent_pid, &mut st, libc::WNOHANG) };
        if w == agent_pid {
            exit_code_opt = Some(if libc::WIFEXITED(st) {
                libc::WEXITSTATUS(st)
            } else {
                128 + libc::WTERMSIG(st)
            });
            break;
        } else if w < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ECHILD) {
                exit_code_opt = Some(0);
                break;
            }
        }
        if Instant::now() >= deadline {
            timed_out = true;
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }

    // Gate-first shutdown ordering:
    // 1. Snapshot prior violation trigger, detach supervisor_slot, and close the broker gate &
    //    revoke the slot lease FIRST so no new requests can enter and in-flight streams abort.
    // 2. Wait for streams to seal on the barrier.
    // 3. Stop/join gateway workers under a bounded deadline (routing timeout to containment).
    // 4. Re-read barrier_clean and peer_anomalies strictly AFTER workers have stopped/joined.
    let triggered_before_close = containment_triggered.load(Ordering::SeqCst);
    *server.supervisor_slot.lock().unwrap() = None;
    let gw_arc = Arc::clone(&server.gateway);
    let barrier_clone = {
        let mut gw = gw_arc.lock().unwrap();
        gw.close_gate_and_revoke_slot_lease();
        gw.barrier.clone()
    };
    let _ = barrier_clone.wait_for_streams_sealed();
    let workers_joined_cleanly =
        stop_gateway_server_zeroized_bounded(server, Duration::from_secs(5));
    let barrier_clean = barrier_clone.wait_for_streams_sealed().is_ok();
    let peer_anomalies_present = !gw_arc.lock().unwrap().peer_anomalies.is_empty();

    let mut slot_arc_cur = slot_arc;
    let mut slot_opt = None;
    for _ in 0..100 {
        match Arc::try_unwrap(slot_arc_cur) {
            Ok(s) => {
                slot_opt = Some(s);
                break;
            }
            Err(a) => {
                slot_arc_cur = a;
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    let mut slot = match slot_opt {
        Some(s) => s,
        None => {
            let _ = supervisor.freeze_scope_bounded(&spec.scope_id, agent_pid, 2_000);
            let _ = supervisor.teardown_scope(&spec.scope_id, agent_pid);
            let _ = fs::remove_dir_all(&run_scratch);
            return Err((
                13,
                "slot Arc unexpectedly shared after gateway shutdown and 500ms wait".to_string(),
            ));
        }
    };

    let mut must_contain = triggered_before_close
        || !workers_joined_cleanly
        || host_signaled.is_some()
        || timed_out
        || !barrier_clean
        || exit_code_opt != Some(0)
        || (bools.contains("--contain-on-peer-anomaly") && peer_anomalies_present);

    // Check whether the event log already contains BLOCK/HOLD verdicts or unresolved UNKNOWN writes
    // (evaluated strictly AFTER gateway workers have been stopped and joined).
    let (log_has_block_or_hold, log_has_unknown_write) = {
        let sink = live_sink.lock().unwrap();
        scan_v2_log_for_block_or_unknown(sink.builder.raw_events_bytes())
    };
    if log_has_block_or_hold || log_has_unknown_write {
        must_contain = true;
    }

    let extra_pub = [recovery_pub_jcs(
        &cfg.recovery_key_id,
        &cfg.recovery_public_key_hex,
    )];
    let trust_signers: [&DomainSigner; 5] = [
        &signers.policy,
        &signers.containment,
        &signers.broker,
        &signers.supervisor,
        &signers.detector,
    ];

    // If clean so far (`SPEC-REV-001..004`):
    // 1. Freeze cgroup.freeze=1 (independently confirming `frozen 1` via O_NOFOLLOW|O_NONBLOCK)
    //    strictly BEFORE inspecting upperdir, computing diff, or prompting the operator.
    // 2. Verify pinned lowerdir integrity (0 drift from spawn) and run upperdir sanitization,
    //    protected-path defaults (`SPEC-PROT-001`), and blast-radius caps.
    // 3. Compute canonical staged changeset & `staged_diff_sha256`.
    // 4. While cgroup remains FROZEN, evaluate auto-commit policy thresholds OR render bounded
    //    ANSI-sanitized pinned-fd diff and prompt `[y/N]` on interactive TTY (fail-closed on non-TTY).
    // 5. Quiesce/unmount overlay slot before committing `seq = K` review decision.
    let mut slot_already_quiesced = false;
    let mut quiescence_opt = None;
    let mut review_record_opt: Option<V3PreCommitReviewRecord> = None;
    let mut containment_reason = if !workers_joined_cleanly {
        "GATEWAY_WORKER_JOIN_TIMEOUT"
    } else {
        "POLICY_OR_RUNTIME_VIOLATION"
    };
    if !must_contain {
        match supervisor.freeze_scope_bounded(&spec.scope_id, slot.agent_pid, 2_000) {
            Ok(fr) if fr.frozen_confirmed => {
                match walk_lowerdir_pinned_fd_canonical_tree_v2(slot.lowerdir_opath_fd.as_raw_fd()) {
                    Ok((pinned_lower_entries, _, pinned_lower_sha))
                        if pinned_lower_sha == slot.lowerdir_pre_tree_sha256 =>
                    {
                        match inspect_upperdir_for_commit_with_lowerdir(
                            &slot.upperdir,
                            &pinned_lower_entries,
                            &v2_policy.workspace_commit_policy,
                            &HashSet::new(),
                        ) {
                            Ok(insp) if insp.commit_allowed() => {
                                match compute_canonical_staged_changeset_v3(
                                    &pinned_lower_entries,
                                    &insp.upperdir_entries,
                                    &slot.lowerdir_pre_tree_sha256,
                                    &insp.upperdir_diff_sha256,
                                ) {
                                    Ok(changeset) => {
                                        let review_decision_res: Result<&'static str, &'static str> =
                                            if wants_auto_commit {
                                                let threshold_exceeded = v2_policy
                                                    .commit_review_policy
                                                    .is_some_and(|crp| {
                                                        !crp.allow_auto_commit
                                                            || crp
                                                                .require_human_approval_above_files
                                                                .is_some_and(|max_f| {
                                                                    changeset
                                                                        .staged_modified_files_count
                                                                        > max_f
                                                                })
                                                            || crp
                                                                .require_human_approval_above_bytes
                                                                .is_some_and(|max_b| {
                                                                    changeset.staged_modified_bytes
                                                                        > max_b
                                                                })
                                                    });
                                                if threshold_exceeded {
                                                    Err("AUTO_COMMIT_POLICY_THRESHOLD_EXCEEDED")
                                                } else {
                                                    Ok("AUTO_COMMIT")
                                                }
                                            } else {
                                                let is_interactive_tty = unsafe {
                                                    libc::isatty(libc::STDIN_FILENO) == 1
                                                        && libc::isatty(libc::STDOUT_FILENO) == 1
                                                        && libc::isatty(libc::STDERR_FILENO) == 1
                                                };
                                                if !is_interactive_tty {
                                                    Err("NON_TTY_INTERACTIVE_REVIEW_REQUIRED")
                                                } else {
                                                    match render_pinned_staged_diff_for_terminal(
                                                        slot.lowerdir_opath_fd.as_raw_fd(),
                                                        &slot.upperdir,
                                                        &changeset,
                                                        &v2_policy.workspace_commit_policy,
                                                        MAX_RENDERED_DIFF_BYTES,
                                                        MAX_RENDERED_FILE_LINES,
                                                    ) {
                                                        Ok(rendered) => Ok(
                                                            prompt_interactive_diff_review_while_frozen(
                                                                &rendered,
                                                            ),
                                                        ),
                                                        Err(_) => Err("STAGED_DIFF_RENDER_FAILED"),
                                                    }
                                                }
                                            };

                                        match review_decision_res {
                                            Ok(decision) => {
                                                review_record_opt = Some(V3PreCommitReviewRecord {
                                                    review_decision: decision.to_string(),
                                                    review_policy_source: review_policy_source
                                                        .to_string(),
                                                    staged_diff_sha256: changeset
                                                        .staged_diff_sha256,
                                                    review_timestamp_utc: format_rfc3339_utc_ms(
                                                        wall_unix_ms(),
                                                    ),
                                                    staged_modified_files_count: changeset
                                                        .staged_modified_files_count,
                                                    staged_modified_bytes: changeset
                                                        .staged_modified_bytes,
                                                });
                                                match supervisor
                                                    .quiesce_and_unmount_overlay_slot(&mut slot, false)
                                                {
                                                    Ok(q) => {
                                                        slot_already_quiesced = true;
                                                        quiescence_opt = Some(q);
                                                    }
                                                    Err(_) => {
                                                        must_contain = true;
                                                        containment_reason = "SLOT_QUIESCENCE_FAILED";
                                                    }
                                                }
                                            }
                                            Err(reason) => {
                                                must_contain = true;
                                                containment_reason = reason;
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        must_contain = true;
                                        containment_reason = "STAGED_CHANGESET_COMPUTE_FAILED";
                                    }
                                }
                            }
                            Ok(insp) => {
                                must_contain = true;
                                containment_reason = if insp.blast_radius_exceeded {
                                    "UPPERDIR_BLAST_RADIUS_EXCEEDED"
                                } else if insp.protected_paths_violated {
                                    "UPPERDIR_PROTECTED_PATH_VIOLATION"
                                } else if insp.hard_entry_type_violated {
                                    "UPPERDIR_FORBIDDEN_ENTRY_OR_XATTR"
                                } else {
                                    "UPPERDIR_VALIDATION_FAILED"
                                };
                            }
                            Err(_) => {
                                must_contain = true;
                                containment_reason = "UPPERDIR_INSPECTION_FAILED";
                            }
                        }
                    }
                    _ => {
                        must_contain = true;
                        containment_reason = "LOWERDIR_PRE_COMMIT_DRIFT";
                    }
                }
            }
            _ => {
                must_contain = true;
                containment_reason = "SLOT_FREEZE_FAILED";
            }
        }
    }

    if !must_contain {
        // =====================================================================
        // CLEAN EXIT -> ACYCLIC `v0.3-draft` `K -> K + 1 -> K + 2`
        // (`VERIFIED_COMMIT` on HUMAN_APPROVED / AUTO_COMMIT, or monotonic
        // containment + `ATOMIC_DISCARD` with `staged_obs_seq: K` on HUMAN_REJECTED).
        // =====================================================================
        let quiescence = quiescence_opt.expect("quiescence captured on clean exit");
        let review_record = review_record_opt.expect("v3 review record captured on clean exit");

        let staged_res = {
            let mut sink = live_sink.lock().unwrap();
            supervisor
                .stage_pre_commit_overlay_at_k_v3(
                    &slot,
                    &quiescence,
                    &v2_policy.workspace_commit_policy,
                    &HashSet::new(),
                    &review_record,
                    &mut sink.builder,
                )
                .map_err(|err| {
                    let r = if err.to_string().contains("UPPERDIR_BLAST_RADIUS_EXCEEDED") {
                        "UPPERDIR_BLAST_RADIUS_EXCEEDED"
                    } else if err.to_string().contains("STAGED_DIFF") {
                        "STAGED_DIFF_TOCTOU_MISMATCH"
                    } else {
                        "PRE_COMMIT_STAGING_FAILED"
                    };
                    (r, err.to_string())
                })
        };
        let staged = match staged_res {
            Ok(s) => s,
            Err((reason, _detail)) => {
                return finish_containment_and_atomic_discard(
                    &spec,
                    &state_dir,
                    &bundle_out,
                    &run_scratch,
                    &preserve_run_scratch,
                    &v2_policy.workspace_commit_policy,
                    &mut containment,
                    &supervisor,
                    &mut slot,
                    slot_already_quiesced,
                    None,
                    &live_sink,
                    &signers,
                    &trust_signers,
                    &extra_pub,
                    &profile.profile_id,
                    reason,
                );
            }
        };

        // Operator rejected staged diff (decline / Enter / EOF / SIGINT / SIGTERM / SIGHUP):
        // omit WORKSPACE_COMMIT_ATTESTED and complete monotonic containment -> ATOMIC_DISCARD
        // referencing `staged_obs_seq: K` (`SPEC-REV-003(5)`, `SPEC-REV-005(6)`).
        if review_record.review_decision == "HUMAN_REJECTED" {
            return finish_containment_and_atomic_discard(
                &spec,
                &state_dir,
                &bundle_out,
                &run_scratch,
                &preserve_run_scratch,
                &v2_policy.workspace_commit_policy,
                &mut containment,
                &supervisor,
                &mut slot,
                slot_already_quiesced,
                Some(staged.staged_obs_seq),
                &live_sink,
                &signers,
                &trust_signers,
                &extra_pub,
                &profile.profile_id,
                "INTERACTIVE_DIFF_REVIEW_REJECTED",
            );
        }

        let pre_promote_res: Result<i64, (&'static str, String)> = (|| {
            // Write pre-commit bundle 0..=K so separate-process recovery verifier can verify offline
            {
                let mut sink = live_sink.lock().unwrap();
                sink.flush_new_events_durable()
                    .map_err(|e| ("PRE_COMMIT_IO_FAILED", e))?;
                write_v2_bundle_atomic(
                    &bundle_out,
                    &sink.builder,
                    &signers.containment,
                    &trust_signers,
                    &extra_pub,
                    None,
                )
                .map_err(|e| ("PRE_COMMIT_IO_FAILED", e))?;
            }

            let sealed_seed = flags
                .get("--sealed-seed")
                .map(PathBuf::from)
                .unwrap_or_else(|| cfg.enclave_seed_path.clone());
            let rec_key_id = flags
                .get("--recovery-key-id")
                .cloned()
                .unwrap_or_else(|| cfg.recovery_key_id.clone());
            let k1_out_path = host_run_dir.join("k1_workspace_commit_attested.jcs.json");

            let commit_policy_jcs = v2_policy
                .workspace_commit_policy
                .to_canonical_jcs_bytes()
                .map_err(|e| ("COMMIT_POLICY_SERIALIZE_FAILED", e))?;
            let commit_policy_path = host_run_dir.join("workspace_commit_policy.jcs.json");
            atomic_write_file(&commit_policy_path, &commit_policy_jcs)
                .map_err(|e| ("PRE_COMMIT_IO_FAILED", e))?;

            let mut att_cmd = Command::new(&verifier_bin);
            att_cmd.args([
                "--attest-workspace-commit",
                "--bundle",
                bundle_out
                    .to_str()
                    .ok_or(("PRE_COMMIT_IO_FAILED", "non-utf8 bundle_out".to_string()))?,
                "--sealed-seed",
                sealed_seed
                    .to_str()
                    .ok_or(("PRE_COMMIT_IO_FAILED", "non-utf8 sealed_seed".to_string()))?,
                "--key-id",
                &rec_key_id,
                "--scope-id",
                &spec.scope_id,
                "--commit-policy-jcs",
                commit_policy_path
                    .to_str()
                    .ok_or(("PRE_COMMIT_IO_FAILED", "non-utf8 commit_policy_path".to_string()))?,
                "--containment-epoch",
                &containment.containment_epoch().to_string(),
                "--out",
                k1_out_path
                    .to_str()
                    .ok_or(("PRE_COMMIT_IO_FAILED", "non-utf8 k1_out".to_string()))?,
            ]);
            let reg_path = flags
                .get("--custody-registry")
                .cloned()
                .unwrap_or_else(|| cfg.custody_registry_path.to_string_lossy().to_string());
            let auth_pk = flags
                .get("--custody-authority-pubkey")
                .cloned()
                .unwrap_or_else(|| cfg.custody_authority_pubkey.clone());
            let auth_kid_opt = match flags.get("--custody-authority-key-id") {
                Some(k) => Some(k.clone()),
                None if !flags.contains_key("--custody-registry") => {
                    Some(cfg.custody_authority_key_id.clone())
                }
                None => None,
            };
            let hwm_str = flags.get("--custody-hwm").cloned().unwrap_or_else(|| {
                state_dir
                    .join("oob-state/custody_registry_hwm.jcs.json")
                    .to_string_lossy()
                    .to_string()
            });
            att_cmd.args([
                "--custody-registry",
                &reg_path,
                "--custody-authority-pubkey",
                &auth_pk,
                "--custody-hwm",
                &hwm_str,
            ]);
            if let Some(ref akid) = auth_kid_opt {
                att_cmd.args(["--custody-authority-key-id", akid]);
            }

            let att_out = att_cmd
                .output()
                .map_err(|e| ("COMMIT_ATTESTER_SPAWN_FAILED", format!("spawn acdcr-recovery-verifier: {e}")))?;

            if !att_out.status.success() {
                return Err((
                    "COMMIT_ATTESTATION_REFUSED",
                    String::from_utf8_lossy(&att_out.stderr).trim().to_string(),
                ));
            }

            let k1_line_bytes =
                read_bounded_regular_file_strict(&k1_out_path, MAX_ENCODED_DOC_BYTES)
                    .map_err(|e| ("PRE_COMMIT_IO_FAILED", e))?;

            // Pre-promote cryptographic & payload binding verification of K+1 record strictly BEFORE
            // appending K+1 to the event log or mutating lowerdir!
            let (k1_seq, _) = (|| -> Result<(i64, String), String> {
                if rec_key_id != cfg.recovery_key_id {
                    return Err(format!(
                        "recovery key_id '{rec_key_id}' does not match initialized trust store key_id '{}'",
                        cfg.recovery_key_id
                    ));
                }
                let rec_vk = verifying_key_from_hex(&cfg.recovery_public_key_hex)
                    .map_err(|e| format!("invalid recovery_verifier public key: {e}"))?;
                let trimmed = k1_line_bytes.strip_suffix(b"\n").unwrap_or(&k1_line_bytes);
                let doc = parse_wire_canonical_doc(trimmed).map_err(|e| e.to_string())?;
                let obj = doc
                    .as_object()
                    .ok_or_else(|| "K+1 attestation record must be JSON object".to_string())?;
                let payload = obj
                    .iter()
                    .find(|(k, _)| k == "payload")
                    .and_then(|(_, v)| v.as_object())
                    .ok_or_else(|| "K+1 attestation record missing payload object".to_string())?;
                let p_str = |k: &str| -> Result<&str, String> {
                    payload
                        .iter()
                        .find(|(ek, _)| ek == k)
                        .and_then(|(_, v)| v.as_str())
                        .ok_or_else(|| format!("K+1 payload missing string '{k}'"))
                };
                let p_i64 = |k: &str| -> Result<i64, String> {
                    payload
                        .iter()
                        .find(|(ek, _)| ek == k)
                        .and_then(|(_, v)| v.as_i64())
                        .ok_or_else(|| format!("K+1 payload missing integer '{k}'"))
                };
                let p_bool = |k: &str| -> Result<bool, String> {
                    payload
                        .iter()
                        .find(|(ek, _)| ek == k)
                        .and_then(|(_, v)| v.as_bool())
                        .ok_or_else(|| format!("K+1 payload missing bool '{k}'"))
                };
                if p_str("record_kind")? != "workspace_commit_attestation"
                    || p_str("scope_id")? != spec.scope_id
                    || p_i64("verified_staged_seq")? != staged.staged_obs_seq
                    || p_str("verified_staged_record_hash")? != staged.staged_obs_record_hash
                    || p_str("lowerdir_pre_tree_sha256")? != staged.lowerdir_pre_tree_sha256
                    || p_str("upperdir_diff_sha256")? != staged.upperdir_diff_sha256
                    || p_str("expected_post_tree_sha256")? != staged.expected_post_tree_sha256
                    || p_str("staged_diff_sha256")? != review_record.staged_diff_sha256
                    || p_str("verified_review_decision")? != review_record.review_decision
                    || p_bool("protected_paths_violated")?
                {
                    return Err(
                        "K+1 WORKSPACE_COMMIT_ATTESTED payload bindings do not match staged seq=K observation"
                            .to_string(),
                    );
                }

                let mut sink = live_sink.lock().unwrap();
                let r = sink
                    .builder
                    .append_verified_presigned_record_line(
                        &k1_line_bytes,
                        EventType::WorkspaceCommitAttested,
                        TrustDomain::RecoveryVerifier,
                        &rec_key_id,
                        &rec_vk,
                    )
                    .map_err(|e| e.to_string())?;
                sink.flush_new_events_durable()?;
                atomic_write_file(&last_events_path, sink.builder.raw_events_bytes())?;
                Ok(r)
            })()
            .map_err(|e| ("INVALID_K1_COMMIT_ATTESTATION", e))?;

            Ok(k1_seq)
        })();

        let k1_seq = match pre_promote_res {
            Ok(v) => v,
            Err((reason, _detail)) => {
                return finish_containment_and_atomic_discard(
                    &spec,
                    &state_dir,
                    &bundle_out,
                    &run_scratch,
                    &preserve_run_scratch,
                    &v2_policy.workspace_commit_policy,
                    &mut containment,
                    &supervisor,
                    &mut slot,
                    slot_already_quiesced,
                    Some(staged.staged_obs_seq),
                    &live_sink,
                    &signers,
                    &trust_signers,
                    &extra_pub,
                    &profile.profile_id,
                    reason,
                );
            }
        };

        // Optional fault-injection hook for Scenario 7: crash strictly between K + 1 and K + 2!
        if bools.contains("--simulate-crash-after-k-plus-1") {
            let sink = live_sink.lock().unwrap();
            write_v2_bundle_atomic(
                &bundle_out,
                &sink.builder,
                &signers.containment,
                &trust_signers,
                &extra_pub,
                None,
            )
            .map_err(|e| (2, e))?;
            drop(sink);
            let _ = fs::remove_dir_all(&run_scratch);
            return Err((
                75,
                format!(
                    "SIMULATED_CRASH_AFTER_K_PLUS_1: terminated after seq={k1_seq} WORKSPACE_COMMIT_ATTESTED before seq={} WORKSPACE_OVERLAY_DISPOSITION_RECORDED",
                    k1_seq + 1
                ),
            ));
        }

        // Step K + 2: promote validated upperdir -> lowerdir strictly via spawn-pinned fd (backup in host_run_dir).
        // If promotion fails, record a signed failure disposition observation and route to containment + ATOMIC_DISCARD.
        let promote_res = {
            let mut sink = live_sink.lock().unwrap();
            supervisor.promote_and_finalize_verified_commit_at_k_plus_2(
                &spec.scope_id,
                &slot.lowerdir,
                slot.lowerdir_opath_fd.as_raw_fd(),
                &slot.host_run_dir,
                &slot.upperdir,
                &slot.workdir,
                &staged,
                k1_seq,
                &mut sink.builder,
            )
        };
        let disp = match promote_res {
            Ok(d) => {
                let mut sink = live_sink.lock().unwrap();
                sink.flush_new_events_durable().map_err(|e| (2, e))?;
                write_v2_bundle_atomic(
                    &bundle_out,
                    &sink.builder,
                    &signers.containment,
                    &trust_signers,
                    &extra_pub,
                    None,
                )
                .map_err(|e| (2, e))?;
                atomic_write_file(&last_events_path, sink.builder.raw_events_bytes())
                    .map_err(|e| (2, e))?;
                d
            }
            Err(promote_err) => {
                let err_msg = promote_err.to_string();
                if err_msg.contains("restored_pre_match=false") {
                    preserve_run_scratch.store(true, Ordering::Release);
                }
                {
                    let mut sink = live_sink.lock().unwrap();
                    let _ = sink.builder.append_signed_event(
                        &signers.supervisor,
                        EventType::OsSupervisorObservation,
                        vec![
                            ("commit_attestation_seq".to_string(), JcsValue::Integer(k1_seq)),
                            (
                                "failure_reason".to_string(),
                                JcsValue::String(err_msg),
                            ),
                            (
                                "failure_stage".to_string(),
                                JcsValue::String("VERIFIED_COMMIT_PROMOTE".to_string()),
                            ),
                            (
                                "lowerdir_pre_tree_sha256".to_string(),
                                JcsValue::String(slot.lowerdir_pre_tree_sha256.clone()),
                            ),
                            (
                                "observation_kind".to_string(),
                                JcsValue::String("overlay_disposition_failure".to_string()),
                            ),
                            ("scope_id".to_string(), JcsValue::String(spec.scope_id.clone())),
                        ],
                    );
                    let _ = sink.flush_new_events_durable();
                }
                return finish_containment_and_atomic_discard(
                    &spec,
                    &state_dir,
                    &bundle_out,
                    &run_scratch,
                    &preserve_run_scratch,
                    &v2_policy.workspace_commit_policy,
                    &mut containment,
                    &supervisor,
                    &mut slot,
                    slot_already_quiesced,
                    Some(staged.staged_obs_seq),
                    &live_sink,
                    &signers,
                    &trust_signers,
                    &extra_pub,
                    &profile.profile_id,
                    "VERIFIED_COMMIT_PROMOTE_FAILED",
                );
            }
        };

        // Update persisted OOB gated_initial_actions_remaining after clean VERIFIED_COMMIT
        // while keeping quarantined_input_hashes permanently active across all subsequent runs.
        if let Some(ref mut q_state) = oob_quarantine_state {
            let rem_after = gw_arc.lock().unwrap().gated_initial_actions_remaining as i64;
            if rem_after != q_state.gated_initial_actions_remaining {
                q_state.gated_initial_actions_remaining = rem_after;
                q_state.attested_at_unix_ms = wall_unix_ms();
                persist_v2_oob_quarantine_state(&oob_state_dir, q_state, &signers.containment)
                    .map_err(|e| (13, format!("persist updated OOB quarantine state: {e}")))?;
            }
        }

        let _ = fs::remove_dir_all(&run_scratch);

        let summary = JcsValue::Object(vec![
            ("bundle_out".to_string(), JcsValue::String(bundle_out.to_string_lossy().to_string())),
            ("disposition".to_string(), JcsValue::String(disp.disposition)),
            (
                "lowerdir_post_tree_sha256".to_string(),
                JcsValue::String(disp.lowerdir_post_tree_sha256),
            ),
            (
                "lowerdir_pre_tree_sha256".to_string(),
                JcsValue::String(disp.lowerdir_pre_tree_sha256),
            ),
            ("profile_id".to_string(), JcsValue::String(profile.profile_id)),
            (
                "review_decision".to_string(),
                JcsValue::String(review_record.review_decision),
            ),
            (
                "review_policy_source".to_string(),
                JcsValue::String(review_record.review_policy_source),
            ),
            ("run_id".to_string(), JcsValue::String(spec.run_id)),
            ("session_id".to_string(), JcsValue::String(spec.session_id)),
            ("slot_id".to_string(), JcsValue::String(spec.slot_id)),
            ("spec_version".to_string(), JcsValue::String(SPEC_VERSION_V3.to_string())),
            (
                "staged_diff_sha256".to_string(),
                JcsValue::String(review_record.staged_diff_sha256),
            ),
        ]);
        let sb = to_canonical_bytes(&summary).map_err(|e| (10, e.to_string()))?;
        println!("{}", String::from_utf8_lossy(&sb));
        return Ok(());
    }

    // =========================================================================
    // VIOLATION / ESCAPE / NON-ZERO -> 6-STEP CONTAINMENT + `ATOMIC_DISCARD`
    // =========================================================================
    finish_containment_and_atomic_discard(
        &spec,
        &state_dir,
        &bundle_out,
        &run_scratch,
        &preserve_run_scratch,
        &v2_policy.workspace_commit_policy,
        &mut containment,
        &supervisor,
        &mut slot,
        slot_already_quiesced,
        None,
        &live_sink,
        &signers,
        &trust_signers,
        &extra_pub,
        &profile.profile_id,
        containment_reason,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_containment_and_atomic_discard(
    spec: &SessionSpec,
    state_dir: &Path,
    bundle_out: &Path,
    run_scratch: &Path,
    preserve_run_scratch: &Arc<AtomicBool>,
    commit_policy: &WorkspaceCommitPolicy,
    containment: &mut ContainmentController,
    supervisor: &Arc<OsSupervisor>,
    slot: &mut ActiveOverlaySlot,
    slot_already_quiesced: bool,
    staged_obs_seq: Option<i64>,
    live_sink: &Arc<Mutex<LiveEvidenceSinkV2>>,
    signers: &V2HostSigners,
    trust_signers: &[&DomainSigner],
    extra_pub: &[JcsValue],
    profile_id: &str,
    containment_reason: &str,
) -> Result<(), (i32, String)> {
    // Steps 1-2: Broker gate is already closed & gateway workers joined; quarantine agent
    supervisor.quarantine_agent(&spec.agent_id);

    let (snapshot_sha256, disp) = {
        let mut sink = live_sink.lock().unwrap();

        // Advance HELD
        if containment.current_state() < MonotonicState::Held {
            containment
                .advance_state_v2(MonotonicState::Held, &mut sink.builder)
                .map_err(|e| (13, e))?;
        }

        // Steps 3-4: Record truthful freeze state without skipping snapshot/ATOMIC_DISCARD on
        // freeze errors, and NEVER reuse a stale `cgroup_frozen: true` after cgroup.kill/thaw/teardown.
        let (cgroup_frozen_at_snapshot, pre_kill_frozen_confirmed, freeze_error_opt) =
            if slot_already_quiesced {
                (false, slot.quiesced_frozen_confirmed, None)
            } else {
                match supervisor.freeze_scope_bounded(&spec.scope_id, slot.agent_pid, 2_000) {
                    Ok(fr) => (fr.frozen_confirmed, fr.frozen_confirmed, None),
                    Err(e) => (false, false, Some(e.to_string())),
                }
            };
        if containment.current_state() < MonotonicState::Frozen {
            containment
                .advance_state_v2(MonotonicState::Frozen, &mut sink.builder)
                .map_err(|e| (13, e))?;
        }
        let mut iso_payload = vec![
            (
                "cgroup_frozen".to_string(),
                JcsValue::Bool(cgroup_frozen_at_snapshot),
            ),
            (
                "cgroup_quiesced_and_torn_down".to_string(),
                JcsValue::Bool(slot_already_quiesced),
            ),
            ("netns_isolated".to_string(), JcsValue::Bool(true)),
            (
                "observation_kind".to_string(),
                JcsValue::String("containment_isolation_verified".to_string()),
            ),
            (
                "pre_kill_frozen_confirmed".to_string(),
                JcsValue::Bool(pre_kill_frozen_confirmed),
            ),
            ("scope_id".to_string(), JcsValue::String(spec.scope_id.clone())),
        ];
        if let Some(ferr) = freeze_error_opt {
            iso_payload.push(("freeze_error".to_string(), JcsValue::String(ferr)));
        }
        sink.builder
            .append_signed_event(
                &signers.supervisor,
                EventType::OsSupervisorObservation,
                iso_payload,
            )
            .map_err(|e| (13, e.to_string()))?;

        // Step 5: Capture Class 2 upperdir forensic snapshot strictly BEFORE teardown/discard -> SNAPSHOTTED
        let snap_path = state_dir.join(format!("forensic-snapshot-{}.jcs.json", spec.run_id));
        let (snap_sha, snap_insp) = supervisor
            .capture_class2_upperdir_forensic_snapshot(
                &spec.scope_id,
                &slot.upperdir,
                &snap_path,
                commit_policy,
                &HashSet::new(),
                &mut sink.builder,
            )
            .map_err(|e| (13, e.to_string()))?;
        if containment.current_state() < MonotonicState::Snapshotted {
            containment
                .advance_state_v2(MonotonicState::Snapshotted, &mut sink.builder)
                .map_err(|e| (13, e))?;
        }

        // Step 6: Teardown + unmount overlay slot -> TORN_DOWN
        if !slot_already_quiesced {
            if let Err(_q_err) = supervisor.quiesce_and_unmount_overlay_slot(slot, true) {
                let _ = supervisor.teardown_scope(&spec.scope_id, slot.agent_pid);
            }
        }
        if containment.current_state() < MonotonicState::TornDown {
            containment
                .advance_state_v2(MonotonicState::TornDown, &mut sink.builder)
                .map_err(|e| (13, e))?;
        }

        // Execute ATOMIC_DISCARD strictly via spawn-pinned lowerdir fd, verifying lowerdir_post ==
        // lowerdir_pre BEFORE deleting upperdir/workdir. On lowerdir drift, flush the signed
        // failure disposition and preserve run_scratch/upperdir for forensics.
        let disp = match supervisor.execute_atomic_discard_disposition_with_staged_obs(
            &spec.scope_id,
            &slot.lowerdir,
            slot.lowerdir_opath_fd.as_raw_fd(),
            &slot.upperdir,
            &slot.workdir,
            &slot.lowerdir_pre_tree_sha256,
            &snap_insp.upperdir_diff_sha256,
            snap_insp.modified_files_count,
            snap_insp.whiteouts_count,
            staged_obs_seq,
            &mut sink.builder,
        ) {
            Ok(d) => d,
            Err(e) => {
                preserve_run_scratch.store(true, Ordering::Release);
                let _ = sink.flush_new_events_durable();
                let _ = write_v2_bundle_atomic(
                    bundle_out,
                    &sink.builder,
                    &signers.containment,
                    trust_signers,
                    extra_pub,
                    None,
                );
                let _ = atomic_write_file(
                    &state_dir.join("last_events.jcs.ndjson"),
                    sink.builder.raw_events_bytes(),
                );
                return Err((13, e.to_string()));
            }
        };

        sink.flush_new_events_durable().map_err(|e| (2, e))?;
        write_v2_bundle_atomic(
            bundle_out,
            &sink.builder,
            &signers.containment,
            trust_signers,
            extra_pub,
            None,
        )
        .map_err(|e| (2, e))?;
        atomic_write_file(
            &state_dir.join("last_events.jcs.ndjson"),
            sink.builder.raw_events_bytes(),
        )
        .map_err(|e| (2, e))?;

        (snap_sha, disp)
    };

    if !preserve_run_scratch.load(Ordering::Acquire) {
        let _ = fs::remove_dir_all(run_scratch);
    }

    let summary = JcsValue::Object(vec![
        ("bundle_out".to_string(), JcsValue::String(bundle_out.to_string_lossy().to_string())),
        (
            "containment_reason".to_string(),
            JcsValue::String(containment_reason.to_string()),
        ),
        ("containment_state".to_string(), JcsValue::String("TORN_DOWN".to_string())),
        ("disposition".to_string(), JcsValue::String(disp.disposition)),
        (
            "lowerdir_post_tree_sha256".to_string(),
            JcsValue::String(disp.lowerdir_post_tree_sha256),
        ),
        (
            "lowerdir_pre_tree_sha256".to_string(),
            JcsValue::String(disp.lowerdir_pre_tree_sha256),
        ),
        (
            "lowerdir_zero_bytes_modified".to_string(),
            JcsValue::Bool(disp.lowerdir_zero_bytes_modified),
        ),
        ("profile_id".to_string(), JcsValue::String(profile_id.to_string())),
        ("run_id".to_string(), JcsValue::String(spec.run_id.clone())),
        ("session_id".to_string(), JcsValue::String(spec.session_id.clone())),
        ("slot_id".to_string(), JcsValue::String(spec.slot_id.clone())),
        ("snapshot_sha256".to_string(), JcsValue::String(snapshot_sha256)),
        ("spec_version".to_string(), JcsValue::String(SPEC_VERSION_V3.to_string())),
    ]);
    let sb = to_canonical_bytes(&summary).map_err(|e| (10, e.to_string()))?;
    println!("{}", String::from_utf8_lossy(&sb));

    Err((
        13,
        format!(
            "CONTAINMENT_EXECUTED [{containment_reason}]: slot transitioned HELD->FROZEN->SNAPSHOTTED->TORN_DOWN with ATOMIC_DISCARD"
        ),
    ))
}

fn scan_v2_log_for_block_or_unknown(events_bytes: &[u8]) -> (bool, bool) {
    let Ok(vals) = parse_wire_canonical_ndjson(events_bytes) else {
        return (true, false);
    };
    let mut has_block_or_hold = false;
    let mut has_unknown_write = false;
    let mut intent_wc: BTreeMap<i64, String> = BTreeMap::new();
    for (idx, v) in vals.iter().enumerate() {
        let Some(obj) = v.as_object() else { continue };
        let Some(et) = obj.iter().find(|(k, _)| k == "event_type").and_then(|(_, v)| v.as_str()) else {
            continue;
        };
        let Some(pl) = obj.iter().find(|(k, _)| k == "payload").and_then(|(_, v)| v.as_object()) else {
            continue;
        };
        match et {
            "DETECTION_VERDICT" => {
                if let Some(verd) = pl.iter().find(|(k, _)| k == "verdict").and_then(|(_, v)| v.as_str()) {
                    if verd == "BLOCK" || verd == "HOLD" {
                        has_block_or_hold = true;
                    }
                }
            }
            "POLICY_DECISION_RECORDED" => {
                if let Some(dec) = pl.iter().find(|(k, _)| k == "decision").and_then(|(_, v)| v.as_str()) {
                    if dec == "BLOCK" || dec == "HOLD" {
                        has_block_or_hold = true;
                    }
                }
            }
            "MCP_CALL_INTENT_RECORDED" => {
                if let Some(wc) = pl.iter().find(|(k, _)| k == "write_class").and_then(|(_, v)| v.as_str()) {
                    intent_wc.insert(idx as i64, wc.to_string());
                }
            }
            "MCP_CALL_RECEIPT_RECORDED" => {
                let exec = pl.iter().find(|(k, _)| k == "executed").and_then(|(_, v)| v.as_bool()) == Some(true);
                if exec {
                    if let Some(iseq) = pl.iter().find(|(k, _)| k == "intent_seq").and_then(|(_, v)| v.as_i64()) {
                        if intent_wc.get(&iseq).map(String::as_str) == Some("UNKNOWN") {
                            has_unknown_write = true;
                        }
                    }
                }
            }
            "PERSISTENT_STATE_MUTATION_EVALUATED" => {
                let exec = pl.iter().find(|(k, _)| k == "executed").and_then(|(_, v)| v.as_bool()) == Some(true);
                let op = pl.iter().find(|(k, _)| k == "operation").and_then(|(_, v)| v.as_str()).unwrap_or("");
                let wc = pl.iter().find(|(k, _)| k == "write_class").and_then(|(_, v)| v.as_str()).unwrap_or("");
                if exec && op != "read" && wc == "UNKNOWN" {
                    has_unknown_write = true;
                }
            }
            "SHELL_EXEC_EVALUATED" => {
                let exec = pl.iter().find(|(k, _)| k == "executed").and_then(|(_, v)| v.as_bool()) == Some(true);
                let wc = pl.iter().find(|(k, _)| k == "write_class").and_then(|(_, v)| v.as_str()).unwrap_or("");
                if exec && wc == "UNKNOWN" {
                    has_unknown_write = true;
                }
            }
            _ => {}
        }
    }
    (has_block_or_hold, has_unknown_write)
}

// ---------------------------------------------------------------------------
// `acdcr recover --v2`
// ---------------------------------------------------------------------------

pub fn cmd_recover_v2(args: &[String]) -> Result<(), (i32, String)> {
    let (flags, _bools) = parse_flag_map_exact(
        args,
        &[
            "--state-dir",
            "--workspace",
            "--bundle",
            "--bundle-out",
            "--sealed-seed",
            "--key-id",
            "--fresh-runtime-id",
            "--recovery-op-id",
            "--new-lease-id",
            "--gated-actions",
            "--baseline-created-seq",
            "--recovery-verifier-bin",
            "--custody-registry",
            "--custody-authority-pubkey",
            "--custody-authority-key-id",
            "--custody-hwm",
            "--quarantine-input-hash",
        ],
        &["--v2"],
    )
    .map_err(|e| (2, e))?;

    let state_dir = PathBuf::from(req_map_flag(&flags, "--state-dir").map_err(|e| (2, e))?);
    let workspace_lowerdir = PathBuf::from(req_map_flag(&flags, "--workspace").map_err(|e| (2, e))?);
    let pre_bundle_dir = PathBuf::from(req_map_flag(&flags, "--bundle").map_err(|e| (2, e))?);
    let bundle_out_dir = PathBuf::from(req_map_flag(&flags, "--bundle-out").map_err(|e| (2, e))?);
    let sealed_seed = PathBuf::from(req_map_flag(&flags, "--sealed-seed").map_err(|e| (2, e))?);
    let key_id = req_map_flag(&flags, "--key-id").map_err(|e| (2, e))?;
    let fresh_runtime_id = req_map_flag(&flags, "--fresh-runtime-id").map_err(|e| (2, e))?;
    let recovery_op_id = req_map_flag(&flags, "--recovery-op-id").map_err(|e| (2, e))?;
    let new_lease_id = req_map_flag(&flags, "--new-lease-id").map_err(|e| (2, e))?;
    let gated_actions: i64 = flags
        .get("--gated-actions")
        .map(|s| s.parse().map_err(|_| (2, "invalid --gated-actions".to_string())))
        .transpose()?
        .unwrap_or(DEFAULT_GATED_ACTIONS);
    let baseline_created_seq: i64 = flags
        .get("--baseline-created-seq")
        .map(|s| {
            s.parse()
                .map_err(|_| (2, "invalid --baseline-created-seq".to_string()))
        })
        .transpose()?
        .unwrap_or(-1);
    let extra_quarantine_hashes: Vec<String> = match flags.get("--quarantine-input-hash") {
        Some(raw) => parse_quarantine_hash_flag(raw).map_err(|e| (2, e))?,
        None => Vec::new(),
    };

    let cfg = V2StateConfig::load_strict(&state_dir.join("v2_state_config.jcs.json"))
        .map_err(|e| (2, e))?;
    let signers = load_v2_host_signers(&cfg).map_err(|e| (2, e))?;
    let verifier_bin = resolve_verified_recovery_verifier_bin(
        flags.get("--recovery-verifier-bin").map(String::as_str),
    )
    .map_err(|e| (2, e))?;

    let pre_manifest_bytes = read_bounded_regular_file_strict(
        &pre_bundle_dir.join("manifest.jcs.json"),
        MAX_ENCODED_DOC_BYTES,
    )
    .map_err(|e| (2, e))?;
    let pre_events_bytes = read_bounded_regular_file_strict(
        &pre_bundle_dir.join("events.jcs.ndjson"),
        MAX_ENCODED_NDJSON_BYTES,
    )
    .map_err(|e| (2, e))?;
    let pre_chain_head_bytes = read_bounded_regular_file_strict(
        &pre_bundle_dir.join("chain_head.jcs.json"),
        MAX_ENCODED_DOC_BYTES,
    )
    .map_err(|e| (2, e))?;

    let man_doc = parse_wire_canonical_doc(&pre_manifest_bytes).map_err(|e| (10, e.to_string()))?;
    let man_obj = man_doc
        .as_object()
        .ok_or_else(|| (11, "pre-recovery manifest must be object".to_string()))?;
    let mstr = |k: &str| -> Result<String, (i32, String)> {
        man_obj
            .iter()
            .find(|(ek, _)| ek == k)
            .and_then(|(_, v)| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| (11, format!("pre-recovery manifest missing '{k}'")))
    };
    let pre_spec_version = mstr("spec_version")?;
    if pre_spec_version != SPEC_VERSION_V2 && pre_spec_version != SPEC_VERSION_V3 {
        return Err((
            11,
            format!(
                "pre-recovery manifest spec_version '{pre_spec_version}' must be '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}'"
            ),
        ));
    }
    let bundle_id = mstr("bundle_id")?;
    let session_id = mstr("session_id")?;
    let run_id = mstr("run_id")?;
    let slot_id = mstr("slot_id")?;
    let agent_id = mstr("agent_id")?;
    let created_at_unix_ms = man_obj
        .iter()
        .find(|(ek, _)| ek == "created_at_unix_ms")
        .and_then(|(_, v)| v.as_i64())
        .ok_or_else(|| (11, "pre-recovery manifest missing created_at_unix_ms".to_string()))?;

    // Reconstruct durable ContainmentController and check crash-window fail-closed
    let oob_state_dir = state_dir.join("oob-state");
    let cc_seed = host_seed_path(&signers.layout, TrustDomain::ContainmentController);
    let (mut containment, _) = ContainmentController::open_or_reconstruct(
        clone_signer(&signers.containment, &cc_seed, &signers.layout).map_err(|e| (2, e))?,
        oob_state_dir.clone(),
        &agent_id,
        &run_id,
        wall_unix_ms(),
    )
    .map_err(|e| (13, e))?;

    let diag = inspect_and_enforce_v2_commit_crash_window(
        &pre_events_bytes,
        &workspace_lowerdir,
        &mut containment,
        None,
        None,
    )
    .map_err(|e| (13, e))?;
    if diag.crash_window_detected {
        return Err((13, format!("CRASH_WINDOW_RECOVERY_REFUSED: {}", diag.reason)));
    }
    if containment.current_state() != MonotonicState::TornDown {
        return Err((
            13,
            format!(
                "RECOVERY_STATE_REFUSED: durable state is {} (expected TORN_DOWN)",
                containment.current_state().as_str()
            ),
        ));
    }

    // Reconstruct exact pre-recovery EvidenceLogBuilderV2
    let mut log = EvidenceLogBuilderV2::new(
        &bundle_id,
        &session_id,
        &run_id,
        &slot_id,
        &agent_id,
        created_at_unix_ms,
    )
    .with_spec_version(&pre_spec_version);
    for raw_line in pre_events_bytes.split(|&b| b == b'\n') {
        if raw_line.is_empty() {
            continue;
        }
        log.append_presigned_record_line(raw_line)
            .map_err(|e| (12, e.to_string()))?;
    }
    let pre_head_seq = log
        .current_seq()
        .ok_or_else(|| (12, "pre-recovery log is empty".to_string()))?;
    let pre_head_hash = log.head_record_hash().to_string();

    // Verify pre-recovery chain_head.jcs.json anchor matches reconstructed log head
    let anc_doc =
        parse_wire_canonical_doc(&pre_chain_head_bytes).map_err(|e| (10, e.to_string()))?;
    let anc_obj = anc_doc
        .as_object()
        .ok_or_else(|| (11, "pre-recovery chain_head must be object".to_string()))?;
    let anc_head_seq = anc_obj
        .iter()
        .find(|(k, _)| k == "head_seq")
        .and_then(|(_, v)| v.as_i64())
        .ok_or_else(|| (11, "pre-recovery chain_head missing head_seq".to_string()))?;
    let anc_head_hash = anc_obj
        .iter()
        .find(|(k, _)| k == "head_record_hash")
        .and_then(|(_, v)| v.as_str())
        .ok_or_else(|| (11, "pre-recovery chain_head missing head_record_hash".to_string()))?;
    if anc_head_seq != pre_head_seq || anc_head_hash != pre_head_hash {
        return Err((
            14,
            format!(
                "PRE_RECOVERY_ANCHOR_MISMATCH: chain_head=({anc_head_seq},{anc_head_hash}) != log=({pre_head_seq},{pre_head_hash})"
            ),
        ));
    }

    let (_, _, restored_baseline_hash) = walk_lowerdir_canonical_tree_v2(&workspace_lowerdir)
        .map_err(|e| (2, format!("walk workspace lowerdir: {e}")))?;

    let now_ms = wall_unix_ms();
    let req = V2RecoveryRequest {
        recovery_operation_id: recovery_op_id.clone(),
        fresh_runtime_id: fresh_runtime_id.clone(),
        containment_epoch: containment.containment_epoch(),
        restored_baseline_hash: restored_baseline_hash.clone(),
        baseline_created_seq,
        new_run_lease_id: new_lease_id.clone(),
        gated_initial_actions_count: gated_actions,
        quarantined_input_hashes: extra_quarantine_hashes,
        attested_at_unix_ms: now_ms,
    };
    let req_bytes = req.to_canonical_bytes().map_err(|e| (10, e))?;
    let req_path = state_dir.join(format!("v2_recovery_request_{recovery_op_id}.jcs.json"));
    let auth_path = state_dir.join(format!("v2_recovery_auth_{recovery_op_id}.jcs.json"));
    let ops_registry_path = state_dir.join("recovery_ops_registry.jcs.ndjson");
    atomic_write_file(&req_path, &req_bytes).map_err(|e| (2, e))?;

    // 1. Invoke separate-process acdcr-recovery-verifier --authorize-recovery-v2 (mandatory custody)
    let reg_path = flags
        .get("--custody-registry")
        .cloned()
        .unwrap_or_else(|| cfg.custody_registry_path.to_string_lossy().to_string());
    let auth_pk = flags
        .get("--custody-authority-pubkey")
        .cloned()
        .unwrap_or_else(|| cfg.custody_authority_pubkey.clone());
    let auth_kid_opt = match flags.get("--custody-authority-key-id") {
        Some(k) => Some(k.clone()),
        None if !flags.contains_key("--custody-registry") => {
            Some(cfg.custody_authority_key_id.clone())
        }
        None => None,
    };
    let hwm_str = flags.get("--custody-hwm").cloned().unwrap_or_else(|| {
        state_dir
            .join("oob-state/custody_registry_hwm.jcs.json")
            .to_string_lossy()
            .to_string()
    });
    let mut auth_cmd = Command::new(&verifier_bin);
    auth_cmd.args([
        "--authorize-recovery-v2",
        "--bundle",
        pre_bundle_dir.to_str().ok_or((2, "non-utf8 bundle".into()))?,
        "--sealed-seed",
        sealed_seed.to_str().ok_or((2, "non-utf8 seed".into()))?,
        "--key-id",
        &key_id,
        "--request-jcs",
        req_path.to_str().ok_or((2, "non-utf8 req".into()))?,
        "--ops-registry",
        ops_registry_path
            .to_str()
            .ok_or((2, "non-utf8 ops_registry".into()))?,
        "--workspace",
        workspace_lowerdir
            .to_str()
            .ok_or((2, "non-utf8 workspace".into()))?,
        "--custody-registry",
        &reg_path,
        "--custody-authority-pubkey",
        &auth_pk,
        "--custody-hwm",
        &hwm_str,
        "--out",
        auth_path.to_str().ok_or((2, "non-utf8 auth_path".into()))?,
    ]);
    if let Some(ref akid) = auth_kid_opt {
        auth_cmd.args(["--custody-authority-key-id", akid]);
    }
    let auth_out = auth_cmd
        .output()
        .map_err(|e| (2, format!("spawn acdcr-recovery-verifier --authorize-recovery-v2: {e}")))?;
    if !auth_out.status.success() {
        let code = auth_out.status.code().unwrap_or(11);
        return Err((
            code,
            format!(
                "acdcr-recovery-verifier --authorize-recovery-v2 refused (exit {code}): {}",
                String::from_utf8_lossy(&auth_out.stderr).trim()
            ),
        ));
    }

    let auth_bytes =
        read_bounded_regular_file_strict(&auth_path, MAX_ENCODED_DOC_BYTES).map_err(|e| (2, e))?;
    let rec_vk =
        verifying_key_from_hex(&cfg.recovery_public_key_hex).map_err(|e| (13, e))?;
    let cc_vk =
        verifying_key_from_hex(&signers.containment.public_key_hex()).map_err(|e| (13, e))?;

    // Carry forward any prior verified OOB quarantined_input_hashes monotonically (fail-closed if tampered)
    let prior_oob = load_and_verify_v2_oob_quarantine_state(
        &oob_state_dir,
        &agent_id,
        containment.current_state(),
        containment.containment_epoch(),
        &signers.containment.key_id,
        &cc_vk,
        &cfg.recovery_key_id,
        &rec_vk,
    )
    .map_err(|e| (13, e))?;

    // 2. Complete verified recovery on ContainmentController (TORN_DOWN -> RECOVERED)
    let parsed_auth = containment
        .complete_verified_recovery_v2(
            &auth_bytes,
            &cfg.recovery_key_id,
            &rec_vk,
            &session_id,
            &run_id,
            &slot_id,
            pre_head_seq,
            &pre_head_hash,
            &mut log,
        )
        .map_err(|e| (13, e))?;

    // 2b. Persist signed OOB ingress quarantine + re-entry action gating state bound to V2RecoveryAuthorization
    let auth_jcs_doc = parse_wire_canonical_doc(auth_bytes.strip_suffix(b"\n").unwrap_or(&auth_bytes))
        .map_err(|e| (10, format!("parse verified recovery auth JCS: {e}")))?;
    let mut merged_quarantined_hashes: BTreeSet<String> = BTreeSet::new();
    if let Some(prev) = prior_oob {
        for h in prev.quarantined_input_hashes {
            merged_quarantined_hashes.insert(h);
        }
    }
    for h in &parsed_auth.quarantined_input_hashes {
        merged_quarantined_hashes.insert(h.to_ascii_lowercase());
    }
    let oob_q_state = V2OobQuarantineState {
        spec_version: pre_spec_version.clone(),
        agent_id: agent_id.clone(),
        source_containment_epoch: parsed_auth.containment_epoch,
        target_containment_epoch: parsed_auth.containment_epoch.saturating_add(1),
        recovery_operation_id: parsed_auth.recovery_operation_id.clone(),
        pre_recovery_run_id: parsed_auth.run_id.clone(),
        new_run_lease_id: parsed_auth.new_run_lease_id.clone(),
        gated_initial_actions_remaining: parsed_auth.gated_initial_actions_count,
        quarantined_input_hashes: merged_quarantined_hashes.into_iter().collect(),
        latest_recovery_auth_raw_jcs: auth_jcs_doc,
        attested_at_unix_ms: wall_unix_ms(),
        signer_key_id: signers.containment.key_id.clone(),
    };
    persist_v2_oob_quarantine_state(&oob_state_dir, &oob_q_state, &signers.containment)
        .map_err(|e| (13, format!("persist OOB quarantine state: {e}")))?;

    // 3. Materialize post-recovery bundle (copying content-addressed blobs/sha256/)
    fs::create_dir_all(&bundle_out_dir).map_err(|e| (2, e.to_string()))?;
    let pre_blobs = pre_bundle_dir.join("blobs").join("sha256");
    if pre_blobs.exists() {
        let out_blobs = bundle_out_dir.join("blobs").join("sha256");
        fs::create_dir_all(&out_blobs).map_err(|e| (2, e.to_string()))?;
        for entry in fs::read_dir(&pre_blobs).map_err(|e| (2, e.to_string()))? {
            let entry = entry.map_err(|e| (2, e.to_string()))?;
            let src = entry.path();
            if src.is_file() {
                fs::copy(&src, out_blobs.join(entry.file_name()))
                    .map_err(|e| (2, format!("copy blob {}: {e}", src.display())))?;
            }
        }
    }

    let extra_pub = [recovery_pub_jcs(
        &cfg.recovery_key_id,
        &cfg.recovery_public_key_hex,
    )];
    let trust_signers: [&DomainSigner; 5] = [
        &signers.policy,
        &signers.containment,
        &signers.broker,
        &signers.supervisor,
        &signers.detector,
    ];
    write_v2_bundle_atomic(
        &bundle_out_dir,
        &log,
        &signers.containment,
        &trust_signers,
        &extra_pub,
        None,
    )
    .map_err(|e| (2, e))?;
    atomic_write_file(&state_dir.join("last_events.jcs.ndjson"), log.raw_events_bytes())
        .map_err(|e| (2, e))?;

    // 4. Invoke separate-process acdcr-recovery-verifier --attest-bundle-v2 for 19-field attestation
    let att_path = bundle_out_dir.join("recovery_attestation.jcs.json");
    let att_out = Command::new(&verifier_bin)
        .args([
            "--attest-bundle-v2",
            "--bundle",
            bundle_out_dir
                .to_str()
                .ok_or((2, "non-utf8 bundle_out".into()))?,
            "--sealed-seed",
            sealed_seed.to_str().ok_or((2, "non-utf8 seed".into()))?,
            "--key-id",
            &key_id,
            "--authorization",
            auth_path.to_str().ok_or((2, "non-utf8 auth_path".into()))?,
            "--out",
            att_path.to_str().ok_or((2, "non-utf8 att_path".into()))?,
        ])
        .output()
        .map_err(|e| (2, format!("spawn acdcr-recovery-verifier --attest-bundle-v2: {e}")))?;
    if !att_out.status.success() {
        let code = att_out.status.code().unwrap_or(14);
        return Err((
            code,
            format!(
                "acdcr-recovery-verifier --attest-bundle-v2 failed (exit {code}): {}",
                String::from_utf8_lossy(&att_out.stderr).trim()
            ),
        ));
    }

    let summary = JcsValue::Object(vec![
        ("attestation_path".to_string(), JcsValue::String(att_path.to_string_lossy().to_string())),
        ("bundle_out".to_string(), JcsValue::String(bundle_out_dir.to_string_lossy().to_string())),
        ("containment_state".to_string(), JcsValue::String("RECOVERED".to_string())),
        ("fresh_runtime_id".to_string(), JcsValue::String(parsed_auth.fresh_runtime_id)),
        ("new_run_lease_id".to_string(), JcsValue::String(parsed_auth.new_run_lease_id)),
        (
            "quarantined_input_hashes_count".to_string(),
            JcsValue::Integer(parsed_auth.quarantined_input_hashes.len() as i64),
        ),
        ("recovery_operation_id".to_string(), JcsValue::String(recovery_op_id)),
        ("restored_baseline_hash".to_string(), JcsValue::String(restored_baseline_hash)),
        ("spec_version".to_string(), JcsValue::String(pre_spec_version)),
    ]);
    let sb = to_canonical_bytes(&summary).map_err(|e| (10, e.to_string()))?;
    println!("{}", String::from_utf8_lossy(&sb));
    Ok(())
}
