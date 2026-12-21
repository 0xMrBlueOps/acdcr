// SPDX-License-Identifier: Apache-2.0
//! V2.0 Class 2 Acyclic Workspace Commit Attestation (`seq = K -> K + 1 -> K + 2`) &
//! Crash-Window Fail-Closed Reconciliation (`RFC-0010` / `ACDCR-SPEC-12` `SPEC-C2-005..006`).

use crate::{
    verify_strict_ed25519, verifying_key_from_hex, ContainmentController, MonotonicState,
    VerifierRejection,
};
use acdcr_broker::AcdcrBroker;
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::{
    compute_record_hash, verify_bundle_inputs_with_blobs, BundleRawInputs, EventType,
    ObservedBlob, TrustDomain, SPEC_VERSION_V2,
};
use acdcr_jcs::{
    parse_wire_canonical_doc, parse_wire_canonical_ndjson, to_canonical_bytes, JcsValue,
    MAX_SAFE_INT,
};
use acdcr_supervisor::{
    check_protected_workspace_path, walk_lowerdir_canonical_tree_v2, OsSupervisor,
    WorkspaceCommitPolicy,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrashWindowLowerdirMatch {
    MatchesPreBaseline,
    MatchesExpectedPost,
    DivergentMidPromotion,
}

#[derive(Debug, Clone)]
pub struct CrashWindowReconciliationDiagnostics {
    pub crash_window_detected: bool,
    pub resolved_state: MonotonicState,
    pub quarantined: bool,
    pub new_lease_refused: bool,
    pub dangling_commit_attestation_seq: Option<i64>,
    pub verified_staged_seq: Option<i64>,
    pub scope_id: Option<String>,
    pub lowerdir_pre_tree_sha256: Option<String>,
    pub expected_post_tree_sha256: Option<String>,
    pub actual_on_disk_lowerdir_sha256: String,
    pub on_disk_classification: Option<CrashWindowLowerdirMatch>,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct WorkspaceCommitAttestationResult {
    pub record_line_bytes: Vec<u8>,
    pub seq: i64,
    pub record_hash: String,
    pub verified_staged_seq: i64,
    pub verified_staged_record_hash: String,
    pub lowerdir_pre_tree_sha256: String,
    pub upperdir_diff_sha256: String,
    pub expected_post_tree_sha256: String,
    pub write_summary_safe_to_keep: i64,
    pub write_summary_must_compensate: i64,
    pub write_summary_compensated: i64,
    pub write_summary_unknown: i64,
}

fn find_field<'a>(obj: &'a [(String, JcsValue)], key: &str) -> Option<&'a JcsValue> {
    obj.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn req_str_field<'a>(
    obj: &'a [(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<&'a str, VerifierRejection> {
    let s = find_field(obj, key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}.{key}: expected string")))?;
    if s.is_empty() {
        return Err(VerifierRejection::new(
            11,
            format!("{ctx}.{key}: string must not be empty"),
        ));
    }
    Ok(s)
}

fn req_hex64_field<'a>(
    obj: &'a [(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<&'a str, VerifierRejection> {
    let s = req_str_field(obj, key, ctx)?;
    if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(VerifierRejection::new(
            11,
            format!("{ctx}.{key}: expected 64-char lowercase hex"),
        ));
    }
    Ok(s)
}

fn req_bool_field(
    obj: &[(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<bool, VerifierRejection> {
    find_field(obj, key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}.{key}: expected bool")))
}

fn req_i64_field(
    obj: &[(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<i64, VerifierRejection> {
    find_field(obj, key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| VerifierRejection::new(11, format!("{ctx}.{key}: expected integer")))
}

fn verify_v2_recovery_signer_in_trust_store(
    trust_store_bytes: &[u8],
    signer: &DomainSigner,
) -> Result<(), VerifierRejection> {
    if signer.trust_domain != TrustDomain::RecoveryVerifier {
        return Err(VerifierRejection::new(
            13,
            "workspace commit attestation signer must belong to trust_domain 'recovery_verifier'",
        ));
    }
    let ts_doc = parse_wire_canonical_doc(trust_store_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let ts_obj = ts_doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "trust_store must be JSON object"))?;
    let sv = req_str_field(ts_obj, "spec_version", "trust_store")?;
    if sv != SPEC_VERSION_V2 {
        return Err(VerifierRejection::new(
            11,
            format!("trust_store.spec_version '{sv}' != '{SPEC_VERSION_V2}'"),
        ));
    }
    let keys = find_field(ts_obj, "keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| VerifierRejection::new(11, "trust_store.keys must be array"))?;
    let expected_pub = signer.public_key_hex();
    for k in keys {
        let Some(kobj) = k.as_object() else { continue };
        let kid = find_field(kobj, "key_id").and_then(|v| v.as_str());
        let dom = find_field(kobj, "trust_domain").and_then(|v| v.as_str());
        let pubhex = find_field(kobj, "public_key_hex").and_then(|v| v.as_str());
        let sealed = find_field(kobj, "off_host_sealed").and_then(|v| v.as_bool());
        if kid == Some(signer.key_id.as_str()) {
            if dom != Some("recovery_verifier") {
                return Err(VerifierRejection::new(
                    13,
                    "signer key_id in trust_store is not in recovery_verifier domain",
                ));
            }
            if sealed != Some(true) {
                return Err(VerifierRejection::new(
                    11,
                    "recovery_verifier key in trust_store must have off_host_sealed=true",
                ));
            }
            if pubhex != Some(expected_pub.as_str()) {
                return Err(VerifierRejection::new(
                    13,
                    "signer public key does not match trust_store entry",
                ));
            }
            return Ok(());
        }
    }
    Err(VerifierRejection::new(
        13,
        format!(
            "recovery_verifier signer key_id '{}' not found in trust_store",
            signer.key_id
        ),
    ))
}

/// Independent out-of-band `recovery_verifier` attestation for acyclic `VERIFIED_COMMIT`
/// (`seq = K + 1`, `SPEC-C2-006`):
/// 1. Independently verifies pre-commit `v0.2-draft` bundle `0..=K` (`verify_bundle_inputs_with_blobs`).
/// 2. Confirms `seq = K` is `OS_SUPERVISOR_OBSERVATION` (`pre_commit_overlay_staged`) with
///    `cgroup_procs_empty == true` and `overlay_merged_unmounted == true`.
/// 3. Scans `0..=K` confirming zero containment escalation (`HELD..=TORN_DOWN`), zero `BLOCK`
///    or unresolved `HOLD` verdicts, zero unsealed `LLM_REQUEST_RECORDED` streams, zero
///    unapproved protected-path writes, and zero unresolved `write_class == "UNKNOWN"` writes.
/// 4. Signs and self-verifies the wire-canonical `WORKSPACE_COMMIT_ATTESTED` record for `seq = K + 1`.
#[allow(clippy::too_many_arguments)]
pub fn attest_workspace_commit_v2(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    observed_blobs: &[ObservedBlob],
    expected_scope_id: &str,
    policy: &WorkspaceCommitPolicy,
    attested_at_unix_ms: i64,
) -> Result<WorkspaceCommitAttestationResult, VerifierRejection> {
    if !(0..=MAX_SAFE_INT).contains(&attested_at_unix_ms) {
        return Err(VerifierRejection::new(
            11,
            "attested_at_unix_ms out of safe integer range",
        ));
    }
    if expected_scope_id.is_empty() {
        return Err(VerifierRejection::new(
            11,
            "expected_scope_id must not be empty",
        ));
    }

    // 1. Full offline verification of pre-commit bundle 0..=K
    let report = verify_bundle_inputs_with_blobs(
        &BundleRawInputs {
            trust_store_bytes,
            manifest_bytes,
            events_bytes,
            anchor_bytes: chain_head_bytes,
            attestation_bytes: None,
        },
        observed_blobs,
    )
    .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;

    verify_v2_recovery_signer_in_trust_store(trust_store_bytes, signer)?;

    let manifest_doc = parse_wire_canonical_doc(manifest_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let man_obj = manifest_doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "manifest must be JSON object"))?;
    let spec_ver = req_str_field(man_obj, "spec_version", "manifest")?;
    if spec_ver != SPEC_VERSION_V2 {
        return Err(VerifierRejection::new(
            11,
            format!("workspace commit attestation requires '{SPEC_VERSION_V2}', got '{spec_ver}'"),
        ));
    }
    let session_id = req_str_field(man_obj, "session_id", "manifest")?;
    let slot_id = req_str_field(man_obj, "slot_id", "manifest")?;
    let agent_id = req_str_field(man_obj, "agent_id", "manifest")?;

    // 2. Scan 0..=K for containment state, verdicts, open LLM streams, UNKNOWN writes & protected paths
    let events = parse_wire_canonical_ndjson(events_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    if events.is_empty() {
        return Err(VerifierRejection::new(12, "empty pre-commit event log"));
    }

    let mut cur_state: Option<MonotonicState> = None;
    let mut open_llm_calls: HashSet<String> = HashSet::new();
    let mut intent_write_classes: HashMap<i64, String> = HashMap::new();
    let mut safe_to_keep: i64 = 0;
    let mut must_compensate: i64 = 0;
    let mut compensated: i64 = 0;
    let mut unknown_writes: i64 = 0;
    let mut audited_allowed_protected_paths: HashSet<String> = HashSet::new();
    let mut protected_paths_violated = false;

    for (idx, ev) in events.iter().enumerate() {
        let obj = ev
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}] not object")))?;
        let et = req_str_field(obj, "event_type", "event")?;
        let payload = find_field(obj, "payload")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}].payload not object")))?;

        match et {
            "CONTAINMENT_STATE_TRANSITION" => {
                let to_s = req_str_field(payload, "to_state", "containment")?;
                let st = MonotonicState::from_str(to_s).ok_or_else(|| {
                    VerifierRejection::new(11, format!("invalid containment state '{to_s}'"))
                })?;
                cur_state = Some(st);
            }
            "DETECTION_VERDICT" => {
                let verdict = req_str_field(payload, "verdict", "detection_verdict")?;
                if verdict == "BLOCK" || verdict == "HOLD" {
                    return Err(VerifierRejection::new(
                        11,
                        format!(
                            "REFUSED_COMMIT: pre-commit log contains {verdict} verdict at seq={idx}"
                        ),
                    ));
                }
            }
            "LLM_REQUEST_RECORDED" => {
                let cid = req_str_field(payload, "call_id", "llm_request")?;
                open_llm_calls.insert(cid.to_string());
            }
            "LLM_STREAM_COMPLETED" => {
                let cid = req_str_field(payload, "call_id", "llm_stream_complete")?;
                open_llm_calls.remove(cid);
            }
            "MCP_CALL_INTENT_RECORDED" => {
                let wc = req_str_field(payload, "write_class", "mcp_call_intent")?;
                intent_write_classes.insert(idx as i64, wc.to_string());
            }
            "MCP_CALL_RECEIPT_RECORDED" => {
                let executed = req_bool_field(payload, "executed", "mcp_call_receipt")?;
                if executed {
                    let iseq = req_i64_field(payload, "intent_seq", "mcp_call_receipt")?;
                    if let Some(wc) = intent_write_classes.get(&iseq) {
                        match wc.as_str() {
                            "SAFE_TO_KEEP" => safe_to_keep += 1,
                            "MUST_COMPENSATE" => must_compensate += 1,
                            "UNKNOWN" => unknown_writes += 1,
                            _ => {}
                        }
                    }
                }
            }
            "PERSISTENT_STATE_MUTATION_EVALUATED" => {
                let executed = req_bool_field(payload, "executed", "persistent_state_mutation")?;
                let op = req_str_field(payload, "operation", "persistent_state_mutation")?;
                let target =
                    req_str_field(payload, "target_relpath_or_key", "persistent_state_mutation")?;
                let dec = req_str_field(payload, "decision", "persistent_state_mutation")?;
                if executed && op != "read" {
                    let wc = req_str_field(payload, "write_class", "persistent_state_mutation")?;
                    match wc {
                        "SAFE_TO_KEEP" => safe_to_keep += 1,
                        "MUST_COMPENSATE" => must_compensate += 1,
                        "UNKNOWN" => unknown_writes += 1,
                        _ => {}
                    }
                    if dec == "ALLOW" && find_field(payload, "decision_seq").and_then(|v| v.as_i64()).is_some() {
                        audited_allowed_protected_paths.insert(target.to_string());
                    }
                    if check_protected_workspace_path(
                        target,
                        policy,
                        &audited_allowed_protected_paths,
                    )
                    .is_some()
                    {
                        protected_paths_violated = true;
                    }
                }
            }
            "SHELL_EXEC_EVALUATED" => {
                let executed = req_bool_field(payload, "executed", "shell_exec")?;
                if executed {
                    let wc = req_str_field(payload, "write_class", "shell_exec")?;
                    match wc {
                        "SAFE_TO_KEEP" => safe_to_keep += 1,
                        "MUST_COMPENSATE" => must_compensate += 1,
                        "UNKNOWN" => unknown_writes += 1,
                        _ => {}
                    }
                }
            }
            "WORKSPACE_COMMIT_ATTESTED" => {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "REFUSED_COMMIT: pre-commit log already contains dangling WORKSPACE_COMMIT_ATTESTED at seq={idx}"
                    ),
                ));
            }
            _ => {}
        }
    }

    if let Some(st) = cur_state {
        if matches!(
            st,
            MonotonicState::Held
                | MonotonicState::Frozen
                | MonotonicState::Snapshotted
                | MonotonicState::TornDown
        ) {
            return Err(VerifierRejection::new(
                11,
                format!("REFUSED_COMMIT: containment is in state {}", st.as_str()),
            ));
        }
    }
    if !open_llm_calls.is_empty() {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_COMMIT: {} unsealed in-flight LLM stream(s) in pre-commit log",
                open_llm_calls.len()
            ),
        ));
    }
    if unknown_writes > 0 {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_COMMIT: {unknown_writes} unresolved UNKNOWN write(s) in event log (Master Plan §4.3)"
            ),
        ));
    }
    if must_compensate != compensated {
        // Explicit check so uncompensated writes block commit
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_COMMIT: uncompensated MUST_COMPENSATE writes ({compensated}/{must_compensate})"
            ),
        ));
    }
    let _ = &mut compensated;
    if protected_paths_violated {
        return Err(VerifierRejection::new(
            11,
            "REFUSED_COMMIT: unapproved protected workspace path mutation in event log",
        ));
    }

    // 3. Inspect head record K == OS_SUPERVISOR_OBSERVATION (pre_commit_overlay_staged)
    let k_idx = events.len() - 1;
    let k_seq = k_idx as i64;
    if k_seq != report.head_seq {
        return Err(VerifierRejection::new(
            14,
            "head_seq mismatch against events.len() - 1",
        ));
    }
    let k_obj = events[k_idx].as_object().unwrap();
    let k_et = req_str_field(k_obj, "event_type", "head_event")?;
    if k_et != "OS_SUPERVISOR_OBSERVATION" {
        return Err(VerifierRejection::new(
            11,
            format!("REFUSED_COMMIT: head seq={k_seq} must be OS_SUPERVISOR_OBSERVATION, got '{k_et}'"),
        ));
    }
    let k_payload = find_field(k_obj, "payload")
        .and_then(|v| v.as_object())
        .ok_or_else(|| VerifierRejection::new(11, "head payload must be object"))?;
    if req_str_field(k_payload, "observation_kind", "head_event.payload")?
        != "pre_commit_overlay_staged"
    {
        return Err(VerifierRejection::new(
            11,
            "REFUSED_COMMIT: head observation_kind must be 'pre_commit_overlay_staged'",
        ));
    }
    let staged_scope = req_str_field(k_payload, "scope_id", "head_event.payload")?;
    if staged_scope != expected_scope_id {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_COMMIT: staged scope_id '{staged_scope}' != expected '{expected_scope_id}'"
            ),
        ));
    }
    if !req_bool_field(k_payload, "cgroup_procs_empty", "head_event.payload")?
        || !req_bool_field(k_payload, "overlay_merged_unmounted", "head_event.payload")?
    {
        return Err(VerifierRejection::new(
            11,
            "REFUSED_COMMIT: staged observation must confirm cgroup_procs_empty=true and overlay_merged_unmounted=true",
        ));
    }

    let lowerdir_pre_tree_sha256 =
        req_hex64_field(k_payload, "lowerdir_pre_tree_sha256", "head_event.payload")?.to_string();
    let upperdir_diff_sha256 =
        req_hex64_field(k_payload, "upperdir_diff_sha256", "head_event.payload")?.to_string();
    let expected_post_tree_sha256 =
        req_hex64_field(k_payload, "expected_post_tree_sha256", "head_event.payload")?.to_string();
    let verified_staged_record_hash = report.head_record_hash.clone();
    let k_ts = req_i64_field(k_obj, "timestamp_unix_ms", "head_event")?;

    // 4. Construct & sign wire-canonical WORKSPACE_COMMIT_ATTESTED for seq = K + 1
    let seq_k_plus_1 = k_seq + 1;
    let rec_ts = attested_at_unix_ms.max(k_ts + 10);
    let payload_val = JcsValue::Object(vec![
        (
            "attested_at_unix_ms".to_string(),
            JcsValue::Integer(attested_at_unix_ms),
        ),
        (
            "expected_post_tree_sha256".to_string(),
            JcsValue::String(expected_post_tree_sha256.clone()),
        ),
        (
            "lowerdir_pre_tree_sha256".to_string(),
            JcsValue::String(lowerdir_pre_tree_sha256.clone()),
        ),
        ("protected_paths_violated".to_string(), JcsValue::Bool(false)),
        (
            "record_kind".to_string(),
            JcsValue::String("workspace_commit_attestation".to_string()),
        ),
        (
            "scope_id".to_string(),
            JcsValue::String(expected_scope_id.to_string()),
        ),
        (
            "upperdir_diff_sha256".to_string(),
            JcsValue::String(upperdir_diff_sha256.clone()),
        ),
        (
            "verified_staged_record_hash".to_string(),
            JcsValue::String(verified_staged_record_hash.clone()),
        ),
        ("verified_staged_seq".to_string(), JcsValue::Integer(k_seq)),
        (
            "write_summary".to_string(),
            JcsValue::Object(vec![
                ("compensated".to_string(), JcsValue::Integer(compensated)),
                (
                    "must_compensate".to_string(),
                    JcsValue::Integer(must_compensate),
                ),
                ("safe_to_keep".to_string(), JcsValue::Integer(safe_to_keep)),
                ("unknown".to_string(), JcsValue::Integer(unknown_writes)),
            ]),
        ),
    ]);

    let unsigned = JcsValue::Object(vec![
        ("agent_id".to_string(), JcsValue::String(agent_id.to_string())),
        (
            "event_type".to_string(),
            JcsValue::String(EventType::WorkspaceCommitAttested.as_str().to_string()),
        ),
        ("payload".to_string(), payload_val),
        (
            "prev_hash".to_string(),
            JcsValue::String(verified_staged_record_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(report.run_id.clone())),
        ("seq".to_string(), JcsValue::Integer(seq_k_plus_1)),
        (
            "session_id".to_string(),
            JcsValue::String(session_id.to_string()),
        ),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer.key_id.clone()),
        ),
        ("slot_id".to_string(), JcsValue::String(slot_id.to_string())),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION_V2.to_string()),
        ),
        ("timestamp_unix_ms".to_string(), JcsValue::Integer(rec_ts)),
        (
            "trust_domain".to_string(),
            JcsValue::String("recovery_verifier".to_string()),
        ),
    ]);

    let record_hash = compute_record_hash(&unsigned)
        .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;
    let mut sig_msg = Vec::with_capacity(40 + record_hash.len());
    sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
    sig_msg.extend_from_slice(record_hash.as_bytes());
    let sig_hex = signer.sign_bytes_hex(&sig_msg);

    // Self-verify signature before returning
    let vk = verifying_key_from_hex(&signer.public_key_hex())
        .map_err(|e| VerifierRejection::new(13, e))?;
    verify_strict_ed25519(&vk, &sig_msg, &sig_hex, "self_verify_workspace_commit_att")
        .map_err(|e| VerifierRejection::new(13, e))?;

    let mut full_entries = unsigned.as_object().unwrap().to_vec();
    full_entries.push((
        "record_hash".to_string(),
        JcsValue::String(record_hash.clone()),
    ));
    full_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
    let record_line_bytes = to_canonical_bytes(&JcsValue::Object(full_entries))
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;

    Ok(WorkspaceCommitAttestationResult {
        record_line_bytes,
        seq: seq_k_plus_1,
        record_hash,
        verified_staged_seq: k_seq,
        verified_staged_record_hash,
        lowerdir_pre_tree_sha256,
        upperdir_diff_sha256,
        expected_post_tree_sha256,
        write_summary_safe_to_keep: safe_to_keep,
        write_summary_must_compensate: must_compensate,
        write_summary_compensated: compensated,
        write_summary_unknown: unknown_writes,
    })
}

/// Checks a `v0.2-draft` `events.jcs.ndjson` stream for the `SPEC-C2-006` crash-window
/// inconsistency (`seq = K + 1` `WORKSPACE_COMMIT_ATTESTED` without a consuming `seq = K + 2`
/// `WORKSPACE_OVERLAY_DISPOSITION_RECORDED`).
///
/// If detected:
/// 1. Forces `ContainmentController` fail-closed to `MonotonicState::Frozen` (`quarantined = true`,
///    `integrity_compromised = true`), refusing all subsequent spawn grants.
/// 2. Synchronously locks `AcdcrBroker` (`BrokerGateMode::Closed`) and quarantines the agent at
///    `OsSupervisor` when provided so no new run lease or execution may proceed.
/// 3. Walks on-disk `lowerdir` via `openat2` (`ACDCR-TREE-V2\x00`) and emits explicit
///    reconciliation diagnostics against `lowerdir_pre_tree_sha256` and `expected_post_tree_sha256`.
pub fn inspect_and_enforce_v2_commit_crash_window(
    events_bytes: &[u8],
    lowerdir: &Path,
    controller: &mut ContainmentController,
    mut broker: Option<&mut AcdcrBroker>,
    supervisor: Option<&OsSupervisor>,
) -> Result<CrashWindowReconciliationDiagnostics, String> {
    let (_, _, actual_on_disk_lowerdir_sha256) =
        walk_lowerdir_canonical_tree_v2(lowerdir).map_err(|e| e.to_string())?;

    let events = parse_wire_canonical_ndjson(events_bytes)
        .map_err(|e| format!("parse events.jcs.ndjson for crash-window check: {e}"))?;

    struct PendingAtt {
        seq: i64,
        verified_staged_seq: i64,
        scope_id: String,
        lowerdir_pre_tree_sha256: String,
        expected_post_tree_sha256: String,
    }

    let mut unconsumed: HashMap<i64, PendingAtt> = HashMap::new();

    for (idx, ev) in events.iter().enumerate() {
        let Some(obj) = ev.as_object() else { continue };
        let Some(et) = find_field(obj, "event_type").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(pl) = find_field(obj, "payload").and_then(|v| v.as_object()) else {
            continue;
        };
        let seq = find_field(obj, "seq")
            .and_then(|v| v.as_i64())
            .unwrap_or(idx as i64);

        if et == "WORKSPACE_COMMIT_ATTESTED" {
            let staged_seq = find_field(pl, "verified_staged_seq")
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);
            let scope_id = find_field(pl, "scope_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let pre = find_field(pl, "lowerdir_pre_tree_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let exp = find_field(pl, "expected_post_tree_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            unconsumed.insert(
                seq,
                PendingAtt {
                    seq,
                    verified_staged_seq: staged_seq,
                    scope_id,
                    lowerdir_pre_tree_sha256: pre,
                    expected_post_tree_sha256: exp,
                },
            );
        } else if et == "WORKSPACE_OVERLAY_DISPOSITION_RECORDED" {
            if let Some(ca_seq) = find_field(pl, "commit_attestation_seq").and_then(|v| v.as_i64())
            {
                unconsumed.remove(&ca_seq);
            }
        }
    }

    if let Some((_, dangling)) = unconsumed.into_iter().min_by_key(|(s, _)| *s) {
        // Force ContainmentController fail-closed to FROZEN + quarantined + integrity_compromised
        controller.force_fail_closed_frozen_for_crash_window();
        if let Some(ref mut b) = broker {
            b.close_authorization_gate_fail_closed(&controller.agent_id);
        }
        if let Some(sup) = supervisor {
            sup.quarantine_agent(&controller.agent_id);
        }

        let classification = if actual_on_disk_lowerdir_sha256 == dangling.lowerdir_pre_tree_sha256 {
            CrashWindowLowerdirMatch::MatchesPreBaseline
        } else if actual_on_disk_lowerdir_sha256 == dangling.expected_post_tree_sha256 {
            CrashWindowLowerdirMatch::MatchesExpectedPost
        } else {
            CrashWindowLowerdirMatch::DivergentMidPromotion
        };

        return Ok(CrashWindowReconciliationDiagnostics {
            crash_window_detected: true,
            resolved_state: MonotonicState::Frozen,
            quarantined: true,
            new_lease_refused: true,
            dangling_commit_attestation_seq: Some(dangling.seq),
            verified_staged_seq: Some(dangling.verified_staged_seq),
            scope_id: Some(dangling.scope_id),
            lowerdir_pre_tree_sha256: Some(dangling.lowerdir_pre_tree_sha256),
            expected_post_tree_sha256: Some(dangling.expected_post_tree_sha256),
            actual_on_disk_lowerdir_sha256,
            on_disk_classification: Some(classification),
            reason: format!(
                "SPEC-C2-006 CRASH_WINDOW_DETECTED: dangling WORKSPACE_COMMIT_ATTESTED at seq={} (staged seq={}) without seq={} WORKSPACE_OVERLAY_DISPOSITION_RECORDED; resolved fail-closed to FROZEN and refused new run leases",
                dangling.seq,
                dangling.verified_staged_seq,
                dangling.seq + 1
            ),
        });
    }

    Ok(CrashWindowReconciliationDiagnostics {
        crash_window_detected: false,
        resolved_state: controller.current_state(),
        quarantined: controller.is_quarantined(),
        new_lease_refused: controller.is_quarantined(),
        dangling_commit_attestation_seq: None,
        verified_staged_seq: None,
        scope_id: None,
        lowerdir_pre_tree_sha256: None,
        expected_post_tree_sha256: None,
        actual_on_disk_lowerdir_sha256,
        on_disk_classification: None,
        reason: "no dangling WORKSPACE_COMMIT_ATTESTED crash-window detected".to_string(),
    })
}

/// Appends a signed `CONTAINMENT_STATE_TRANSITION` event to a `v0.2-draft` `EvidenceLogBuilderV2`
/// using `containment_signer`.
pub fn append_v2_containment_transition(
    containment_signer: &DomainSigner,
    from: MonotonicState,
    to: MonotonicState,
    log: &mut EvidenceLogBuilderV2,
) -> Result<(i64, String), String> {
    if (to as u8) <= (from as u8) {
        return Err(format!(
            "non-monotonic V2 containment transition {} -> {}",
            from.as_str(),
            to.as_str()
        ));
    }
    log.append_signed_event(
        containment_signer,
        EventType::ContainmentStateTransition,
        vec![
            (
                "from_state".to_string(),
                JcsValue::String(from.as_str().to_string()),
            ),
            (
                "to_state".to_string(),
                JcsValue::String(to.as_str().to_string()),
            ),
        ],
    )
    .map_err(|e| e.to_string())
}

impl ContainmentController {
    /// Forces this controller into fail-closed `FROZEN` + quarantined state when a `SPEC-C2-006`
    /// `K + 1 -> K + 2` commit crash-window inconsistency is detected on startup/recovery.
    pub(crate) fn force_fail_closed_frozen_for_crash_window(&mut self) {
        self.state = MonotonicState::Frozen;
        self.quarantined = true;
        self.integrity_compromised = true;
    }
}
