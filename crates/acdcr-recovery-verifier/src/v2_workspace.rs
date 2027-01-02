// SPDX-License-Identifier: Apache-2.0
//! V2.0 Class 2 Acyclic Workspace Commit Attestation (`seq = K -> K + 1 -> K + 2`) &
//! Crash-Window Fail-Closed Reconciliation (`RFC-0010` / `ACDCR-SPEC-12` `SPEC-C2-005..006`).

use crate::{
    acquire_exclusive_registry_lock, append_recovery_op_durable, check_regular_file_existence,
    compute_pre_recovery_bundle_sha256, read_bounded_regular_file_strict, verify_strict_ed25519,
    verifying_key_from_hex, ContainmentController, MonotonicState, RecoveryOpsRecord,
    VerifierRejection, CONSUMED_RECOVERIES_FILE,
};
use acdcr_broker::AcdcrBroker;
use acdcr_custody::{validate_local_seed_assurance, CustodyKeyRegistry};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::{
    compute_record_hash, verify_bundle_inputs_with_blobs, BundleRawInputs, EventType,
    ObservedBlob, TrustDomain, SPEC_VERSION, SPEC_VERSION_V2, SPEC_VERSION_V3,
};
use acdcr_jcs::{
    parse_wire_canonical_doc, parse_wire_canonical_ndjson, to_canonical_bytes, JcsValue,
    MAX_ENCODED_NDJSON_BYTES, MAX_SAFE_INT,
};
use acdcr_supervisor::{
    check_protected_workspace_path, walk_lowerdir_canonical_tree_v2, OsSupervisor,
    WorkspaceCommitPolicy,
};
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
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

fn is_v2_or_v3_spec(sv: &str) -> bool {
    sv == SPEC_VERSION_V2 || sv == SPEC_VERSION_V3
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
    if !is_v2_or_v3_spec(sv) {
        return Err(VerifierRejection::new(
            11,
            format!("trust_store.spec_version '{sv}' must be '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}'"),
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
    if !is_v2_or_v3_spec(spec_ver) {
        return Err(VerifierRejection::new(
            11,
            format!(
                "workspace commit attestation requires '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}', got '{spec_ver}'"
            ),
        ));
    }
    let is_v3 = spec_ver == SPEC_VERSION_V3;
    let session_id = req_str_field(man_obj, "session_id", "manifest")?;
    let slot_id = req_str_field(man_obj, "slot_id", "manifest")?;
    let agent_id = req_str_field(man_obj, "agent_id", "manifest")?;

    // 2. Scan 0..=K for containment state, verdicts, open LLM streams, UNKNOWN writes,
    //    protected paths, and (v0.3-draft) policy_authority commit_review_policy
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
    let mut active_commit_review_policy: Option<(bool, Option<i64>, Option<i64>)> = None;

    for (idx, ev) in events.iter().enumerate() {
        let obj = ev
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}] not object")))?;
        let et = req_str_field(obj, "event_type", "event")?;
        let payload = find_field(obj, "payload")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}].payload not object")))?;

        match et {
            "CAPABILITY_CONTRACT_BOUND" if is_v3 => {
                if let Some(pol) = find_field(payload, "commit_review_policy")
                    .and_then(|v| v.as_object())
                {
                    let allow_auto = req_bool_field(
                        pol,
                        "allow_auto_commit",
                        "capability_contract.commit_review_policy",
                    )?;
                    let max_files = match find_field(pol, "require_human_approval_above_files") {
                        Some(JcsValue::Null) | None => None,
                        Some(v) => Some(v.as_i64().ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                "commit_review_policy.require_human_approval_above_files must be int/null",
                            )
                        })?),
                    };
                    let max_bytes = match find_field(pol, "require_human_approval_above_bytes") {
                        Some(JcsValue::Null) | None => None,
                        Some(v) => Some(v.as_i64().ok_or_else(|| {
                            VerifierRejection::new(
                                11,
                                "commit_review_policy.require_human_approval_above_bytes must be int/null",
                            )
                        })?),
                    };
                    active_commit_review_policy = Some((allow_auto, max_files, max_bytes));
                }
            }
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

    // v0.3-draft (`ACDCR-SPEC-13` `SPEC-REV-004..005`): validate review_decision & policy thresholds
    let v3_review_binding: Option<(String, String)> = if is_v3 {
        let rev_dec = req_str_field(k_payload, "review_decision", "head_event.payload")?;
        let staged_diff_sha =
            req_hex64_field(k_payload, "staged_diff_sha256", "head_event.payload")?.to_string();
        let staged_files =
            req_i64_field(k_payload, "staged_modified_files_count", "head_event.payload")?;
        let staged_bytes =
            req_i64_field(k_payload, "staged_modified_bytes", "head_event.payload")?;
        if rev_dec == "HUMAN_REJECTED" {
            return Err(VerifierRejection::new(
                11,
                "REFUSED_COMMIT: seq=K pre_commit_overlay_staged has review_decision='HUMAN_REJECTED' (SPEC-REV-005)",
            ));
        }
        if rev_dec != "HUMAN_APPROVED" && rev_dec != "AUTO_COMMIT" {
            return Err(VerifierRejection::new(
                11,
                format!("REFUSED_COMMIT: invalid review_decision '{rev_dec}'"),
            ));
        }
        if rev_dec == "AUTO_COMMIT" {
            if let Some((allow_auto, max_files, max_bytes)) = active_commit_review_policy {
                if !allow_auto {
                    return Err(VerifierRejection::new(
                        11,
                        "REFUSED_COMMIT: AUTO_COMMIT prohibited by commit_review_policy.allow_auto_commit=false (SPEC-REV-005)",
                    ));
                }
                if let Some(mf) = max_files {
                    if staged_files > mf {
                        return Err(VerifierRejection::new(
                            11,
                            format!(
                                "REFUSED_COMMIT: AUTO_COMMIT staged_modified_files_count ({staged_files}) exceeds require_human_approval_above_files ({mf})"
                            ),
                        ));
                    }
                }
                if let Some(mb) = max_bytes {
                    if staged_bytes > mb {
                        return Err(VerifierRejection::new(
                            11,
                            format!(
                                "REFUSED_COMMIT: AUTO_COMMIT staged_modified_bytes ({staged_bytes}) exceeds require_human_approval_above_bytes ({mb})"
                            ),
                        ));
                    }
                }
            }
        }
        Some((staged_diff_sha, rev_dec.to_string()))
    } else {
        None
    };

    // 4. Construct & sign wire-canonical WORKSPACE_COMMIT_ATTESTED for seq = K + 1
    let seq_k_plus_1 = k_seq + 1;
    let rec_ts = attested_at_unix_ms.max(k_ts + 10);
    let mut payload_fields = vec![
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
    ];
    if let Some((ref diff_sha, _)) = v3_review_binding {
        payload_fields.push((
            "staged_diff_sha256".to_string(),
            JcsValue::String(diff_sha.clone()),
        ));
    }
    payload_fields.push((
        "upperdir_diff_sha256".to_string(),
        JcsValue::String(upperdir_diff_sha256.clone()),
    ));
    if let Some((_, ref ver_dec)) = v3_review_binding {
        payload_fields.push((
            "verified_review_decision".to_string(),
            JcsValue::String(ver_dec.clone()),
        ));
    }
    payload_fields.push((
        "verified_staged_record_hash".to_string(),
        JcsValue::String(verified_staged_record_hash.clone()),
    ));
    payload_fields.push(("verified_staged_seq".to_string(), JcsValue::Integer(k_seq)));
    payload_fields.push((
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
    ));
    let payload_val = JcsValue::Object(payload_fields);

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
            JcsValue::String(spec_ver.to_string()),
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

/// Custody-registry-enforced variant of `attest_workspace_commit_v2` (`SPEC-CUST-004..006`):
/// rejects retired, expired, wrong-domain, or revoked `recovery_verifier` seeds before signing
/// `WORKSPACE_COMMIT_ATTESTED` at `seq = K + 1`.
#[allow(clippy::too_many_arguments)]
pub fn attest_workspace_commit_v2_with_registry(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    observed_blobs: &[ObservedBlob],
    expected_scope_id: &str,
    policy: &WorkspaceCommitPolicy,
    attested_at_unix_ms: i64,
    registry: &CustodyKeyRegistry,
    containment_epoch: i64,
    now_unix_ms: i64,
) -> Result<WorkspaceCommitAttestationResult, VerifierRejection> {
    if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
        return Err(VerifierRejection::new(
            11,
            "now_unix_ms out of safe integer range",
        ));
    }
    CustodyKeyRegistry::verify_monotonic_update(registry, registry)
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    let entry_now = registry
        .authorize_active_signer(
            signer,
            TrustDomain::RecoveryVerifier,
            containment_epoch,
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
            containment_epoch,
            attested_at_unix_ms,
        )
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;
    validate_local_seed_assurance(
        entry_att.custody_assurance_tier,
        entry_att.hardware_backed,
        entry_att.genuinely_off_host,
    )
    .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    attest_workspace_commit_v2(
        signer,
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        chain_head_bytes,
        observed_blobs,
        expected_scope_id,
        policy,
        attested_at_unix_ms,
    )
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

    /// Completes a cryptographically verified V2.0 `TORN_DOWN -> RECOVERED` transition using a
    /// separate-process `V2RecoveryAuthorization` signed by `recovery_verifier` (`SPEC-REC-001..008`,
    /// `ACDCR-SPEC-12`). Enforces durable anti-replay in `consumed_recoveries.jcs.ndjson`, verifies
    /// fencing & chain-head binding, appends the `recovery_verifier`-signed `RECOVERY_ATTESTATION`
    /// event (`seq = pre_head_seq + 1`), and atomically commits `TORN_DOWN -> RECOVERED`
    /// (`seq = pre_head_seq + 2`).
    #[allow(clippy::too_many_arguments)]
    pub fn complete_verified_recovery_v2(
        &mut self,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
        expected_session_id: &str,
        expected_run_id: &str,
        expected_slot_id: &str,
        expected_pre_head_seq: i64,
        expected_pre_head_hash: &str,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<V2RecoveryAuthorization, String> {
        if self.integrity_compromised || !self.registered {
            return Err(
                "INTEGRITY_COMPROMISED: cannot complete V2 recovery on unregistered or integrity-compromised controller"
                    .to_string(),
            );
        }
        if self.state != MonotonicState::TornDown
            || self.persisted_ledger_state != Some(MonotonicState::TornDown)
        {
            return Err(format!(
                "MONOTONICITY_VIOLATION: complete_verified_recovery_v2 requires durable TORN_DOWN state, got {:?} (persisted={:?})",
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

        let parsed = parse_and_verify_v2_recovery_authorization(
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )
        .map_err(|e| e.reason)?;

        if parsed.containment_epoch != self.containment_epoch {
            return Err(format!(
                "FENCING_MISMATCH: auth.containment_epoch ({}) != controller containment_epoch ({})",
                parsed.containment_epoch, self.containment_epoch
            ));
        }
        if parsed.original_agent_id != self.agent_id {
            return Err(format!(
                "AGENT_MISMATCH: auth.original_agent_id '{}' != controller '{}'",
                parsed.original_agent_id, self.agent_id
            ));
        }
        if parsed.session_id != expected_session_id
            || parsed.run_id != expected_run_id
            || parsed.slot_id != expected_slot_id
        {
            return Err(format!(
                "SESSION_SLOT_MISMATCH: auth=({},{},{}) != expected=({expected_session_id},{expected_run_id},{expected_slot_id})",
                parsed.session_id, parsed.run_id, parsed.slot_id
            ));
        }
        if parsed.pre_recovery_head_seq != expected_pre_head_seq
            || parsed.pre_recovery_head_record_hash != expected_pre_head_hash
            || log.current_seq() != Some(expected_pre_head_seq)
            || log.head_record_hash() != expected_pre_head_hash
        {
            return Err(format!(
                "HEAD_MISMATCH: expected ({expected_pre_head_seq}, {expected_pre_head_hash}), auth=({}, {}), log=({:?}, {})",
                parsed.pre_recovery_head_seq,
                parsed.pre_recovery_head_record_hash,
                log.current_seq(),
                log.head_record_hash()
            ));
        }
        if parsed.write_summary_unknown != 0
            || parsed.write_summary_compensated != parsed.write_summary_must_compensate
        {
            return Err(
                "UNRESOLVED_WRITES: V2 recovery requires unknown==0 and compensated==must_compensate"
                    .to_string(),
            );
        }

        // Anti-replay check and durable commit in consumed_recoveries.jcs.ndjson
        let consumed_path = self.state_dir.join(CONSUMED_RECOVERIES_FILE);
        let _lock = acquire_exclusive_registry_lock(&consumed_path)?;
        let auth_sha256 = hex::encode(Sha256::digest(auth_jcs_bytes));
        if check_regular_file_existence(&consumed_path)? {
            let raw = read_bounded_regular_file_strict(&consumed_path, MAX_ENCODED_NDJSON_BYTES)?;
            let existing = parse_v2_recovery_ops_ndjson(&raw).map_err(|e| e.reason)?;
            for rec in &existing {
                if rec.recovery_operation_id == parsed.recovery_operation_id {
                    return Err(format!(
                        "REPLAY_REFUSED: recovery_operation_id '{}' already consumed",
                        parsed.recovery_operation_id
                    ));
                }
                if rec.authorization_sha256 == auth_sha256 {
                    return Err(format!(
                        "REPLAY_REFUSED: authorization_sha256 '{auth_sha256}' already consumed"
                    ));
                }
                if rec.new_run_lease_id == parsed.new_run_lease_id {
                    return Err(format!(
                        "REPLAY_REFUSED: new_run_lease_id '{}' already consumed",
                        parsed.new_run_lease_id
                    ));
                }
                if rec.fresh_runtime_id == parsed.fresh_runtime_id {
                    return Err(format!(
                        "REPLAY_REFUSED: fresh_runtime_id '{}' already consumed",
                        parsed.fresh_runtime_id
                    ));
                }
            }
        }

        // Verify the embedded recovery_verifier-signed in-log RECOVERY_ATTESTATION record
        verify_v2_in_log_recovery_record(
            parsed.in_log_attestation_line.as_bytes(),
            log.spec_version(),
            trusted_recovery_key_id,
            trusted_recovery_vk,
            expected_session_id,
            expected_run_id,
            expected_slot_id,
            &self.agent_id,
            expected_pre_head_seq + 1,
            expected_pre_head_hash,
        )?;

        let consumed_rec = RecoveryOpsRecord {
            spec_version: parsed.spec_version.clone(),
            recovery_operation_id: parsed.recovery_operation_id.clone(),
            original_agent_id: parsed.original_agent_id.clone(),
            pre_recovery_run_id: parsed.run_id.clone(),
            fresh_runtime_id: parsed.fresh_runtime_id.clone(),
            fencing_generation: parsed.containment_epoch,
            pre_recovery_bundle_sha256: parsed.pre_recovery_bundle_sha256.clone(),
            authorization_sha256: auth_sha256,
            new_run_lease_id: parsed.new_run_lease_id.clone(),
            recorded_at_unix_ms: now_ms,
        };
        append_recovery_op_durable(&consumed_path, &consumed_rec)?;

        // Append recovery_verifier-signed RECOVERY_ATTESTATION (seq = pre_head_seq + 1)
        log.append_presigned_record_line(parsed.in_log_attestation_line.as_bytes())
            .map_err(|e| e.to_string())?;

        // Advance ContainmentController TORN_DOWN -> RECOVERED (seq = pre_head_seq + 2)
        let raw_events = log.raw_events_bytes().to_vec();
        self.commit_state_transition_with(
            MonotonicState::Recovered,
            &raw_events,
            |signer, event_type, payload| {
                log.append_signed_event(signer, event_type, payload)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
        )?;
        self.quarantined = false;

        Ok(parsed)
    }
}

// ---------------------------------------------------------------------------
// V2.0 Separate-Process Recovery Authorization & 19-Field Attestation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct V2RecoveryRequest {
    pub recovery_operation_id: String,
    pub fresh_runtime_id: String,
    pub containment_epoch: i64,
    pub restored_baseline_hash: String,
    pub baseline_created_seq: i64,
    pub new_run_lease_id: String,
    pub gated_initial_actions_count: i64,
    pub quarantined_input_hashes: Vec<String>,
    pub attested_at_unix_ms: i64,
}

impl V2RecoveryRequest {
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let obj = JcsValue::Object(vec![
            (
                "attested_at_unix_ms".to_string(),
                JcsValue::Integer(self.attested_at_unix_ms),
            ),
            (
                "baseline_created_seq".to_string(),
                JcsValue::Integer(self.baseline_created_seq),
            ),
            (
                "containment_epoch".to_string(),
                JcsValue::Integer(self.containment_epoch),
            ),
            (
                "fresh_runtime_id".to_string(),
                JcsValue::String(self.fresh_runtime_id.clone()),
            ),
            (
                "gated_initial_actions_count".to_string(),
                JcsValue::Integer(self.gated_initial_actions_count),
            ),
            (
                "new_run_lease_id".to_string(),
                JcsValue::String(self.new_run_lease_id.clone()),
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
                "restored_baseline_hash".to_string(),
                JcsValue::String(self.restored_baseline_hash.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION_V2.to_string()),
            ),
        ]);
        let mut out = to_canonical_bytes(&obj).map_err(|e| e.to_string())?;
        out.push(b'\n');
        Ok(out)
    }

    pub fn parse_strict(bytes: &[u8]) -> Result<Self, VerifierRejection> {
        let doc = parse_wire_canonical_doc(bytes)
            .map_err(|e| VerifierRejection::new(10, format!("v2 recovery request JCS error: {e}")))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, "v2 recovery request must be JSON object"))?;
        let sv = req_str_field(obj, "spec_version", "v2_recovery_request")?;
        if !is_v2_or_v3_spec(sv) {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "v2_recovery_request.spec_version '{sv}' must be '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}'"
                ),
            ));
        }
        let attested_at_unix_ms = req_i64_field(obj, "attested_at_unix_ms", "v2_recovery_request")?;
        let baseline_created_seq =
            req_i64_field(obj, "baseline_created_seq", "v2_recovery_request")?;
        let containment_epoch = req_i64_field(obj, "containment_epoch", "v2_recovery_request")?;
        let gated_initial_actions_count =
            req_i64_field(obj, "gated_initial_actions_count", "v2_recovery_request")?;
        if baseline_created_seq < -1 {
            return Err(VerifierRejection::new(
                11,
                "v2_recovery_request.baseline_created_seq must be >= -1",
            ));
        }
        if containment_epoch < 0 || attested_at_unix_ms < 0 || attested_at_unix_ms > MAX_SAFE_INT {
            return Err(VerifierRejection::new(
                11,
                "v2_recovery_request epoch or timestamp out of range",
            ));
        }
        if gated_initial_actions_count < 1 {
            return Err(VerifierRejection::new(
                11,
                "v2_recovery_request.gated_initial_actions_count must be >= 1",
            ));
        }
        let q_arr = find_field(obj, "quarantined_input_hashes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                VerifierRejection::new(
                    11,
                    "v2_recovery_request.quarantined_input_hashes must be array",
                )
            })?;
        let mut q_hashes = Vec::with_capacity(q_arr.len());
        for item in q_arr {
            let s = item.as_str().ok_or_else(|| {
                VerifierRejection::new(11, "quarantined_input_hashes item must be string")
            })?;
            if s.len() != 64 || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return Err(VerifierRejection::new(
                    11,
                    "quarantined_input_hashes item must be 64-char lower hex",
                ));
            }
            q_hashes.push(s.to_string());
        }
        Ok(Self {
            recovery_operation_id: req_str_field(
                obj,
                "recovery_operation_id",
                "v2_recovery_request",
            )?
            .to_string(),
            fresh_runtime_id: req_str_field(obj, "fresh_runtime_id", "v2_recovery_request")?
                .to_string(),
            containment_epoch,
            restored_baseline_hash: req_hex64_field(
                obj,
                "restored_baseline_hash",
                "v2_recovery_request",
            )?
            .to_string(),
            baseline_created_seq,
            new_run_lease_id: req_str_field(obj, "new_run_lease_id", "v2_recovery_request")?
                .to_string(),
            gated_initial_actions_count,
            quarantined_input_hashes: q_hashes,
            attested_at_unix_ms,
        })
    }
}

#[derive(Debug, Clone)]
pub struct V2RecoveryAuthorization {
    pub spec_version: String,
    pub recovery_operation_id: String,
    pub bundle_id: String,
    pub session_id: String,
    pub run_id: String,
    pub slot_id: String,
    pub original_agent_id: String,
    pub fresh_runtime_id: String,
    pub containment_epoch: i64,
    pub pre_recovery_head_seq: i64,
    pub pre_recovery_head_record_hash: String,
    pub pre_recovery_bundle_sha256: String,
    pub restored_baseline_hash: String,
    pub workspace_disposition_sha256: String,
    pub baseline_created_seq: i64,
    pub first_tainted_seq: Option<i64>,
    pub write_summary_safe_to_keep: i64,
    pub write_summary_must_compensate: i64,
    pub write_summary_compensated: i64,
    pub write_summary_unknown: i64,
    pub prior_leases_revoked: bool,
    pub new_run_lease_id: String,
    pub gated_initial_actions_count: i64,
    pub quarantined_input_hashes: Vec<String>,
    pub in_log_attestation_line: String,
    pub attested_at_unix_ms: i64,
    pub signer_key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct V2RecoveryAuthResult {
    pub auth_jcs_bytes: Vec<u8>,
    pub authorization_sha256: String,
    pub authorization: V2RecoveryAuthorization,
    pub ops_record: RecoveryOpsRecord,
}

fn is_lower_hex_64_str(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_v2_recovery_ops_ndjson(bytes: &[u8]) -> Result<Vec<RecoveryOpsRecord>, VerifierRejection> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let vals = parse_wire_canonical_ndjson(bytes)
        .map_err(|e| VerifierRejection::new(10, format!("recovery ops NDJSON JCS error: {e}")))?;
    let mut out = Vec::with_capacity(vals.len());
    for (idx, v) in vals.iter().enumerate() {
        let obj = v.as_object().ok_or_else(|| {
            VerifierRejection::new(11, format!("recovery_ops[{idx}] must be JSON object"))
        })?;
        let sv = req_str_field(obj, "spec_version", "recovery_ops")?;
        if sv != SPEC_VERSION && !is_v2_or_v3_spec(sv) {
            return Err(VerifierRejection::new(
                11,
                format!("recovery_ops[{idx}].spec_version unsupported '{sv}'"),
            ));
        }
        out.push(RecoveryOpsRecord {
            spec_version: sv.to_string(),
            recovery_operation_id: req_str_field(obj, "recovery_operation_id", "recovery_ops")?
                .to_string(),
            original_agent_id: req_str_field(obj, "original_agent_id", "recovery_ops")?.to_string(),
            pre_recovery_run_id: req_str_field(obj, "pre_recovery_run_id", "recovery_ops")?
                .to_string(),
            fresh_runtime_id: req_str_field(obj, "fresh_runtime_id", "recovery_ops")?.to_string(),
            fencing_generation: req_i64_field(obj, "fencing_generation", "recovery_ops")?,
            pre_recovery_bundle_sha256: req_hex64_field(
                obj,
                "pre_recovery_bundle_sha256",
                "recovery_ops",
            )?
            .to_string(),
            authorization_sha256: req_hex64_field(obj, "authorization_sha256", "recovery_ops")?
                .to_string(),
            new_run_lease_id: req_str_field(obj, "new_run_lease_id", "recovery_ops")?.to_string(),
            recorded_at_unix_ms: req_i64_field(obj, "recorded_at_unix_ms", "recovery_ops")?,
        });
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn verify_v2_in_log_recovery_record(
    raw_line: &[u8],
    expected_spec_version: &str,
    expected_key_id: &str,
    trusted_recovery_vk: &VerifyingKey,
    expected_session_id: &str,
    expected_run_id: &str,
    expected_slot_id: &str,
    expected_agent_id: &str,
    expected_seq: i64,
    expected_prev_hash: &str,
) -> Result<(), String> {
    let trimmed = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
    let doc = parse_wire_canonical_doc(trimmed).map_err(|e| format!("in-log att JCS: {e}"))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| "in-log RECOVERY_ATTESTATION must be object".to_string())?;
    let gstr = |k: &str| -> Result<&str, String> {
        find_field(obj, k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("in-log RECOVERY_ATTESTATION missing '{k}'"))
    };
    if gstr("spec_version")? != expected_spec_version
        || gstr("event_type")? != "RECOVERY_ATTESTATION"
        || gstr("trust_domain")? != "recovery_verifier"
        || gstr("signer_key_id")? != expected_key_id
        || gstr("session_id")? != expected_session_id
        || gstr("run_id")? != expected_run_id
        || gstr("slot_id")? != expected_slot_id
        || gstr("agent_id")? != expected_agent_id
        || gstr("prev_hash")? != expected_prev_hash
    {
        return Err("in-log RECOVERY_ATTESTATION envelope mismatch".to_string());
    }
    let seq = find_field(obj, "seq")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "in-log RECOVERY_ATTESTATION missing seq".to_string())?;
    if seq != expected_seq {
        return Err(format!(
            "in-log RECOVERY_ATTESTATION seq {seq} != expected {expected_seq}"
        ));
    }
    let rec_hash = gstr("record_hash")?;
    let sig_hex = gstr("signature")?;
    let unsigned_entries: Vec<(String, JcsValue)> = obj
        .iter()
        .filter(|(k, _)| k != "record_hash" && k != "signature")
        .cloned()
        .collect();
    let computed_hash =
        compute_record_hash(&JcsValue::Object(unsigned_entries)).map_err(|e| e.to_string())?;
    if computed_hash != rec_hash {
        return Err("in-log RECOVERY_ATTESTATION record_hash mismatch".to_string());
    }
    let mut msg = Vec::with_capacity(40 + rec_hash.len());
    msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
    msg.extend_from_slice(rec_hash.as_bytes());
    verify_strict_ed25519(trusted_recovery_vk, &msg, sig_hex, "in_log_v2_recovery_att")
}

/// Independent out-of-band `recovery_verifier` V2.0 recovery authorization (`SPEC-REC-001..008`,
/// `ACDCR-SPEC-12`): verifies pre-recovery `v0.2-draft` `TORN_DOWN` bundle + blobs, confirms zero
/// dangling `K + 1` crash-window, confirms `ATOMIC_DISCARD` left `lowerdir` untouched, refuses any
/// unresolved `UNKNOWN` write or post-taint baseline, and returns signed `V2RecoveryAuthorization`
/// + `recovery_verifier`-signed in-log `RECOVERY_ATTESTATION` line.
#[allow(clippy::too_many_arguments)]
pub fn authorize_v2_recovery_bundle(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    observed_blobs: &[ObservedBlob],
    request_bytes: &[u8],
    existing_ops_bytes: Option<&[u8]>,
    workspace_lowerdir: Option<&Path>,
) -> Result<V2RecoveryAuthResult, VerifierRejection> {
    // 1. Offline verification of pre-recovery v0.2-draft bundle + blobs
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

    let req = V2RecoveryRequest::parse_strict(request_bytes)?;

    let man_doc = parse_wire_canonical_doc(manifest_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let man_obj = man_doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "manifest must be object"))?;
    let sv = req_str_field(man_obj, "spec_version", "manifest")?;
    if !is_v2_or_v3_spec(sv) {
        return Err(VerifierRejection::new(
            11,
            format!("V2/V3 recovery requires '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}', got '{sv}'"),
        ));
    }
    let session_id = req_str_field(man_obj, "session_id", "manifest")?.to_string();
    let slot_id = req_str_field(man_obj, "slot_id", "manifest")?.to_string();
    let agent_id = req_str_field(man_obj, "agent_id", "manifest")?.to_string();

    if req.fresh_runtime_id == agent_id || req.fresh_runtime_id == report.run_id {
        return Err(VerifierRejection::new(
            11,
            "fresh_runtime_id must differ from original agent_id and pre-recovery run_id",
        ));
    }
    if req.new_run_lease_id == report.run_id {
        return Err(VerifierRejection::new(
            11,
            "new_run_lease_id must differ from pre-recovery run_id",
        ));
    }

    // 2. Scan events 0..=head_seq for containment state, crash-window, disposition, taint & writes
    let events = parse_wire_canonical_ndjson(events_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    if events.is_empty() {
        return Err(VerifierRejection::new(12, "empty pre-recovery event log"));
    }

    let mut cur_state: Option<MonotonicState> = None;
    let mut attested_in_torn_down = false;
    let mut unconsumed_commit_atts: HashSet<i64> = HashSet::new();
    let mut latest_disposition: Option<(String, bool, String)> = None;
    let mut intent_write_classes: HashMap<i64, String> = HashMap::new();
    let mut safe_to_keep: i64 = 0;
    let mut must_compensate: i64 = 0;
    let mut compensated: i64 = 0;
    let mut unknown_writes: i64 = 0;
    let mut true_first_tainted_seq: Option<i64> = None;
    let mut quarantined_hashes: BTreeSet<String> = req.quarantined_input_hashes.iter().cloned().collect();
    let mut last_ev_ts: i64 = 0;

    let mut mark_taint = |seq: i64| {
        true_first_tainted_seq = Some(match true_first_tainted_seq {
            Some(prev) => prev.min(seq),
            None => seq,
        });
    };

    for (idx, ev) in events.iter().enumerate() {
        let obj = ev
            .as_object()
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}] not object")))?;
        let seq = req_i64_field(obj, "seq", "event")?;
        last_ev_ts = req_i64_field(obj, "timestamp_unix_ms", "event")?;
        let et = req_str_field(obj, "event_type", "event")?;
        let pl = find_field(obj, "payload")
            .and_then(|v| v.as_object())
            .ok_or_else(|| VerifierRejection::new(11, format!("event[{idx}].payload not object")))?;

        if find_field(pl, "taint_active").and_then(|v| v.as_bool()) == Some(true)
            || find_field(pl, "taint_propagated").and_then(|v| v.as_bool()) == Some(true)
            || et == "TAINT_PROPAGATION"
        {
            mark_taint(seq);
        }
        if let Some(arr) = find_field(pl, "input_taint_hashes").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(h) = item.as_str() {
                    if is_lower_hex_64_str(h) {
                        quarantined_hashes.insert(h.to_string());
                    }
                }
            }
        }

        match et {
            "CONTAINMENT_STATE_TRANSITION" => {
                let to_s = req_str_field(pl, "to_state", "containment")?;
                let st = MonotonicState::from_str(to_s).ok_or_else(|| {
                    VerifierRejection::new(11, format!("invalid containment state '{to_s}'"))
                })?;
                cur_state = Some(st);
            }
            "RECOVERY_ATTESTATION" => {
                if cur_state == Some(MonotonicState::TornDown) {
                    attested_in_torn_down = true;
                }
            }
            "WORKSPACE_COMMIT_ATTESTED" => {
                unconsumed_commit_atts.insert(seq);
            }
            "WORKSPACE_OVERLAY_DISPOSITION_RECORDED" => {
                if let Some(ca_seq) =
                    find_field(pl, "commit_attestation_seq").and_then(|v| v.as_i64())
                {
                    unconsumed_commit_atts.remove(&ca_seq);
                }
                let disp = req_str_field(pl, "disposition", "disposition")?.to_string();
                let zero = req_bool_field(pl, "lowerdir_zero_bytes_modified", "disposition")?;
                let post =
                    req_hex64_field(pl, "lowerdir_post_tree_sha256", "disposition")?.to_string();
                latest_disposition = Some((disp, zero, post));
            }
            "MCP_CALL_INTENT_RECORDED" => {
                let wc = req_str_field(pl, "write_class", "mcp_call_intent")?;
                intent_write_classes.insert(seq, wc.to_string());
            }
            "MCP_CALL_RECEIPT_RECORDED" => {
                let executed = req_bool_field(pl, "executed", "mcp_call_receipt")?;
                let res_tainted =
                    find_field(pl, "result_tainted").and_then(|v| v.as_bool()) == Some(true);
                let prov_tainted = find_field(pl, "result_provenance")
                    .and_then(|v| v.as_str())
                    .map(|p| p.starts_with("untrusted"))
                    .unwrap_or(false);
                if res_tainted || prov_tainted {
                    mark_taint(seq);
                    for k in ["result_raw_sha256", "response_sha256"] {
                        if let Some(rh) = find_field(pl, k).and_then(|v| v.as_str()) {
                            if is_lower_hex_64_str(rh) {
                                quarantined_hashes.insert(rh.to_string());
                            }
                        }
                    }
                }
                if executed {
                    let iseq = req_i64_field(pl, "intent_seq", "mcp_call_receipt")?;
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
                let executed = req_bool_field(pl, "executed", "persistent_state_mutation")?;
                let op = req_str_field(pl, "operation", "persistent_state_mutation")?;
                if executed && op != "read" {
                    let wc = req_str_field(pl, "write_class", "persistent_state_mutation")?;
                    match wc {
                        "SAFE_TO_KEEP" => safe_to_keep += 1,
                        "MUST_COMPENSATE" => must_compensate += 1,
                        "UNKNOWN" => unknown_writes += 1,
                        _ => {}
                    }
                }
            }
            "SHELL_EXEC_EVALUATED" => {
                let executed = req_bool_field(pl, "executed", "shell_exec")?;
                if executed {
                    let wc = req_str_field(pl, "write_class", "shell_exec")?;
                    match wc {
                        "SAFE_TO_KEEP" => safe_to_keep += 1,
                        "MUST_COMPENSATE" => must_compensate += 1,
                        "UNKNOWN" => unknown_writes += 1,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !unconsumed_commit_atts.is_empty() {
        return Err(VerifierRejection::new(
            11,
            "REFUSED_RECOVERY: dangling WORKSPACE_COMMIT_ATTESTED crash-window exists in pre-recovery log",
        ));
    }
    if cur_state != Some(MonotonicState::TornDown) {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_RECOVERY: pre-recovery bundle must be in terminal TORN_DOWN state, got {:?}",
                cur_state.map(|s| s.as_str())
            ),
        ));
    }
    if attested_in_torn_down {
        return Err(VerifierRejection::new(
            11,
            "REFUSED_RECOVERY: pre-recovery bundle already contains RECOVERY_ATTESTATION while TORN_DOWN",
        ));
    }

    let (disp_kind, zero_mod, disp_post_sha) = latest_disposition.ok_or_else(|| {
        VerifierRejection::new(
            11,
            "REFUSED_RECOVERY: pre-recovery bundle missing WORKSPACE_OVERLAY_DISPOSITION_RECORDED",
        )
    })?;
    if disp_kind != "ATOMIC_DISCARD" || !zero_mod {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_RECOVERY: recovery from TORN_DOWN requires ATOMIC_DISCARD with lowerdir_zero_bytes_modified=true (got {disp_kind}, zero_mod={zero_mod})"
            ),
        ));
    }
    if disp_post_sha != req.restored_baseline_hash {
        return Err(VerifierRejection::new(
            11,
            format!(
                "REFUSED_RECOVERY: restored_baseline_hash '{}' != workspace disposition lowerdir_post_tree_sha256 '{disp_post_sha}'",
                req.restored_baseline_hash
            ),
        ));
    }
    if let Some(ws_dir) = workspace_lowerdir {
        let (_, _, actual_sha) = walk_lowerdir_canonical_tree_v2(ws_dir)
            .map_err(|e| VerifierRejection::new(2, format!("walk workspace lowerdir: {e}")))?;
        if actual_sha != req.restored_baseline_hash {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "REFUSED_RECOVERY: on-disk workspace lowerdir SHA-256 '{actual_sha}' != restored_baseline_hash '{}'",
                    req.restored_baseline_hash
                ),
            ));
        }
    }

    // Master Plan §4.3: ANY unresolved UNKNOWN write MUST block RECOVERED fail-closed!
    if unknown_writes > 0 {
        return Err(VerifierRejection::new(
            11,
            format!(
                "UNRESOLVED_UNKNOWN_WRITE_BLOCKS_RECOVERY: {unknown_writes} executed write_class=UNKNOWN side effect(s) prohibit RECOVERED (SPEC-REC-001)"
            ),
        ));
    }
    if compensated != must_compensate {
        return Err(VerifierRejection::new(
            11,
            format!(
                "UNCOMPENSATED_WRITES_BLOCK_RECOVERY: compensated ({compensated}) != must_compensate ({must_compensate})"
            ),
        ));
    }
    let _ = &mut compensated;

    // SPEC-REC-001: pre-taint baseline check
    if let Some(ft) = true_first_tainted_seq {
        if req.baseline_created_seq >= ft {
            return Err(VerifierRejection::new(
                11,
                format!(
                    "POST_TAINT_BASELINE_REFUSED: baseline_created_seq ({}) >= first_tainted_seq ({ft})",
                    req.baseline_created_seq
                ),
            ));
        }
    }

    let pre_bundle_sha =
        compute_pre_recovery_bundle_sha256(manifest_bytes, events_bytes, chain_head_bytes);

    // 3. Anti-replay against existing recovery_ops_registry.jcs.ndjson
    if let Some(ops_raw) = existing_ops_bytes {
        let ops = parse_v2_recovery_ops_ndjson(ops_raw)?;
        for rec in &ops {
            if rec.recovery_operation_id == req.recovery_operation_id {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "REPLAY_REFUSED: recovery_operation_id '{}' already recorded",
                        req.recovery_operation_id
                    ),
                ));
            }
            if rec.pre_recovery_bundle_sha256 == pre_bundle_sha {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "REPLAY_REFUSED: pre_recovery_bundle_sha256 '{pre_bundle_sha}' already authorized"
                    ),
                ));
            }
            if rec.new_run_lease_id == req.new_run_lease_id {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "REPLAY_REFUSED: new_run_lease_id '{}' already issued",
                        req.new_run_lease_id
                    ),
                ));
            }
            if rec.fresh_runtime_id == req.fresh_runtime_id {
                return Err(VerifierRejection::new(
                    11,
                    format!(
                        "REPLAY_REFUSED: fresh_runtime_id '{}' already used",
                        req.fresh_runtime_id
                    ),
                ));
            }
        }
    }

    // 4. Sign in-log RECOVERY_ATTESTATION record (seq = pre_head_seq + 1)
    let in_log_seq = report.head_seq + 1;
    let in_log_ts = last_ev_ts
        .checked_add(10)
        .ok_or_else(|| VerifierRejection::new(11, "in-log attestation timestamp overflow"))?;
    let in_log_payload = JcsValue::Object(vec![
        (
            "fencing_generation".to_string(),
            JcsValue::Integer(req.containment_epoch),
        ),
        (
            "fresh_runtime_id".to_string(),
            JcsValue::String(req.fresh_runtime_id.clone()),
        ),
        (
            "original_agent_id".to_string(),
            JcsValue::String(agent_id.clone()),
        ),
        (
            "pre_recovery_bundle_sha256".to_string(),
            JcsValue::String(pre_bundle_sha.clone()),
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
            "workspace_disposition_sha256".to_string(),
            JcsValue::String(disp_post_sha.clone()),
        ),
    ]);
    let in_log_unsigned = JcsValue::Object(vec![
        ("agent_id".to_string(), JcsValue::String(agent_id.clone())),
        (
            "event_type".to_string(),
            JcsValue::String(EventType::RecoveryAttestation.as_str().to_string()),
        ),
        ("payload".to_string(), in_log_payload),
        (
            "prev_hash".to_string(),
            JcsValue::String(report.head_record_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(report.run_id.clone())),
        ("seq".to_string(), JcsValue::Integer(in_log_seq)),
        ("session_id".to_string(), JcsValue::String(session_id.clone())),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer.key_id.clone()),
        ),
        ("slot_id".to_string(), JcsValue::String(slot_id.clone())),
        (
            "spec_version".to_string(),
            JcsValue::String(sv.to_string()),
        ),
        ("timestamp_unix_ms".to_string(), JcsValue::Integer(in_log_ts)),
        (
            "trust_domain".to_string(),
            JcsValue::String("recovery_verifier".to_string()),
        ),
    ]);
    let in_log_hash = compute_record_hash(&in_log_unsigned)
        .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;
    let mut ev_sig_msg = Vec::with_capacity(40 + in_log_hash.len());
    ev_sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
    ev_sig_msg.extend_from_slice(in_log_hash.as_bytes());
    let in_log_sig = signer.sign_bytes_hex(&ev_sig_msg);
    let mut in_log_full = in_log_unsigned.as_object().unwrap().to_vec();
    in_log_full.push(("record_hash".to_string(), JcsValue::String(in_log_hash)));
    in_log_full.push(("signature".to_string(), JcsValue::String(in_log_sig)));
    let in_log_bytes = to_canonical_bytes(&JcsValue::Object(in_log_full))
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let in_log_attestation_line =
        String::from_utf8(in_log_bytes).map_err(|e| VerifierRejection::new(10, e.to_string()))?;

    // 5. Build and sign V2RecoveryAuthorization
    let q_vec: Vec<String> = quarantined_hashes.into_iter().collect();
    let ws_val = JcsValue::Object(vec![
        ("compensated".to_string(), JcsValue::Integer(compensated)),
        (
            "must_compensate".to_string(),
            JcsValue::Integer(must_compensate),
        ),
        ("safe_to_keep".to_string(), JcsValue::Integer(safe_to_keep)),
        ("unknown".to_string(), JcsValue::Integer(unknown_writes)),
    ]);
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
            "bundle_id".to_string(),
            JcsValue::String(report.bundle_id.clone()),
        ),
        (
            "containment_epoch".to_string(),
            JcsValue::Integer(req.containment_epoch),
        ),
        (
            "first_tainted_seq".to_string(),
            match true_first_tainted_seq {
                Some(s) => JcsValue::Integer(s),
                None => JcsValue::Null,
            },
        ),
        (
            "fresh_runtime_id".to_string(),
            JcsValue::String(req.fresh_runtime_id.clone()),
        ),
        (
            "gated_initial_actions_count".to_string(),
            JcsValue::Integer(req.gated_initial_actions_count),
        ),
        (
            "in_log_attestation_line".to_string(),
            JcsValue::String(in_log_attestation_line.clone()),
        ),
        (
            "new_run_lease_id".to_string(),
            JcsValue::String(req.new_run_lease_id.clone()),
        ),
        (
            "original_agent_id".to_string(),
            JcsValue::String(agent_id.clone()),
        ),
        (
            "pre_recovery_bundle_sha256".to_string(),
            JcsValue::String(pre_bundle_sha.clone()),
        ),
        (
            "pre_recovery_head_record_hash".to_string(),
            JcsValue::String(report.head_record_hash.clone()),
        ),
        (
            "pre_recovery_head_seq".to_string(),
            JcsValue::Integer(report.head_seq),
        ),
        ("prior_leases_revoked".to_string(), JcsValue::Bool(true)),
        (
            "quarantined_input_hashes".to_string(),
            JcsValue::Array(q_vec.iter().cloned().map(JcsValue::String).collect()),
        ),
        (
            "recovery_operation_id".to_string(),
            JcsValue::String(req.recovery_operation_id.clone()),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(req.restored_baseline_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(report.run_id.clone())),
        ("session_id".to_string(), JcsValue::String(session_id.clone())),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer.key_id.clone()),
        ),
        ("slot_id".to_string(), JcsValue::String(slot_id.clone())),
        (
            "spec_version".to_string(),
            JcsValue::String(sv.to_string()),
        ),
        (
            "workspace_disposition_sha256".to_string(),
            JcsValue::String(disp_post_sha.clone()),
        ),
        ("write_summary".to_string(), ws_val),
    ]);
    let unsigned_bytes = to_canonical_bytes(&unsigned_auth)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let mut auth_msg = Vec::with_capacity(48 + unsigned_bytes.len());
    auth_msg.extend_from_slice(b"ACDCR-RECOVERY-AUTH-V2\0recovery_verifier\0");
    auth_msg.extend_from_slice(&unsigned_bytes);
    let sig_hex = signer.sign_bytes_hex(&auth_msg);

    let vk = verifying_key_from_hex(&signer.public_key_hex())
        .map_err(|e| VerifierRejection::new(13, e))?;
    verify_strict_ed25519(&vk, &auth_msg, &sig_hex, "self_verify_v2_recovery_auth")
        .map_err(|e| VerifierRejection::new(13, e))?;

    let mut full_auth = unsigned_auth.as_object().unwrap().to_vec();
    full_auth.push(("signature".to_string(), JcsValue::String(sig_hex.clone())));
    let mut auth_jcs_bytes = to_canonical_bytes(&JcsValue::Object(full_auth))
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    auth_jcs_bytes.push(b'\n');
    let authorization_sha256 = hex::encode(Sha256::digest(&auth_jcs_bytes));

    let authorization = V2RecoveryAuthorization {
        spec_version: sv.to_string(),
        recovery_operation_id: req.recovery_operation_id.clone(),
        bundle_id: report.bundle_id,
        session_id,
        run_id: report.run_id.clone(),
        slot_id,
        original_agent_id: agent_id.clone(),
        fresh_runtime_id: req.fresh_runtime_id.clone(),
        containment_epoch: req.containment_epoch,
        pre_recovery_head_seq: report.head_seq,
        pre_recovery_head_record_hash: report.head_record_hash,
        pre_recovery_bundle_sha256: pre_bundle_sha.clone(),
        restored_baseline_hash: req.restored_baseline_hash,
        workspace_disposition_sha256: disp_post_sha,
        baseline_created_seq: req.baseline_created_seq,
        first_tainted_seq: true_first_tainted_seq,
        write_summary_safe_to_keep: safe_to_keep,
        write_summary_must_compensate: must_compensate,
        write_summary_compensated: compensated,
        write_summary_unknown: unknown_writes,
        prior_leases_revoked: true,
        new_run_lease_id: req.new_run_lease_id.clone(),
        gated_initial_actions_count: req.gated_initial_actions_count,
        quarantined_input_hashes: q_vec,
        in_log_attestation_line,
        attested_at_unix_ms: req.attested_at_unix_ms,
        signer_key_id: signer.key_id.clone(),
        signature: sig_hex,
    };

    let ops_record = RecoveryOpsRecord {
        spec_version: sv.to_string(),
        recovery_operation_id: req.recovery_operation_id,
        original_agent_id: agent_id,
        pre_recovery_run_id: report.run_id,
        fresh_runtime_id: req.fresh_runtime_id,
        fencing_generation: req.containment_epoch,
        pre_recovery_bundle_sha256: pre_bundle_sha,
        authorization_sha256: authorization_sha256.clone(),
        new_run_lease_id: req.new_run_lease_id,
        recorded_at_unix_ms: req.attested_at_unix_ms,
    };

    Ok(V2RecoveryAuthResult {
        auth_jcs_bytes,
        authorization_sha256,
        authorization,
        ops_record,
    })
}

/// Custody-registry-enforced variant of `authorize_v2_recovery_bundle` (`SPEC-CUST-004..006`):
/// rejects retired, expired, wrong-domain, or revoked `recovery_verifier` seeds before
/// authorizing V2 `TORN_DOWN -> RECOVERED` recovery.
#[allow(clippy::too_many_arguments)]
pub fn authorize_v2_recovery_bundle_with_registry(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    observed_blobs: &[ObservedBlob],
    request_bytes: &[u8],
    existing_ops_bytes: Option<&[u8]>,
    workspace_lowerdir: Option<&Path>,
    registry: &CustodyKeyRegistry,
    now_unix_ms: i64,
) -> Result<V2RecoveryAuthResult, VerifierRejection> {
    if !(0..=MAX_SAFE_INT).contains(&now_unix_ms) {
        return Err(VerifierRejection::new(
            11,
            "now_unix_ms out of safe integer range",
        ));
    }
    CustodyKeyRegistry::verify_monotonic_update(registry, registry)
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    let req = V2RecoveryRequest::parse_strict(request_bytes)?;

    let entry_now = registry
        .authorize_active_signer(
            signer,
            TrustDomain::RecoveryVerifier,
            req.containment_epoch,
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
            req.containment_epoch,
            req.attested_at_unix_ms,
        )
        .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;
    validate_local_seed_assurance(
        entry_att.custody_assurance_tier,
        entry_att.hardware_backed,
        entry_att.genuinely_off_host,
    )
    .map_err(|e| VerifierRejection::new(e.exit_code(), e.to_string()))?;

    authorize_v2_recovery_bundle(
        signer,
        trust_store_bytes,
        manifest_bytes,
        events_bytes,
        chain_head_bytes,
        observed_blobs,
        request_bytes,
        existing_ops_bytes,
        workspace_lowerdir,
    )
}

pub fn parse_and_verify_v2_recovery_authorization(
    auth_jcs_bytes: &[u8],
    expected_key_id: &str,
    trusted_recovery_vk: &VerifyingKey,
) -> Result<V2RecoveryAuthorization, VerifierRejection> {
    let doc = parse_wire_canonical_doc(auth_jcs_bytes)
        .map_err(|e| VerifierRejection::new(10, format!("v2 recovery auth JCS: {e}")))?;
    let obj = doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "v2 recovery auth must be object"))?;
    let sv = req_str_field(obj, "spec_version", "v2_recovery_auth")?;
    if !is_v2_or_v3_spec(sv) {
        return Err(VerifierRejection::new(
            11,
            format!(
                "v2_recovery_auth.spec_version '{sv}' must be '{SPEC_VERSION_V2}' or '{SPEC_VERSION_V3}'"
            ),
        ));
    }
    let signer_key_id = req_str_field(obj, "signer_key_id", "v2_recovery_auth")?.to_string();
    if signer_key_id != expected_key_id {
        return Err(VerifierRejection::new(
            13,
            format!("v2_recovery_auth.signer_key_id '{signer_key_id}' != '{expected_key_id}'"),
        ));
    }
    let signature = req_str_field(obj, "signature", "v2_recovery_auth")?.to_string();
    let unsigned_entries: Vec<(String, JcsValue)> = obj
        .iter()
        .filter(|(k, _)| k != "signature")
        .cloned()
        .collect();
    let unsigned_bytes = to_canonical_bytes(&JcsValue::Object(unsigned_entries))
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let mut auth_msg = Vec::with_capacity(48 + unsigned_bytes.len());
    auth_msg.extend_from_slice(b"ACDCR-RECOVERY-AUTH-V2\0recovery_verifier\0");
    auth_msg.extend_from_slice(&unsigned_bytes);
    verify_strict_ed25519(
        trusted_recovery_vk,
        &auth_msg,
        &signature,
        "v2_recovery_auth",
    )
    .map_err(|e| VerifierRejection::new(13, e))?;

    let ws_obj = find_field(obj, "write_summary")
        .and_then(|v| v.as_object())
        .ok_or_else(|| VerifierRejection::new(11, "v2_recovery_auth.write_summary not object"))?;
    let first_tainted_seq = match find_field(obj, "first_tainted_seq") {
        Some(JcsValue::Null) => None,
        Some(v) => Some(
            v.as_i64()
                .ok_or_else(|| VerifierRejection::new(11, "first_tainted_seq must be int/null"))?,
        ),
        None => {
            return Err(VerifierRejection::new(
                11,
                "v2_recovery_auth missing first_tainted_seq",
            ))
        }
    };
    let q_arr = find_field(obj, "quarantined_input_hashes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            VerifierRejection::new(11, "v2_recovery_auth.quarantined_input_hashes must be array")
        })?;
    let mut quarantined_input_hashes = Vec::with_capacity(q_arr.len());
    for item in q_arr {
        let s = item.as_str().ok_or_else(|| {
            VerifierRejection::new(11, "quarantined_input_hashes entry must be string")
        })?;
        if !is_lower_hex_64_str(s) {
            return Err(VerifierRejection::new(
                11,
                "quarantined_input_hashes entry must be 64-char hex",
            ));
        }
        quarantined_input_hashes.push(s.to_string());
    }

    Ok(V2RecoveryAuthorization {
        spec_version: sv.to_string(),
        recovery_operation_id: req_str_field(obj, "recovery_operation_id", "v2_recovery_auth")?
            .to_string(),
        bundle_id: req_str_field(obj, "bundle_id", "v2_recovery_auth")?.to_string(),
        session_id: req_str_field(obj, "session_id", "v2_recovery_auth")?.to_string(),
        run_id: req_str_field(obj, "run_id", "v2_recovery_auth")?.to_string(),
        slot_id: req_str_field(obj, "slot_id", "v2_recovery_auth")?.to_string(),
        original_agent_id: req_str_field(obj, "original_agent_id", "v2_recovery_auth")?.to_string(),
        fresh_runtime_id: req_str_field(obj, "fresh_runtime_id", "v2_recovery_auth")?.to_string(),
        containment_epoch: req_i64_field(obj, "containment_epoch", "v2_recovery_auth")?,
        pre_recovery_head_seq: req_i64_field(obj, "pre_recovery_head_seq", "v2_recovery_auth")?,
        pre_recovery_head_record_hash: req_hex64_field(
            obj,
            "pre_recovery_head_record_hash",
            "v2_recovery_auth",
        )?
        .to_string(),
        pre_recovery_bundle_sha256: req_hex64_field(
            obj,
            "pre_recovery_bundle_sha256",
            "v2_recovery_auth",
        )?
        .to_string(),
        restored_baseline_hash: req_hex64_field(
            obj,
            "restored_baseline_hash",
            "v2_recovery_auth",
        )?
        .to_string(),
        workspace_disposition_sha256: req_hex64_field(
            obj,
            "workspace_disposition_sha256",
            "v2_recovery_auth",
        )?
        .to_string(),
        baseline_created_seq: req_i64_field(obj, "baseline_created_seq", "v2_recovery_auth")?,
        first_tainted_seq,
        write_summary_safe_to_keep: req_i64_field(ws_obj, "safe_to_keep", "write_summary")?,
        write_summary_must_compensate: req_i64_field(ws_obj, "must_compensate", "write_summary")?,
        write_summary_compensated: req_i64_field(ws_obj, "compensated", "write_summary")?,
        write_summary_unknown: req_i64_field(ws_obj, "unknown", "write_summary")?,
        prior_leases_revoked: req_bool_field(obj, "prior_leases_revoked", "v2_recovery_auth")?,
        new_run_lease_id: req_str_field(obj, "new_run_lease_id", "v2_recovery_auth")?.to_string(),
        gated_initial_actions_count: req_i64_field(
            obj,
            "gated_initial_actions_count",
            "v2_recovery_auth",
        )?,
        quarantined_input_hashes,
        in_log_attestation_line: req_str_field(obj, "in_log_attestation_line", "v2_recovery_auth")?
            .to_string(),
        attested_at_unix_ms: req_i64_field(obj, "attested_at_unix_ms", "v2_recovery_auth")?,
        signer_key_id,
        signature,
    })
}

/// Emits and self-verifies the 19-field `v0.2-draft` `recovery_attestation.jcs.json` bound to
/// a post-recovery `RECOVERED` bundle (`SPEC-REC-002`, `ACDCR-SPEC-11..12`). Never returns bytes
/// unless offline `verify_bundle_inputs_with_blobs(..., Some(&att_bytes))` passes Phase A–F!
#[allow(clippy::too_many_arguments)]
pub fn attest_v2_recovered_bundle(
    signer: &DomainSigner,
    trust_store_bytes: &[u8],
    manifest_bytes: &[u8],
    events_bytes: &[u8],
    chain_head_bytes: &[u8],
    observed_blobs: &[ObservedBlob],
    auth_bytes: &[u8],
) -> Result<Vec<u8>, VerifierRejection> {
    verify_v2_recovery_signer_in_trust_store(trust_store_bytes, signer)?;
    let vk = verifying_key_from_hex(&signer.public_key_hex())
        .map_err(|e| VerifierRejection::new(13, e))?;
    let auth = parse_and_verify_v2_recovery_authorization(auth_bytes, &signer.key_id, &vk)?;

    let man_doc = parse_wire_canonical_doc(manifest_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let man_obj = man_doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "manifest must be object"))?;
    let man_sv = req_str_field(man_obj, "spec_version", "manifest")?;
    if !is_v2_or_v3_spec(man_sv) || man_sv != auth.spec_version {
        return Err(VerifierRejection::new(
            11,
            format!(
                "post-recovery manifest spec_version '{man_sv}' incompatible with authorization spec_version '{}'",
                auth.spec_version
            ),
        ));
    }
    let bundle_id = req_str_field(man_obj, "bundle_id", "manifest")?;
    let session_id = req_str_field(man_obj, "session_id", "manifest")?;
    let run_id = req_str_field(man_obj, "run_id", "manifest")?;
    let slot_id = req_str_field(man_obj, "slot_id", "manifest")?;

    let anc_doc = parse_wire_canonical_doc(chain_head_bytes)
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let anc_obj = anc_doc
        .as_object()
        .ok_or_else(|| VerifierRejection::new(11, "chain_head must be object"))?;
    let head_seq = req_i64_field(anc_obj, "head_seq", "chain_head")?;
    let head_record_hash = req_hex64_field(anc_obj, "head_record_hash", "chain_head")?;

    if bundle_id != auth.bundle_id
        || session_id != auth.session_id
        || run_id != auth.run_id
        || slot_id != auth.slot_id
    {
        return Err(VerifierRejection::new(
            14,
            "post-recovery bundle identity does not match V2RecoveryAuthorization",
        ));
    }

    let ws_val = JcsValue::Object(vec![
        (
            "compensated".to_string(),
            JcsValue::Integer(auth.write_summary_compensated),
        ),
        (
            "must_compensate".to_string(),
            JcsValue::Integer(auth.write_summary_must_compensate),
        ),
        (
            "safe_to_keep".to_string(),
            JcsValue::Integer(auth.write_summary_safe_to_keep),
        ),
        (
            "unknown".to_string(),
            JcsValue::Integer(auth.write_summary_unknown),
        ),
    ]);

    let unsigned = JcsValue::Object(vec![
        (
            "attested_at_unix_ms".to_string(),
            JcsValue::Integer(auth.attested_at_unix_ms),
        ),
        (
            "baseline_created_seq".to_string(),
            JcsValue::Integer(auth.baseline_created_seq),
        ),
        ("bundle_id".to_string(), JcsValue::String(bundle_id.to_string())),
        (
            "first_tainted_seq".to_string(),
            match auth.first_tainted_seq {
                Some(s) => JcsValue::Integer(s),
                None => JcsValue::Null,
            },
        ),
        (
            "gated_initial_actions_count".to_string(),
            JcsValue::Integer(auth.gated_initial_actions_count),
        ),
        (
            "new_run_lease_id".to_string(),
            JcsValue::String(auth.new_run_lease_id.clone()),
        ),
        (
            "prior_leases_revoked".to_string(),
            JcsValue::Bool(auth.prior_leases_revoked),
        ),
        (
            "quarantined_input_hashes".to_string(),
            JcsValue::Array(
                auth.quarantined_input_hashes
                    .iter()
                    .cloned()
                    .map(JcsValue::String)
                    .collect(),
            ),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(auth.restored_baseline_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(run_id.to_string())),
        ("session_id".to_string(), JcsValue::String(session_id.to_string())),
        (
            "signer_key_id".to_string(),
            JcsValue::String(signer.key_id.clone()),
        ),
        ("slot_id".to_string(), JcsValue::String(slot_id.to_string())),
        (
            "spec_version".to_string(),
            JcsValue::String(man_sv.to_string()),
        ),
        (
            "verified_head_record_hash".to_string(),
            JcsValue::String(head_record_hash.to_string()),
        ),
        ("verified_head_seq".to_string(), JcsValue::Integer(head_seq)),
        (
            "workspace_disposition_sha256".to_string(),
            JcsValue::String(auth.workspace_disposition_sha256.clone()),
        ),
        ("write_summary".to_string(), ws_val),
    ]);

    let unsigned_bytes =
        to_canonical_bytes(&unsigned).map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    let mut sig_msg = Vec::with_capacity(22 + unsigned_bytes.len());
    sig_msg.extend_from_slice(b"ACDCR-RECOVERY-SIG-V1\0");
    sig_msg.extend_from_slice(&unsigned_bytes);
    let sig_hex = signer.sign_bytes_hex(&sig_msg);

    let mut full = unsigned.as_object().unwrap().to_vec();
    full.push(("signature".to_string(), JcsValue::String(sig_hex)));
    let mut att_bytes = to_canonical_bytes(&JcsValue::Object(full))
        .map_err(|e| VerifierRejection::new(10, e.to_string()))?;
    att_bytes.push(b'\n');

    // Mandatory full offline self-verification before returning!
    let final_report = verify_bundle_inputs_with_blobs(
        &BundleRawInputs {
            trust_store_bytes,
            manifest_bytes,
            events_bytes,
            anchor_bytes: chain_head_bytes,
            attestation_bytes: Some(&att_bytes),
        },
        observed_blobs,
    )
    .map_err(|e| VerifierRejection::new(e.code as i32, e.reason))?;
    if !final_report.recovery_verified {
        return Err(VerifierRejection::new(
            14,
            "self-verification did not confirm recovery_verified=true",
        ));
    }

    Ok(att_bytes)
}
