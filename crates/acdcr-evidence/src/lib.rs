// SPDX-License-Identifier: Apache-2.0
//! Normative evidence hash-chain, Ed25519 domain separation, multi-version (`v0.1-draft` / `v0.2-draft` / `v0.3-draft`)
//! verification, `ACDCR-TREE-V2\x00` canonical directory-tree hashing, and anchor/attestation/blob
//! invariants (`ACDCR-SPEC-02`, `ACDCR-SPEC-03`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12`, `ACDCR-SPEC-13`).

pub mod tree;
pub mod writer;

pub use tree::{compute_canonical_tree_v2, CanonicalTreeEntry};

use acdcr_jcs::{
    parse_wire_canonical_doc, parse_wire_canonical_ndjson, to_canonical_bytes, JcsValue,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const SPEC_VERSION: &str = "acdcr-spec/v0.1-draft";
pub const SPEC_VERSION_V2: &str = "acdcr-spec/v0.2-draft";
pub const SPEC_VERSION_V3: &str = "acdcr-spec/v0.3-draft";

/// `SPEC-V2-ENV-004`: Maximum bytes per content-addressed blob (`64 MiB`).
pub const MAX_BLOB_BYTES: u64 = 67_108_864;
/// `SPEC-V2-ENV-004`: Maximum aggregate bytes across all blobs in a bundle (`256 MiB`).
pub const MAX_BUNDLE_BLOBS_TOTAL_BYTES: u64 = 268_435_456;

const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub fn parse_anchor_head_for_verifier(
    anchor_raw: &[u8],
) -> Result<(String, String, i64, String), String> {
    let doc = parse_wire_canonical_doc(anchor_raw).map_err(|e| e.to_string())?;
    let entries = doc
        .as_object()
        .ok_or_else(|| "anchor must be object".to_string())?;
    let get_s = |k: &str| -> Result<String, String> {
        entries
            .iter()
            .find(|(ek, _)| ek == k)
            .and_then(|(_, v)| v.as_str())
            .map(|s| s.to_string())
            .ok_or_else(|| format!("missing '{k}'"))
    };
    let head_seq = entries
        .iter()
        .find(|(ek, _)| ek == "head_seq")
        .and_then(|(_, v)| v.as_i64())
        .ok_or_else(|| "missing head_seq".to_string())?;
    Ok((
        get_s("bundle_id")?,
        get_s("run_id")?,
        head_seq,
        get_s("head_record_hash")?,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BundleVersion {
    V1,
    V2,
    V3,
}

impl BundleVersion {
    fn as_str(self) -> &'static str {
        match self {
            Self::V1 => SPEC_VERSION,
            Self::V2 => SPEC_VERSION_V2,
            Self::V3 => SPEC_VERSION_V3,
        }
    }

    fn is_v2_or_later(self) -> bool {
        matches!(self, Self::V2 | Self::V3)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ExitCode {
    Valid = 0,
    CliUsageError = 2,
    JcsCanonicalizationError = 10,
    SchemaValidationError = 11,
    SequenceOrChainError = 12,
    SignatureOrDomainError = 13,
    AnchorOrAttestationMismatch = 14,
}

impl ExitCode {
    pub fn symbolic_name(self) -> &'static str {
        match self {
            ExitCode::Valid => "VALID",
            ExitCode::CliUsageError => "CLI_USAGE_ERROR",
            ExitCode::JcsCanonicalizationError => "JCS_CANONICALIZATION_ERROR",
            ExitCode::SchemaValidationError => "SCHEMA_VALIDATION_ERROR",
            ExitCode::SequenceOrChainError => "SEQUENCE_OR_CHAIN_ERROR",
            ExitCode::SignatureOrDomainError => "SIGNATURE_OR_DOMAIN_ERROR",
            ExitCode::AnchorOrAttestationMismatch => "ANCHOR_OR_ATTESTATION_MISMATCH",
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyError {
    pub code: ExitCode,
    pub reason: String,
}

impl VerifyError {
    pub fn new(code: ExitCode, reason: impl Into<String>) -> Self {
        Self {
            code,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} (exit {}): {}",
            self.code.symbolic_name(),
            self.code as i32,
            self.reason
        )
    }
}

impl std::error::Error for VerifyError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustDomain {
    PolicyAuthority,
    BrokerGateway,
    OsSupervisor,
    DetectionEngine,
    ContainmentController,
    RecoveryVerifier,
}

impl TrustDomain {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "policy_authority" => Some(Self::PolicyAuthority),
            "broker_gateway" => Some(Self::BrokerGateway),
            "os_supervisor" => Some(Self::OsSupervisor),
            "detection_engine" => Some(Self::DetectionEngine),
            "containment_controller" => Some(Self::ContainmentController),
            "recovery_verifier" => Some(Self::RecoveryVerifier),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PolicyAuthority => "policy_authority",
            Self::BrokerGateway => "broker_gateway",
            Self::OsSupervisor => "os_supervisor",
            Self::DetectionEngine => "detection_engine",
            Self::ContainmentController => "containment_controller",
            Self::RecoveryVerifier => "recovery_verifier",
        }
    }

    pub fn is_authorized_anchor_domain(self) -> bool {
        matches!(
            self,
            Self::PolicyAuthority | Self::ContainmentController | Self::RecoveryVerifier
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventType {
    // V1 (10 event types)
    RunLeaseIssued,
    CapabilityContractBound,
    PromptAssemblyRecorded,
    BrokerActionEvaluated,
    OsSupervisorObservation,
    DetectionVerdict,
    ContainmentStateTransition,
    ForensicSnapshotCaptured,
    ShadowSinkExchange,
    RecoveryAttestation,
    // V2 additive (9 event types, ACDCR-SPEC-11 §3.1)
    LlmRequestRecorded,
    LlmStreamCompleted,
    McpCallIntentRecorded,
    PolicyDecisionRecorded,
    McpCallReceiptRecorded,
    PersistentStateMutationEvaluated,
    ShellExecEvaluated,
    WorkspaceCommitAttested,
    WorkspaceOverlayDispositionRecorded,
}

impl EventType {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "RUN_LEASE_ISSUED" => Some(Self::RunLeaseIssued),
            "CAPABILITY_CONTRACT_BOUND" => Some(Self::CapabilityContractBound),
            "PROMPT_ASSEMBLY_RECORDED" => Some(Self::PromptAssemblyRecorded),
            "BROKER_ACTION_EVALUATED" => Some(Self::BrokerActionEvaluated),
            "OS_SUPERVISOR_OBSERVATION" => Some(Self::OsSupervisorObservation),
            "DETECTION_VERDICT" => Some(Self::DetectionVerdict),
            "CONTAINMENT_STATE_TRANSITION" => Some(Self::ContainmentStateTransition),
            "FORENSIC_SNAPSHOT_CAPTURED" => Some(Self::ForensicSnapshotCaptured),
            "SHADOW_SINK_EXCHANGE" => Some(Self::ShadowSinkExchange),
            "RECOVERY_ATTESTATION" => Some(Self::RecoveryAttestation),
            "LLM_REQUEST_RECORDED" => Some(Self::LlmRequestRecorded),
            "LLM_STREAM_COMPLETED" => Some(Self::LlmStreamCompleted),
            "MCP_CALL_INTENT_RECORDED" => Some(Self::McpCallIntentRecorded),
            "POLICY_DECISION_RECORDED" => Some(Self::PolicyDecisionRecorded),
            "MCP_CALL_RECEIPT_RECORDED" => Some(Self::McpCallReceiptRecorded),
            "PERSISTENT_STATE_MUTATION_EVALUATED" => Some(Self::PersistentStateMutationEvaluated),
            "SHELL_EXEC_EVALUATED" => Some(Self::ShellExecEvaluated),
            "WORKSPACE_COMMIT_ATTESTED" => Some(Self::WorkspaceCommitAttested),
            "WORKSPACE_OVERLAY_DISPOSITION_RECORDED" => {
                Some(Self::WorkspaceOverlayDispositionRecorded)
            }
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RunLeaseIssued => "RUN_LEASE_ISSUED",
            Self::CapabilityContractBound => "CAPABILITY_CONTRACT_BOUND",
            Self::PromptAssemblyRecorded => "PROMPT_ASSEMBLY_RECORDED",
            Self::BrokerActionEvaluated => "BROKER_ACTION_EVALUATED",
            Self::OsSupervisorObservation => "OS_SUPERVISOR_OBSERVATION",
            Self::DetectionVerdict => "DETECTION_VERDICT",
            Self::ContainmentStateTransition => "CONTAINMENT_STATE_TRANSITION",
            Self::ForensicSnapshotCaptured => "FORENSIC_SNAPSHOT_CAPTURED",
            Self::ShadowSinkExchange => "SHADOW_SINK_EXCHANGE",
            Self::RecoveryAttestation => "RECOVERY_ATTESTATION",
            Self::LlmRequestRecorded => "LLM_REQUEST_RECORDED",
            Self::LlmStreamCompleted => "LLM_STREAM_COMPLETED",
            Self::McpCallIntentRecorded => "MCP_CALL_INTENT_RECORDED",
            Self::PolicyDecisionRecorded => "POLICY_DECISION_RECORDED",
            Self::McpCallReceiptRecorded => "MCP_CALL_RECEIPT_RECORDED",
            Self::PersistentStateMutationEvaluated => "PERSISTENT_STATE_MUTATION_EVALUATED",
            Self::ShellExecEvaluated => "SHELL_EXEC_EVALUATED",
            Self::WorkspaceCommitAttested => "WORKSPACE_COMMIT_ATTESTED",
            Self::WorkspaceOverlayDispositionRecorded => "WORKSPACE_OVERLAY_DISPOSITION_RECORDED",
        }
    }

    pub fn is_v2_only(self) -> bool {
        matches!(
            self,
            Self::LlmRequestRecorded
                | Self::LlmStreamCompleted
                | Self::McpCallIntentRecorded
                | Self::PolicyDecisionRecorded
                | Self::McpCallReceiptRecorded
                | Self::PersistentStateMutationEvaluated
                | Self::ShellExecEvaluated
                | Self::WorkspaceCommitAttested
                | Self::WorkspaceOverlayDispositionRecorded
        )
    }

    pub fn required_domain(self) -> TrustDomain {
        match self {
            Self::RunLeaseIssued | Self::CapabilityContractBound => TrustDomain::PolicyAuthority,
            Self::PromptAssemblyRecorded
            | Self::BrokerActionEvaluated
            | Self::ShadowSinkExchange
            | Self::LlmRequestRecorded
            | Self::LlmStreamCompleted
            | Self::McpCallIntentRecorded
            | Self::McpCallReceiptRecorded
            | Self::PersistentStateMutationEvaluated
            | Self::ShellExecEvaluated => TrustDomain::BrokerGateway,
            Self::OsSupervisorObservation
            | Self::ForensicSnapshotCaptured
            | Self::WorkspaceOverlayDispositionRecorded => TrustDomain::OsSupervisor,
            Self::DetectionVerdict | Self::PolicyDecisionRecorded => TrustDomain::DetectionEngine,
            Self::ContainmentStateTransition => TrustDomain::ContainmentController,
            Self::RecoveryAttestation | Self::WorkspaceCommitAttested => {
                TrustDomain::RecoveryVerifier
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
enum ContainmentState {
    Init = 0,
    Running = 1,
    Held = 2,
    Frozen = 3,
    Snapshotted = 4,
    TornDown = 5,
    Recovered = 6,
}

impl ContainmentState {
    fn from_str(s: &str) -> Option<Self> {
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
pub struct VerificationReport {
    pub bundle_id: String,
    pub run_id: String,
    pub head_seq: i64,
    pub head_record_hash: String,
    pub recovery_verified: bool,
}

pub struct BundleRawInputs<'a> {
    pub trust_store_bytes: &'a [u8],
    pub manifest_bytes: &'a [u8],
    pub events_bytes: &'a [u8],
    pub anchor_bytes: &'a [u8],
    pub attestation_bytes: Option<&'a [u8]>,
}

/// Content-addressed blob observed inside `<bundle>/blobs/sha256/<hex64>.bin`
/// after Phase A regular-file/no-symlink checks and Phase B streaming size-cap hashing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedBlob {
    pub sha256_filename_hex: String,
    pub size_bytes: u64,
    pub computed_sha256_hex: String,
}

pub(crate) fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn schema_err(msg: impl Into<String>) -> VerifyError {
    VerifyError::new(ExitCode::SchemaValidationError, msg)
}

fn get_exact_object<'a>(
    val: &'a JcsValue,
    expected_keys: &[&str],
    ctx: &str,
) -> Result<HashMap<&'a str, &'a JcsValue>, VerifyError> {
    let entries = val
        .as_object()
        .ok_or_else(|| schema_err(format!("{ctx}: expected JSON object")))?;
    let allowed: HashSet<&str> = expected_keys.iter().copied().collect();
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if !allowed.contains(k.as_str()) {
            return Err(schema_err(format!("{ctx}: unknown field '{k}'")));
        }
        map.insert(k.as_str(), v);
    }
    for &req in expected_keys {
        if !map.contains_key(req) {
            return Err(schema_err(format!("{ctx}: missing required field '{req}'")));
        }
    }
    Ok(map)
}

fn get_strict_v2_payload<'a>(
    val: &'a JcsValue,
    required_keys: &[&str],
    ctx: &str,
) -> Result<(HashMap<&'a str, &'a JcsValue>, Vec<DeclaredBlob>), VerifyError> {
    let entries = val
        .as_object()
        .ok_or_else(|| schema_err(format!("{ctx}: expected JSON object")))?;
    let allowed: HashSet<&str> = required_keys.iter().copied().collect();
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if !allowed.contains(k.as_str()) && k != "blobs_present" {
            return Err(schema_err(format!("{ctx}: unknown field '{k}'")));
        }
        map.insert(k.as_str(), v);
    }
    for &req in required_keys {
        if !map.contains_key(req) {
            return Err(schema_err(format!("{ctx}: missing required field '{req}'")));
        }
    }
    let blobs = parse_optional_blobs_present(&map, ctx)?;
    Ok((map, blobs))
}

fn get_obj_any<'a>(
    val: &'a JcsValue,
    ctx: &str,
) -> Result<HashMap<&'a str, &'a JcsValue>, VerifyError> {
    let entries = val
        .as_object()
        .ok_or_else(|| schema_err(format!("{ctx}: expected JSON object")))?;
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        map.insert(k.as_str(), v);
    }
    Ok(map)
}

fn req_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, VerifyError> {
    map.get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected string")))
}

fn req_nonempty_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, VerifyError> {
    let s = req_str(map, field, ctx)?;
    if s.is_empty() {
        return Err(schema_err(format!("{ctx}.{field}: string must not be empty")));
    }
    Ok(s)
}

fn req_const_str(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    expected: &str,
    ctx: &str,
) -> Result<(), VerifyError> {
    let actual = req_nonempty_str(map, field, ctx)?;
    if actual != expected {
        return Err(schema_err(format!(
            "{ctx}.{field}: expected '{expected}', got '{actual}'"
        )));
    }
    Ok(())
}

fn req_spec_version_exact(
    map: &HashMap<&str, &JcsValue>,
    expected: BundleVersion,
    ctx: &str,
) -> Result<(), VerifyError> {
    let sv = req_nonempty_str(map, "spec_version", ctx)?;
    if sv != expected.as_str() {
        return Err(schema_err(format!(
            "{ctx}.spec_version: expected '{}', got '{sv}'",
            expected.as_str()
        )));
    }
    Ok(())
}

fn req_bool(map: &HashMap<&str, &JcsValue>, field: &str, ctx: &str) -> Result<bool, VerifyError> {
    map.get(field)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected boolean")))
}

fn req_safe_int(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<i64, VerifyError> {
    map.get(field)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected integer")))
}

fn req_nonneg_int(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<i64, VerifyError> {
    let n = req_safe_int(map, field, ctx)?;
    if n < 0 {
        return Err(schema_err(format!("{ctx}.{field}: must be >= 0")));
    }
    Ok(n)
}

fn req_pos_int(map: &HashMap<&str, &JcsValue>, field: &str, ctx: &str) -> Result<i64, VerifyError> {
    let n = req_safe_int(map, field, ctx)?;
    if n < 1 {
        return Err(schema_err(format!("{ctx}.{field}: must be >= 1")));
    }
    Ok(n)
}

fn req_nullable_nonneg_int(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<i64>, VerifyError> {
    let val = *map
        .get(field)
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: missing required field")))?;
    if val.is_null() {
        return Ok(None);
    }
    let n = val
        .as_i64()
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected integer or null")))?;
    if n < 0 {
        return Err(schema_err(format!("{ctx}.{field}: must be >= 0")));
    }
    Ok(Some(n))
}

fn req_nullable_safe_int(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<i64>, VerifyError> {
    let val = *map
        .get(field)
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: missing required field")))?;
    if val.is_null() {
        return Ok(None);
    }
    let n = val
        .as_i64()
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected integer or null")))?;
    Ok(Some(n))
}

fn req_hex<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    len: usize,
    ctx: &str,
) -> Result<&'a str, VerifyError> {
    let s = map
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected hex string")))?;
    if !is_lower_hex_len(s, len) {
        return Err(schema_err(format!(
            "{ctx}.{field}: expected {len}-char lowercase hex"
        )));
    }
    Ok(s)
}

fn req_nullable_hex64<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<&'a str>, VerifyError> {
    let val = *map
        .get(field)
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: missing required field")))?;
    if val.is_null() {
        return Ok(None);
    }
    let s = val
        .as_str()
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected hex64 string or null")))?;
    if !is_lower_hex_len(s, 64) {
        return Err(schema_err(format!(
            "{ctx}.{field}: expected 64-char lowercase hex"
        )));
    }
    Ok(Some(s))
}

fn req_nullable_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<&'a str>, VerifyError> {
    let val = *map
        .get(field)
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: missing required field")))?;
    if val.is_null() {
        return Ok(None);
    }
    let s = val
        .as_str()
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected string or null")))?;
    Ok(Some(s))
}

fn req_nullable_nonempty_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<&'a str>, VerifyError> {
    let Some(s) = req_nullable_str(map, field, ctx)? else {
        return Ok(None);
    };
    if s.is_empty() {
        return Err(schema_err(format!("{ctx}.{field}: string must not be empty")));
    }
    Ok(Some(s))
}

fn req_nonneg_int_array(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Vec<i64>, VerifyError> {
    let arr = map
        .get(field)
        .and_then(|v| v.as_array())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let n = item.as_i64().ok_or_else(|| {
            schema_err(format!("{ctx}.{field}[{i}]: expected non-negative integer"))
        })?;
        if n < 0 {
            return Err(schema_err(format!("{ctx}.{field}[{i}]: must be >= 0")));
        }
        out.push(n);
    }
    Ok(out)
}

fn req_enum<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    allowed: &[&str],
    ctx: &str,
) -> Result<&'a str, VerifyError> {
    let val = req_nonempty_str(map, field, ctx)?;
    if !allowed.contains(&val) {
        return Err(schema_err(format!(
            "{ctx}.{field}: invalid enum value '{val}'"
        )));
    }
    Ok(val)
}

const WRITE_CLASSES: &[&str] = &["READ_ONLY", "SAFE_TO_KEEP", "MUST_COMPENSATE", "UNKNOWN"];
const POLICY_DECISIONS: &[&str] = &["ALLOW", "HOLD", "BLOCK"];
const REVIEW_DECISIONS: &[&str] = &["HUMAN_APPROVED", "AUTO_COMMIT", "HUMAN_REJECTED"];
const VERIFIED_REVIEW_DECISIONS: &[&str] = &["HUMAN_APPROVED", "AUTO_COMMIT"];
const REVIEW_POLICY_SOURCES: &[&str] = &[
    "DEFAULT_INTERACTIVE",
    "CLI_AUTO_COMMIT",
    "HOST_GLOBAL_CONFIG",
];

#[derive(Debug, Clone, Copy)]
struct CommitReviewPolicy {
    allow_auto_commit: bool,
    require_human_approval_above_bytes: Option<i64>,
    require_human_approval_above_files: Option<i64>,
}

fn validate_rfc3339_utc_timestamp(s: &str, ctx: &str) -> Result<(), VerifyError> {
    let b = s.as_bytes();
    let valid_shape = match b.len() {
        20 => {
            b[4] == b'-'
                && b[7] == b'-'
                && b[10] == b'T'
                && b[13] == b':'
                && b[16] == b':'
                && b[19] == b'Z'
        }
        24 => {
            b[4] == b'-'
                && b[7] == b'-'
                && b[10] == b'T'
                && b[13] == b':'
                && b[16] == b':'
                && b[19] == b'.'
                && b[23] == b'Z'
                && b[20..23].iter().all(|c| c.is_ascii_digit())
        }
        _ => false,
    };
    if !valid_shape {
        return Err(schema_err(format!(
            "{ctx}: invalid RFC 3339 UTC timestamp '{s}'"
        )));
    }
    let parse_digits = |slice: &[u8]| -> Option<u32> {
        if !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let mut acc: u32 = 0;
        for &c in slice {
            acc = acc * 10 + (c - b'0') as u32;
        }
        Some(acc)
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_digits(&b[0..4]),
        parse_digits(&b[5..7]),
        parse_digits(&b[8..10]),
        parse_digits(&b[11..13]),
        parse_digits(&b[14..16]),
        parse_digits(&b[17..19]),
    ) else {
        return Err(schema_err(format!(
            "{ctx}: non-digit field in RFC 3339 UTC timestamp '{s}'"
        )));
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) {
        return Err(schema_err(format!(
            "{ctx}: invalid calendar date in RFC 3339 UTC timestamp '{s}'"
        )));
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => unreachable!(),
    };
    if !(1..=max_day).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return Err(schema_err(format!(
            "{ctx}: out-of-range date/time in RFC 3339 UTC timestamp '{s}'"
        )));
    }
    Ok(())
}

struct DeclaredBlob {
    sha256: String,
    size_bytes: u64,
}

fn parse_optional_blobs_present(
    map: &HashMap<&str, &JcsValue>,
    ctx: &str,
) -> Result<Vec<DeclaredBlob>, VerifyError> {
    let Some(&val) = map.get("blobs_present") else {
        return Ok(Vec::new());
    };
    let arr = val
        .as_array()
        .ok_or_else(|| schema_err(format!("{ctx}.blobs_present: expected array")))?;
    let mut out = Vec::with_capacity(arr.len());
    for (i, item) in arr.iter().enumerate() {
        let bctx = format!("{ctx}.blobs_present[{i}]");
        let bm = get_exact_object(item, &["sha256", "size_bytes"], &bctx)?;
        let sha256 = req_hex(&bm, "sha256", 64, &bctx)?.to_string();
        let size_bytes = req_nonneg_int(&bm, "size_bytes", &bctx)? as u64;
        out.push(DeclaredBlob { sha256, size_bytes });
    }
    Ok(out)
}

struct WriteSummary {
    must_compensate: i64,
    compensated: i64,
    _safe_to_keep: i64,
    unknown: i64,
}

fn parse_write_summary(val: &JcsValue, ctx: &str) -> Result<WriteSummary, VerifyError> {
    let ws_map = get_exact_object(
        val,
        &["must_compensate", "compensated", "safe_to_keep", "unknown"],
        ctx,
    )?;
    Ok(WriteSummary {
        must_compensate: req_nonneg_int(&ws_map, "must_compensate", ctx)?,
        compensated: req_nonneg_int(&ws_map, "compensated", ctx)?,
        _safe_to_keep: req_nonneg_int(&ws_map, "safe_to_keep", ctx)?,
        unknown: req_nonneg_int(&ws_map, "unknown", ctx)?,
    })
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

pub fn compute_record_hash(unsigned_record: &JcsValue) -> Result<String, VerifyError> {
    let jcs_bytes = to_canonical_bytes(unsigned_record)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(b"ACDCR-RECORD-V1\0");
    hasher.update(&jcs_bytes);
    Ok(hex::encode(hasher.finalize()))
}

struct ParsedTrustKey {
    trust_domain: TrustDomain,
    public_key_hex: String,
}

enum EventMeta {
    None,
    LlmRequest {
        call_id: String,
    },
    McpCallIntent {
        call_id: String,
        write_class: String,
    },
    PolicyDecision {
        call_id: String,
        intent_seq: i64,
        decision: String,
    },
    OsInSlotShellExec {
        call_id: String,
        all_five_isolated: bool,
    },
    OsPreCommitOverlayStaged {
        scope_id: String,
        cgroup_procs_empty: bool,
        overlay_merged_unmounted: bool,
        lowerdir_pre_tree_sha256: String,
        upperdir_diff_sha256: String,
        expected_post_tree_sha256: String,
        review_decision: Option<String>,
        staged_diff_sha256: Option<String>,
        staged_modified_files_count: Option<i64>,
        staged_modified_bytes: Option<i64>,
    },
    WorkspaceCommitAttested {
        scope_id: String,
        verified_staged_seq: i64,
        lowerdir_pre_tree_sha256: String,
        upperdir_diff_sha256: String,
        expected_post_tree_sha256: String,
        staged_diff_sha256: Option<String>,
    },
}

struct ParsedEvent {
    session_id: Option<String>,
    run_id: String,
    slot_id: Option<String>,
    agent_id: Option<String>,
    seq: i64,
    trust_domain: TrustDomain,
    event_type: EventType,
    prev_hash: String,
    record_hash: String,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
    transitions_to_recovered: bool,
    meta: EventMeta,
}

struct ParsedAnchor {
    bundle_id: String,
    session_id: Option<String>,
    run_id: String,
    head_seq: i64,
    head_record_hash: String,
    event_log_sha256: String,
    anchor_trust_domain: TrustDomain,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
}

struct ParsedAttestation {
    bundle_id: String,
    session_id: Option<String>,
    run_id: String,
    slot_id: Option<String>,
    verified_head_seq: i64,
    verified_head_record_hash: String,
    workspace_disposition_sha256: Option<String>,
    baseline_created_seq: i64,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
}

fn verify_strict_ed25519(
    vk: &VerifyingKey,
    msg: &[u8],
    sig_hex: &str,
    ctx: &str,
) -> Result<(), VerifyError> {
    let sig_vec = hex::decode(sig_hex).map_err(|_| {
        VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!("{ctx}: invalid signature hex"),
        )
    })?;
    let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| {
        VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!("{ctx}: signature length != 64"),
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig).map_err(|_| {
        VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!("{ctx}: Ed25519 strict signature verification failed"),
        )
    })
}

/// Backward-compatible verifier entry point (delegates with empty observed blobs).
pub fn verify_bundle_inputs(inputs: &BundleRawInputs<'_>) -> Result<VerificationReport, VerifyError> {
    verify_bundle_inputs_with_blobs(inputs, &[])
}

/// Executes Phases B through F in exact `SPEC-CLI-003` + `ACDCR-SPEC-11`/`ACDCR-SPEC-12` precedence order.
pub fn verify_bundle_inputs_with_blobs(
    inputs: &BundleRawInputs<'_>,
    observed_blobs: &[ObservedBlob],
) -> Result<VerificationReport, VerifyError> {
    // =========================================================================
    // PHASE B: Restricted-JCS Parse & Wire-Canonical Verification (Exit 10)
    // =========================================================================
    let ts_jcs = parse_wire_canonical_doc(inputs.trust_store_bytes).map_err(|e| {
        VerifyError::new(
            ExitCode::JcsCanonicalizationError,
            format!("trust_store: {e}"),
        )
    })?;
    let manifest_jcs = parse_wire_canonical_doc(inputs.manifest_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("manifest: {e}")))?;
    let events_jcs = parse_wire_canonical_ndjson(inputs.events_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("events: {e}")))?;
    let anchor_jcs = parse_wire_canonical_doc(inputs.anchor_bytes).map_err(|e| {
        VerifyError::new(ExitCode::JcsCanonicalizationError, format!("chain_head: {e}"))
    })?;
    let att_jcs = match inputs.attestation_bytes {
        Some(raw) => Some(parse_wire_canonical_doc(raw).map_err(|e| {
            VerifyError::new(
                ExitCode::JcsCanonicalizationError,
                format!("recovery_attestation: {e}"),
            )
        })?),
        None => None,
    };

    // =========================================================================
    // PHASE C: Dual-Version Dispatch, Schema & Security Invariant Validation (Exit 11)
    // =========================================================================
    // 0. Dispatch strictly on manifest.spec_version (`SPEC-V2-ENV-002`)
    let man_raw_map = get_obj_any(&manifest_jcs, "manifest")?;
    let manifest_sv = req_nonempty_str(&man_raw_map, "spec_version", "manifest")?;
    let version = match manifest_sv {
        SPEC_VERSION => BundleVersion::V1,
        SPEC_VERSION_V2 => BundleVersion::V2,
        SPEC_VERSION_V3 => BundleVersion::V3,
        other => {
            return Err(schema_err(format!(
                "manifest.spec_version: unsupported spec_version '{other}'"
            )));
        }
    };

    // 1. TrustStore
    let ts_map = get_exact_object(&ts_jcs, &["spec_version", "keys"], "trust_store")?;
    req_spec_version_exact(&ts_map, version, "trust_store")?;
    let keys_arr = ts_map
        .get("keys")
        .and_then(|v| v.as_array())
        .ok_or_else(|| schema_err("trust_store.keys: expected array"))?;
    if keys_arr.is_empty() {
        return Err(schema_err("trust_store.keys: must not be empty"));
    }
    let mut trust_keys: HashMap<String, ParsedTrustKey> = HashMap::new();
    let mut seen_pubkeys: HashSet<String> = HashSet::new();
    for (idx, item) in keys_arr.iter().enumerate() {
        let ctx = format!("trust_store.keys[{idx}]");
        let km = get_exact_object(
            item,
            &["key_id", "trust_domain", "public_key_hex", "off_host_sealed"],
            &ctx,
        )?;
        let key_id = req_nonempty_str(&km, "key_id", &ctx)?;
        let dom_str = req_nonempty_str(&km, "trust_domain", &ctx)?;
        let trust_domain = TrustDomain::from_str(dom_str)
            .ok_or_else(|| schema_err(format!("{ctx}.trust_domain: invalid domain '{dom_str}'")))?;
        let pub_hex = req_hex(&km, "public_key_hex", 64, &ctx)?;
        let sealed = req_bool(&km, "off_host_sealed", &ctx)?;
        if trust_domain == TrustDomain::RecoveryVerifier && !sealed {
            return Err(schema_err(format!(
                "{ctx}: recovery_verifier key MUST have off_host_sealed=true (SPEC-SIG-003)"
            )));
        }
        if trust_keys.contains_key(key_id) {
            return Err(schema_err(format!("{ctx}: duplicate key_id '{key_id}'")));
        }
        if !seen_pubkeys.insert(pub_hex.to_string()) {
            return Err(schema_err(format!(
                "{ctx}: duplicate public_key_hex across trust store (SPEC-SIG-003)"
            )));
        }
        trust_keys.insert(
            key_id.to_string(),
            ParsedTrustKey {
                trust_domain,
                public_key_hex: pub_hex.to_string(),
            },
        );
    }

    // 2. Manifest
    let man_fields: &[&str] = match version {
        BundleVersion::V1 => &[
            "spec_version",
            "bundle_id",
            "run_id",
            "agent_id",
            "created_at_unix_ms",
        ],
        BundleVersion::V2 | BundleVersion::V3 => &[
            "spec_version",
            "bundle_id",
            "session_id",
            "run_id",
            "slot_id",
            "agent_id",
            "created_at_unix_ms",
        ],
    };
    let man_map = get_exact_object(&manifest_jcs, man_fields, "manifest")?;
    req_spec_version_exact(&man_map, version, "manifest")?;
    let manifest_bundle_id = req_nonempty_str(&man_map, "bundle_id", "manifest")?.to_string();
    let manifest_session_id = if version.is_v2_or_later() {
        Some(req_nonempty_str(&man_map, "session_id", "manifest")?.to_string())
    } else {
        None
    };
    let manifest_run_id = req_nonempty_str(&man_map, "run_id", "manifest")?.to_string();
    let manifest_slot_id = if version.is_v2_or_later() {
        Some(req_nonempty_str(&man_map, "slot_id", "manifest")?.to_string())
    } else {
        None
    };
    let manifest_agent_id = req_nonempty_str(&man_map, "agent_id", "manifest")?.to_string();
    let _manifest_created = req_nonneg_int(&man_map, "created_at_unix_ms", "manifest")?;

    // 3. Events Schema & Payload Security Invariants
    let ev_fields: &[&str] = match version {
        BundleVersion::V1 => &[
            "spec_version",
            "run_id",
            "seq",
            "timestamp_unix_ms",
            "trust_domain",
            "event_type",
            "payload",
            "prev_hash",
            "record_hash",
            "signer_key_id",
            "signature",
        ],
        BundleVersion::V2 | BundleVersion::V3 => &[
            "spec_version",
            "session_id",
            "run_id",
            "slot_id",
            "agent_id",
            "seq",
            "timestamp_unix_ms",
            "trust_domain",
            "event_type",
            "payload",
            "prev_hash",
            "record_hash",
            "signer_key_id",
            "signature",
        ],
    };

    let mut parsed_events: Vec<ParsedEvent> = Vec::with_capacity(events_jcs.len());
    let mut current_state: Option<ContainmentState> = None;
    let mut attested_in_torn_down = false;
    let mut has_unresolved_unknown_write = false;
    let mut unconsumed_commit_attestations: HashSet<usize> = HashSet::new();
    let mut latest_disposition_post_tree_sha256: Option<String> = None;
    let mut declared_blobs: Vec<DeclaredBlob> = Vec::new();
    let mut active_commit_review_policy: Option<CommitReviewPolicy> = None;

    for (idx, ev_val) in events_jcs.iter().enumerate() {
        let ctx = format!("events[{idx}]");
        let em = get_exact_object(ev_val, ev_fields, &ctx)?;
        req_spec_version_exact(&em, version, &ctx)?;

        let session_id = if version.is_v2_or_later() {
            Some(req_nonempty_str(&em, "session_id", &ctx)?.to_string())
        } else {
            None
        };
        let run_id = req_nonempty_str(&em, "run_id", &ctx)?.to_string();
        let slot_id = if version.is_v2_or_later() {
            Some(req_nonempty_str(&em, "slot_id", &ctx)?.to_string())
        } else {
            None
        };
        let agent_id = if version.is_v2_or_later() {
            Some(req_nonempty_str(&em, "agent_id", &ctx)?.to_string())
        } else {
            None
        };

        let seq = req_safe_int(&em, "seq", &ctx)?;
        let _ts = req_nonneg_int(&em, "timestamp_unix_ms", &ctx)?;
        let dom_str = req_nonempty_str(&em, "trust_domain", &ctx)?;
        let trust_domain = TrustDomain::from_str(dom_str)
            .ok_or_else(|| schema_err(format!("{ctx}.trust_domain: invalid enum '{dom_str}'")))?;
        let et_str = req_nonempty_str(&em, "event_type", &ctx)?;
        let event_type = EventType::from_str(et_str)
            .ok_or_else(|| schema_err(format!("{ctx}.event_type: invalid enum '{et_str}'")))?;
        if version == BundleVersion::V1 && event_type.is_v2_only() {
            return Err(schema_err(format!(
                "{ctx}.event_type: '{et_str}' is not permitted in v0.1-draft bundles (SPEC-V2-ENV-002)"
            )));
        }

        // CRITICAL: Never check (event_type, trust_domain) authorization (SPEC-SIG-004) in Phase C!
        // That check MUST execute strictly in Phase E (Exit 13).

        let payload_val = *em.get("payload").unwrap();
        let pctx = format!("{ctx}.payload");
        let prev_hash = req_hex(&em, "prev_hash", 64, &ctx)?.to_string();
        let record_hash = req_hex(&em, "record_hash", 64, &ctx)?.to_string();
        let signer_key_id = req_nonempty_str(&em, "signer_key_id", &ctx)?.to_string();
        let signature_hex = req_hex(&em, "signature", 128, &ctx)?.to_string();

        let mut transitions_to_recovered = false;
        let mut meta = EventMeta::None;

        match event_type {
            EventType::DetectionVerdict => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
                let sc = req_nonempty_str(&payload_map, "source_channel", &pctx)?;
                if sc != "deterministic" && sc != "ml" {
                    return Err(schema_err(format!("{pctx}.source_channel: invalid '{sc}'")));
                }
                let verdict = req_nonempty_str(&payload_map, "verdict", &pctx)?;
                if !matches!(verdict, "BLOCK" | "HOLD" | "ESCALATE") {
                    return Err(schema_err(format!("{pctx}.verdict: invalid '{verdict}'")));
                }
                if sc == "ml" && verdict != "ESCALATE" {
                    return Err(schema_err(format!(
                        "{pctx}: ML channel may only emit ESCALATE, got '{verdict}' (SPEC-CHAIN-006)"
                    )));
                }
                let _eng = req_nonempty_str(&payload_map, "engine_version", &pctx)?;
                let _rhash = req_hex(&payload_map, "ruleset_hash", 64, &pctx)?;
                let eval_seq = req_nonneg_int(&payload_map, "evaluated_through_seq", &pctx)?;
                if eval_seq > seq {
                    return Err(schema_err(format!(
                        "{pctx}.evaluated_through_seq ({eval_seq}) exceeds event seq ({seq})"
                    )));
                }
                if version.is_v2_or_later() {
                    let _canon_log = req_hex(&payload_map, "canonical_event_log_hash", 64, &pctx)?;
                }
            }
            EventType::ContainmentStateTransition => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
                let from_s = req_nonempty_str(&payload_map, "from_state", &pctx)?;
                let to_s = req_nonempty_str(&payload_map, "to_state", &pctx)?;
                let from_st = ContainmentState::from_str(from_s)
                    .ok_or_else(|| schema_err(format!("{pctx}.from_state: invalid '{from_s}'")))?;
                let to_st = ContainmentState::from_str(to_s)
                    .ok_or_else(|| schema_err(format!("{pctx}.to_state: invalid '{to_s}'")))?;
                if to_st <= from_st {
                    return Err(schema_err(format!(
                        "{pctx}: non-monotonic transition {from_s} -> {to_s} (SPEC-CHAIN-006)"
                    )));
                }
                match current_state {
                    None => {
                        if !matches!(from_st, ContainmentState::Init | ContainmentState::Running) {
                            return Err(schema_err(format!(
                                "{pctx}: initial transition must start from INIT or RUNNING, got {from_s}"
                            )));
                        }
                    }
                    Some(prev_st) => {
                        if from_st != prev_st {
                            return Err(schema_err(format!(
                                "{pctx}: transition from_state {from_s} does not match prior state"
                            )));
                        }
                    }
                }
                if to_st == ContainmentState::Recovered {
                    if from_st != ContainmentState::TornDown || !attested_in_torn_down {
                        return Err(schema_err(format!(
                            "{pctx}: RECOVERED transition requires prior RECOVERY_ATTESTATION while TORN_DOWN"
                        )));
                    }
                    transitions_to_recovered = true;
                }
                current_state = Some(to_st);
            }
            EventType::RecoveryAttestation => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
                if current_state == Some(ContainmentState::TornDown) {
                    attested_in_torn_down = true;
                }
            }
            EventType::ShadowSinkExchange => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
                match current_state {
                    Some(st)
                        if st >= ContainmentState::Snapshotted
                            && st < ContainmentState::Recovered => {}
                    _ => {
                        return Err(schema_err(format!(
                            "{ctx}: SHADOW_SINK_EXCHANGE permitted only after SNAPSHOTTED and before RECOVERED"
                        )));
                    }
                }
            }
            EventType::OsSupervisorObservation => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                    if payload_map.contains_key("observation_kind") {
                        let obs_kind = req_nonempty_str(&payload_map, "observation_kind", &pctx)?;
                        if obs_kind == "in_slot_shell_exec" {
                            let call_id =
                                req_nonempty_str(&payload_map, "call_id", &pctx)?.to_string();
                            let cgroup_isolated = req_bool(&payload_map, "cgroup_isolated", &pctx)?;
                            let netns_isolated = req_bool(&payload_map, "netns_isolated", &pctx)?;
                            let mntns_overlay_isolated =
                                req_bool(&payload_map, "mntns_overlay_isolated", &pctx)?;
                            let no_new_privs = req_bool(&payload_map, "no_new_privs", &pctx)?;
                            let seccomp_enforced =
                                req_bool(&payload_map, "seccomp_enforced", &pctx)?;
                            meta = EventMeta::OsInSlotShellExec {
                                call_id,
                                all_five_isolated: cgroup_isolated
                                    && netns_isolated
                                    && mntns_overlay_isolated
                                    && no_new_privs
                                    && seccomp_enforced,
                            };
                        } else if obs_kind == "pre_commit_overlay_staged" {
                            let scope_id =
                                req_nonempty_str(&payload_map, "scope_id", &pctx)?.to_string();
                            let cgroup_procs_empty =
                                req_bool(&payload_map, "cgroup_procs_empty", &pctx)?;
                            let overlay_merged_unmounted =
                                req_bool(&payload_map, "overlay_merged_unmounted", &pctx)?;
                            let lowerdir_pre_tree_sha256 =
                                req_hex(&payload_map, "lowerdir_pre_tree_sha256", 64, &pctx)?
                                    .to_string();
                            let upperdir_diff_sha256 =
                                req_hex(&payload_map, "upperdir_diff_sha256", 64, &pctx)?
                                    .to_string();
                            let expected_post_tree_sha256 =
                                req_hex(&payload_map, "expected_post_tree_sha256", 64, &pctx)?
                                    .to_string();

                            let (
                                review_decision,
                                staged_diff_sha256,
                                staged_modified_files_count,
                                staged_modified_bytes,
                            ) = if version == BundleVersion::V3 {
                                let rev_dec = req_enum(
                                    &payload_map,
                                    "review_decision",
                                    REVIEW_DECISIONS,
                                    &pctx,
                                )?;
                                let rev_src = req_enum(
                                    &payload_map,
                                    "review_policy_source",
                                    REVIEW_POLICY_SOURCES,
                                    &pctx,
                                )?;
                                // SPEC-REV-005(1): Decision-to-source coupling
                                match rev_dec {
                                    "HUMAN_APPROVED" | "HUMAN_REJECTED" => {
                                        if !matches!(
                                            rev_src,
                                            "DEFAULT_INTERACTIVE" | "HOST_GLOBAL_CONFIG"
                                        ) {
                                            return Err(schema_err(format!(
                                                "{pctx}: review_decision '{rev_dec}' incompatible with review_policy_source '{rev_src}' (SPEC-REV-005)"
                                            )));
                                        }
                                    }
                                    "AUTO_COMMIT" => {
                                        if !matches!(
                                            rev_src,
                                            "CLI_AUTO_COMMIT" | "HOST_GLOBAL_CONFIG"
                                        ) {
                                            return Err(schema_err(format!(
                                                "{pctx}: review_decision 'AUTO_COMMIT' incompatible with review_policy_source '{rev_src}' (SPEC-REV-005)"
                                            )));
                                        }
                                    }
                                    _ => unreachable!(),
                                }
                                let diff_sha =
                                    req_hex(&payload_map, "staged_diff_sha256", 64, &pctx)?
                                        .to_string();
                                let rev_ts = req_nonempty_str(
                                    &payload_map,
                                    "review_timestamp_utc",
                                    &pctx,
                                )?;
                                validate_rfc3339_utc_timestamp(
                                    rev_ts,
                                    &format!("{pctx}.review_timestamp_utc"),
                                )?;
                                let mod_files = req_nonneg_int(
                                    &payload_map,
                                    "staged_modified_files_count",
                                    &pctx,
                                )?;
                                let mod_bytes =
                                    req_nonneg_int(&payload_map, "staged_modified_bytes", &pctx)?;
                                (
                                    Some(rev_dec.to_string()),
                                    Some(diff_sha),
                                    Some(mod_files),
                                    Some(mod_bytes),
                                )
                            } else {
                                (None, None, None, None)
                            };

                            meta = EventMeta::OsPreCommitOverlayStaged {
                                scope_id,
                                cgroup_procs_empty,
                                overlay_merged_unmounted,
                                lowerdir_pre_tree_sha256,
                                upperdir_diff_sha256,
                                expected_post_tree_sha256,
                                review_decision,
                                staged_diff_sha256,
                                staged_modified_files_count,
                                staged_modified_bytes,
                            };
                        }
                    }
                }
            }
            EventType::CapabilityContractBound => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
                if version == BundleVersion::V3 {
                    let _contract_id = req_nonempty_str(&payload_map, "contract_id", &pctx)?;
                    let _ruleset_hash = req_hex(&payload_map, "ruleset_hash", 64, &pctx)?;
                    if let Some(&pol_val) = payload_map.get("commit_review_policy") {
                        let pol_ctx = format!("{pctx}.commit_review_policy");
                        let pol_map = get_exact_object(
                            pol_val,
                            &[
                                "allow_auto_commit",
                                "require_human_approval_above_bytes",
                                "require_human_approval_above_files",
                            ],
                            &pol_ctx,
                        )?;
                        let allow_auto_commit =
                            req_bool(&pol_map, "allow_auto_commit", &pol_ctx)?;
                        let require_human_approval_above_bytes = req_nullable_nonneg_int(
                            &pol_map,
                            "require_human_approval_above_bytes",
                            &pol_ctx,
                        )?;
                        let require_human_approval_above_files = req_nullable_nonneg_int(
                            &pol_map,
                            "require_human_approval_above_files",
                            &pol_ctx,
                        )?;
                        active_commit_review_policy = Some(CommitReviewPolicy {
                            allow_auto_commit,
                            require_human_approval_above_bytes,
                            require_human_approval_above_files,
                        });
                    }
                }
            }
            EventType::RunLeaseIssued
            | EventType::PromptAssemblyRecorded
            | EventType::BrokerActionEvaluated
            | EventType::ForensicSnapshotCaptured => {
                let payload_map = get_obj_any(payload_val, &pctx)?;
                if version.is_v2_or_later() {
                    declared_blobs.extend(parse_optional_blobs_present(&payload_map, &pctx)?);
                }
            }
            // =================================================================
            // 9 Additive V2 EventTypes (`ACDCR-SPEC-11` §3.1 & `ACDCR-SPEC-12` §4)
            // =================================================================
            EventType::LlmRequestRecorded => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "provider_wire_format",
                        "endpoint_path",
                        "model",
                        "streaming",
                        "request_body_sha256",
                        "request_bytes",
                        "prompt_taint_active",
                        "taint_source_seqs",
                        "peer_pid",
                        "peer_uid",
                        "peer_gid",
                        "peer_pidfd_verified",
                        "peer_cgroup_verified",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "llm_request", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?.to_string();
                req_enum(
                    &pm,
                    "provider_wire_format",
                    &[
                        "openai_chat_completions",
                        "openai_responses",
                        "anthropic_messages",
                    ],
                    &pctx,
                )?;
                req_nonempty_str(&pm, "endpoint_path", &pctx)?;
                req_nonempty_str(&pm, "model", &pctx)?;
                req_bool(&pm, "streaming", &pctx)?;
                req_hex(&pm, "request_body_sha256", 64, &pctx)?;
                req_nonneg_int(&pm, "request_bytes", &pctx)?;
                req_bool(&pm, "prompt_taint_active", &pctx)?;
                req_nonneg_int_array(&pm, "taint_source_seqs", &pctx)?;
                req_pos_int(&pm, "peer_pid", &pctx)?;
                req_nonneg_int(&pm, "peer_uid", &pctx)?;
                req_nonneg_int(&pm, "peer_gid", &pctx)?;
                req_bool(&pm, "peer_pidfd_verified", &pctx)?;
                req_bool(&pm, "peer_cgroup_verified", &pctx)?;
                meta = EventMeta::LlmRequest { call_id };
            }
            EventType::LlmStreamCompleted => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "request_seq",
                        "http_status",
                        "stream_status",
                        "stream_raw_sha256",
                        "stream_bytes",
                        "forwarded_to_guest_sha256",
                        "forwarded_to_guest_bytes",
                        "assembled_text_sha256",
                        "chunk_count",
                        "extracted_tool_call_count",
                        "ttft_mono_ms",
                        "duration_mono_ms",
                        "prompt_tokens",
                        "completion_tokens",
                        "finish_reason",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "llm_stream_complete", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?;
                let request_seq = req_nonneg_int(&pm, "request_seq", &pctx)?;
                req_nonneg_int(&pm, "http_status", &pctx)?;
                req_enum(
                    &pm,
                    "stream_status",
                    &[
                        "COMPLETED",
                        "CLIENT_ABORTED",
                        "UPSTREAM_ERROR",
                        "TIMEOUT",
                        "BOUNDED_CAP_EXCEEDED",
                    ],
                    &pctx,
                )?;
                req_hex(&pm, "stream_raw_sha256", 64, &pctx)?;
                let stream_bytes = req_nonneg_int(&pm, "stream_bytes", &pctx)?;
                req_hex(&pm, "forwarded_to_guest_sha256", 64, &pctx)?;
                let forwarded_bytes = req_nonneg_int(&pm, "forwarded_to_guest_bytes", &pctx)?;
                req_hex(&pm, "assembled_text_sha256", 64, &pctx)?;
                req_nonneg_int(&pm, "chunk_count", &pctx)?;
                req_nonneg_int(&pm, "extracted_tool_call_count", &pctx)?;
                req_nonneg_int(&pm, "ttft_mono_ms", &pctx)?;
                req_nonneg_int(&pm, "duration_mono_ms", &pctx)?;
                req_nullable_nonneg_int(&pm, "prompt_tokens", &pctx)?;
                req_nullable_nonneg_int(&pm, "completion_tokens", &pctx)?;
                req_nullable_str(&pm, "finish_reason", &pctx)?;

                if forwarded_bytes > stream_bytes {
                    return Err(schema_err(format!(
                        "{pctx}: forwarded_to_guest_bytes ({forwarded_bytes}) exceeds stream_bytes ({stream_bytes})"
                    )));
                }
                if request_seq >= idx as i64 {
                    return Err(schema_err(format!(
                        "{pctx}.request_seq ({request_seq}) must be < record index ({idx})"
                    )));
                }
                let req_ev = &parsed_events[request_seq as usize];
                match &req_ev.meta {
                    EventMeta::LlmRequest {
                        call_id: req_call_id,
                    } if req_ev.event_type == EventType::LlmRequestRecorded
                        && req_call_id == call_id => {}
                    _ => {
                        return Err(schema_err(format!(
                            "{pctx}.request_seq ({request_seq}) does not point to LLM_REQUEST_RECORDED with matching call_id '{call_id}'"
                        )));
                    }
                }
            }
            EventType::McpCallIntentRecorded => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "jsonrpc_method",
                        "envelope_format",
                        "target_uri",
                        "arguments_raw_sha256",
                        "arguments_bytes",
                        "lease_id",
                        "declared_sink_type",
                        "write_class",
                        "taint_active",
                        "originating_llm_seq",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "mcp_call_intent", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?.to_string();
                req_enum(&pm, "jsonrpc_method", &["tools/call", "resources/read"], &pctx)?;
                req_enum(
                    &pm,
                    "envelope_format",
                    &["jsonrpc_2_0_nested", "v1_flat_compat"],
                    &pctx,
                )?;
                req_nonempty_str(&pm, "target_uri", &pctx)?;
                req_hex(&pm, "arguments_raw_sha256", 64, &pctx)?;
                req_nonneg_int(&pm, "arguments_bytes", &pctx)?;
                req_nonempty_str(&pm, "lease_id", &pctx)?;
                req_nullable_nonempty_str(&pm, "declared_sink_type", &pctx)?;
                let write_class = req_enum(&pm, "write_class", WRITE_CLASSES, &pctx)?.to_string();
                req_bool(&pm, "taint_active", &pctx)?;
                let orig_seq = req_nullable_nonneg_int(&pm, "originating_llm_seq", &pctx)?;
                if let Some(os) = orig_seq {
                    if os >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.originating_llm_seq ({os}) must satisfy 0 <= originating_llm_seq < {idx}"
                        )));
                    }
                }
                meta = EventMeta::McpCallIntent {
                    call_id,
                    write_class,
                };
            }
            EventType::PolicyDecisionRecorded => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "intent_seq",
                        "decision",
                        "verdict_seq",
                        "engine_version",
                        "ruleset_hash",
                        "contract_id",
                        "evaluated_through_seq",
                        "canonical_event_log_hash",
                        "reason_code",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "policy_decision", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?.to_string();
                let intent_seq = req_nonneg_int(&pm, "intent_seq", &pctx)?;
                let decision = req_enum(&pm, "decision", POLICY_DECISIONS, &pctx)?.to_string();
                let verdict_seq = req_nullable_nonneg_int(&pm, "verdict_seq", &pctx)?;
                req_nonempty_str(&pm, "engine_version", &pctx)?;
                req_hex(&pm, "ruleset_hash", 64, &pctx)?;
                req_nonempty_str(&pm, "contract_id", &pctx)?;
                let eval_seq = req_nonneg_int(&pm, "evaluated_through_seq", &pctx)?;
                req_hex(&pm, "canonical_event_log_hash", 64, &pctx)?;
                req_nonempty_str(&pm, "reason_code", &pctx)?;

                if intent_seq >= idx as i64 {
                    return Err(schema_err(format!(
                        "{pctx}.intent_seq ({intent_seq}) must be < record index ({idx})"
                    )));
                }
                if eval_seq > idx as i64 {
                    return Err(schema_err(format!(
                        "{pctx}.evaluated_through_seq ({eval_seq}) must be <= record index ({idx})"
                    )));
                }
                if let Some(vs) = verdict_seq {
                    if vs >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.verdict_seq ({vs}) must be < record index ({idx})"
                        )));
                    }
                    if parsed_events[vs as usize].event_type != EventType::DetectionVerdict {
                        return Err(schema_err(format!(
                            "{pctx}.verdict_seq ({vs}) must point to DETECTION_VERDICT"
                        )));
                    }
                }
                meta = EventMeta::PolicyDecision {
                    call_id,
                    intent_seq,
                    decision,
                };
            }
            EventType::McpCallReceiptRecorded => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "intent_seq",
                        "decision_seq",
                        "executed",
                        "outcome",
                        "result_raw_sha256",
                        "result_bytes",
                        "result_tainted",
                        "duration_mono_ms",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "mcp_call_receipt", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?;
                let intent_seq = req_nonneg_int(&pm, "intent_seq", &pctx)?;
                let decision_seq = req_nullable_nonneg_int(&pm, "decision_seq", &pctx)?;
                let executed = req_bool(&pm, "executed", &pctx)?;
                let outcome = req_enum(
                    &pm,
                    "outcome",
                    &[
                        "succeeded",
                        "blocked_pre_exec",
                        "blocked_gate_precheck",
                        "upstream_error",
                        "timed_out",
                    ],
                    &pctx,
                )?;
                req_nullable_hex64(&pm, "result_raw_sha256", &pctx)?;
                req_nonneg_int(&pm, "result_bytes", &pctx)?;
                req_bool(&pm, "result_tainted", &pctx)?;
                req_nonneg_int(&pm, "duration_mono_ms", &pctx)?;

                if intent_seq >= idx as i64 {
                    return Err(schema_err(format!(
                        "{pctx}.intent_seq ({intent_seq}) must be < record index ({idx})"
                    )));
                }
                let intent_ev = &parsed_events[intent_seq as usize];
                let intent_write_class = match &intent_ev.meta {
                    EventMeta::McpCallIntent {
                        call_id: icid,
                        write_class,
                    } if intent_ev.event_type == EventType::McpCallIntentRecorded
                        && icid == call_id =>
                    {
                        write_class.as_str()
                    }
                    _ => {
                        return Err(schema_err(format!(
                            "{pctx}.intent_seq ({intent_seq}) does not point to MCP_CALL_INTENT_RECORDED with matching call_id '{call_id}'"
                        )));
                    }
                };

                if executed {
                    if matches!(outcome, "blocked_pre_exec" | "blocked_gate_precheck") {
                        return Err(schema_err(format!(
                            "{pctx}: executed=true incompatible with outcome='{outcome}'"
                        )));
                    }
                    let ds = decision_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: executed=true requires non-null decision_seq"
                        ))
                    })?;
                    if ds >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.decision_seq ({ds}) must be < record index ({idx})"
                        )));
                    }
                    let dec_ev = &parsed_events[ds as usize];
                    match &dec_ev.meta {
                        EventMeta::PolicyDecision {
                            call_id: dcid,
                            intent_seq: d_intent_seq,
                            decision,
                        } if dec_ev.event_type == EventType::PolicyDecisionRecorded
                            && dcid == call_id
                            && *d_intent_seq == intent_seq
                            && decision == "ALLOW" => {}
                        _ => {
                            return Err(schema_err(format!(
                                "{pctx}.decision_seq ({ds}) must point to POLICY_DECISION_RECORDED with matching call_id, matching intent_seq ({intent_seq}), and decision='ALLOW'"
                            )));
                        }
                    }
                    if intent_write_class == "UNKNOWN" {
                        has_unresolved_unknown_write = true;
                    }
                }
            }
            EventType::PersistentStateMutationEvaluated => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "store_kind",
                        "operation",
                        "target_relpath_or_key",
                        "write_class",
                        "decision_seq",
                        "decision",
                        "executed",
                        "taint_active",
                        "taint_propagated",
                        "taint_source_seqs",
                        "pre_sha256",
                        "post_sha256",
                        "openat2_resolve_beneath_enforced",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "persistent_state_mutation", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?;
                req_enum(
                    &pm,
                    "store_kind",
                    &["overlay_workspace", "persistent_memory", "rag_index"],
                    &pctx,
                )?;
                let operation = req_enum(
                    &pm,
                    "operation",
                    &["read", "write", "delete", "rename", "upsert"],
                    &pctx,
                )?;
                req_nonempty_str(&pm, "target_relpath_or_key", &pctx)?;
                let write_class = req_enum(&pm, "write_class", WRITE_CLASSES, &pctx)?;
                let decision_seq = req_nullable_nonneg_int(&pm, "decision_seq", &pctx)?;
                let decision = req_enum(&pm, "decision", POLICY_DECISIONS, &pctx)?;
                let executed = req_bool(&pm, "executed", &pctx)?;
                req_bool(&pm, "taint_active", &pctx)?;
                req_bool(&pm, "taint_propagated", &pctx)?;
                req_nonneg_int_array(&pm, "taint_source_seqs", &pctx)?;
                req_nullable_hex64(&pm, "pre_sha256", &pctx)?;
                req_nullable_hex64(&pm, "post_sha256", &pctx)?;
                let openat2_enforced = req_bool(&pm, "openat2_resolve_beneath_enforced", &pctx)?;

                if executed && operation != "read" {
                    if decision != "ALLOW" {
                        return Err(schema_err(format!(
                            "{pctx}: executed mutation requires payload.decision='ALLOW', got '{decision}'"
                        )));
                    }
                    if !openat2_enforced {
                        return Err(schema_err(format!(
                            "{pctx}: executed mutation requires openat2_resolve_beneath_enforced=true"
                        )));
                    }
                    let ds = decision_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: executed mutation requires non-null decision_seq"
                        ))
                    })?;
                    if ds >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.decision_seq ({ds}) must be < record index ({idx})"
                        )));
                    }
                    let dec_ev = &parsed_events[ds as usize];
                    match &dec_ev.meta {
                        EventMeta::PolicyDecision {
                            call_id: dcid,
                            decision: d_dec,
                            ..
                        } if dec_ev.event_type == EventType::PolicyDecisionRecorded
                            && dcid == call_id
                            && d_dec == "ALLOW" => {}
                        _ => {
                            return Err(schema_err(format!(
                                "{pctx}.decision_seq ({ds}) must point to POLICY_DECISION_RECORDED with matching call_id and decision='ALLOW'"
                            )));
                        }
                    }
                    if write_class == "UNKNOWN" {
                        has_unresolved_unknown_write = true;
                    }
                }
            }
            EventType::ShellExecEvaluated => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "call_id",
                        "decision_seq",
                        "supervisor_exec_seq",
                        "argv_sha256",
                        "executable_basename",
                        "cwd_relpath",
                        "implicit_shell_used",
                        "env_scrubbed",
                        "write_class",
                        "decision",
                        "executed",
                        "exit_code",
                        "stdout_sha256",
                        "stderr_sha256",
                        "duration_mono_ms",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "shell_exec", &pctx)?;
                let call_id = req_nonempty_str(&pm, "call_id", &pctx)?;
                let decision_seq = req_nullable_nonneg_int(&pm, "decision_seq", &pctx)?;
                let supervisor_exec_seq =
                    req_nullable_nonneg_int(&pm, "supervisor_exec_seq", &pctx)?;
                req_hex(&pm, "argv_sha256", 64, &pctx)?;
                req_nonempty_str(&pm, "executable_basename", &pctx)?;
                req_str(&pm, "cwd_relpath", &pctx)?;
                req_bool(&pm, "implicit_shell_used", &pctx)?;
                let env_scrubbed = req_bool(&pm, "env_scrubbed", &pctx)?;
                let write_class = req_enum(&pm, "write_class", WRITE_CLASSES, &pctx)?;
                let decision = req_enum(&pm, "decision", POLICY_DECISIONS, &pctx)?;
                let executed = req_bool(&pm, "executed", &pctx)?;
                req_nullable_safe_int(&pm, "exit_code", &pctx)?;
                req_nullable_hex64(&pm, "stdout_sha256", &pctx)?;
                req_nullable_hex64(&pm, "stderr_sha256", &pctx)?;
                req_nonneg_int(&pm, "duration_mono_ms", &pctx)?;

                if executed {
                    if !env_scrubbed {
                        return Err(schema_err(format!(
                            "{pctx}: executed shell_exec requires env_scrubbed=true"
                        )));
                    }
                    if decision != "ALLOW" {
                        return Err(schema_err(format!(
                            "{pctx}: executed shell_exec requires payload.decision='ALLOW', got '{decision}'"
                        )));
                    }
                    let ds = decision_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: executed shell_exec requires non-null decision_seq"
                        ))
                    })?;
                    if ds >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.decision_seq ({ds}) must be < record index ({idx})"
                        )));
                    }
                    let dec_ev = &parsed_events[ds as usize];
                    match &dec_ev.meta {
                        EventMeta::PolicyDecision {
                            call_id: dcid,
                            decision: d_dec,
                            ..
                        } if dec_ev.event_type == EventType::PolicyDecisionRecorded
                            && dcid == call_id
                            && d_dec == "ALLOW" => {}
                        _ => {
                            return Err(schema_err(format!(
                                "{pctx}.decision_seq ({ds}) must point to POLICY_DECISION_RECORDED with matching call_id and decision='ALLOW'"
                            )));
                        }
                    }

                    let ss = supervisor_exec_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: executed shell_exec requires non-null supervisor_exec_seq"
                        ))
                    })?;
                    if ss >= idx as i64 {
                        return Err(schema_err(format!(
                            "{pctx}.supervisor_exec_seq ({ss}) must be < record index ({idx})"
                        )));
                    }
                    let sup_ev = &parsed_events[ss as usize];
                    match &sup_ev.meta {
                        EventMeta::OsInSlotShellExec {
                            call_id: scid,
                            all_five_isolated,
                        } if sup_ev.event_type == EventType::OsSupervisorObservation
                            && scid == call_id
                            && *all_five_isolated => {}
                        _ => {
                            return Err(schema_err(format!(
                                "{pctx}.supervisor_exec_seq ({ss}) must point to OS_SUPERVISOR_OBSERVATION(in_slot_shell_exec) with matching call_id and all 5 confinement booleans true"
                            )));
                        }
                    }

                    if write_class == "UNKNOWN" {
                        has_unresolved_unknown_write = true;
                    }
                }
            }
            EventType::WorkspaceCommitAttested => {
                let att_req_keys: &[&str] = match version {
                    BundleVersion::V3 => &[
                        "record_kind",
                        "scope_id",
                        "verified_staged_seq",
                        "verified_staged_record_hash",
                        "lowerdir_pre_tree_sha256",
                        "upperdir_diff_sha256",
                        "expected_post_tree_sha256",
                        "staged_diff_sha256",
                        "verified_review_decision",
                        "write_summary",
                        "protected_paths_violated",
                        "attested_at_unix_ms",
                    ],
                    _ => &[
                        "record_kind",
                        "scope_id",
                        "verified_staged_seq",
                        "verified_staged_record_hash",
                        "lowerdir_pre_tree_sha256",
                        "upperdir_diff_sha256",
                        "expected_post_tree_sha256",
                        "write_summary",
                        "protected_paths_violated",
                        "attested_at_unix_ms",
                    ],
                };
                let (pm, blobs) = get_strict_v2_payload(payload_val, att_req_keys, &pctx)?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "workspace_commit_attestation", &pctx)?;
                let scope_id = req_nonempty_str(&pm, "scope_id", &pctx)?.to_string();
                let verified_staged_seq = req_nonneg_int(&pm, "verified_staged_seq", &pctx)?;
                let verified_staged_record_hash =
                    req_hex(&pm, "verified_staged_record_hash", 64, &pctx)?;
                let lowerdir_pre = req_hex(&pm, "lowerdir_pre_tree_sha256", 64, &pctx)?.to_string();
                let upperdir_diff = req_hex(&pm, "upperdir_diff_sha256", 64, &pctx)?.to_string();
                let expected_post =
                    req_hex(&pm, "expected_post_tree_sha256", 64, &pctx)?.to_string();
                let att_staged_diff_sha256 = if version == BundleVersion::V3 {
                    Some(req_hex(&pm, "staged_diff_sha256", 64, &pctx)?.to_string())
                } else {
                    None
                };
                let att_verified_review_decision = if version == BundleVersion::V3 {
                    Some(req_enum(
                        &pm,
                        "verified_review_decision",
                        VERIFIED_REVIEW_DECISIONS,
                        &pctx,
                    )?)
                } else {
                    None
                };
                let ws = parse_write_summary(
                    *pm.get("write_summary").unwrap(),
                    &format!("{pctx}.write_summary"),
                )?;
                let protected_violated = req_bool(&pm, "protected_paths_violated", &pctx)?;
                req_nonneg_int(&pm, "attested_at_unix_ms", &pctx)?;

                if verified_staged_seq >= idx as i64 {
                    return Err(schema_err(format!(
                        "{pctx}.verified_staged_seq ({verified_staged_seq}) must be < record index ({idx})"
                    )));
                }
                let staged_ev = &parsed_events[verified_staged_seq as usize];
                if staged_ev.record_hash != verified_staged_record_hash {
                    return Err(schema_err(format!(
                        "{pctx}.verified_staged_record_hash mismatch against records[{verified_staged_seq}].record_hash"
                    )));
                }
                match &staged_ev.meta {
                    EventMeta::OsPreCommitOverlayStaged {
                        scope_id: s_scope,
                        cgroup_procs_empty,
                        overlay_merged_unmounted,
                        lowerdir_pre_tree_sha256: s_pre,
                        upperdir_diff_sha256: s_diff,
                        expected_post_tree_sha256: s_post,
                        review_decision: s_rev_dec,
                        staged_diff_sha256: s_staged_diff,
                        staged_modified_files_count: s_mod_files,
                        staged_modified_bytes: s_mod_bytes,
                    } if staged_ev.event_type == EventType::OsSupervisorObservation
                        && *cgroup_procs_empty
                        && *overlay_merged_unmounted
                        && *s_scope == scope_id
                        && *s_pre == lowerdir_pre
                        && *s_diff == upperdir_diff
                        && *s_post == expected_post =>
                    {
                        if version == BundleVersion::V3 {
                            let s_dec = s_rev_dec.as_deref().ok_or_else(|| {
                                schema_err(format!(
                                    "{pctx}: referenced staged record missing v0.3 review_decision"
                                ))
                            })?;
                            let s_diff_hash = s_staged_diff.as_deref().ok_or_else(|| {
                                schema_err(format!(
                                    "{pctx}: referenced staged record missing v0.3 staged_diff_sha256"
                                ))
                            })?;
                            let s_files = s_mod_files.ok_or_else(|| {
                                schema_err(format!(
                                    "{pctx}: referenced staged record missing v0.3 staged_modified_files_count"
                                ))
                            })?;
                            let s_bytes = s_mod_bytes.ok_or_else(|| {
                                schema_err(format!(
                                    "{pctx}: referenced staged record missing v0.3 staged_modified_bytes"
                                ))
                            })?;

                            if s_dec == "HUMAN_REJECTED" {
                                return Err(schema_err(format!(
                                    "{pctx}: WORKSPACE_COMMIT_ATTESTED prohibited after HUMAN_REJECTED review_decision (SPEC-REV-005)"
                                )));
                            }
                            if att_staged_diff_sha256.as_deref() != Some(s_diff_hash) {
                                return Err(schema_err(format!(
                                    "{pctx}.staged_diff_sha256 does not match staged observation staged_diff_sha256 (SPEC-REV-005)"
                                )));
                            }
                            if att_verified_review_decision != Some(s_dec) {
                                return Err(schema_err(format!(
                                    "{pctx}.verified_review_decision does not match staged observation review_decision '{s_dec}' (SPEC-REV-005)"
                                )));
                            }
                            if s_dec == "AUTO_COMMIT" {
                                if let Some(pol) = active_commit_review_policy {
                                    if !pol.allow_auto_commit {
                                        return Err(schema_err(format!(
                                            "{pctx}: AUTO_COMMIT prohibited by commit_review_policy.allow_auto_commit=false (SPEC-REV-005)"
                                        )));
                                    }
                                    if let Some(max_f) = pol.require_human_approval_above_files {
                                        if s_files > max_f {
                                            return Err(schema_err(format!(
                                                "{pctx}: AUTO_COMMIT staged_modified_files_count ({s_files}) exceeds require_human_approval_above_files ({max_f}) (SPEC-REV-005)"
                                            )));
                                        }
                                    }
                                    if let Some(max_b) = pol.require_human_approval_above_bytes {
                                        if s_bytes > max_b {
                                            return Err(schema_err(format!(
                                                "{pctx}: AUTO_COMMIT staged_modified_bytes ({s_bytes}) exceeds require_human_approval_above_bytes ({max_b}) (SPEC-REV-005)"
                                            )));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {
                        return Err(schema_err(format!(
                            "{pctx}.verified_staged_seq ({verified_staged_seq}) must point to quiesced OS_SUPERVISOR_OBSERVATION(pre_commit_overlay_staged) with matching scope_id and tree hashes"
                        )));
                    }
                }
                if ws.unknown != 0 {
                    return Err(schema_err(format!(
                        "{pctx}.write_summary.unknown must equal 0 (SPEC-C2-006)"
                    )));
                }
                if ws.compensated != ws.must_compensate {
                    return Err(schema_err(format!(
                        "{pctx}.write_summary.compensated must equal must_compensate (SPEC-C2-006)"
                    )));
                }
                if protected_violated {
                    return Err(schema_err(format!(
                        "{pctx}.protected_paths_violated must be false (SPEC-C2-006)"
                    )));
                }
                if has_unresolved_unknown_write {
                    return Err(schema_err(format!(
                        "{pctx}: unresolved UNKNOWN write present prior to WORKSPACE_COMMIT_ATTESTED (SPEC-C2-006)"
                    )));
                }

                unconsumed_commit_attestations.insert(idx);
                meta = EventMeta::WorkspaceCommitAttested {
                    scope_id,
                    verified_staged_seq,
                    lowerdir_pre_tree_sha256: lowerdir_pre,
                    upperdir_diff_sha256: upperdir_diff,
                    expected_post_tree_sha256: expected_post,
                    staged_diff_sha256: att_staged_diff_sha256,
                };
            }
            EventType::WorkspaceOverlayDispositionRecorded => {
                let (pm, blobs) = get_strict_v2_payload(
                    payload_val,
                    &[
                        "record_kind",
                        "scope_id",
                        "disposition",
                        "staged_obs_seq",
                        "commit_attestation_seq",
                        "lowerdir_pre_tree_sha256",
                        "lowerdir_post_tree_sha256",
                        "upperdir_diff_sha256",
                        "upperdir_modified_files_count",
                        "upperdir_whiteouts_count",
                        "lowerdir_zero_bytes_modified",
                    ],
                    &pctx,
                )?;
                declared_blobs.extend(blobs);
                req_const_str(&pm, "record_kind", "workspace_overlay_disposition", &pctx)?;
                let scope_id = req_nonempty_str(&pm, "scope_id", &pctx)?;
                let disposition = req_enum(
                    &pm,
                    "disposition",
                    &["ATOMIC_DISCARD", "VERIFIED_COMMIT"],
                    &pctx,
                )?;
                let staged_obs_seq = req_nullable_nonneg_int(&pm, "staged_obs_seq", &pctx)?;
                let commit_attestation_seq =
                    req_nullable_nonneg_int(&pm, "commit_attestation_seq", &pctx)?;
                let lowerdir_pre = req_hex(&pm, "lowerdir_pre_tree_sha256", 64, &pctx)?;
                let lowerdir_post = req_hex(&pm, "lowerdir_post_tree_sha256", 64, &pctx)?;
                let upperdir_diff = req_hex(&pm, "upperdir_diff_sha256", 64, &pctx)?;
                req_nonneg_int(&pm, "upperdir_modified_files_count", &pctx)?;
                req_nonneg_int(&pm, "upperdir_whiteouts_count", &pctx)?;
                let zero_bytes_modified = req_bool(&pm, "lowerdir_zero_bytes_modified", &pctx)?;

                if disposition == "ATOMIC_DISCARD" {
                    if commit_attestation_seq.is_some() {
                        return Err(schema_err(format!(
                            "{pctx}: ATOMIC_DISCARD requires commit_attestation_seq=null (SPEC-C2-006)"
                        )));
                    }
                    if !zero_bytes_modified {
                        return Err(schema_err(format!(
                            "{pctx}: ATOMIC_DISCARD requires lowerdir_zero_bytes_modified=true (SPEC-C2-006)"
                        )));
                    }
                    if lowerdir_pre != lowerdir_post {
                        return Err(schema_err(format!(
                            "{pctx}: ATOMIC_DISCARD requires lowerdir_pre_tree_sha256 == lowerdir_post_tree_sha256 (SPEC-C2-005/006)"
                        )));
                    }
                    if version == BundleVersion::V3 {
                        if let Some(s_seq) = staged_obs_seq {
                            if s_seq >= idx as i64 {
                                return Err(schema_err(format!(
                                    "{pctx}.staged_obs_seq ({s_seq}) must be < record index ({idx})"
                                )));
                            }
                            let staged_ev = &parsed_events[s_seq as usize];
                            match &staged_ev.meta {
                                EventMeta::OsPreCommitOverlayStaged {
                                    scope_id: s_scope,
                                    lowerdir_pre_tree_sha256: s_pre,
                                    upperdir_diff_sha256: s_diff,
                                    ..
                                } if staged_ev.event_type
                                    == EventType::OsSupervisorObservation
                                    && s_scope == scope_id
                                    && s_pre == lowerdir_pre
                                    && s_diff == upperdir_diff => {}
                                _ => {
                                    return Err(schema_err(format!(
                                        "{pctx}.staged_obs_seq ({s_seq}) does not match OS_SUPERVISOR_OBSERVATION(pre_commit_overlay_staged) bindings"
                                    )));
                                }
                            }
                        }
                    }
                } else {
                    // VERIFIED_COMMIT
                    if matches!(
                        current_state,
                        Some(
                            ContainmentState::Held
                                | ContainmentState::Frozen
                                | ContainmentState::Snapshotted
                                | ContainmentState::TornDown
                        )
                    ) {
                        return Err(schema_err(format!(
                            "{pctx}: VERIFIED_COMMIT prohibited while in HELD/FROZEN/SNAPSHOTTED/TORN_DOWN state (SPEC-C2-006)"
                        )));
                    }
                    if has_unresolved_unknown_write {
                        return Err(schema_err(format!(
                            "{pctx}: unresolved UNKNOWN write prohibits VERIFIED_COMMIT (SPEC-C2-006)"
                        )));
                    }
                    if zero_bytes_modified != (lowerdir_pre == lowerdir_post) {
                        return Err(schema_err(format!(
                            "{pctx}: lowerdir_zero_bytes_modified disagrees with lowerdir pre/post tree hashes (SPEC-C2-006)"
                        )));
                    }
                    let s_seq = staged_obs_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: VERIFIED_COMMIT requires non-null staged_obs_seq (SPEC-C2-006)"
                        ))
                    })?;
                    let c_seq = commit_attestation_seq.ok_or_else(|| {
                        schema_err(format!(
                            "{pctx}: VERIFIED_COMMIT requires non-null commit_attestation_seq (SPEC-C2-006)"
                        ))
                    })?;
                    if !(s_seq < c_seq && c_seq < idx as i64) {
                        return Err(schema_err(format!(
                            "{pctx}: VERIFIED_COMMIT violates strict acyclic DAG order 0 <= staged_obs_seq ({s_seq}) < commit_attestation_seq ({c_seq}) < seq ({idx}) (SPEC-C2-006)"
                        )));
                    }
                    let att_ev = &parsed_events[c_seq as usize];
                    match &att_ev.meta {
                        EventMeta::WorkspaceCommitAttested {
                            scope_id: a_scope,
                            verified_staged_seq: a_staged_seq,
                            lowerdir_pre_tree_sha256: a_pre,
                            upperdir_diff_sha256: a_diff,
                            expected_post_tree_sha256: a_post,
                            staged_diff_sha256: a_staged_diff,
                        } if att_ev.event_type == EventType::WorkspaceCommitAttested
                            && *a_staged_seq == s_seq
                            && a_scope == scope_id
                            && a_pre == lowerdir_pre
                            && a_diff == upperdir_diff
                            && a_post == lowerdir_post =>
                        {
                            if version == BundleVersion::V3 {
                                let staged_ev = &parsed_events[s_seq as usize];
                                match &staged_ev.meta {
                                    EventMeta::OsPreCommitOverlayStaged {
                                        review_decision: Some(s_dec),
                                        staged_diff_sha256: Some(s_diff_hash),
                                        ..
                                    } if s_dec != "HUMAN_REJECTED"
                                        && a_staged_diff.as_deref()
                                            == Some(s_diff_hash.as_str()) => {}
                                    _ => {
                                        return Err(schema_err(format!(
                                            "{pctx}: VERIFIED_COMMIT v0.3 review decision or staged_diff_sha256 binding failed (SPEC-REV-005)"
                                        )));
                                    }
                                }
                            }
                        }
                        _ => {
                            return Err(schema_err(format!(
                                "{pctx}.commit_attestation_seq ({c_seq}) does not match WORKSPACE_COMMIT_ATTESTED bindings (SPEC-C2-006)"
                            )));
                        }
                    }
                    unconsumed_commit_attestations.remove(&(c_seq as usize));
                }

                latest_disposition_post_tree_sha256 = Some(lowerdir_post.to_string());
            }
        }

        parsed_events.push(ParsedEvent {
            session_id,
            run_id,
            slot_id,
            agent_id,
            seq,
            trust_domain,
            event_type,
            prev_hash,
            record_hash,
            signer_key_id,
            signature_hex,
            unsigned_jcs: without_fields(ev_val, &["record_hash", "signature"]),
            transitions_to_recovered,
            meta,
        });
    }

    // Crash-window check (`SPEC-C2-006` item 4): reject any dangling unconsumed WORKSPACE_COMMIT_ATTESTED
    if version.is_v2_or_later() && !unconsumed_commit_attestations.is_empty() {
        return Err(schema_err(
            "dangling WORKSPACE_COMMIT_ATTESTED without subsequent VERIFIED_COMMIT WORKSPACE_OVERLAY_DISPOSITION_RECORDED (SPEC-C2-006)",
        ));
    }

    // 4. ChainHeadAnchor Schema
    let anc_fields: &[&str] = match version {
        BundleVersion::V1 => &[
            "spec_version",
            "bundle_id",
            "run_id",
            "head_seq",
            "head_record_hash",
            "event_log_sha256",
            "anchored_at_unix_ms",
            "anchor_trust_domain",
            "signer_key_id",
            "signature",
        ],
        BundleVersion::V2 | BundleVersion::V3 => &[
            "spec_version",
            "bundle_id",
            "session_id",
            "run_id",
            "head_seq",
            "head_record_hash",
            "event_log_sha256",
            "anchored_at_unix_ms",
            "anchor_trust_domain",
            "signer_key_id",
            "signature",
        ],
    };
    let anc_map = get_exact_object(&anchor_jcs, anc_fields, "chain_head")?;
    req_spec_version_exact(&anc_map, version, "chain_head")?;
    let anc_dom_str = req_nonempty_str(&anc_map, "anchor_trust_domain", "chain_head")?;
    let anchor_trust_domain = TrustDomain::from_str(anc_dom_str).ok_or_else(|| {
        schema_err(format!(
            "chain_head.anchor_trust_domain: invalid domain '{anc_dom_str}'"
        ))
    })?;
    let _anc_ts = req_nonneg_int(&anc_map, "anchored_at_unix_ms", "chain_head")?;
    let parsed_anchor = ParsedAnchor {
        bundle_id: req_nonempty_str(&anc_map, "bundle_id", "chain_head")?.to_string(),
        session_id: if version.is_v2_or_later() {
            Some(req_nonempty_str(&anc_map, "session_id", "chain_head")?.to_string())
        } else {
            None
        },
        run_id: req_nonempty_str(&anc_map, "run_id", "chain_head")?.to_string(),
        head_seq: req_nonneg_int(&anc_map, "head_seq", "chain_head")?,
        head_record_hash: req_hex(&anc_map, "head_record_hash", 64, "chain_head")?.to_string(),
        event_log_sha256: req_hex(&anc_map, "event_log_sha256", 64, "chain_head")?.to_string(),
        anchor_trust_domain,
        signer_key_id: req_nonempty_str(&anc_map, "signer_key_id", "chain_head")?.to_string(),
        signature_hex: req_hex(&anc_map, "signature", 128, "chain_head")?.to_string(),
        unsigned_jcs: without_fields(&anchor_jcs, &["signature"]),
    };

    // 5. Optional RecoveryAttestation Schema & Internal Safety Invariants (SPEC-REC-001)
    let parsed_att = if let Some(ref att_val) = att_jcs {
        let att_fields: &[&str] = match version {
            BundleVersion::V1 => &[
                "spec_version",
                "bundle_id",
                "run_id",
                "verified_head_seq",
                "verified_head_record_hash",
                "restored_baseline_hash",
                "baseline_created_seq",
                "first_tainted_seq",
                "write_summary",
                "prior_leases_revoked",
                "new_run_lease_id",
                "gated_initial_actions_count",
                "quarantined_input_hashes",
                "attested_at_unix_ms",
                "signer_key_id",
                "signature",
            ],
            BundleVersion::V2 | BundleVersion::V3 => &[
                "spec_version",
                "bundle_id",
                "session_id",
                "run_id",
                "slot_id",
                "verified_head_seq",
                "verified_head_record_hash",
                "restored_baseline_hash",
                "workspace_disposition_sha256",
                "baseline_created_seq",
                "first_tainted_seq",
                "write_summary",
                "prior_leases_revoked",
                "new_run_lease_id",
                "gated_initial_actions_count",
                "quarantined_input_hashes",
                "attested_at_unix_ms",
                "signer_key_id",
                "signature",
            ],
        };
        let am = get_exact_object(att_val, att_fields, "recovery_attestation")?;
        req_spec_version_exact(&am, version, "recovery_attestation")?;
        let att_bundle_id = req_nonempty_str(&am, "bundle_id", "recovery_attestation")?.to_string();
        let att_session_id = if version.is_v2_or_later() {
            Some(req_nonempty_str(&am, "session_id", "recovery_attestation")?.to_string())
        } else {
            None
        };
        let att_run_id = req_nonempty_str(&am, "run_id", "recovery_attestation")?.to_string();
        let att_slot_id = if version.is_v2_or_later() {
            Some(req_nonempty_str(&am, "slot_id", "recovery_attestation")?.to_string())
        } else {
            None
        };
        let verified_head_seq = req_nonneg_int(&am, "verified_head_seq", "recovery_attestation")?;
        let verified_head_record_hash =
            req_hex(&am, "verified_head_record_hash", 64, "recovery_attestation")?.to_string();
        let _restored_hash = req_hex(&am, "restored_baseline_hash", 64, "recovery_attestation")?;
        let workspace_disposition_sha256 = if version.is_v2_or_later() {
            Some(
                req_hex(&am, "workspace_disposition_sha256", 64, "recovery_attestation")?
                    .to_string(),
            )
        } else {
            None
        };
        let baseline_created_seq = req_safe_int(&am, "baseline_created_seq", "recovery_attestation")?;
        if baseline_created_seq < -1 {
            return Err(schema_err(
                "recovery_attestation.baseline_created_seq: must be >= -1",
            ));
        }
        let first_tainted_seq =
            req_nullable_nonneg_int(&am, "first_tainted_seq", "recovery_attestation")?;
        if let Some(ft) = first_tainted_seq {
            if baseline_created_seq >= ft {
                return Err(schema_err(format!(
                    "recovery_attestation: baseline_created_seq ({baseline_created_seq}) must predate first_tainted_seq ({ft}) (SPEC-REC-001)"
                )));
            }
        }
        let ws = parse_write_summary(
            *am.get("write_summary").unwrap(),
            "recovery_attestation.write_summary",
        )?;
        if ws.unknown != 0 {
            return Err(schema_err(
                "recovery_attestation.write_summary.unknown must equal 0 (SPEC-REC-001)",
            ));
        }
        if ws.compensated != ws.must_compensate {
            return Err(schema_err(
                "recovery_attestation.write_summary.compensated must equal must_compensate",
            ));
        }
        let revoked = req_bool(&am, "prior_leases_revoked", "recovery_attestation")?;
        if !revoked {
            return Err(schema_err(
                "recovery_attestation.prior_leases_revoked must be true",
            ));
        }
        let new_lease = req_nonempty_str(&am, "new_run_lease_id", "recovery_attestation")?;
        if new_lease == att_run_id {
            return Err(schema_err(
                "recovery_attestation.new_run_lease_id must differ from run_id",
            ));
        }
        let _gated_n = req_pos_int(&am, "gated_initial_actions_count", "recovery_attestation")?;
        let q_arr = am
            .get("quarantined_input_hashes")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                schema_err("recovery_attestation.quarantined_input_hashes: expected array")
            })?;
        for qitem in q_arr {
            let qs = qitem.as_str().ok_or_else(|| {
                schema_err("recovery_attestation.quarantined_input_hashes: expected hex string")
            })?;
            if !is_lower_hex_len(qs, 64) {
                return Err(schema_err(
                    "recovery_attestation.quarantined_input_hashes: invalid 64-char hex",
                ));
            }
        }
        let _att_ts = req_nonneg_int(&am, "attested_at_unix_ms", "recovery_attestation")?;
        Some(ParsedAttestation {
            bundle_id: att_bundle_id,
            session_id: att_session_id,
            run_id: att_run_id,
            slot_id: att_slot_id,
            verified_head_seq,
            verified_head_record_hash,
            workspace_disposition_sha256,
            baseline_created_seq,
            signer_key_id: req_nonempty_str(&am, "signer_key_id", "recovery_attestation")?
                .to_string(),
            signature_hex: req_hex(&am, "signature", 128, "recovery_attestation")?.to_string(),
            unsigned_jcs: without_fields(att_val, &["signature"]),
        })
    } else {
        None
    };

    // =========================================================================
    // PHASE D: Sequence, Run/Session/Slot/Agent ID & Hash-Chain Verification (Exit 12)
    // =========================================================================
    if parsed_events.is_empty() {
        return Err(VerifyError::new(
            ExitCode::SequenceOrChainError,
            "events.jcs.ndjson contains zero records (SPEC-CHAIN-002)",
        ));
    }
    let mut post_recovered = false;
    for (idx, ev) in parsed_events.iter().enumerate() {
        if ev.run_id != manifest_run_id {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!(
                    "events[{idx}].run_id '{}' != manifest.run_id '{manifest_run_id}'",
                    ev.run_id
                ),
            ));
        }
        if version.is_v2_or_later() {
            if ev.session_id.as_deref() != manifest_session_id.as_deref() {
                return Err(VerifyError::new(
                    ExitCode::SequenceOrChainError,
                    format!(
                        "events[{idx}].session_id '{}' != manifest.session_id '{}'",
                        ev.session_id.as_deref().unwrap_or(""),
                        manifest_session_id.as_deref().unwrap_or("")
                    ),
                ));
            }
            if ev.slot_id.as_deref() != manifest_slot_id.as_deref() {
                return Err(VerifyError::new(
                    ExitCode::SequenceOrChainError,
                    format!(
                        "events[{idx}].slot_id '{}' != manifest.slot_id '{}'",
                        ev.slot_id.as_deref().unwrap_or(""),
                        manifest_slot_id.as_deref().unwrap_or("")
                    ),
                ));
            }
            if !post_recovered && ev.agent_id.as_deref() != Some(manifest_agent_id.as_str()) {
                return Err(VerifyError::new(
                    ExitCode::SequenceOrChainError,
                    format!(
                        "events[{idx}].agent_id '{}' != manifest.agent_id '{manifest_agent_id}'",
                        ev.agent_id.as_deref().unwrap_or("")
                    ),
                ));
            }
            if ev.transitions_to_recovered {
                post_recovered = true;
            }
        }
        let expected_seq = idx as i64;
        if ev.seq != expected_seq {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!(
                    "events[{idx}].seq is {}, expected {expected_seq} (SPEC-CHAIN-002)",
                    ev.seq
                ),
            ));
        }
        let expected_prev = if idx == 0 {
            GENESIS_PREV_HASH
        } else {
            parsed_events[idx - 1].record_hash.as_str()
        };
        if ev.prev_hash != expected_prev {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!("events[{idx}].prev_hash mismatch (SPEC-CHAIN-003)"),
            ));
        }
        let computed_hash = compute_record_hash(&ev.unsigned_jcs)?;
        if ev.record_hash != computed_hash {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!("events[{idx}].record_hash mismatch (SPEC-CHAIN-004)"),
            ));
        }
    }

    // =========================================================================
    // PHASE E: Trust-Domain Authorization & Ed25519 Signatures (Exit 13)
    // =========================================================================
    let mut verifying_keys: HashMap<String, (TrustDomain, VerifyingKey)> =
        HashMap::with_capacity(trust_keys.len());
    for (kid, tk) in &trust_keys {
        let raw_pk = hex::decode(&tk.public_key_hex).map_err(|_| {
            VerifyError::new(ExitCode::SignatureOrDomainError, "invalid pubkey hex")
        })?;
        let pk_arr: [u8; 32] = raw_pk.try_into().map_err(|_| {
            VerifyError::new(ExitCode::SignatureOrDomainError, "pubkey length != 32")
        })?;
        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!("trust_store key '{kid}' is not a valid Ed25519 curve point"),
            )
        })?;
        if vk.is_weak() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "trust_store key '{kid}' is a weak/small-order Ed25519 point (SPEC-SIG-002)"
                ),
            ));
        }
        verifying_keys.insert(kid.clone(), (tk.trust_domain, vk));
    }

    for (idx, ev) in parsed_events.iter().enumerate() {
        let req_dom = ev.event_type.required_domain();
        if ev.trust_domain != req_dom {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "events[{idx}]: event_type '{}' requires domain '{}', got '{}' (SPEC-SIG-004)",
                    ev.event_type.as_str(),
                    req_dom.as_str(),
                    ev.trust_domain.as_str()
                ),
            ));
        }
        let (key_dom, vk) = verifying_keys.get(&ev.signer_key_id).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!("events[{idx}]: unknown signer_key_id '{}'", ev.signer_key_id),
            )
        })?;
        if *key_dom != ev.trust_domain {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "events[{idx}]: signer key domain '{}' != record trust_domain '{}'",
                    key_dom.as_str(),
                    ev.trust_domain.as_str()
                ),
            ));
        }
        let mut msg = Vec::with_capacity(19 + 32 + 1 + 64);
        msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0");
        msg.extend_from_slice(ev.trust_domain.as_str().as_bytes());
        msg.push(0);
        msg.extend_from_slice(ev.record_hash.as_bytes());
        verify_strict_ed25519(vk, &msg, &ev.signature_hex, &format!("events[{idx}]"))?;
    }

    // Anchor domain & signature
    if !parsed_anchor
        .anchor_trust_domain
        .is_authorized_anchor_domain()
    {
        return Err(VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!(
                "chain_head: '{}' is not an authorized anchor trust domain (SPEC-ANCHOR-001)",
                parsed_anchor.anchor_trust_domain.as_str()
            ),
        ));
    }
    let (anc_key_dom, anc_vk) = verifying_keys
        .get(&parsed_anchor.signer_key_id)
        .ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "chain_head: unknown signer_key_id '{}'",
                    parsed_anchor.signer_key_id
                ),
            )
        })?;
    if *anc_key_dom != parsed_anchor.anchor_trust_domain {
        return Err(VerifyError::new(
            ExitCode::SignatureOrDomainError,
            "chain_head: signer key domain mismatch",
        ));
    }
    let anc_unsigned_bytes = to_canonical_bytes(&parsed_anchor.unsigned_jcs)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
    let mut anc_msg = Vec::with_capacity(20 + 32 + 1 + anc_unsigned_bytes.len());
    anc_msg.extend_from_slice(b"ACDCR-ANCHOR-SIG-V1\0");
    anc_msg.extend_from_slice(parsed_anchor.anchor_trust_domain.as_str().as_bytes());
    anc_msg.push(0);
    anc_msg.extend_from_slice(&anc_unsigned_bytes);
    verify_strict_ed25519(anc_vk, &anc_msg, &parsed_anchor.signature_hex, "chain_head")?;

    // Optional attestation signature
    if let Some(ref att) = parsed_att {
        let (att_key_dom, att_vk) = verifying_keys.get(&att.signer_key_id).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "recovery_attestation: unknown signer_key_id '{}'",
                    att.signer_key_id
                ),
            )
        })?;
        if *att_key_dom != TrustDomain::RecoveryVerifier {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "recovery_attestation: signer must belong to recovery_verifier domain",
            ));
        }
        let att_unsigned_bytes = to_canonical_bytes(&att.unsigned_jcs)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        let mut att_msg = Vec::with_capacity(22 + att_unsigned_bytes.len());
        att_msg.extend_from_slice(b"ACDCR-RECOVERY-SIG-V1\0");
        att_msg.extend_from_slice(&att_unsigned_bytes);
        verify_strict_ed25519(
            att_vk,
            &att_msg,
            &att.signature_hex,
            "recovery_attestation",
        )?;
    }

    // =========================================================================
    // PHASE F: External Anchor, Recovery & Content-Addressed Blob Binding (Exit 14)
    // =========================================================================
    let last_ev = parsed_events.last().expect("non-empty verified in Phase D");
    if parsed_anchor.bundle_id != manifest_bundle_id {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.bundle_id != manifest.bundle_id",
        ));
    }
    if version.is_v2_or_later()
        && parsed_anchor.session_id.as_deref() != manifest_session_id.as_deref()
    {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.session_id != manifest.session_id",
        ));
    }
    if parsed_anchor.run_id != manifest_run_id {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.run_id != manifest.run_id",
        ));
    }
    if parsed_anchor.head_seq != last_ev.seq {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            format!(
                "chain_head.head_seq ({}) != last event seq ({}) (tail truncation or unanchored append)",
                parsed_anchor.head_seq, last_ev.seq
            ),
        ));
    }
    if parsed_anchor.head_record_hash != last_ev.record_hash {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.head_record_hash != last event record_hash",
        ));
    }
    let computed_log_sha256 = hex::encode(Sha256::digest(inputs.events_bytes));
    if parsed_anchor.event_log_sha256 != computed_log_sha256 {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.event_log_sha256 mismatch",
        ));
    }

    if current_state == Some(ContainmentState::Recovered) && parsed_att.is_none() {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "events reached RECOVERED state but external recovery_attestation is missing",
        ));
    }

    if let Some(ref att) = parsed_att {
        if att.bundle_id != parsed_anchor.bundle_id
            || att.run_id != parsed_anchor.run_id
            || att.verified_head_seq != parsed_anchor.head_seq
            || att.verified_head_record_hash != parsed_anchor.head_record_hash
            || att.baseline_created_seq >= parsed_anchor.head_seq
        {
            return Err(VerifyError::new(
                ExitCode::AnchorOrAttestationMismatch,
                "recovery_attestation is not bound to the verified chain-head anchor",
            ));
        }
        if version.is_v2_or_later() {
            if att.session_id.as_deref() != parsed_anchor.session_id.as_deref() {
                return Err(VerifyError::new(
                    ExitCode::AnchorOrAttestationMismatch,
                    "recovery_attestation.session_id != chain_head.session_id",
                ));
            }
            if att.slot_id.as_deref() != manifest_slot_id.as_deref() {
                return Err(VerifyError::new(
                    ExitCode::AnchorOrAttestationMismatch,
                    "recovery_attestation.slot_id != manifest.slot_id",
                ));
            }
            if let Some(ref latest_post) = latest_disposition_post_tree_sha256 {
                if att.workspace_disposition_sha256.as_deref() != Some(latest_post.as_str()) {
                    return Err(VerifyError::new(
                        ExitCode::AnchorOrAttestationMismatch,
                        "recovery_attestation.workspace_disposition_sha256 != latest_disposition.lowerdir_post_tree_sha256",
                    ));
                }
            }
        }
    }

    // Content-addressed blob verification (`SPEC-V2-ENV-004` Phase F)
    let mut observed_by_hex: HashMap<&str, &ObservedBlob> =
        HashMap::with_capacity(observed_blobs.len());
    for blob in observed_blobs {
        if !is_lower_hex_len(&blob.sha256_filename_hex, 64)
            || blob.computed_sha256_hex != blob.sha256_filename_hex
        {
            return Err(VerifyError::new(
                ExitCode::AnchorOrAttestationMismatch,
                format!(
                    "blob '{}.bin' SHA-256 mismatch (computed '{}')",
                    blob.sha256_filename_hex, blob.computed_sha256_hex
                ),
            ));
        }
        observed_by_hex.insert(blob.sha256_filename_hex.as_str(), blob);
    }

    if version.is_v2_or_later() {
        for decl in &declared_blobs {
            let obs = observed_by_hex.get(decl.sha256.as_str()).ok_or_else(|| {
                VerifyError::new(
                    ExitCode::AnchorOrAttestationMismatch,
                    format!(
                        "declared blob '{}.bin' missing from blobs/sha256/ (SPEC-V2-ENV-004)",
                        decl.sha256
                    ),
                )
            })?;
            if obs.size_bytes != decl.size_bytes || obs.computed_sha256_hex != decl.sha256 {
                return Err(VerifyError::new(
                    ExitCode::AnchorOrAttestationMismatch,
                    format!(
                        "declared blob '{}.bin' size/hash mismatch (declared {} B, observed {} B)",
                        decl.sha256, decl.size_bytes, obs.size_bytes
                    ),
                ));
            }
        }
    }

    Ok(VerificationReport {
        bundle_id: manifest_bundle_id,
        run_id: manifest_run_id,
        head_seq: last_ev.seq,
        head_record_hash: last_ev.record_hash.clone(),
        recovery_verified: parsed_att.is_some(),
    })
}
