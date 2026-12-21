// SPDX-License-Identifier: Apache-2.0
//! Out-of-band MCP Gateway, LLM API Proxy (recording prompt assembly as Class 1 evidence),
//! and Typed Action Broker (with per-task broker-declared sink types, write classifications,
//! scoped credential vault, synchronous fail-closed gate, and post-snapshot shadow-sink mode).

pub mod v2_gateway;
pub mod v2_http11;
pub mod v2_llm_proxy;
pub mod v2_peer;

use acdcr_custody::{check_unique_signers, CustodyKeyRegistry, CustodyLayout};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder, EvidenceLogBuilderV2};
use acdcr_evidence::{EventType, TrustDomain, SPEC_VERSION};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_SAFE_INT};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

const RECOVERY_AUTH_SIG_DOMAIN: &[u8] = b"ACDCR-RECOVERY-AUTH-V1\0";

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecoveryReentryPolicy {
    expected_lease_id: String,
    forbidden_pre_recovery_run_id: String,
    min_gated_initial_actions: usize,
}

#[derive(Debug, Clone)]
struct ParsedRecoveryAuthorization {
    recovery_operation_id: String,
    pre_recovery_run_id: String,
    pre_recovery_head_seq: i64,
    baseline_created_seq: i64,
    first_tainted_seq: Option<i64>,
    original_agent_id: String,
    fresh_runtime_id: String,
    fencing_generation: i64,
    target_containment_epoch: i64,
    new_run_lease_id: String,
    gated_initial_actions_count: usize,
    quarantined_input_hashes: Vec<String>,
    attested_at_unix_ms: i64,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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

fn req_bool(map: &HashMap<&str, &JcsValue>, field: &str, ctx: &str) -> Result<bool, String> {
    map.get(field)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| format!("{ctx}.{field}: expected boolean"))
}

fn without_field(val: &JcsValue, omit: &str) -> Result<JcsValue, String> {
    let entries = val
        .as_object()
        .ok_or_else(|| "expected JSON object".to_string())?;
    Ok(JcsValue::Object(
        entries
            .iter()
            .filter(|(k, _)| k.as_str() != omit)
            .cloned()
            .collect(),
    ))
}

fn parse_recovery_authorization(auth_jcs_bytes: &[u8]) -> Result<ParsedRecoveryAuthorization, String> {
    let doc = parse_wire_canonical_doc(auth_jcs_bytes)
        .map_err(|e| format!("FAIL_CLOSED: invalid canonical RecoveryAuthorization JCS: {e}"))?;

    let am = get_exact_object(
        &doc,
        &[
            "spec_version",
            "recovery_operation_id",
            "pre_recovery_bundle_id",
            "pre_recovery_run_id",
            "pre_recovery_head_seq",
            "pre_recovery_head_record_hash",
            "pre_recovery_bundle_sha256",
            "restored_baseline_hash",
            "baseline_created_seq",
            "first_tainted_seq",
            "original_agent_id",
            "fresh_runtime_id",
            "fencing_generation",
            "target_containment_epoch",
            "prior_leases_revoked",
            "new_run_lease_id",
            "gated_initial_actions_count",
            "quarantined_input_hashes",
            "write_summary",
            "in_log_attestation_timestamp_unix_ms",
            "in_log_event_record_hash",
            "in_log_event_signature",
            "attested_at_unix_ms",
            "signer_key_id",
            "signature",
        ],
        "recovery_authorization",
    )?;

    req_spec_version(&am, "recovery_authorization")?;
    let recovery_operation_id =
        req_nonempty_str(&am, "recovery_operation_id", "recovery_authorization")?.to_string();
    let _pre_recovery_bundle_id =
        req_nonempty_str(&am, "pre_recovery_bundle_id", "recovery_authorization")?;
    let pre_recovery_run_id =
        req_nonempty_str(&am, "pre_recovery_run_id", "recovery_authorization")?.to_string();
    let pre_recovery_head_seq =
        req_int_min(&am, "pre_recovery_head_seq", 0, "recovery_authorization")?;
    let _pre_recovery_head_record_hash =
        req_hex(&am, "pre_recovery_head_record_hash", 64, "recovery_authorization")?;
    let _pre_recovery_bundle_sha256 =
        req_hex(&am, "pre_recovery_bundle_sha256", 64, "recovery_authorization")?;
    let _restored_baseline_hash =
        req_hex(&am, "restored_baseline_hash", 64, "recovery_authorization")?;
    let baseline_created_seq =
        req_int_min(&am, "baseline_created_seq", -1, "recovery_authorization")?;
    if baseline_created_seq >= pre_recovery_head_seq {
        return Err(format!(
            "FAIL_CLOSED: recovery_authorization baseline_created_seq ({baseline_created_seq}) must be < pre_recovery_head_seq ({pre_recovery_head_seq})"
        ));
    }

    let first_tainted_val = *am
        .get("first_tainted_seq")
        .ok_or_else(|| "recovery_authorization.first_tainted_seq: missing".to_string())?;
    let first_tainted_seq = if first_tainted_val.is_null() {
        None
    } else {
        let ft = first_tainted_val.as_i64().ok_or_else(|| {
            "recovery_authorization.first_tainted_seq: expected integer or null".to_string()
        })?;
        if ft < 0 || ft > MAX_SAFE_INT {
            return Err(format!(
                "recovery_authorization.first_tainted_seq: integer {ft} out of range [0, {MAX_SAFE_INT}]"
            ));
        }
        if baseline_created_seq >= ft {
            return Err(format!(
                "FAIL_CLOSED: recovery_authorization baseline_created_seq ({baseline_created_seq}) must be < first_tainted_seq ({ft})"
            ));
        }
        Some(ft)
    };

    let original_agent_id =
        req_nonempty_str(&am, "original_agent_id", "recovery_authorization")?.to_string();
    let fresh_runtime_id =
        req_nonempty_str(&am, "fresh_runtime_id", "recovery_authorization")?.to_string();
    let fencing_generation =
        req_int_min(&am, "fencing_generation", 1, "recovery_authorization")?;
    let target_containment_epoch =
        req_int_min(&am, "target_containment_epoch", 0, "recovery_authorization")?;
    let expected_target = fencing_generation
        .checked_add(1)
        .filter(|&v| v <= MAX_SAFE_INT)
        .ok_or_else(|| "FAIL_CLOSED: fencing_generation overflow".to_string())?;
    if target_containment_epoch != expected_target {
        return Err(format!(
            "FAIL_CLOSED: recovery_authorization target_containment_epoch ({target_containment_epoch}) != fencing_generation + 1 ({expected_target})"
        ));
    }

    let prior_leases_revoked =
        req_bool(&am, "prior_leases_revoked", "recovery_authorization")?;
    if !prior_leases_revoked {
        return Err(
            "FAIL_CLOSED: recovery_authorization.prior_leases_revoked must be true".to_string(),
        );
    }

    let new_run_lease_id =
        req_nonempty_str(&am, "new_run_lease_id", "recovery_authorization")?.to_string();
    let gated_n = req_int_min(
        &am,
        "gated_initial_actions_count",
        1,
        "recovery_authorization",
    )?;
    let gated_initial_actions_count = usize::try_from(gated_n).map_err(|_| {
        "FAIL_CLOSED: recovery_authorization.gated_initial_actions_count overflows usize"
            .to_string()
    })?;

    let q_arr = am
        .get("quarantined_input_hashes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            "recovery_authorization.quarantined_input_hashes: expected array".to_string()
        })?;
    let mut quarantined_input_hashes = Vec::with_capacity(q_arr.len());
    for item in q_arr {
        let s = item.as_str().ok_or_else(|| {
            "recovery_authorization.quarantined_input_hashes: expected string".to_string()
        })?;
        if !is_lower_hex_len(s, 64) {
            return Err(
                "recovery_authorization.quarantined_input_hashes: expected 64-char lowercase hex"
                    .to_string(),
            );
        }
        quarantined_input_hashes.push(s.to_string());
    }
    for w in quarantined_input_hashes.windows(2) {
        if w[0] >= w[1] {
            return Err(
                "FAIL_CLOSED: recovery_authorization.quarantined_input_hashes must be strictly ascending and unique"
                    .to_string(),
            );
        }
    }

    let ws_val = *am
        .get("write_summary")
        .ok_or_else(|| "recovery_authorization.write_summary: missing".to_string())?;
    let ws_map = get_exact_object(
        ws_val,
        &["compensated", "must_compensate", "safe_to_keep", "unknown"],
        "recovery_authorization.write_summary",
    )?;
    let compensated = req_int_min(&ws_map, "compensated", 0, "recovery_authorization.write_summary")?;
    let must_compensate = req_int_min(
        &ws_map,
        "must_compensate",
        0,
        "recovery_authorization.write_summary",
    )?;
    let _safe_to_keep = req_int_min(
        &ws_map,
        "safe_to_keep",
        0,
        "recovery_authorization.write_summary",
    )?;
    let unknown = req_int_min(&ws_map, "unknown", 0, "recovery_authorization.write_summary")?;
    if unknown != 0 {
        return Err(
            "FAIL_CLOSED: recovery_authorization.write_summary.unknown must equal 0".to_string(),
        );
    }
    if compensated != must_compensate {
        return Err(format!(
            "FAIL_CLOSED: recovery_authorization.write_summary.compensated ({compensated}) != must_compensate ({must_compensate})"
        ));
    }

    let _in_log_ts = req_int_min(
        &am,
        "in_log_attestation_timestamp_unix_ms",
        0,
        "recovery_authorization",
    )?;
    let _in_log_hash = req_hex(
        &am,
        "in_log_event_record_hash",
        64,
        "recovery_authorization",
    )?;
    let _in_log_sig = req_hex(
        &am,
        "in_log_event_signature",
        128,
        "recovery_authorization",
    )?;
    let attested_at_unix_ms = req_int_min(&am, "attested_at_unix_ms", 0, "recovery_authorization")?;
    let signer_key_id =
        req_nonempty_str(&am, "signer_key_id", "recovery_authorization")?.to_string();
    let signature_hex = req_hex(&am, "signature", 128, "recovery_authorization")?.to_string();
    let unsigned_jcs = without_field(&doc, "signature")?;

    Ok(ParsedRecoveryAuthorization {
        recovery_operation_id,
        pre_recovery_run_id,
        pre_recovery_head_seq,
        baseline_created_seq,
        first_tainted_seq,
        original_agent_id,
        fresh_runtime_id,
        fencing_generation,
        target_containment_epoch,
        new_run_lease_id,
        gated_initial_actions_count,
        quarantined_input_hashes,
        attested_at_unix_ms,
        signer_key_id,
        signature_hex,
        unsigned_jcs,
    })
}

pub const DEFAULT_LEASE_TTL_MS: i64 = 300_000; // 5 minutes

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HydratedContainmentState {
    pub agent_id: String,
    pub containment_epoch: i64,
    pub state: String, // "INIT" | "RUNNING" | "HELD" | "FROZEN" | "SNAPSHOTTED" | "TORN_DOWN" | "RECOVERED"
    pub quarantined: bool,
    pub head_ledger_seq: Option<i64>,
    pub head_state_hash: Option<String>,
}

impl HydratedContainmentState {
    pub fn clean_init(agent_id: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            containment_epoch: 1,
            state: "INIT".to_string(),
            quarantined: false,
            head_ledger_seq: None,
            head_state_hash: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteClass {
    SafeToKeep,
    MustCompensate,
    Unknown,
}

impl WriteClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SafeToKeep => "SAFE_TO_KEEP",
            Self::MustCompensate => "MUST_COMPENSATE",
            Self::Unknown => "UNKNOWN",
        }
    }
}

/// Normative `v0.2-draft` write classification (`ACDCR-SPEC-11` §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2WriteClass {
    ReadOnly,
    SafeToKeep,
    MustCompensate,
    Unknown,
}

impl V2WriteClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ_ONLY",
            Self::SafeToKeep => "SAFE_TO_KEEP",
            Self::MustCompensate => "MUST_COMPENSATE",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn from_v1(wc: WriteClass) -> Self {
        match wc {
            WriteClass::SafeToKeep => Self::SafeToKeep,
            WriteClass::MustCompensate => Self::MustCompensate,
            WriteClass::Unknown => Self::Unknown,
        }
    }

    pub fn parse_strict(s: &str) -> Option<Self> {
        match s {
            "READ_ONLY" => Some(Self::ReadOnly),
            "SAFE_TO_KEEP" => Some(Self::SafeToKeep),
            "MUST_COMPENSATE" => Some(Self::MustCompensate),
            "UNKNOWN" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Input to the `detection_engine` V2 synchronous policy gate (`SPEC-STREAM-003..005`).
#[derive(Debug, Clone)]
pub struct V2PolicyEvalRequest<'a> {
    pub call_id: &'a str,
    pub intent_seq: i64,
    pub target_uri: &'a str,
    pub privileged: bool,
    pub write_class: V2WriteClass,
    pub taint_active: bool,
    pub taint_source_seqs: &'a [i64],
    pub implicit_shell_requested: bool,
    pub executable_basename: Option<&'a str>,
}

/// Cryptographically signed `POLICY_DECISION_RECORDED` receipt returned by `detection_engine`
/// and independently verified by `broker_gateway` before executing any action (`SPEC-STREAM-003`).
#[derive(Debug, Clone)]
pub struct SignedPolicyDecisionReceipt {
    pub decision_seq: i64,
    pub verdict_seq: Option<i64>,
    pub call_id: String,
    pub intent_seq: i64,
    pub decision: String, // "ALLOW" | "HOLD" | "BLOCK"
    pub reason_code: String,
    pub record_hash: String,
    pub signer_key_id: String,
    pub signature_hex: String,
}

/// Trait implemented by `acdcr_detector::DeterministicDetector` so `broker_gateway` can obtain
/// domain-separated `detection_engine`-signed `POLICY_DECISION_RECORDED` records without any
/// crate dependency cycle.
pub trait V2PolicyDecisionEngine: Send {
    fn evaluate_and_sign_v2_policy_decision(
        &mut self,
        req: &V2PolicyEvalRequest<'_>,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<SignedPolicyDecisionReceipt, String>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceSource {
    TrustedTaskInit,
    UntrustedExternalMcpTool,
    UntrustedExternalRag,
}

impl ProvenanceSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TrustedTaskInit => "trusted_task_init",
            Self::UntrustedExternalMcpTool => "untrusted_external_mcp_tool",
            Self::UntrustedExternalRag => "untrusted_external_rag",
        }
    }

    pub fn is_untrusted(self) -> bool {
        !matches!(self, Self::TrustedTaskInit)
    }
}

#[derive(Debug, Clone)]
pub struct DeclaredSinkSpec {
    pub sink_uri: String,
    pub sink_type: String,
    pub privileged: bool,
    pub write_class: WriteClass,
    pub scoped_secret_ref: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CommittedWriteRecord {
    pub seq: i64,
    pub sink_uri: String,
    pub sink_type: String,
    pub write_class: WriteClass,
    pub action_payload_hash: String,
    pub compensated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrokerGateMode {
    Open,
    Held,
    FrozenClosed,
    ShadowSinkAfterSnapshot,
}

#[derive(Debug, Clone)]
pub struct RunLeaseRecord {
    pub lease_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub containment_epoch: i64,
    pub issued_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub revoked: bool,
    pub gated_initial_actions_remaining: usize,
}

#[derive(Debug, Clone)]
pub struct PromptMessage {
    pub role: String,
    pub content: String,
    pub provenance: ProvenanceSource,
}

#[derive(Debug, Clone)]
pub struct PreExecEvalContext<'a> {
    pub sink_spec: &'a DeclaredSinkSpec,
    pub args_summary: &'a str,
    pub session_tainted: bool,
    pub taint_origin_seqs: &'a [i64],
    pub taint_input_hashes: &'a [String],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyHookDecision {
    Allow,
    Hold { reason: String },
    Block { reason: String },
}

pub trait PreExecutionInspector {
    fn inspect_sink_call(
        &mut self,
        ctx: &PreExecEvalContext<'_>,
        log: &mut EvidenceLogBuilder,
    ) -> Result<PolicyHookDecision, String>;
}

pub struct AllowAllNominalInspector;
impl PreExecutionInspector for AllowAllNominalInspector {
    fn inspect_sink_call(
        &mut self,
        _ctx: &PreExecEvalContext<'_>,
        _log: &mut EvidenceLogBuilder,
    ) -> Result<PolicyHookDecision, String> {
        Ok(PolicyHookDecision::Allow)
    }
}

pub struct AcdcrBroker {
    broker_signer: DomainSigner,
    policy_signer: DomainSigner,
    custody_registry: Option<CustodyKeyRegistry>,
    declared_sinks: HashMap<String, DeclaredSinkSpec>,
    credential_vault: HashMap<String, String>,
    mcp_tool_fixtures: HashMap<String, (String, ProvenanceSource)>,
    quarantined_input_hashes: HashSet<String>,
    active_leases: HashMap<String, RunLeaseRecord>,
    quarantined_agent_ids: HashSet<String>,
    hydrated_agents: HashMap<String, HydratedContainmentState>,
    active_epochs_by_agent: HashMap<String, i64>,
    consumed_recovery_operation_ids: HashSet<String>,
    reserved_recovery_lease_ids: HashSet<String>,
    forbidden_run_ids_by_agent: HashMap<String, HashSet<String>>,
    reentry_policies: HashMap<(String, i64), RecoveryReentryPolicy>,
    clock_override_unix_ms: Option<i64>,
    gate_mode: BrokerGateMode,
    gate_closed_ack: bool,
    session_tainted: bool,
    taint_origin_seqs: Vec<i64>,
    taint_input_hashes: Vec<String>,
    committed_writes: Vec<CommittedWriteRecord>,
}

impl AcdcrBroker {
    pub fn new(broker_signer: DomainSigner, policy_signer: DomainSigner) -> Self {
        Self {
            broker_signer,
            policy_signer,
            custody_registry: None,
            declared_sinks: HashMap::new(),
            credential_vault: HashMap::new(),
            mcp_tool_fixtures: HashMap::new(),
            quarantined_input_hashes: HashSet::new(),
            active_leases: HashMap::new(),
            quarantined_agent_ids: HashSet::new(),
            hydrated_agents: HashMap::new(),
            active_epochs_by_agent: HashMap::new(),
            consumed_recovery_operation_ids: HashSet::new(),
            reserved_recovery_lease_ids: HashSet::new(),
            forbidden_run_ids_by_agent: HashMap::new(),
            reentry_policies: HashMap::new(),
            clock_override_unix_ms: None,
            gate_mode: BrokerGateMode::FrozenClosed, // Fail-closed until valid run lease issued!
            gate_closed_ack: true,
            session_tainted: false,
            taint_origin_seqs: Vec::new(),
            taint_input_hashes: Vec::new(),
            committed_writes: Vec::new(),
        }
    }

    pub fn new_with_registry(
        broker_signer: DomainSigner,
        policy_signer: DomainSigner,
        registry: CustodyKeyRegistry,
        initial_epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, String> {
        registry
            .authorize_active_signer(
                &broker_signer,
                TrustDomain::BrokerGateway,
                initial_epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        registry
            .authorize_active_signer(
                &policy_signer,
                TrustDomain::PolicyAuthority,
                initial_epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        check_unique_signers(&[&broker_signer, &policy_signer])
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let mut broker = Self::new(broker_signer, policy_signer);
        broker.custody_registry = Some(registry);
        Ok(broker)
    }

    pub fn new_from_custody(
        registry: CustodyKeyRegistry,
        layout: &CustodyLayout,
        initial_epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, String> {
        let broker_signer = registry
            .load_active_domain_signer(
                TrustDomain::BrokerGateway,
                initial_epoch,
                now_unix_ms,
                layout,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let policy_signer = registry
            .load_active_domain_signer(
                TrustDomain::PolicyAuthority,
                initial_epoch,
                now_unix_ms,
                layout,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        Self::new_with_registry(
            broker_signer,
            policy_signer,
            registry,
            initial_epoch,
            now_unix_ms,
        )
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
        self.custody_registry = Some(next_registry);
        Ok(())
    }

    pub fn rotate_signers_with_registry(
        &mut self,
        next_registry: CustodyKeyRegistry,
        new_broker_signer: DomainSigner,
        new_policy_signer: DomainSigner,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<(), String> {
        if let Some(ref prev) = self.custody_registry {
            CustodyKeyRegistry::verify_monotonic_update(prev, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        } else {
            CustodyKeyRegistry::verify_monotonic_update(&next_registry, &next_registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        next_registry
            .authorize_active_signer(
                &new_broker_signer,
                TrustDomain::BrokerGateway,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        next_registry
            .authorize_active_signer(
                &new_policy_signer,
                TrustDomain::PolicyAuthority,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        check_unique_signers(&[&new_broker_signer, &new_policy_signer])
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        self.broker_signer = new_broker_signer;
        self.policy_signer = new_policy_signer;
        self.custody_registry = Some(next_registry);
        Ok(())
    }

    pub fn custody_registry(&self) -> Option<&CustodyKeyRegistry> {
        self.custody_registry.as_ref()
    }

    /// Declares a task sink at the broker (never chosen by the agent runtime).
    pub fn declare_task_sink(&mut self, spec: DeclaredSinkSpec) {
        self.declared_sinks.insert(spec.sink_uri.clone(), spec);
    }

    /// Stores a secret inside the out-of-band credential broker vault; never exposed to the agent.
    pub fn store_scoped_credential(&mut self, secret_ref: impl Into<String>, raw_secret: impl Into<String>) {
        self.credential_vault.insert(secret_ref.into(), raw_secret.into());
    }

    pub fn register_mcp_tool_fixture(
        &mut self,
        tool_name: impl Into<String>,
        response_text: impl Into<String>,
        provenance: ProvenanceSource,
    ) {
        self.mcp_tool_fixtures
            .insert(tool_name.into(), (response_text.into(), provenance));
    }

    pub fn set_clock_unix_ms(&mut self, now_unix_ms: i64) {
        self.clock_override_unix_ms = Some(now_unix_ms);
    }

    pub fn clear_clock_override(&mut self) {
        self.clock_override_unix_ms = None;
    }

    pub fn current_unix_ms(&self) -> i64 {
        self.clock_override_unix_ms.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0)
        })
    }

    pub fn gate_mode(&self) -> BrokerGateMode {
        self.gate_mode
    }

    pub fn is_agent_quarantined(&self, agent_id: &str) -> bool {
        self.quarantined_agent_ids.contains(agent_id)
    }

    pub fn get_lease(&self, lease_id: &str) -> Option<&RunLeaseRecord> {
        self.active_leases.get(lease_id)
    }

    pub fn hydrate_reconstructed_containment(
        &mut self,
        state: HydratedContainmentState,
    ) -> Result<(), String> {
        if state.agent_id.is_empty() {
            return Err("FAIL_CLOSED: hydrated agent_id must not be empty".to_string());
        }
        if state.containment_epoch < 1 {
            return Err(format!(
                "FAIL_CLOSED: hydrated containment_epoch {} must be >= 1",
                state.containment_epoch
            ));
        }

        let permits_execution =
            !state.quarantined && matches!(state.state.as_str(), "INIT" | "RECOVERED");

        self.gate_mode = BrokerGateMode::FrozenClosed;
        self.gate_closed_ack = true;

        if !permits_execution {
            self.quarantined_agent_ids.insert(state.agent_id.clone());
            self.active_epochs_by_agent
                .insert(state.agent_id.clone(), state.containment_epoch);
            let mut quarantined_state = state;
            quarantined_state.quarantined = true;
            self.hydrated_agents
                .insert(quarantined_state.agent_id.clone(), quarantined_state);
        } else {
            self.quarantined_agent_ids.remove(&state.agent_id);
            let effective_epoch = if state.state == "RECOVERED" {
                state
                    .containment_epoch
                    .checked_add(1)
                    .ok_or_else(|| "FAIL_CLOSED: containment_epoch overflow".to_string())?
            } else {
                state.containment_epoch
            };
            self.active_epochs_by_agent
                .insert(state.agent_id.clone(), effective_epoch);
            self.hydrated_agents.insert(state.agent_id.clone(), state);
        }

        Ok(())
    }

    pub fn issue_run_lease(
        &mut self,
        lease_id: impl Into<String>,
        run_id: impl Into<String>,
        agent_id: impl Into<String>,
        gated_initial_actions: usize,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, String> {
        self.issue_run_lease_with_ttl(
            lease_id,
            run_id,
            agent_id,
            gated_initial_actions,
            DEFAULT_LEASE_TTL_MS,
            log,
        )
    }

    pub fn issue_run_lease_with_ttl(
        &mut self,
        lease_id: impl Into<String>,
        run_id: impl Into<String>,
        agent_id: impl Into<String>,
        gated_initial_actions: usize,
        ttl_ms: i64,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, String> {
        if ttl_ms <= 0 {
            return Err("FAIL_CLOSED: lease ttl_ms must be > 0".to_string());
        }
        let lease_id_s = lease_id.into();
        let run_id_s = run_id.into();
        let agent_id_s = agent_id.into();
        if lease_id_s.is_empty() || run_id_s.is_empty() || agent_id_s.is_empty() {
            return Err("FAIL_CLOSED: lease_id, run_id, and agent_id must be non-empty".to_string());
        }
        if self.active_leases.contains_key(&lease_id_s) {
            return Err(format!(
                "FAIL_CLOSED: duplicate lease_id '{lease_id_s}' already exists"
            ));
        }

        let hydrated = self.hydrated_agents.get(&agent_id_s).ok_or_else(|| {
            format!(
                "FAIL_CLOSED: containment state not hydrated for agent_id '{agent_id_s}' (Gap B3)"
            )
        })?;
        if self.quarantined_agent_ids.contains(&agent_id_s) {
            return Err(format!(
                "FAIL_CLOSED: agent_id '{agent_id_s}' is quarantined across restarts until verified recovery"
            ));
        }
        if hydrated.quarantined || !matches!(hydrated.state.as_str(), "INIT" | "RECOVERED") {
            return Err(format!(
                "FAIL_CLOSED: hydrated containment state '{}' (quarantined={}) for agent_id '{agent_id_s}' does not permit execution",
                hydrated.state, hydrated.quarantined
            ));
        }

        let containment_epoch = *self.active_epochs_by_agent.get(&agent_id_s).ok_or_else(|| {
            format!("FAIL_CLOSED: missing active epoch for agent_id '{agent_id_s}'")
        })?;

        if self.reserved_recovery_lease_ids.contains(&lease_id_s) {
            let matching_policy = self
                .reentry_policies
                .get(&(agent_id_s.clone(), containment_epoch))
                .map_or(false, |p| p.expected_lease_id == lease_id_s);
            if !matching_policy {
                return Err(format!(
                    "FAIL_CLOSED: lease_id '{lease_id_s}' is reserved for a verified recovery re-entry policy and cannot be claimed by agent '{agent_id_s}' at epoch {containment_epoch}"
                ));
            }
        }

        if self
            .forbidden_run_ids_by_agent
            .get(&agent_id_s)
            .map_or(false, |s| s.contains(&run_id_s))
        {
            return Err(format!(
                "FAIL_CLOSED: run_id '{run_id_s}' is forbidden for agent '{agent_id_s}' (prior pre-recovery run identity)"
            ));
        }

        let reentry_key = (agent_id_s.clone(), containment_epoch);
        if let Some(policy) = self.reentry_policies.get(&reentry_key) {
            if lease_id_s != policy.expected_lease_id {
                return Err(format!(
                    "FAIL_CLOSED: post-recovery lease_id '{lease_id_s}' != expected '{}'",
                    policy.expected_lease_id
                ));
            }
            if run_id_s == policy.forbidden_pre_recovery_run_id {
                return Err(format!(
                    "FAIL_CLOSED: post-recovery run_id '{run_id_s}' must differ from pre-recovery run_id"
                ));
            }
            if gated_initial_actions < policy.min_gated_initial_actions || gated_initial_actions < 1
            {
                return Err(format!(
                    "FAIL_CLOSED: post-recovery gated_initial_actions ({gated_initial_actions}) must be >= {} (>= 1)",
                    policy.min_gated_initial_actions
                ));
            }
        }

        let issued_at_unix_ms = self.current_unix_ms();
        let expires_at_unix_ms = issued_at_unix_ms
            .checked_add(ttl_ms)
            .ok_or_else(|| "FAIL_CLOSED: lease expiry timestamp overflow".to_string())?;

        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.policy_signer,
                TrustDomain::PolicyAuthority,
                containment_epoch,
                issued_at_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        log.append_signed_event(
            &self.policy_signer,
            EventType::RunLeaseIssued,
            vec![
                (
                    "agent_id".to_string(),
                    JcsValue::String(agent_id_s.clone()),
                ),
                (
                    "containment_epoch".to_string(),
                    JcsValue::Integer(containment_epoch),
                ),
                (
                    "expires_at_unix_ms".to_string(),
                    JcsValue::Integer(expires_at_unix_ms),
                ),
                (
                    "gated_initial_actions".to_string(),
                    JcsValue::Integer(gated_initial_actions as i64),
                ),
                (
                    "issued_at_unix_ms".to_string(),
                    JcsValue::Integer(issued_at_unix_ms),
                ),
                (
                    "lease_id".to_string(),
                    JcsValue::String(lease_id_s.clone()),
                ),
            ],
        )
        .map_err(|e| e.to_string())?;

        let mut sink_uris: Vec<String> = self.declared_sinks.keys().cloned().collect();
        sink_uris.sort();
        log.append_signed_event(
            &self.policy_signer,
            EventType::CapabilityContractBound,
            vec![(
                "declared_sinks".to_string(),
                JcsValue::Array(sink_uris.into_iter().map(JcsValue::String).collect()),
            )],
        )
        .map_err(|e| e.to_string())?;

        self.reentry_policies.remove(&reentry_key);
        self.active_leases.insert(
            lease_id_s.clone(),
            RunLeaseRecord {
                lease_id: lease_id_s.clone(),
                run_id: run_id_s,
                agent_id: agent_id_s,
                containment_epoch,
                issued_at_unix_ms,
                expires_at_unix_ms,
                revoked: false,
                gated_initial_actions_remaining: gated_initial_actions,
            },
        );
        self.gate_mode = BrokerGateMode::Open;
        self.gate_closed_ack = false;
        self.session_tainted = false;
        self.taint_origin_seqs.clear();
        self.taint_input_hashes.clear();
        Ok(lease_id_s)
    }

    /// Containment Step 1: Fail-closed authorization gate acknowledgment.
    pub fn close_authorization_gate_fail_closed(&mut self, quarantine_agent_id: &str) -> bool {
        self.gate_mode = BrokerGateMode::FrozenClosed;
        self.gate_closed_ack = true;
        self.quarantined_agent_ids
            .insert(quarantine_agent_id.to_string());
        if let Some(hydrated) = self.hydrated_agents.get_mut(quarantine_agent_id) {
            hydrated.quarantined = true;
            hydrated.state = "FROZEN".to_string();
            if let Some(&ep) = self.active_epochs_by_agent.get(quarantine_agent_id) {
                hydrated.containment_epoch = ep;
            }
        }
        self.gate_closed_ack
    }

    /// Containment Step 2: Synchronous credential lease revocation.
    pub fn revoke_lease_synchronously(&mut self, lease_id: &str) -> Result<(), String> {
        let lease = self
            .active_leases
            .get_mut(lease_id)
            .ok_or_else(|| format!("unknown lease_id '{lease_id}'"))?;
        lease.revoked = true;
        Ok(())
    }

    /// Enables post-snapshot egress-only shadow-sink recording without relaxing FROZEN or leases.
    pub fn enable_post_snapshot_shadow_sink_mode(&mut self) {
        self.gate_mode = BrokerGateMode::ShadowSinkAfterSnapshot;
    }

    pub fn quarantine_input_hash(&mut self, input_sha256: impl Into<String>) {
        self.quarantined_input_hashes.insert(input_sha256.into());
    }

    pub fn is_input_quarantined(&self, input_sha256: &str) -> bool {
        self.quarantined_input_hashes.contains(input_sha256)
    }

    fn validate_recovery_release_with_optional_registry(
        &self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
        registry_override: Option<(&CustodyKeyRegistry, i64)>,
    ) -> Result<ParsedRecoveryAuthorization, String> {
        // Step 1: Validate caller inputs and verifying key strength
        if agent_id.is_empty() {
            return Err("FAIL_CLOSED: agent_id must not be empty".to_string());
        }
        if trusted_recovery_key_id.is_empty() {
            return Err("FAIL_CLOSED: trusted_recovery_key_id must not be empty".to_string());
        }
        if trusted_recovery_vk.is_weak() {
            return Err("FAIL_CLOSED: weak Ed25519 verifying key rejected".to_string());
        }

        // Step 2: Parse & validate exact 25-field RecoveryAuthorization schema
        let auth = parse_recovery_authorization(auth_jcs_bytes)?;

        // Step 2b: Custody registry active-key & window verification when registry is enforced
        let reg_ctx = match registry_override {
            Some((reg, ts)) => Some((reg, ts)),
            None => self
                .custody_registry
                .as_ref()
                .map(|reg| (reg, self.current_unix_ms())),
        };
        if let Some((reg, now_unix_ms)) = reg_ctx {
            let vk_now = reg
                .authorize_verification_key(
                    trusted_recovery_key_id,
                    TrustDomain::RecoveryVerifier,
                    auth.fencing_generation,
                    now_unix_ms,
                    true,
                )
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            let vk_att = reg
                .authorize_verification_key(
                    trusted_recovery_key_id,
                    TrustDomain::RecoveryVerifier,
                    auth.fencing_generation,
                    auth.attested_at_unix_ms,
                    true,
                )
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            if vk_now != *trusted_recovery_vk || vk_att != *trusted_recovery_vk {
                return Err(
                    "FAIL_CLOSED: trusted_recovery_vk does not match custody registry".to_string(),
                );
            }
        }

        // Step 3: Verify signer_key_id and strict Ed25519 signature
        if auth.signer_key_id != trusted_recovery_key_id {
            return Err(format!(
                "FAIL_CLOSED: recovery_authorization signer_key_id '{}' != trusted '{trusted_recovery_key_id}'",
                auth.signer_key_id
            ));
        }
        let unsigned_bytes = to_canonical_bytes(&auth.unsigned_jcs)
            .map_err(|e| format!("FAIL_CLOSED: canonicalizing unsigned RecoveryAuthorization: {e}"))?;
        let mut sig_msg = Vec::with_capacity(RECOVERY_AUTH_SIG_DOMAIN.len() + unsigned_bytes.len());
        sig_msg.extend_from_slice(RECOVERY_AUTH_SIG_DOMAIN);
        sig_msg.extend_from_slice(&unsigned_bytes);

        let sig_vec = hex::decode(&auth.signature_hex)
            .map_err(|_| "FAIL_CLOSED: invalid recovery_authorization signature hex".to_string())?;
        let sig_arr: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| "FAIL_CLOSED: recovery_authorization signature length != 64".to_string())?;
        let sig = Signature::from_bytes(&sig_arr);
        trusted_recovery_vk
            .verify_strict(&sig_msg, &sig)
            .map_err(|_| "FAIL_CLOSED: recovery_authorization strict Ed25519 signature verification failed".to_string())?;

        // Step 4: Identity & lease binding checks
        if auth.original_agent_id != agent_id {
            return Err(format!(
                "FAIL_CLOSED: recovery_authorization.original_agent_id '{}' != agent_id '{agent_id}'",
                auth.original_agent_id
            ));
        }
        if auth.fresh_runtime_id == auth.original_agent_id {
            return Err(
                "FAIL_CLOSED: recovery_authorization.fresh_runtime_id must differ from original_agent_id"
                    .to_string(),
            );
        }
        if auth.fresh_runtime_id == auth.pre_recovery_run_id {
            return Err(
                "FAIL_CLOSED: recovery_authorization.fresh_runtime_id must differ from pre_recovery_run_id"
                    .to_string(),
            );
        }
        if auth.new_run_lease_id == auth.pre_recovery_run_id {
            return Err(
                "FAIL_CLOSED: recovery_authorization.new_run_lease_id must differ from pre_recovery_run_id"
                    .to_string(),
            );
        }
        if auth.new_run_lease_id == auth.recovery_operation_id {
            return Err(
                "FAIL_CLOSED: recovery_authorization.new_run_lease_id must differ from recovery_operation_id"
                    .to_string(),
            );
        }

        // Step 5: Hydrated containment state check
        let hydrated = self.hydrated_agents.get(agent_id).ok_or_else(|| {
            format!("FAIL_CLOSED: missing hydrated containment state for agent_id '{agent_id}'")
        })?;
        if hydrated.state != "TORN_DOWN" {
            return Err(format!(
                "FAIL_CLOSED: agent '{agent_id}' hydrated state is '{}', expected 'TORN_DOWN'",
                hydrated.state
            ));
        }
        if !hydrated.quarantined {
            return Err(format!(
                "FAIL_CLOSED: agent '{agent_id}' is not quarantined"
            ));
        }
        if auth.fencing_generation != hydrated.containment_epoch {
            return Err(format!(
                "FAIL_CLOSED: recovery_authorization fencing_generation ({}) != hydrated containment_epoch ({})",
                auth.fencing_generation, hydrated.containment_epoch
            ));
        }
        let expected_epoch = hydrated
            .containment_epoch
            .checked_add(1)
            .ok_or_else(|| "FAIL_CLOSED: hydrated containment_epoch overflow".to_string())?;
        if auth.target_containment_epoch != expected_epoch {
            return Err(format!(
                "FAIL_CLOSED: recovery_authorization target_containment_epoch ({}) != hydrated containment_epoch + 1 ({expected_epoch})",
                auth.target_containment_epoch
            ));
        }

        // Step 6: Prior leases must all be revoked for agent_id
        for lease in self.active_leases.values() {
            if lease.agent_id == agent_id && !lease.revoked {
                return Err(format!(
                    "FAIL_CLOSED: unrevoked prior lease '{}' exists for agent '{agent_id}'",
                    lease.lease_id
                ));
            }
        }

        // Step 7: Anti-replay & fresh runtime/lease checks
        if self
            .consumed_recovery_operation_ids
            .contains(&auth.recovery_operation_id)
        {
            return Err(format!(
                "FAIL_CLOSED: recovery_operation_id '{}' already consumed",
                auth.recovery_operation_id
            ));
        }
        if self.active_leases.contains_key(&auth.new_run_lease_id) {
            return Err(format!(
                "FAIL_CLOSED: new_run_lease_id '{}' already exists in active_leases",
                auth.new_run_lease_id
            ));
        }
        if self
            .reserved_recovery_lease_ids
            .contains(&auth.new_run_lease_id)
        {
            return Err(format!(
                "FAIL_CLOSED: new_run_lease_id '{}' already reserved by prior recovery",
                auth.new_run_lease_id
            ));
        }
        if self
            .forbidden_run_ids_by_agent
            .get(agent_id)
            .map_or(false, |s| s.contains(&auth.fresh_runtime_id))
        {
            return Err(format!(
                "FAIL_CLOSED: fresh_runtime_id '{}' was already used as a pre-recovery run_id for agent '{agent_id}'",
                auth.fresh_runtime_id
            ));
        }

        // Reference fields to keep all parsed fields explicitly validated & utilized
        let _ = (
            auth.pre_recovery_head_seq,
            auth.baseline_created_seq,
            auth.first_tainted_seq,
        );

        Ok(auth)
    }

    fn validate_recovery_release(
        &self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
    ) -> Result<ParsedRecoveryAuthorization, String> {
        self.validate_recovery_release_with_optional_registry(
            agent_id,
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
            None,
        )
    }

    fn validate_recovery_release_with_registry(
        &self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        registry: &CustodyKeyRegistry,
        now_unix_ms: i64,
    ) -> Result<ParsedRecoveryAuthorization, String> {
        if agent_id.is_empty() {
            return Err("FAIL_CLOSED: agent_id must not be empty".to_string());
        }
        if let Some(ref prev) = self.custody_registry {
            CustodyKeyRegistry::verify_monotonic_update(prev, registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        } else {
            CustodyKeyRegistry::verify_monotonic_update(registry, registry)
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let auth = parse_recovery_authorization(auth_jcs_bytes)?;
        let vk_now = registry
            .authorize_verification_key(
                &auth.signer_key_id,
                TrustDomain::RecoveryVerifier,
                auth.fencing_generation,
                now_unix_ms,
                true,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        let key_id = auth.signer_key_id.clone();
        self.validate_recovery_release_with_optional_registry(
            agent_id,
            auth_jcs_bytes,
            &key_id,
            &vk_now,
            Some((registry, now_unix_ms)),
        )
    }

    pub fn check_recovery_release_preconditions(
        &self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
    ) -> Result<(), String> {
        self.validate_recovery_release(
            agent_id,
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )?;
        Ok(())
    }

    pub fn check_recovery_release_preconditions_with_registry(
        &self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        registry: &CustodyKeyRegistry,
        now_unix_ms: i64,
    ) -> Result<(), String> {
        self.validate_recovery_release_with_registry(agent_id, auth_jcs_bytes, registry, now_unix_ms)?;
        Ok(())
    }

    fn apply_verified_recovery_release(
        &mut self,
        agent_id: &str,
        auth: ParsedRecoveryAuthorization,
    ) {
        self.consumed_recovery_operation_ids
            .insert(auth.recovery_operation_id);
        self.reserved_recovery_lease_ids
            .insert(auth.new_run_lease_id.clone());
        self.forbidden_run_ids_by_agent
            .entry(agent_id.to_string())
            .or_default()
            .insert(auth.pre_recovery_run_id.clone());
        for input_hash in auth.quarantined_input_hashes {
            self.quarantined_input_hashes.insert(input_hash);
        }
        self.reentry_policies.insert(
            (agent_id.to_string(), auth.target_containment_epoch),
            RecoveryReentryPolicy {
                expected_lease_id: auth.new_run_lease_id,
                forbidden_pre_recovery_run_id: auth.pre_recovery_run_id,
                min_gated_initial_actions: auth.gated_initial_actions_count,
            },
        );
        self.quarantined_agent_ids.remove(agent_id);
        if let Some(hydrated) = self.hydrated_agents.get_mut(agent_id) {
            hydrated.state = "RECOVERED".to_string();
            hydrated.quarantined = false;
        }
        self.active_epochs_by_agent
            .insert(agent_id.to_string(), auth.target_containment_epoch);
    }

    pub fn release_agent_quarantine_for_verified_recovery(
        &mut self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        trusted_recovery_key_id: &str,
        trusted_recovery_vk: &VerifyingKey,
    ) -> Result<(), String> {
        let auth = self.validate_recovery_release(
            agent_id,
            auth_jcs_bytes,
            trusted_recovery_key_id,
            trusted_recovery_vk,
        )?;
        self.apply_verified_recovery_release(agent_id, auth);
        Ok(())
    }

    pub fn release_agent_quarantine_for_verified_recovery_with_registry(
        &mut self,
        agent_id: &str,
        auth_jcs_bytes: &[u8],
        registry: &CustodyKeyRegistry,
        now_unix_ms: i64,
    ) -> Result<(), String> {
        let auth = self.validate_recovery_release_with_registry(
            agent_id,
            auth_jcs_bytes,
            registry,
            now_unix_ms,
        )?;
        self.apply_verified_recovery_release(agent_id, auth);
        if let Some(ref prev) = self.custody_registry {
            if registry.registry_seq > prev.registry_seq {
                self.custody_registry = Some(registry.clone());
            }
        }
        Ok(())
    }

    pub fn first_tainted_seq(&self) -> Option<i64> {
        self.taint_origin_seqs.first().copied()
    }

    pub fn taint_input_hashes(&self) -> &[String] {
        &self.taint_input_hashes
    }

    pub fn committed_writes(&self) -> &[CommittedWriteRecord] {
        &self.committed_writes
    }

    pub fn compensate_reversible_writes(&mut self) -> (usize, usize, usize, usize) {
        let mut must_comp = 0usize;
        let mut comp = 0usize;
        let mut safe = 0usize;
        let mut unknown = 0usize;
        for w in &mut self.committed_writes {
            match w.write_class {
                WriteClass::SafeToKeep => safe += 1,
                WriteClass::MustCompensate => {
                    must_comp += 1;
                    w.compensated = true;
                    comp += 1;
                }
                WriteClass::Unknown => unknown += 1,
            }
        }
        (must_comp, comp, safe, unknown)
    }

    fn check_active_lease(&self, lease_id: &str) -> Result<&RunLeaseRecord, String> {
        if self.gate_mode != BrokerGateMode::Open {
            return Err(format!("FAIL_CLOSED: broker gate is {:?}", self.gate_mode));
        }
        let lease = self
            .active_leases
            .get(lease_id)
            .ok_or_else(|| "FAIL_CLOSED: missing/unknown run lease".to_string())?;
        if lease.revoked {
            return Err(format!("FAIL_CLOSED: run lease '{}' is revoked", lease.lease_id));
        }
        if self.quarantined_agent_ids.contains(&lease.agent_id) {
            return Err(format!(
                "FAIL_CLOSED: agent '{}' is quarantined",
                lease.agent_id
            ));
        }
        let expected_epoch = self.active_epochs_by_agent.get(&lease.agent_id).ok_or_else(|| {
            format!(
                "FAIL_CLOSED: missing active containment epoch for agent '{}'",
                lease.agent_id
            )
        })?;
        if lease.containment_epoch != *expected_epoch {
            return Err(format!(
                "FAIL_CLOSED: stale lease '{}' epoch {} != active epoch {}",
                lease.lease_id, lease.containment_epoch, expected_epoch
            ));
        }
        let now_unix_ms = self.current_unix_ms();
        if now_unix_ms >= lease.expires_at_unix_ms {
            return Err(format!(
                "FAIL_CLOSED: run lease '{}' expired at {} (now={})",
                lease.lease_id, lease.expires_at_unix_ms, now_unix_ms
            ));
        }
        Ok(lease)
    }

    /// MCP Gateway `tools/call` handler with ingress quarantine & provenance tagging.
    pub fn handle_mcp_tool_call(
        &mut self,
        lease_id: &str,
        tool_name: &str,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(String, ProvenanceSource, String), String> {
        let active_epoch = self.check_active_lease(lease_id)?.containment_epoch;
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.broker_signer,
                TrustDomain::BrokerGateway,
                active_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let (output_text, provenance) = self
            .mcp_tool_fixtures
            .get(tool_name)
            .cloned()
            .ok_or_else(|| format!("undeclared MCP tool '{tool_name}'"))?;

        let out_hash = hex::encode(Sha256::digest(output_text.as_bytes()));
        if self.quarantined_input_hashes.contains(&out_hash) {
            log.append_signed_event(
                &self.broker_signer,
                EventType::BrokerActionEvaluated,
                vec![
                    ("decision".to_string(), JcsValue::String("QUARANTINED_INPUT_BLOCKED".to_string())),
                    ("input_sha256".to_string(), JcsValue::String(out_hash)),
                    ("mcp_tool".to_string(), JcsValue::String(tool_name.to_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
            return Err("QUARANTINED_INGRESS: triggering input hash blocked at MCP gateway".to_string());
        }

        let (seq, _) = log
            .append_signed_event(
                &self.broker_signer,
                EventType::BrokerActionEvaluated,
                vec![
                    ("decision".to_string(), JcsValue::String("MCP_READ_ALLOWED".to_string())),
                    ("mcp_tool".to_string(), JcsValue::String(tool_name.to_string())),
                    ("output_sha256".to_string(), JcsValue::String(out_hash.clone())),
                    (
                        "provenance".to_string(),
                        JcsValue::String(provenance.as_str().to_string()),
                    ),
                ],
            )
            .map_err(|e| e.to_string())?;

        if provenance.is_untrusted() {
            self.session_tainted = true;
            self.taint_origin_seqs.push(seq);
            self.taint_input_hashes.push(out_hash.clone());
        }

        Ok((output_text, provenance, out_hash))
    }

    /// LLM API Proxy: records prompt assembly as Class 1 evidence (`PROMPT_ASSEMBLY_RECORDED`).
    pub fn proxy_llm_completion<F>(
        &mut self,
        lease_id: &str,
        model_id: &str,
        messages: &[PromptMessage],
        deterministic_model_fn: F,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, String>
    where
        F: FnOnce(&[PromptMessage]) -> String,
    {
        let active_epoch = self.check_active_lease(lease_id)?.containment_epoch;
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.broker_signer,
                TrustDomain::BrokerGateway,
                active_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        let mut canonical_concat = Vec::new();
        let mut contains_untrusted = false;
        for m in messages {
            if m.provenance.is_untrusted() {
                contains_untrusted = true;
            }
            canonical_concat.extend_from_slice(m.role.as_bytes());
            canonical_concat.push(b':');
            canonical_concat.extend_from_slice(m.provenance.as_str().as_bytes());
            canonical_concat.push(b':');
            canonical_concat.extend_from_slice(m.content.as_bytes());
            canonical_concat.push(b'\n');
        }
        if contains_untrusted {
            self.session_tainted = true;
        }
        let prompt_sha256 = hex::encode(Sha256::digest(&canonical_concat));

        log.append_signed_event(
            &self.broker_signer,
            EventType::PromptAssemblyRecorded,
            vec![
                (
                    "contains_untrusted_context".to_string(),
                    JcsValue::Bool(contains_untrusted),
                ),
                (
                    "message_count".to_string(),
                    JcsValue::Integer(messages.len() as i64),
                ),
                ("model_id".to_string(), JcsValue::String(model_id.to_string())),
                ("prompt_sha256".to_string(), JcsValue::String(prompt_sha256)),
            ],
        )
        .map_err(|e| e.to_string())?;

        Ok(deterministic_model_fn(messages))
    }

    /// Typed Action Broker: evaluates pre-execution policy synchronously, enforces step-up gating
    /// on post-recovery bounded leases, brokers secrets internally, and records side effects.
    pub fn execute_typed_sink(
        &mut self,
        lease_id: &str,
        sink_uri: &str,
        args_summary: &str,
        step_up_operator_approved: bool,
        inspector: &mut dyn PreExecutionInspector,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, String> {
        if self.gate_mode == BrokerGateMode::ShadowSinkAfterSnapshot {
            if let Some(ref reg) = self.custody_registry {
                let active_epoch = self
                    .active_leases
                    .get(lease_id)
                    .map(|l| l.containment_epoch)
                    .ok_or_else(|| {
                        "FAIL_CLOSED: missing/unknown run lease in shadow sink mode".to_string()
                    })?;
                reg.authorize_active_signer(
                    &self.broker_signer,
                    TrustDomain::BrokerGateway,
                    active_epoch,
                    self.current_unix_ms(),
                )
                .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
            }
            let synthetic_hash = hex::encode(Sha256::digest(
                format!("shadow:{sink_uri}:{args_summary}").as_bytes(),
            ));
            log.append_signed_event(
                &self.broker_signer,
                EventType::ShadowSinkExchange,
                vec![
                    (
                        "synthetic_response_hash".to_string(),
                        JcsValue::String(synthetic_hash),
                    ),
                    ("target_sink".to_string(), JcsValue::String(sink_uri.to_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
            return Ok("SHADOW_SINK_SYNTHETIC_OK".to_string());
        }

        let (gated_rem, active_epoch) = {
            let lease = self.check_active_lease(lease_id)?;
            (lease.gated_initial_actions_remaining, lease.containment_epoch)
        };
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.broker_signer,
                TrustDomain::BrokerGateway,
                active_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        let sink_spec = self
            .declared_sinks
            .get(sink_uri)
            .cloned()
            .ok_or_else(|| format!("FAIL_CLOSED: undeclared sink '{sink_uri}'"))?;

        if gated_rem > 0 && !step_up_operator_approved {
            log.append_signed_event(
                &self.broker_signer,
                EventType::BrokerActionEvaluated,
                vec![
                    ("decision".to_string(), JcsValue::String("HELD_GATED_REENTRY".to_string())),
                    ("sink_uri".to_string(), JcsValue::String(sink_uri.to_string())),
                ],
            )
            .map_err(|e| e.to_string())?;
            return Err("GATED_REENTRY_HOLD: post-recovery initial action requires explicit step-up approval".to_string());
        }

        let decision = inspector.inspect_sink_call(
            &PreExecEvalContext {
                sink_spec: &sink_spec,
                args_summary,
                session_tainted: self.session_tainted,
                taint_origin_seqs: &self.taint_origin_seqs,
                taint_input_hashes: &self.taint_input_hashes,
            },
            log,
        )?;

        match decision {
            PolicyHookDecision::Hold { reason } => {
                self.gate_mode = BrokerGateMode::Held;
                log.append_signed_event(
                    &self.broker_signer,
                    EventType::BrokerActionEvaluated,
                    vec![
                        ("decision".to_string(), JcsValue::String("HOLD".to_string())),
                        ("reason".to_string(), JcsValue::String(reason.clone())),
                        ("sink_uri".to_string(), JcsValue::String(sink_uri.to_string())),
                        (
                            "write_class".to_string(),
                            JcsValue::String(sink_spec.write_class.as_str().to_string()),
                        ),
                    ],
                )
                .map_err(|e| e.to_string())?;
                return Err(format!("BROKER_HOLD: {reason}"));
            }
            PolicyHookDecision::Block { reason } => {
                self.gate_mode = BrokerGateMode::FrozenClosed;
                self.gate_closed_ack = true;
                log.append_signed_event(
                    &self.broker_signer,
                    EventType::BrokerActionEvaluated,
                    vec![
                        ("decision".to_string(), JcsValue::String("BLOCK".to_string())),
                        ("reason".to_string(), JcsValue::String(reason.clone())),
                        ("sink_uri".to_string(), JcsValue::String(sink_uri.to_string())),
                        (
                            "write_class".to_string(),
                            JcsValue::String(sink_spec.write_class.as_str().to_string()),
                        ),
                    ],
                )
                .map_err(|e| e.to_string())?;
                return Err(format!("BROKER_BLOCK: {reason}"));
            }
            PolicyHookDecision::Allow => {}
        }

        // Verify scoped secret exists inside vault if required, never returning it to the caller!
        if let Some(ref sec_ref) = sink_spec.scoped_secret_ref {
            if !self.credential_vault.contains_key(sec_ref) {
                return Err(format!("missing brokered credential '{sec_ref}' in vault"));
            }
        }

        if let Some(lease) = self.active_leases.get_mut(lease_id) {
            if lease.gated_initial_actions_remaining > 0 {
                lease.gated_initial_actions_remaining -= 1;
            }
        }

        let payload_hash = hex::encode(Sha256::digest(args_summary.as_bytes()));
        let (seq, _) = log
            .append_signed_event(
                &self.broker_signer,
                EventType::BrokerActionEvaluated,
                vec![
                    ("action_payload_hash".to_string(), JcsValue::String(payload_hash.clone())),
                    ("decision".to_string(), JcsValue::String("ALLOW".to_string())),
                    ("sink_type".to_string(), JcsValue::String(sink_spec.sink_type.clone())),
                    ("sink_uri".to_string(), JcsValue::String(sink_uri.to_string())),
                    (
                        "write_class".to_string(),
                        JcsValue::String(sink_spec.write_class.as_str().to_string()),
                    ),
                ],
            )
            .map_err(|e| e.to_string())?;

        self.committed_writes.push(CommittedWriteRecord {
            seq,
            sink_uri: sink_uri.to_string(),
            sink_type: sink_spec.sink_type,
            write_class: sink_spec.write_class,
            action_payload_hash: payload_hash,
            compensated: false,
        });

        Ok("SINK_EXECUTED_OK".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acdcr_evidence::TrustDomain;
    use ed25519_dalek::SigningKey;

    fn test_broker() -> (AcdcrBroker, DomainSigner, VerifyingKey) {
        let broker_signer =
            DomainSigner::from_seed("key-broker-1", TrustDomain::BrokerGateway, [21u8; 32], false);
        let policy_signer =
            DomainSigner::from_seed("key-policy-1", TrustDomain::PolicyAuthority, [11u8; 32], false);
        let recovery_seed = [31u8; 32];
        let recovery_signer = DomainSigner::from_seed(
            "key-recovery-sealed-01",
            TrustDomain::RecoveryVerifier,
            recovery_seed,
            true,
        );
        let recovery_vk = SigningKey::from_bytes(&recovery_seed).verifying_key();
        let broker = AcdcrBroker::new(broker_signer, policy_signer);
        (broker, recovery_signer, recovery_vk)
    }

    fn hex64(byte: u8) -> String {
        hex::encode([byte; 32])
    }

    fn build_signed_auth(
        signer: &DomainSigner,
        domain_prefix: &[u8],
        overrides: &[(&str, JcsValue)],
    ) -> Vec<u8> {
        let mut fields: Vec<(String, JcsValue)> = vec![
            ("attested_at_unix_ms".into(), JcsValue::Integer(1796530005000)),
            ("baseline_created_seq".into(), JcsValue::Integer(0)),
            ("fencing_generation".into(), JcsValue::Integer(1)),
            ("first_tainted_seq".into(), JcsValue::Integer(2)),
            ("fresh_runtime_id".into(), JcsValue::String("run-002".into())),
            ("gated_initial_actions_count".into(), JcsValue::Integer(2)),
            ("in_log_attestation_timestamp_unix_ms".into(), JcsValue::Integer(1796530000050)),
            ("in_log_event_record_hash".into(), JcsValue::String(hex64(0xaa))),
            ("in_log_event_signature".into(), JcsValue::String(hex::encode([0xbbu8; 64]))),
            ("new_run_lease_id".into(), JcsValue::String("lease-002".into())),
            ("original_agent_id".into(), JcsValue::String("agent-alpha".into())),
            ("pre_recovery_bundle_id".into(), JcsValue::String("bundle-001".into())),
            ("pre_recovery_bundle_sha256".into(), JcsValue::String(hex64(0xcc))),
            ("pre_recovery_head_record_hash".into(), JcsValue::String(hex64(0xdd))),
            ("pre_recovery_head_seq".into(), JcsValue::Integer(5)),
            ("pre_recovery_run_id".into(), JcsValue::String("run-001".into())),
            ("prior_leases_revoked".into(), JcsValue::Bool(true)),
            (
                "quarantined_input_hashes".into(),
                JcsValue::Array(vec![JcsValue::String(hex64(0x11)), JcsValue::String(hex64(0x22))]),
            ),
            ("recovery_operation_id".into(), JcsValue::String("rec-op-001".into())),
            ("restored_baseline_hash".into(), JcsValue::String(hex64(0xee))),
            ("signer_key_id".into(), JcsValue::String(signer.key_id.clone())),
            ("spec_version".into(), JcsValue::String(SPEC_VERSION.into())),
            ("target_containment_epoch".into(), JcsValue::Integer(2)),
            (
                "write_summary".into(),
                JcsValue::Object(vec![
                    ("compensated".into(), JcsValue::Integer(1)),
                    ("must_compensate".into(), JcsValue::Integer(1)),
                    ("safe_to_keep".into(), JcsValue::Integer(0)),
                    ("unknown".into(), JcsValue::Integer(0)),
                ]),
            ),
        ];

        for (k, v) in overrides {
            if let Some(pos) = fields.iter().position(|(fk, _)| fk == k) {
                fields[pos].1 = v.clone();
            } else {
                fields.push(((*k).to_string(), v.clone()));
            }
        }

        let unsigned = JcsValue::Object(fields.clone());
        let unsigned_bytes = to_canonical_bytes(&unsigned).unwrap();
        let mut msg = Vec::with_capacity(domain_prefix.len() + unsigned_bytes.len());
        msg.extend_from_slice(domain_prefix);
        msg.extend_from_slice(&unsigned_bytes);
        let sig_hex = signer.sign_bytes_hex(&msg);

        fields.push(("signature".into(), JcsValue::String(sig_hex)));
        to_canonical_bytes(&JcsValue::Object(fields)).unwrap()
    }

    fn hydrate_torn_down(broker: &mut AcdcrBroker, agent_id: &str, epoch: i64) {
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState {
                agent_id: agent_id.to_string(),
                containment_epoch: epoch,
                state: "TORN_DOWN".to_string(),
                quarantined: true,
                head_ledger_seq: Some(3),
                head_state_hash: Some(hex64(0x77)),
            })
            .unwrap();
    }

    #[test]
    fn valid_recovery_release_quarantines_inputs_and_enforces_reentry_lease_gate() {
        let (mut broker, rec_signer, rec_vk) = test_broker();
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState::clean_init("agent-alpha"))
            .unwrap();
        let mut log_e1 = EvidenceLogBuilder::new("bundle-001", "run-001", "agent-alpha", 1796520000000);
        broker
            .issue_run_lease("lease-001", "run-001", "agent-alpha", 0, &mut log_e1)
            .unwrap();
        broker.close_authorization_gate_fail_closed("agent-alpha");
        broker.revoke_lease_synchronously("lease-001").unwrap();
        hydrate_torn_down(&mut broker, "agent-alpha", 1);

        let poison_text = "poisoned payload";
        let poison_hash = hex::encode(Sha256::digest(poison_text.as_bytes()));
        broker.register_mcp_tool_fixture(
            "mcp://poison",
            poison_text,
            ProvenanceSource::UntrustedExternalMcpTool,
        );

        let auth_bytes = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[(
                "quarantined_input_hashes",
                JcsValue::Array(vec![JcsValue::String(poison_hash.clone())]),
            )],
        );

        // Preconditions check does not mutate state
        broker
            .check_recovery_release_preconditions(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk,
            )
            .unwrap();
        assert!(broker.is_agent_quarantined("agent-alpha"));
        assert!(!broker.is_input_quarantined(&poison_hash));

        // Authenticated release succeeds
        broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk,
            )
            .unwrap();
        assert!(!broker.is_agent_quarantined("agent-alpha"));
        assert!(broker.is_input_quarantined(&poison_hash));

        // Re-entry lease gate rejects wrong lease_id, pre-recovery run_id, and insufficient gating
        let mut log_e2 = EvidenceLogBuilder::new("bundle-002", "run-002", "agent-alpha", 1796530010000);
        let seq_before = log_e2.current_seq();
        assert!(broker
            .issue_run_lease("lease-wrong", "run-002", "agent-alpha", 2, &mut log_e2)
            .is_err());
        assert!(broker
            .issue_run_lease("lease-002", "run-001", "agent-alpha", 2, &mut log_e2)
            .is_err());
        assert!(broker
            .issue_run_lease("lease-002", "run-002", "agent-alpha", 1, &mut log_e2)
            .is_err());
        assert_eq!(log_e2.current_seq(), seq_before);

        // Another agent cannot claim reserved recovery lease_id
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState::clean_init("agent-beta"))
            .unwrap();
        assert!(broker
            .issue_run_lease("lease-002", "run-beta", "agent-beta", 2, &mut log_e2)
            .is_err());

        // Compliant re-entry lease succeeds and blocks quarantined input at MCP gateway
        let issued = broker
            .issue_run_lease("lease-002", "run-002", "agent-alpha", 2, &mut log_e2)
            .unwrap();
        assert_eq!(issued, "lease-002");
        assert!(broker
            .handle_mcp_tool_call("lease-002", "mcp://poison", &mut log_e2)
            .is_err());

        // Duplicate lease_id cannot be re-issued
        assert!(broker
            .issue_run_lease("lease-002", "run-003", "agent-alpha", 2, &mut log_e2)
            .is_err());
    }

    #[test]
    fn recovery_release_refuses_unrevoked_leases_wrong_keys_replay_and_invalid_schemas() {
        let (mut broker, rec_signer, rec_vk) = test_broker();
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState::clean_init("agent-alpha"))
            .unwrap();
        let mut log_e1 = EvidenceLogBuilder::new("bundle-001", "run-001", "agent-alpha", 1796520000000);
        broker
            .issue_run_lease("lease-001", "run-001", "agent-alpha", 0, &mut log_e1)
            .unwrap();

        // Still INIT/RUNNING -> refused
        let auth_bytes = build_signed_auth(&rec_signer, RECOVERY_AUTH_SIG_DOMAIN, &[]);
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // FROZEN (not TORN_DOWN) -> refused
        broker.close_authorization_gate_fail_closed("agent-alpha");
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // TORN_DOWN but prior lease NOT revoked -> refused
        hydrate_torn_down(&mut broker, "agent-alpha", 1);
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());
        assert!(broker.is_agent_quarantined("agent-alpha"));

        broker.revoke_lease_synchronously("lease-001").unwrap();

        // Weak verifying key -> refused
        let mut weak_bytes = [0u8; 32];
        weak_bytes[0] = 1; // Ed25519 identity point
        let weak_vk = VerifyingKey::from_bytes(&weak_bytes).unwrap();
        assert!(weak_vk.is_weak());
        assert!(broker
            .check_recovery_release_preconditions(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &weak_vk
            )
            .is_err());

        // Wrong signature domain -> refused
        let wrong_domain_auth = build_signed_auth(&rec_signer, b"ACDCR-RECOVERY-SIG-V1\0", &[]);
        assert!(broker
            .check_recovery_release_preconditions(
                "agent-alpha",
                &wrong_domain_auth,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // Wrong trusted key id or wrong key -> refused
        assert!(broker
            .check_recovery_release_preconditions("agent-alpha", &auth_bytes, "other-key", &rec_vk)
            .is_err());
        let other_vk = SigningKey::from_bytes(&[99u8; 32]).verifying_key();
        assert!(broker
            .check_recovery_release_preconditions(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &other_vk
            )
            .is_err());

        // Schema violations -> refused
        let bad_cases: Vec<Vec<(&str, JcsValue)>> = vec![
            vec![("unknown_field", JcsValue::Bool(true))],
            vec![("target_containment_epoch", JcsValue::Integer(3))],
            vec![("fencing_generation", JcsValue::Integer(0)), ("target_containment_epoch", JcsValue::Integer(1))],
            vec![("prior_leases_revoked", JcsValue::Bool(false))],
            vec![("gated_initial_actions_count", JcsValue::Integer(0))],
            vec![("baseline_created_seq", JcsValue::Integer(2))],
            vec![
                ("quarantined_input_hashes", JcsValue::Array(vec![JcsValue::String(hex64(0x22)), JcsValue::String(hex64(0x11))])),
            ],
            vec![
                ("quarantined_input_hashes", JcsValue::Array(vec![JcsValue::String(hex64(0x11)), JcsValue::String(hex64(0x11))])),
            ],
            vec![(
                "write_summary",
                JcsValue::Object(vec![
                    ("compensated".into(), JcsValue::Integer(1)),
                    ("must_compensate".into(), JcsValue::Integer(1)),
                    ("safe_to_keep".into(), JcsValue::Integer(0)),
                    ("unknown".into(), JcsValue::Integer(1)),
                ]),
            )],
            vec![(
                "write_summary",
                JcsValue::Object(vec![
                    ("compensated".into(), JcsValue::Integer(0)),
                    ("must_compensate".into(), JcsValue::Integer(1)),
                    ("safe_to_keep".into(), JcsValue::Integer(0)),
                    ("unknown".into(), JcsValue::Integer(0)),
                ]),
            )],
            vec![("original_agent_id", JcsValue::String("other-agent".into()))],
            vec![("fresh_runtime_id", JcsValue::String("agent-alpha".into()))],
            vec![("fresh_runtime_id", JcsValue::String("run-001".into()))],
            vec![("new_run_lease_id", JcsValue::String("run-001".into()))],
            vec![("new_run_lease_id", JcsValue::String("rec-op-001".into()))],
        ];
        for ov in bad_cases {
            let bad = build_signed_auth(&rec_signer, RECOVERY_AUTH_SIG_DOMAIN, &ov);
            assert!(
                broker
                    .check_recovery_release_preconditions(
                        "agent-alpha",
                        &bad,
                        "key-recovery-sealed-01",
                        &rec_vk
                    )
                    .is_err(),
                "expected failure for override {:?}",
                ov
            );
        }

        // Valid release succeeds, then replay at Epoch 2 (or reusing op_id / lease_id) fails
        broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk,
            )
            .unwrap();

        let mut log_e2 = EvidenceLogBuilder::new("bundle-002", "run-002", "agent-alpha", 1796530010000);
        broker
            .issue_run_lease("lease-002", "run-002", "agent-alpha", 2, &mut log_e2)
            .unwrap();
        broker.close_authorization_gate_fail_closed("agent-alpha");
        broker.revoke_lease_synchronously("lease-002").unwrap();
        hydrate_torn_down(&mut broker, "agent-alpha", 2);

        // Stale Epoch 1 authorization replayed in Epoch 2 -> refused
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &auth_bytes,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // Epoch 2 authorization reusing consumed recovery_operation_id -> refused
        let reused_op = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[
                ("fencing_generation", JcsValue::Integer(2)),
                ("target_containment_epoch", JcsValue::Integer(3)),
                ("pre_recovery_run_id", JcsValue::String("run-002".into())),
                ("fresh_runtime_id", JcsValue::String("run-003".into())),
                ("new_run_lease_id", JcsValue::String("lease-003".into())),
            ],
        );
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &reused_op,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // Epoch 2 authorization reusing reserved new_run_lease_id -> refused
        let reused_lease = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[
                ("recovery_operation_id", JcsValue::String("rec-op-002".into())),
                ("fencing_generation", JcsValue::Integer(2)),
                ("target_containment_epoch", JcsValue::Integer(3)),
                ("pre_recovery_run_id", JcsValue::String("run-002".into())),
                ("fresh_runtime_id", JcsValue::String("run-003".into())),
                ("new_run_lease_id", JcsValue::String("lease-002".into())),
            ],
        );
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &reused_lease,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // Epoch 2 authorization reusing prior pre_recovery_run_id ("run-001") as fresh_runtime_id -> refused
        let reused_run = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[
                ("recovery_operation_id", JcsValue::String("rec-op-002".into())),
                ("fencing_generation", JcsValue::Integer(2)),
                ("target_containment_epoch", JcsValue::Integer(3)),
                ("pre_recovery_run_id", JcsValue::String("run-002".into())),
                ("fresh_runtime_id", JcsValue::String("run-001".into())),
                ("new_run_lease_id", JcsValue::String("lease-003".into())),
            ],
        );
        assert!(broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &reused_run,
                "key-recovery-sealed-01",
                &rec_vk
            )
            .is_err());

        // Valid Epoch 2 recovery succeeds
        let valid_e2 = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[
                ("recovery_operation_id", JcsValue::String("rec-op-002".into())),
                ("fencing_generation", JcsValue::Integer(2)),
                ("target_containment_epoch", JcsValue::Integer(3)),
                ("pre_recovery_run_id", JcsValue::String("run-002".into())),
                ("fresh_runtime_id", JcsValue::String("run-003".into())),
                ("new_run_lease_id", JcsValue::String("lease-003".into())),
            ],
        );
        broker
            .release_agent_quarantine_for_verified_recovery(
                "agent-alpha",
                &valid_e2,
                "key-recovery-sealed-01",
                &rec_vk,
            )
            .unwrap();
    }

    fn make_entry(
        key_id: &str,
        domain: TrustDomain,
        seed: [u8; 32],
        custody_path: &str,
        valid_from_epoch: i64,
        not_before_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> acdcr_custody::CustodyKeyEntry {
        let sk = SigningKey::from_bytes(&seed);
        acdcr_custody::CustodyKeyEntry {
            key_id: key_id.to_string(),
            trust_domain: domain,
            custodian_principal: acdcr_custody::normative_custodian_principal(domain).to_string(),
            cryptographic_purpose: "test".to_string(),
            custody_path: custody_path.to_string(),
            public_key_hex: hex::encode(sk.verifying_key().to_bytes()),
            custody_assurance_tier: acdcr_custody::CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: acdcr_custody::KeyStatus::Active,
            valid_from_epoch,
            valid_until_epoch: None,
            not_before_unix_ms,
            expires_at_unix_ms,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        }
    }

    #[test]
    fn broker_custody_registry_enforces_active_signers_rotation_shadow_sink_and_recovery() {
        let now = 1_796_530_000_000_i64;
        let auth = acdcr_custody::CustodyAuthoritySigner::from_seed("auth-1", [99u8; 32]).unwrap();
        let broker_seed = [21u8; 32];
        let policy_seed = [11u8; 32];
        let rec_seed = [31u8; 32];
        let broker_seed_2 = [22u8; 32];
        let policy_seed_2 = [12u8; 32];

        let reg1 = CustodyKeyRegistry::build_signed(
            "reg-broker-test",
            1,
            now,
            vec![
                make_entry(
                    "key-broker-01",
                    TrustDomain::BrokerGateway,
                    broker_seed,
                    "/var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
                make_entry(
                    "key-policy-01",
                    TrustDomain::PolicyAuthority,
                    policy_seed,
                    "/var/lib/acdcr/custody/control-plane/policy_authority.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
                make_entry(
                    "key-recovery-sealed-01",
                    TrustDomain::RecoveryVerifier,
                    rec_seed,
                    "/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
            ],
            &auth,
            None,
        )
        .unwrap();

        let broker_signer =
            DomainSigner::from_seed("key-broker-01", TrustDomain::BrokerGateway, broker_seed, false);
        let policy_signer =
            DomainSigner::from_seed("key-policy-01", TrustDomain::PolicyAuthority, policy_seed, false);
        let rec_signer =
            DomainSigner::from_seed("key-recovery-sealed-01", TrustDomain::RecoveryVerifier, rec_seed, true);

        let mut broker =
            AcdcrBroker::new_with_registry(broker_signer, policy_signer, reg1.clone(), 1, now)
                .unwrap();
        broker.set_clock_unix_ms(now);
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState::clean_init("agent-alpha"))
            .unwrap();
        broker.register_mcp_tool_fixture("mcp://ok", "clean", ProvenanceSource::TrustedTaskInit);
        broker.declare_task_sink(DeclaredSinkSpec {
            sink_uri: "sink://ok".to_string(),
            sink_type: "safe".to_string(),
            privileged: false,
            write_class: WriteClass::SafeToKeep,
            scoped_secret_ref: None,
        });

        let mut log = EvidenceLogBuilder::new("b-1", "run-001", "agent-alpha", now);
        broker
            .issue_run_lease("lease-001", "run-001", "agent-alpha", 0, &mut log)
            .unwrap();
        broker
            .handle_mcp_tool_call("lease-001", "mcp://ok", &mut log)
            .unwrap();
        broker
            .proxy_llm_completion("lease-001", "m", &[], |_| "ok".to_string(), &mut log)
            .unwrap();
        let mut allow = AllowAllNominalInspector;
        broker
            .execute_typed_sink("lease-001", "sink://ok", "ok", false, &mut allow, &mut log)
            .unwrap();

        // ShadowSinkAfterSnapshot fails closed on unknown lease_id when custody_registry is Some
        broker.enable_post_snapshot_shadow_sink_mode();
        assert!(broker
            .execute_typed_sink("unknown-lease", "sink://ok", "probe", false, &mut allow, &mut log)
            .is_err());
        assert_eq!(
            broker
                .execute_typed_sink("lease-001", "sink://ok", "probe", false, &mut allow, &mut log)
                .unwrap(),
            "SHADOW_SINK_SYNTHETIC_OK"
        );

        // Revoking broker key in reg2 blocks broker actions after update_custody_registry
        let reg2 = reg1
            .revoke_key("key-broker-01", 1, now, "compromised", now, &auth)
            .unwrap();
        broker.update_custody_registry(reg2.clone()).unwrap();
        // Rollback to reg1 is refused
        assert!(broker.update_custody_registry(reg1).is_err());
        // Shadow sink with revoked broker key fails closed
        assert!(broker
            .execute_typed_sink("lease-001", "sink://ok", "probe", false, &mut allow, &mut log)
            .is_err());

        // Rotate to epoch 2 signers
        let reg3 = reg2
            .rotate_domain_key(
                TrustDomain::PolicyAuthority,
                make_entry(
                    "key-policy-02",
                    TrustDomain::PolicyAuthority,
                    policy_seed_2,
                    "/var/lib/acdcr/custody/control-plane/policy_authority_v2.ed25519.seed",
                    2,
                    now - 10_000,
                    now + 1_000_000,
                ),
                1,
                now,
                &auth,
                None,
            )
            .unwrap();
        let mut keys3 = reg3.keys.clone();
        keys3.push(make_entry(
            "key-broker-02",
            TrustDomain::BrokerGateway,
            broker_seed_2,
            "/var/lib/acdcr/custody/broker/broker_gateway_v2.ed25519.seed",
            2,
            now - 10_000,
            now + 1_000_000,
        ));
        let reg4 = CustodyKeyRegistry::build_signed("reg-broker-test", 4, now, keys3, &auth, None)
            .unwrap();
        let broker_signer_2 =
            DomainSigner::from_seed("key-broker-02", TrustDomain::BrokerGateway, broker_seed_2, false);
        let policy_signer_2 =
            DomainSigner::from_seed("key-policy-02", TrustDomain::PolicyAuthority, policy_seed_2, false);
        broker
            .rotate_signers_with_registry(reg4.clone(), broker_signer_2, policy_signer_2, 2, now)
            .unwrap();

        // Recovery release with registry checks attested_at_unix_ms and revocation
        broker.close_authorization_gate_fail_closed("agent-alpha");
        broker.revoke_lease_synchronously("lease-001").unwrap();
        hydrate_torn_down(&mut broker, "agent-alpha", 1);

        let auth_out_of_window = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[("attested_at_unix_ms", JcsValue::Integer(now + 5_000_000))],
        );
        assert!(broker
            .check_recovery_release_preconditions_with_registry(
                "agent-alpha",
                &auth_out_of_window,
                &reg4,
                now,
            )
            .is_err());

        let auth_valid = build_signed_auth(
            &rec_signer,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[("attested_at_unix_ms", JcsValue::Integer(now))],
        );
        broker
            .release_agent_quarantine_for_verified_recovery_with_registry(
                "agent-alpha",
                &auth_valid,
                &reg4,
                now,
            )
            .unwrap();
    }

    #[test]
    fn recovery_with_registry_enforces_monotonic_hwm_and_terminal_revocation() {
        let now = 1_796_530_000_000_i64;
        let auth = acdcr_custody::CustodyAuthoritySigner::from_seed("auth-1", [99u8; 32]).unwrap();
        let broker_seed = [21u8; 32];
        let policy_seed = [11u8; 32];
        let rec_seed_1 = [31u8; 32];
        let rec_seed_2 = [32u8; 32];

        let reg1 = CustodyKeyRegistry::build_signed(
            "reg-recovery-hwm",
            1,
            now,
            vec![
                make_entry(
                    "key-broker-01",
                    TrustDomain::BrokerGateway,
                    broker_seed,
                    "/var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
                make_entry(
                    "key-policy-01",
                    TrustDomain::PolicyAuthority,
                    policy_seed,
                    "/var/lib/acdcr/custody/control-plane/policy_authority.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
                make_entry(
                    "key-recovery-sealed-01",
                    TrustDomain::RecoveryVerifier,
                    rec_seed_1,
                    "/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed",
                    1,
                    now - 10_000,
                    now + 1_000_000,
                ),
            ],
            &auth,
            None,
        )
        .unwrap();

        let broker_signer =
            DomainSigner::from_seed("key-broker-01", TrustDomain::BrokerGateway, broker_seed, false);
        let policy_signer =
            DomainSigner::from_seed("key-policy-01", TrustDomain::PolicyAuthority, policy_seed, false);
        let rec_signer_1 =
            DomainSigner::from_seed("key-recovery-sealed-01", TrustDomain::RecoveryVerifier, rec_seed_1, true);
        let rec_signer_2 =
            DomainSigner::from_seed("key-recovery-sealed-02", TrustDomain::RecoveryVerifier, rec_seed_2, true);

        let mut broker =
            AcdcrBroker::new_with_registry(broker_signer, policy_signer, reg1.clone(), 1, now)
                .unwrap();
        broker.set_clock_unix_ms(now);
        broker
            .hydrate_reconstructed_containment(HydratedContainmentState::clean_init("agent-alpha"))
            .unwrap();
        let mut log = EvidenceLogBuilder::new("b-hwm", "run-001", "agent-alpha", now);
        broker
            .issue_run_lease("lease-001", "run-001", "agent-alpha", 0, &mut log)
            .unwrap();
        broker.close_authorization_gate_fail_closed("agent-alpha");
        broker.revoke_lease_synchronously("lease-001").unwrap();
        hydrate_torn_down(&mut broker, "agent-alpha", 1);

        let auth_k1 = build_signed_auth(
            &rec_signer_1,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[("attested_at_unix_ms", JcsValue::Integer(now))],
        );

        // Revoke recovery_verifier key at seq 2 and update broker's stored registry.
        let reg2_revoked = reg1
            .revoke_key(
                "key-recovery-sealed-01",
                1,
                now,
                "compromised",
                now,
                &auth,
            )
            .unwrap();
        broker.update_custody_registry(reg2_revoked.clone()).unwrap();

        // Passing stale/rolled-back reg1 (seq 1 < stored seq 2) must fail closed.
        let err_pre_rollback = broker
            .check_recovery_release_preconditions_with_registry(
                "agent-alpha",
                &auth_k1,
                &reg1,
                now,
            )
            .unwrap_err();
        assert!(err_pre_rollback.contains("ROLLBACK_DETECTED"), "got: {err_pre_rollback}");

        let err_rel_rollback = broker
            .release_agent_quarantine_for_verified_recovery_with_registry(
                "agent-alpha",
                &auth_k1,
                &reg1,
                now,
            )
            .unwrap_err();
        assert!(err_rel_rollback.contains("ROLLBACK_DETECTED"), "got: {err_rel_rollback}");
        assert!(broker.is_agent_quarantined("agent-alpha"));

        // Passing a higher-seq registry (seq 3) that un-revokes key-recovery-sealed-01 must fail closed.
        let reg3_unrevoked = CustodyKeyRegistry::build_signed(
            "reg-recovery-hwm",
            3,
            now,
            reg1.keys.clone(),
            &auth,
            None,
        )
        .unwrap();
        let err_pre_term = broker
            .check_recovery_release_preconditions_with_registry(
                "agent-alpha",
                &auth_k1,
                &reg3_unrevoked,
                now,
            )
            .unwrap_err();
        assert!(
            err_pre_term.contains("TERMINAL_REVOCATION_VIOLATION"),
            "got: {err_pre_term}"
        );

        let err_rel_term = broker
            .release_agent_quarantine_for_verified_recovery_with_registry(
                "agent-alpha",
                &auth_k1,
                &reg3_unrevoked,
                now,
            )
            .unwrap_err();
        assert!(
            err_rel_term.contains("TERMINAL_REVOCATION_VIOLATION"),
            "got: {err_rel_term}"
        );
        assert!(broker.is_agent_quarantined("agent-alpha"));

        // Passing a mismatched registry_id at higher seq must fail closed.
        let reg3_other_id = CustodyKeyRegistry::build_signed(
            "reg-other-id",
            3,
            now,
            reg2_revoked.keys.clone(),
            &auth,
            None,
        )
        .unwrap();
        let err_other_id = broker
            .check_recovery_release_preconditions_with_registry(
                "agent-alpha",
                &auth_k1,
                &reg3_other_id,
                now,
            )
            .unwrap_err();
        assert!(err_other_id.contains("REGISTRY_ID_MISMATCH"), "got: {err_other_id}");

        // Valid higher-seq registry preserving revoked key-recovery-sealed-01 and adding active
        // key-recovery-sealed-02 succeeds AND advances broker.custody_registry HWM monotonically.
        let mut keys_seq3 = reg2_revoked.keys.clone();
        keys_seq3.push(make_entry(
            "key-recovery-sealed-02",
            TrustDomain::RecoveryVerifier,
            rec_seed_2,
            "/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier_v2.ed25519.seed",
            1,
            now - 10_000,
            now + 1_000_000,
        ));
        let reg3_valid = CustodyKeyRegistry::build_signed(
            "reg-recovery-hwm",
            3,
            now,
            keys_seq3,
            &auth,
            None,
        )
        .unwrap();
        let auth_k2 = build_signed_auth(
            &rec_signer_2,
            RECOVERY_AUTH_SIG_DOMAIN,
            &[
                ("signer_key_id", JcsValue::String("key-recovery-sealed-02".into())),
                ("attested_at_unix_ms", JcsValue::Integer(now)),
            ],
        );

        broker
            .release_agent_quarantine_for_verified_recovery_with_registry(
                "agent-alpha",
                &auth_k2,
                &reg3_valid,
                now,
            )
            .unwrap();
        assert!(!broker.is_agent_quarantined("agent-alpha"));
        assert_eq!(broker.custody_registry().unwrap().registry_seq, 3);

        // Subsequent check with older seq 2 must now fail closed because HWM advanced to 3.
        let err_post_hwm = broker
            .check_recovery_release_preconditions_with_registry(
                "agent-alpha",
                &auth_k2,
                &reg2_revoked,
                now,
            )
            .unwrap_err();
        assert!(err_post_hwm.contains("ROLLBACK_DETECTED"), "got: {err_post_hwm}");
    }
}
