// SPDX-License-Identifier: Apache-2.0
//! Normative evidence hash-chain, Ed25519 domain separation, and anchor/attestation verifier (`ACDCR-SPEC-02` & `ACDCR-SPEC-03`).

pub mod writer;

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

use acdcr_jcs::{
    parse_wire_canonical_doc, parse_wire_canonical_ndjson, to_canonical_bytes, JcsValue,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;

pub const SPEC_VERSION: &str = "acdcr-spec/v0.1-draft";
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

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
        write!(f, "{} (exit {}): {}", self.code.symbolic_name(), self.code as i32, self.reason)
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
            _ => None,
        }
    }

    pub fn required_domain(self) -> TrustDomain {
        match self {
            Self::RunLeaseIssued | Self::CapabilityContractBound => TrustDomain::PolicyAuthority,
            Self::PromptAssemblyRecorded
            | Self::BrokerActionEvaluated
            | Self::ShadowSinkExchange => TrustDomain::BrokerGateway,
            Self::OsSupervisorObservation | Self::ForensicSnapshotCaptured => {
                TrustDomain::OsSupervisor
            }
            Self::DetectionVerdict => TrustDomain::DetectionEngine,
            Self::ContainmentStateTransition => TrustDomain::ContainmentController,
            Self::RecoveryAttestation => TrustDomain::RecoveryVerifier,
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

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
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

fn get_obj_any<'a>(val: &'a JcsValue, ctx: &str) -> Result<HashMap<&'a str, &'a JcsValue>, VerifyError> {
    let entries = val
        .as_object()
        .ok_or_else(|| schema_err(format!("{ctx}: expected JSON object")))?;
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        map.insert(k.as_str(), v);
    }
    Ok(map)
}

fn req_nonempty_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, VerifyError> {
    let s = map
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected string")))?;
    if s.is_empty() {
        return Err(schema_err(format!("{ctx}.{field}: string must not be empty")));
    }
    Ok(s)
}

fn req_spec_version<'a>(map: &HashMap<&'a str, &'a JcsValue>, ctx: &str) -> Result<(), VerifyError> {
    let sv = req_nonempty_str(map, "spec_version", ctx)?;
    if sv != SPEC_VERSION {
        return Err(schema_err(format!(
            "{ctx}.spec_version: expected '{SPEC_VERSION}', got '{sv}'"
        )));
    }
    Ok(())
}

fn req_nonneg_int(map: &HashMap<&str, &JcsValue>, field: &str, ctx: &str) -> Result<i64, VerifyError> {
    let n = map
        .get(field)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| schema_err(format!("{ctx}.{field}: expected integer")))?;
    if n < 0 {
        return Err(schema_err(format!("{ctx}.{field}: must be >= 0")));
    }
    Ok(n)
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
    let jcs_bytes = to_canonical_bytes(unsigned_record).map_err(|e| {
        VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string())
    })?;
    let mut hasher = Sha256::new();
    hasher.update(b"ACDCR-RECORD-V1\0");
    hasher.update(&jcs_bytes);
    Ok(hex::encode(hasher.finalize()))
}

struct ParsedTrustKey {
    trust_domain: TrustDomain,
    public_key_hex: String,
}

struct ParsedEvent {
    run_id: String,
    seq: i64,
    trust_domain: TrustDomain,
    event_type: EventType,
    prev_hash: String,
    record_hash: String,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
}

struct ParsedAnchor {
    bundle_id: String,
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
    run_id: String,
    verified_head_seq: i64,
    verified_head_record_hash: String,
    baseline_created_seq: i64,
    signer_key_id: String,
    signature_hex: String,
    unsigned_jcs: JcsValue,
}

fn verify_strict_ed25519(vk: &VerifyingKey, msg: &[u8], sig_hex: &str, ctx: &str) -> Result<(), VerifyError> {
    let sig_vec = hex::decode(sig_hex).map_err(|_| {
        VerifyError::new(ExitCode::SignatureOrDomainError, format!("{ctx}: invalid signature hex"))
    })?;
    let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| {
        VerifyError::new(ExitCode::SignatureOrDomainError, format!("{ctx}: signature length != 64"))
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig).map_err(|_| {
        VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!("{ctx}: Ed25519 strict signature verification failed"),
        )
    })
}

/// Executes Phases B through F in exact `SPEC-CLI-003` precedence order.
pub fn verify_bundle_inputs(inputs: &BundleRawInputs<'_>) -> Result<VerificationReport, VerifyError> {
    // =========================================================================
    // PHASE B: Restricted-JCS Parse & Wire-Canonical Verification (Exit 10)
    // =========================================================================
    let ts_jcs = parse_wire_canonical_doc(inputs.trust_store_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("trust_store: {e}")))?;
    let manifest_jcs = parse_wire_canonical_doc(inputs.manifest_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("manifest: {e}")))?;
    let events_jcs = parse_wire_canonical_ndjson(inputs.events_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("events: {e}")))?;
    let anchor_jcs = parse_wire_canonical_doc(inputs.anchor_bytes)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, format!("chain_head: {e}")))?;
    let att_jcs = match inputs.attestation_bytes {
        Some(raw) => Some(
            parse_wire_canonical_doc(raw).map_err(|e| {
                VerifyError::new(ExitCode::JcsCanonicalizationError, format!("recovery_attestation: {e}"))
            })?,
        ),
        None => None,
    };

    // =========================================================================
    // PHASE C: Schema, Type & Security Invariant Validation (Exit 11)
    // =========================================================================
    // 1. TrustStore
    let ts_map = get_exact_object(&ts_jcs, &["spec_version", "keys"], "trust_store")?;
    req_spec_version(&ts_map, "trust_store")?;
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
        let sealed = km
            .get("off_host_sealed")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| schema_err(format!("{ctx}.off_host_sealed: expected boolean")))?;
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
    let man_map = get_exact_object(
        &manifest_jcs,
        &["spec_version", "bundle_id", "run_id", "agent_id", "created_at_unix_ms"],
        "manifest",
    )?;
    req_spec_version(&man_map, "manifest")?;
    let manifest_bundle_id = req_nonempty_str(&man_map, "bundle_id", "manifest")?.to_string();
    let manifest_run_id = req_nonempty_str(&man_map, "run_id", "manifest")?.to_string();
    let _manifest_agent_id = req_nonempty_str(&man_map, "agent_id", "manifest")?;
    let _manifest_created = req_nonneg_int(&man_map, "created_at_unix_ms", "manifest")?;

    // 3. Events Schema & Payload Security Invariants (SPEC-CHAIN-001, SPEC-CHAIN-006)
    let mut parsed_events: Vec<ParsedEvent> = Vec::with_capacity(events_jcs.len());
    let mut current_state: Option<ContainmentState> = None;
    let mut attested_in_torn_down = false;

    for (idx, ev_val) in events_jcs.iter().enumerate() {
        let ctx = format!("events[{idx}]");
        let em = get_exact_object(
            ev_val,
            &[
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
            &ctx,
        )?;
        req_spec_version(&em, &ctx)?;
        let run_id = req_nonempty_str(&em, "run_id", &ctx)?.to_string();
        let seq = em
            .get("seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| schema_err(format!("{ctx}.seq: expected integer")))?;
        let _ts = req_nonneg_int(&em, "timestamp_unix_ms", &ctx)?;
        let dom_str = req_nonempty_str(&em, "trust_domain", &ctx)?;
        let trust_domain = TrustDomain::from_str(dom_str)
            .ok_or_else(|| schema_err(format!("{ctx}.trust_domain: invalid enum '{dom_str}'")))?;
        let et_str = req_nonempty_str(&em, "event_type", &ctx)?;
        let event_type = EventType::from_str(et_str)
            .ok_or_else(|| schema_err(format!("{ctx}.event_type: invalid enum '{et_str}'")))?;
        let payload_val = *em.get("payload").unwrap();
        let payload_map = get_obj_any(payload_val, &format!("{ctx}.payload"))?;
        let prev_hash = req_hex(&em, "prev_hash", 64, &ctx)?.to_string();
        let record_hash = req_hex(&em, "record_hash", 64, &ctx)?.to_string();
        let signer_key_id = req_nonempty_str(&em, "signer_key_id", &ctx)?.to_string();
        let signature_hex = req_hex(&em, "signature", 128, &ctx)?.to_string();

        // Payload invariants (SPEC-CHAIN-006)
        match event_type {
            EventType::DetectionVerdict => {
                let pctx = format!("{ctx}.payload");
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
            }
            EventType::ContainmentStateTransition => {
                let pctx = format!("{ctx}.payload");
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
                }
                current_state = Some(to_st);
            }
            EventType::RecoveryAttestation => {
                if current_state == Some(ContainmentState::TornDown) {
                    attested_in_torn_down = true;
                }
            }
            EventType::ShadowSinkExchange => {
                match current_state {
                    Some(st) if st >= ContainmentState::Snapshotted && st < ContainmentState::Recovered => {}
                    _ => {
                        return Err(schema_err(format!(
                            "{ctx}: SHADOW_SINK_EXCHANGE permitted only after SNAPSHOTTED and before RECOVERED"
                        )));
                    }
                }
            }
            _ => {}
        }

        parsed_events.push(ParsedEvent {
            run_id,
            seq,
            trust_domain,
            event_type,
            prev_hash,
            record_hash,
            signer_key_id,
            signature_hex,
            unsigned_jcs: without_fields(ev_val, &["record_hash", "signature"]),
        });
    }

    // 4. ChainHeadAnchor Schema
    let anc_map = get_exact_object(
        &anchor_jcs,
        &[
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
        "chain_head",
    )?;
    req_spec_version(&anc_map, "chain_head")?;
    let anc_dom_str = req_nonempty_str(&anc_map, "anchor_trust_domain", "chain_head")?;
    let anchor_trust_domain = TrustDomain::from_str(anc_dom_str).ok_or_else(|| {
        schema_err(format!(
            "chain_head.anchor_trust_domain: invalid domain '{anc_dom_str}'"
        ))
    })?;
    let _anc_ts = req_nonneg_int(&anc_map, "anchored_at_unix_ms", "chain_head")?;
    let parsed_anchor = ParsedAnchor {
        bundle_id: req_nonempty_str(&anc_map, "bundle_id", "chain_head")?.to_string(),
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
        let am = get_exact_object(
            att_val,
            &[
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
            "recovery_attestation",
        )?;
        req_spec_version(&am, "recovery_attestation")?;
        let att_bundle_id = req_nonempty_str(&am, "bundle_id", "recovery_attestation")?.to_string();
        let att_run_id = req_nonempty_str(&am, "run_id", "recovery_attestation")?.to_string();
        let verified_head_seq = req_nonneg_int(&am, "verified_head_seq", "recovery_attestation")?;
        let verified_head_record_hash =
            req_hex(&am, "verified_head_record_hash", 64, "recovery_attestation")?.to_string();
        let _restored_hash = req_hex(&am, "restored_baseline_hash", 64, "recovery_attestation")?;
        let baseline_created_seq = am
            .get("baseline_created_seq")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| schema_err("recovery_attestation.baseline_created_seq: expected int"))?;
        if baseline_created_seq < -1 {
            return Err(schema_err(
                "recovery_attestation.baseline_created_seq: must be >= -1",
            ));
        }
        let first_tainted_val = *am.get("first_tainted_seq").unwrap();
        let first_tainted_seq: Option<i64> = if first_tainted_val.is_null() {
            None
        } else {
            let ft = first_tainted_val.as_i64().ok_or_else(|| {
                schema_err("recovery_attestation.first_tainted_seq: expected int or null")
            })?;
            if ft < 0 {
                return Err(schema_err(
                    "recovery_attestation.first_tainted_seq: must be >= 0",
                ));
            }
            Some(ft)
        };
        if let Some(ft) = first_tainted_seq {
            if baseline_created_seq >= ft {
                return Err(schema_err(format!(
                    "recovery_attestation: baseline_created_seq ({baseline_created_seq}) must predate first_tainted_seq ({ft}) (SPEC-REC-001)"
                )));
            }
        }
        let ws_val = *am.get("write_summary").unwrap();
        let ws_map = get_exact_object(
            ws_val,
            &["must_compensate", "compensated", "safe_to_keep", "unknown"],
            "recovery_attestation.write_summary",
        )?;
        let must_comp = req_nonneg_int(&ws_map, "must_compensate", "write_summary")?;
        let comp = req_nonneg_int(&ws_map, "compensated", "write_summary")?;
        let _safe = req_nonneg_int(&ws_map, "safe_to_keep", "write_summary")?;
        let unknown = req_nonneg_int(&ws_map, "unknown", "write_summary")?;
        if unknown != 0 {
            return Err(schema_err(
                "recovery_attestation.write_summary.unknown must equal 0 (SPEC-REC-001)",
            ));
        }
        if comp != must_comp {
            return Err(schema_err(
                "recovery_attestation.write_summary.compensated must equal must_compensate",
            ));
        }
        let revoked = am
            .get("prior_leases_revoked")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| schema_err("recovery_attestation.prior_leases_revoked: expected bool"))?;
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
        let gated_n = am
            .get("gated_initial_actions_count")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| {
                schema_err("recovery_attestation.gated_initial_actions_count: expected int")
            })?;
        if gated_n < 1 {
            return Err(schema_err(
                "recovery_attestation.gated_initial_actions_count must be >= 1",
            ));
        }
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
            run_id: att_run_id,
            verified_head_seq,
            verified_head_record_hash,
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
    // PHASE D: Sequence, Run-ID & Hash-Chain Verification (Exit 12)
    // =========================================================================
    if parsed_events.is_empty() {
        return Err(VerifyError::new(
            ExitCode::SequenceOrChainError,
            "events.jcs.ndjson contains zero records (SPEC-CHAIN-002)",
        ));
    }
    for (idx, ev) in parsed_events.iter().enumerate() {
        if ev.run_id != manifest_run_id {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!("events[{idx}].run_id '{}' != manifest.run_id '{manifest_run_id}'", ev.run_id),
            ));
        }
        let expected_seq = idx as i64;
        if ev.seq != expected_seq {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!("events[{idx}].seq is {}, expected {expected_seq} (SPEC-CHAIN-002)", ev.seq),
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
                format!("trust_store key '{kid}' is a weak/small-order Ed25519 point (SPEC-SIG-002)"),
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
                    "events[{idx}]: event_type requires domain '{}', got '{}' (SPEC-SIG-004)",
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
    if !parsed_anchor.anchor_trust_domain.is_authorized_anchor_domain() {
        return Err(VerifyError::new(
            ExitCode::SignatureOrDomainError,
            format!(
                "chain_head: '{}' is not an authorized anchor trust domain (SPEC-ANCHOR-001)",
                parsed_anchor.anchor_trust_domain.as_str()
            ),
        ));
    }
    let (anc_key_dom, anc_vk) =
        verifying_keys.get(&parsed_anchor.signer_key_id).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!("chain_head: unknown signer_key_id '{}'", parsed_anchor.signer_key_id),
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
                format!("recovery_attestation: unknown signer_key_id '{}'", att.signer_key_id),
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
        verify_strict_ed25519(att_vk, &att_msg, &att.signature_hex, "recovery_attestation")?;
    }

    // =========================================================================
    // PHASE F: External Anchor & Recovery Chain-Head Binding (Exit 14)
    // =========================================================================
    let last_ev = parsed_events.last().expect("non-empty verified in Phase D");
    if parsed_anchor.bundle_id != manifest_bundle_id {
        return Err(VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            "chain_head.bundle_id != manifest.bundle_id",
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
    }

    Ok(VerificationReport {
        bundle_id: manifest_bundle_id,
        run_id: manifest_run_id,
        head_seq: last_ev.seq,
        head_record_hash: last_ev.record_hash.clone(),
        recovery_verified: parsed_att.is_some(),
    })
}
