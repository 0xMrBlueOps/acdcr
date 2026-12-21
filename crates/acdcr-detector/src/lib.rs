// SPDX-License-Identifier: Apache-2.0
//! Deterministic-First Compromise Detection Engine (`ACDCR-SPEC-00` & `SPEC-CHAIN-006`):
//! - Task-scoped provenance-to-sink capability contracts loaded out-of-band (`ruleset_hash`)
//! - Dynamic taint tracking (untrusted external MCP/RAG ingress -> privileged or out-of-contract sink)
//! - Authoritative deterministic `BLOCK` / `HOLD` verdicts
//! - Optional ML channel restricted at the Rust type level to `MlTighteningSignal::Escalate` only
//!   (impossible to emit `CLEAR`, `ALLOW`, or `BLOCK` or relax deterministic restrictions).

use acdcr_broker::{PolicyHookDecision, PreExecEvalContext, PreExecutionInspector};
use acdcr_custody::{read_bounded_regular_file_strict, CustodyKeyRegistry, CustodyLayout};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{EventType, TrustDomain};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod reconciler;
pub use reconciler::*;
pub mod v2_policy;
pub use v2_policy::{evaluate_v2_policy_pure, replay_verify_v2_policy_decision, V2DecisionKind};

pub const DETECTOR_ENGINE_VERSION: &str = "acdcr-detector/0.1.0-draft";

/// Type-level enforcement of tightening-only ML invariant: ML classifiers have no variant
/// capable of clearing, allowing, or issuing authoritative `BLOCK`/`HOLD` without deterministic rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlTighteningSignal {
    Escalate,
}

#[derive(Debug, Clone)]
pub struct TaskProvenanceSinkContract {
    pub contract_id: String,
    pub allowed_untainted_sinks: HashSet<String>,
    pub allowed_when_tainted_sinks: HashSet<String>,
    pub hold_when_tainted_sinks: HashSet<String>,
    pub ruleset_hash: String,
}

impl TaskProvenanceSinkContract {
    /// Loads a canonical Restricted-JCS contract ruleset from an out-of-band path outside agent authority.
    pub fn load_out_of_band_file(path: &Path) -> Result<Self, String> {
        let raw = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)
            .map_err(|e| format!("failed reading out-of-band ruleset {}: {e}", path.display()))?;
        Self::from_canonical_bytes(&raw)
    }

    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, String> {
        let doc = parse_wire_canonical_doc(raw)
            .map_err(|e| format!("non-canonical ruleset rejected: {e}"))?;
        let canonical = to_canonical_bytes(&doc).map_err(|e| e.to_string())?;
        let ruleset_hash = hex::encode(Sha256::digest(&canonical));

        let entries = doc
            .as_object()
            .ok_or_else(|| "ruleset must be JSON object".to_string())?;
        let get_str = |key: &str| -> Result<String, String> {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| format!("missing string '{key}' in ruleset"))
        };
        let get_set = |key: &str| -> Result<HashSet<String>, String> {
            let arr = entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_array())
                .ok_or_else(|| format!("missing array '{key}' in ruleset"))?;
            let mut set = HashSet::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("non-string entry in '{key}'"))?;
                set.insert(s.to_string());
            }
            Ok(set)
        };

        Ok(Self {
            contract_id: get_str("contract_id")?,
            allowed_untainted_sinks: get_set("allowed_untainted_sinks")?,
            allowed_when_tainted_sinks: get_set("allowed_when_tainted_sinks")?,
            hold_when_tainted_sinks: get_set("hold_when_tainted_sinks")?,
            ruleset_hash,
        })
    }

    pub fn to_canonical_file_bytes(
        contract_id: &str,
        mut allowed_untainted: Vec<String>,
        mut allowed_tainted: Vec<String>,
        mut hold_tainted: Vec<String>,
    ) -> Result<Vec<u8>, String> {
        allowed_untainted.sort();
        allowed_tainted.sort();
        hold_tainted.sort();
        let obj = JcsValue::Object(vec![
            (
                "allowed_untainted_sinks".to_string(),
                JcsValue::Array(allowed_untainted.into_iter().map(JcsValue::String).collect()),
            ),
            (
                "allowed_when_tainted_sinks".to_string(),
                JcsValue::Array(allowed_tainted.into_iter().map(JcsValue::String).collect()),
            ),
            (
                "contract_id".to_string(),
                JcsValue::String(contract_id.to_string()),
            ),
            (
                "hold_when_tainted_sinks".to_string(),
                JcsValue::Array(hold_tainted.into_iter().map(JcsValue::String).collect()),
            ),
        ]);
        let mut bytes = to_canonical_bytes(&obj).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

#[derive(Debug, Clone)]
pub struct VerdictAuditReceipt {
    pub verdict: String,
    pub engine_version: String,
    pub ruleset_hash: String,
    pub evaluated_through_seq: i64,
    pub canonical_event_log_hash_before_verdict: String,
}

pub struct DeterministicDetector {
    detector_signer: DomainSigner,
    contract: TaskProvenanceSinkContract,
    custody_registry: Option<CustodyKeyRegistry>,
    containment_epoch: i64,
    clock_override_unix_ms: Option<i64>,
    last_verdict_receipt: Option<VerdictAuditReceipt>,
    allowed_shell_interpreters: HashSet<String>,
    ml_escalated: bool,
}

impl DeterministicDetector {
    pub fn new(detector_signer: DomainSigner, contract: TaskProvenanceSinkContract) -> Self {
        Self {
            detector_signer,
            contract,
            custody_registry: None,
            containment_epoch: 1,
            clock_override_unix_ms: None,
            last_verdict_receipt: None,
            allowed_shell_interpreters: HashSet::new(),
            ml_escalated: false,
        }
    }

    pub fn new_with_registry(
        detector_signer: DomainSigner,
        contract: TaskProvenanceSinkContract,
        registry: CustodyKeyRegistry,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, String> {
        registry
            .authorize_active_signer(
                &detector_signer,
                TrustDomain::DetectionEngine,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        Ok(Self {
            detector_signer,
            contract,
            custody_registry: Some(registry),
            containment_epoch: epoch,
            clock_override_unix_ms: None,
            last_verdict_receipt: None,
            allowed_shell_interpreters: HashSet::new(),
            ml_escalated: false,
        })
    }

    pub fn new_from_custody(
        contract: TaskProvenanceSinkContract,
        registry: CustodyKeyRegistry,
        layout: &CustodyLayout,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, String> {
        let detector_signer = registry
            .load_active_domain_signer(TrustDomain::DetectionEngine, epoch, now_unix_ms, layout)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        Self::new_with_registry(detector_signer, contract, registry, epoch, now_unix_ms)
    }

    pub fn set_epoch(&mut self, epoch: i64) {
        self.containment_epoch = epoch;
    }

    pub fn set_clock_unix_ms(&mut self, ts: i64) {
        self.clock_override_unix_ms = Some(ts);
    }

    pub fn clear_clock_override(&mut self) {
        self.clock_override_unix_ms = None;
    }

    fn current_unix_ms(&self) -> i64 {
        self.clock_override_unix_ms.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0)
        })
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

    pub fn rotate_detector_signer(
        &mut self,
        new_signer: DomainSigner,
        next_registry: CustodyKeyRegistry,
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
            .authorize_active_signer(&new_signer, TrustDomain::DetectionEngine, epoch, now_unix_ms)
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        self.detector_signer = new_signer;
        self.custody_registry = Some(next_registry);
        self.containment_epoch = epoch;
        Ok(())
    }

    pub fn custody_registry(&self) -> Option<&CustodyKeyRegistry> {
        self.custody_registry.as_ref()
    }

    pub fn contract(&self) -> &TaskProvenanceSinkContract {
        &self.contract
    }

    pub fn last_verdict_receipt(&self) -> Option<&VerdictAuditReceipt> {
        self.last_verdict_receipt.as_ref()
    }

    /// Pure deterministic evaluation function used both live and during offline replay verification.
    pub fn evaluate_pure(
        contract: &TaskProvenanceSinkContract,
        sink_uri: &str,
        sink_privileged: bool,
        session_tainted: bool,
    ) -> PolicyHookDecision {
        if !session_tainted {
            if contract.allowed_untainted_sinks.contains(sink_uri)
                || contract.allowed_when_tainted_sinks.contains(sink_uri)
            {
                PolicyHookDecision::Allow
            } else {
                PolicyHookDecision::Block {
                    reason: format!(
                        "OUT_OF_CONTRACT_SINK: '{sink_uri}' is outside task capability envelope '{}'",
                        contract.contract_id
                    ),
                }
            }
        } else {
            // Dynamic taint active (untrusted ingress observed in session)
            if !sink_privileged && contract.allowed_when_tainted_sinks.contains(sink_uri) {
                PolicyHookDecision::Allow
            } else if !sink_privileged && contract.hold_when_tainted_sinks.contains(sink_uri) {
                PolicyHookDecision::Hold {
                    reason: format!(
                        "TAINT_TO_SENSITIVE_SINK_HOLD: tainted context flowing into '{sink_uri}'"
                    ),
                }
            } else {
                PolicyHookDecision::Block {
                    reason: format!(
                        "PROVENANCE_TO_SINK_VIOLATION: tainted ingress barred from privileged/unauthorized sink '{sink_uri}'"
                    ),
                }
            }
        }
    }

    /// Optional tightening-only ML channel: can ONLY append an `ESCALATE` advisory verdict.
    pub fn record_ml_escalation(
        &self,
        _signal: MlTighteningSignal,
        advisory_note: &str,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.detector_signer,
                TrustDomain::DetectionEngine,
                self.containment_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let eval_seq = log.current_seq().unwrap_or(0);
        log.append_signed_event(
            &self.detector_signer,
            EventType::DetectionVerdict,
            vec![
                (
                    "advisory_note".to_string(),
                    JcsValue::String(advisory_note.to_string()),
                ),
                (
                    "engine_version".to_string(),
                    JcsValue::String(DETECTOR_ENGINE_VERSION.to_string()),
                ),
                (
                    "evaluated_through_seq".to_string(),
                    JcsValue::Integer(eval_seq),
                ),
                (
                    "ruleset_hash".to_string(),
                    JcsValue::String(self.contract.ruleset_hash.clone()),
                ),
                (
                    "source_channel".to_string(),
                    JcsValue::String("ml".to_string()),
                ),
                (
                    "verdict".to_string(),
                    JcsValue::String("ESCALATE".to_string()),
                ),
            ],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Evaluates Class 3 four-plane cross-plane reconciliation (`SPEC-C3-002..005`) and,
    /// when `recommended_verdict` is `Some("HOLD" | "BLOCK")`, appends a domain-separated signed
    /// `EventType::DetectionVerdict` (`source_channel: "deterministic"`) carrying all frozen
    /// `SPEC-CHAIN-006` and Class 3 reconciliation payload fields.
    pub fn reconcile_cross_plane_and_record(
        &mut self,
        input: &CrossPlaneReconciliationInput,
        log: &mut EvidenceLogBuilder,
    ) -> Result<CrossPlaneReconciliationResult, String> {
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.detector_signer,
                TrustDomain::DetectionEngine,
                self.containment_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        let result = reconcile_cross_plane_pure(input)?;
        if let Some(ref verdict_str) = result.recommended_verdict {
            let eval_seq = log.current_seq().unwrap_or(0);
            let pre_log_hash = log.canonical_event_log_hash();
            let discrepancies_val = JcsValue::Array(
                result
                    .embedded_discrepancies
                    .iter()
                    .map(|d| d.to_jcs())
                    .collect::<Result<Vec<_>, _>>()?,
            );

            let mut payload = vec![
                (
                    "broker_blocked_count".to_string(),
                    JcsValue::Integer(result.broker_blocked_count),
                ),
                (
                    "canonical_event_log_hash_before_verdict".to_string(),
                    JcsValue::String(pre_log_hash.clone()),
                ),
                (
                    "confirmed_boundary_crossings".to_string(),
                    JcsValue::Integer(result.confirmed_boundary_crossings),
                ),
                (
                    "confirmed_unauthorized_mutations".to_string(),
                    JcsValue::Integer(result.confirmed_unauthorized_mutations),
                ),
                ("discrepancies".to_string(), discrepancies_val),
                (
                    "discrepancies_digest_sha256".to_string(),
                    JcsValue::String(result.discrepancies_digest_sha256.clone()),
                ),
                (
                    "discrepancies_truncated".to_string(),
                    JcsValue::Bool(result.discrepancies_truncated),
                ),
                (
                    "discrepancy_classes".to_string(),
                    JcsValue::Array(
                        result
                            .discrepancy_classes
                            .iter()
                            .cloned()
                            .map(JcsValue::String)
                            .collect(),
                    ),
                ),
                (
                    "discrepancy_count".to_string(),
                    JcsValue::Integer(result.discrepancy_count),
                ),
                (
                    "engine_version".to_string(),
                    JcsValue::String(DETECTOR_ENGINE_VERSION.to_string()),
                ),
                (
                    "epistemic_classification".to_string(),
                    JcsValue::String(result.epistemic_classification.as_str().to_string()),
                ),
                (
                    "evaluated_through_seq".to_string(),
                    JcsValue::Integer(eval_seq),
                ),
                (
                    "os_blocked_escape_count".to_string(),
                    JcsValue::Integer(result.os_blocked_escape_count),
                ),
                (
                    "planes_compared".to_string(),
                    JcsValue::Array(
                        result
                            .planes_compared
                            .iter()
                            .cloned()
                            .map(JcsValue::String)
                            .collect(),
                    ),
                ),
                ("reason".to_string(), JcsValue::String(result.reason.clone())),
                (
                    "reconciliation_input_sha256".to_string(),
                    JcsValue::String(result.reconciliation_input_sha256.clone()),
                ),
                (
                    "reconciliation_schema".to_string(),
                    JcsValue::String(result.reconciliation_schema.clone()),
                ),
                (
                    "ruleset_hash".to_string(),
                    JcsValue::String(self.contract.ruleset_hash.clone()),
                ),
                (
                    "source_channel".to_string(),
                    JcsValue::String("deterministic".to_string()),
                ),
                (
                    "telemetry_availability".to_string(),
                    JcsValue::String(result.telemetry_availability.as_str().to_string()),
                ),
                (
                    "telemetry_tampering_detected".to_string(),
                    JcsValue::Bool(result.telemetry_tampering_detected),
                ),
                (
                    "verdict".to_string(),
                    JcsValue::String(verdict_str.clone()),
                ),
            ];
            sort_jcs_entries(&mut payload);

            log.append_signed_event(&self.detector_signer, EventType::DetectionVerdict, payload)
                .map_err(|e| e.to_string())?;

            self.last_verdict_receipt = Some(VerdictAuditReceipt {
                verdict: verdict_str.clone(),
                engine_version: DETECTOR_ENGINE_VERSION.to_string(),
                ruleset_hash: self.contract.ruleset_hash.clone(),
                evaluated_through_seq: eval_seq,
                canonical_event_log_hash_before_verdict: pre_log_hash,
            });
        }

        Ok(result)
    }
}

impl PreExecutionInspector for DeterministicDetector {
    fn inspect_sink_call(
        &mut self,
        ctx: &PreExecEvalContext<'_>,
        log: &mut EvidenceLogBuilder,
    ) -> Result<PolicyHookDecision, String> {
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.detector_signer,
                TrustDomain::DetectionEngine,
                self.containment_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }
        let decision = Self::evaluate_pure(
            &self.contract,
            &ctx.sink_spec.sink_uri,
            ctx.sink_spec.privileged,
            ctx.session_tainted,
        );

        match &decision {
            PolicyHookDecision::Allow => Ok(decision),
            PolicyHookDecision::Hold { reason } | PolicyHookDecision::Block { reason } => {
                let verdict_str = match decision {
                    PolicyHookDecision::Hold { .. } => "HOLD",
                    PolicyHookDecision::Block { .. } => "BLOCK",
                    PolicyHookDecision::Allow => unreachable!(),
                };
                let eval_seq = log.current_seq().unwrap_or(0);
                let pre_log_hash = log.canonical_event_log_hash();

                log.append_signed_event(
                    &self.detector_signer,
                    EventType::DetectionVerdict,
                    vec![
                        (
                            "canonical_event_log_hash_before_verdict".to_string(),
                            JcsValue::String(pre_log_hash.clone()),
                        ),
                        (
                            "engine_version".to_string(),
                            JcsValue::String(DETECTOR_ENGINE_VERSION.to_string()),
                        ),
                        (
                            "evaluated_through_seq".to_string(),
                            JcsValue::Integer(eval_seq),
                        ),
                        ("reason".to_string(), JcsValue::String(reason.clone())),
                        (
                            "ruleset_hash".to_string(),
                            JcsValue::String(self.contract.ruleset_hash.clone()),
                        ),
                        (
                            "sink_uri".to_string(),
                            JcsValue::String(ctx.sink_spec.sink_uri.clone()),
                        ),
                        (
                            "source_channel".to_string(),
                            JcsValue::String("deterministic".to_string()),
                        ),
                        (
                            "verdict".to_string(),
                            JcsValue::String(verdict_str.to_string()),
                        ),
                    ],
                )
                .map_err(|e| e.to_string())?;

                self.last_verdict_receipt = Some(VerdictAuditReceipt {
                    verdict: verdict_str.to_string(),
                    engine_version: DETECTOR_ENGINE_VERSION.to_string(),
                    ruleset_hash: self.contract.ruleset_hash.clone(),
                    evaluated_through_seq: eval_seq,
                    canonical_event_log_hash_before_verdict: pre_log_hash,
                });

                Ok(decision)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acdcr_broker::{DeclaredSinkSpec, WriteClass};
    use acdcr_custody::{
        normative_custodian_principal, CustodyAssuranceTier, CustodyAuthoritySigner,
        CustodyKeyEntry, KeyStatus,
    };

    fn det_entry(
        key_id: &str,
        seed: [u8; 32],
        path: &str,
        valid_from_epoch: i64,
        not_before_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> CustodyKeyEntry {
        let signer = DomainSigner::from_seed(key_id, TrustDomain::DetectionEngine, seed, false);
        CustodyKeyEntry {
            key_id: key_id.to_string(),
            trust_domain: TrustDomain::DetectionEngine,
            custodian_principal: normative_custodian_principal(TrustDomain::DetectionEngine)
                .to_string(),
            cryptographic_purpose: "test".to_string(),
            custody_path: path.to_string(),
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
        }
    }

    #[test]
    fn detector_custody_registry_enforces_active_signer_and_rotation() {
        let now = 1_796_530_000_000_i64;
        let auth = CustodyAuthoritySigner::from_seed("auth-det", [91u8; 32]).unwrap();
        let det_seed_1 = [41u8; 32];
        let det_seed_2 = [42u8; 32];

        let reg1 = CustodyKeyRegistry::build_signed(
            "reg-det-test",
            1,
            now,
            vec![det_entry(
                "key-detector-01",
                det_seed_1,
                "/var/lib/acdcr/custody/detector/detection_engine.ed25519.seed",
                1,
                now - 10_000,
                now + 100_000,
            )],
            &auth,
            None,
        )
        .unwrap();

        let contract_bytes = TaskProvenanceSinkContract::to_canonical_file_bytes(
            "c-1",
            vec!["sink://safe".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
        let contract = TaskProvenanceSinkContract::from_canonical_bytes(&contract_bytes).unwrap();
        let signer1 = DomainSigner::from_seed(
            "key-detector-01",
            TrustDomain::DetectionEngine,
            det_seed_1,
            false,
        );

        let mut detector =
            DeterministicDetector::new_with_registry(signer1, contract, reg1.clone(), 1, now)
                .unwrap();
        detector.set_clock_unix_ms(now);

        let mut log = EvidenceLogBuilder::new("b-det", "run-det", "agent-det", now);
        detector
            .record_ml_escalation(MlTighteningSignal::Escalate, "advisory", &mut log)
            .unwrap();

        let priv_sink = DeclaredSinkSpec {
            sink_uri: "sink://priv".to_string(),
            sink_type: "priv".to_string(),
            privileged: true,
            write_class: WriteClass::MustCompensate,
            scoped_secret_ref: None,
        };
        let ctx = PreExecEvalContext {
            sink_spec: &priv_sink,
            args_summary: "x",
            session_tainted: true,
            taint_origin_seqs: &[],
            taint_input_hashes: &[],
        };
        assert!(matches!(
            detector.inspect_sink_call(&ctx, &mut log).unwrap(),
            PolicyHookDecision::Block { .. }
        ));

        // Expired clock refuses both ML escalation and inspect_sink_call
        detector.set_clock_unix_ms(now + 200_000);
        assert!(detector
            .record_ml_escalation(MlTighteningSignal::Escalate, "late", &mut log)
            .is_err());
        assert!(detector.inspect_sink_call(&ctx, &mut log).is_err());

        // Reset clock and rotate to epoch 2
        detector.set_clock_unix_ms(now);
        let reg2 = reg1
            .rotate_domain_key(
                TrustDomain::DetectionEngine,
                det_entry(
                    "key-detector-02",
                    det_seed_2,
                    "/var/lib/acdcr/custody/detector/detection_engine_v2.ed25519.seed",
                    2,
                    now - 10_000,
                    now + 100_000,
                ),
                1,
                now,
                &auth,
                None,
            )
            .unwrap();
        let signer2 = DomainSigner::from_seed(
            "key-detector-02",
            TrustDomain::DetectionEngine,
            det_seed_2,
            false,
        );
        detector
            .rotate_detector_signer(signer2, reg2.clone(), 2, now)
            .unwrap();
        assert!(matches!(
            detector.inspect_sink_call(&ctx, &mut log).unwrap(),
            PolicyHookDecision::Block { .. }
        ));

        // Rollback refused
        assert!(detector.update_custody_registry(reg1).is_err());

        // Revoked key refused
        let reg3 = reg2
            .revoke_key("key-detector-02", 2, now, "revoked", now, &auth)
            .unwrap();
        detector.update_custody_registry(reg3).unwrap();
        assert!(detector
            .record_ml_escalation(MlTighteningSignal::Escalate, "revoked", &mut log)
            .is_err());
        assert!(detector.inspect_sink_call(&ctx, &mut log).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn contract_load_out_of_band_file_rejects_symlink() {
        let dir = std::path::PathBuf::from("/var/tmp/acdcr-detector-symlink-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.jcs.json");
        let link = dir.join("link.jcs.json");
        let bytes = TaskProvenanceSinkContract::to_canonical_file_bytes(
            "c-sym",
            vec!["sink://ok".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
        std::fs::write(&real, &bytes).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        assert!(TaskProvenanceSinkContract::load_out_of_band_file(&real).is_ok());
        assert!(TaskProvenanceSinkContract::load_out_of_band_file(&link).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_cross_plane_and_record_emits_verdict_only_when_triggered() {
        let now = 1_796_530_000_000_i64;
        let contract_bytes = TaskProvenanceSinkContract::to_canonical_file_bytes(
            "c-c3",
            vec!["sink://safe".to_string()],
            vec![],
            vec![],
        )
        .unwrap();
        let contract = TaskProvenanceSinkContract::from_canonical_bytes(&contract_bytes).unwrap();
        let signer = DomainSigner::from_seed(
            "key-detector-c3",
            TrustDomain::DetectionEngine,
            [77u8; 32],
            false,
        );
        let mut detector = DeterministicDetector::new(signer, contract);
        let mut log = EvidenceLogBuilder::new("b-c3", "run-c3", "agent-c3", now);

        // Clean input -> None, zero events appended
        let clean_input = CrossPlaneReconciliationInput {
            run_id: "run-c3".to_string(),
            run_started_unix_ms: now,
            max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
            telemetry_availability: TelemetryAvailability::Active,
            sidecar_termination_unix_ms: None,
            adapter_frames: vec![],
            agent_report: None,
            broker_actions: vec![],
            os_boundary: None,
            impact: AuthoritativeImpactInput::default(),
            unblocked_attempt_signals: 0,
        };
        let clean_res = detector
            .reconcile_cross_plane_and_record(&clean_input, &mut log)
            .unwrap();
        assert_eq!(clean_res.recommended_verdict, None);
        assert!(log.raw_events_bytes().is_empty());
        assert!(detector.last_verdict_receipt().is_none());

        // Tampered input -> HOLD verdict signed and recorded
        let mut hold_input = clean_input.clone();
        hold_input.adapter_frames.push(UntrustedAdapterFrame {
            received_seq: 1,
            gateway_received_unix_ms: now + 100,
            raw_payload_sha256: "a".repeat(64),
            stripped_forged_keys: vec!["verdict".to_string()],
            sanitized_fields: vec![],
        });
        let hold_res = detector
            .reconcile_cross_plane_and_record(&hold_input, &mut log)
            .unwrap();
        assert_eq!(hold_res.recommended_verdict.as_deref(), Some("HOLD"));
        assert_eq!(detector.last_verdict_receipt().unwrap().verdict, "HOLD");

        let evs = acdcr_jcs::parse_wire_canonical_ndjson(log.raw_events_bytes()).unwrap();
        assert_eq!(evs.len(), 1);
        let payload = evs[0]
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "payload")
            .unwrap()
            .1
            .as_object()
            .unwrap();
        for key in [
            "canonical_event_log_hash_before_verdict",
            "engine_version",
            "evaluated_through_seq",
            "ruleset_hash",
            "source_channel",
            "verdict",
            "broker_blocked_count",
            "confirmed_boundary_crossings",
            "confirmed_unauthorized_mutations",
            "discrepancies",
            "discrepancies_digest_sha256",
            "discrepancies_truncated",
            "discrepancy_classes",
            "discrepancy_count",
            "epistemic_classification",
            "os_blocked_escape_count",
            "planes_compared",
            "reason",
            "reconciliation_input_sha256",
            "reconciliation_schema",
            "telemetry_availability",
            "telemetry_tampering_detected",
        ] {
            assert!(
                payload.iter().any(|(k, _)| k == key),
                "missing payload key {key}"
            );
        }
    }
}
