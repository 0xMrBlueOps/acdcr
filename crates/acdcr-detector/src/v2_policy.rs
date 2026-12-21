// SPDX-License-Identifier: Apache-2.0
//! V2.0 Deterministic `detection_engine` Policy Decisions & Tightening-Only ML Channel
//! (`SPEC-STREAM-003`, `SPEC-STREAM-004`, `SPEC-STREAM-005`):
//! - Signs `POLICY_DECISION_RECORDED` strictly with `TrustDomain::DetectionEngine`
//! - Emits V2 `DETECTION_VERDICT` (including `canonical_event_log_hash`) on `HOLD` / `BLOCK` / ML `ESCALATE`
//! - Hard-rejects any ML verdict other than `ESCALATE` (`ALLOW` / `CLEAR` / `BLOCK` / `HOLD`)
//! - Supports deterministic offline replay verification from `(engine_version, ruleset_hash, canonical_event_log_hash)`.

use crate::{DeterministicDetector, MlTighteningSignal, TaskProvenanceSinkContract, DETECTOR_ENGINE_VERSION};
use acdcr_broker::{SignedPolicyDecisionReceipt, V2PolicyDecisionEngine, V2PolicyEvalRequest};
use acdcr_evidence::writer::EvidenceLogBuilderV2;
use acdcr_evidence::{EventType, TrustDomain};
use acdcr_jcs::JcsValue;
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2DecisionKind {
    Allow,
    Hold,
    Block,
}

impl V2DecisionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "ALLOW",
            Self::Hold => "HOLD",
            Self::Block => "BLOCK",
        }
    }
}

/// Pure deterministic V2 policy evaluation used both live and during offline verdict replay
/// (`SPEC-STREAM-005(3)`).
pub fn evaluate_v2_policy_pure(
    contract: &TaskProvenanceSinkContract,
    allowed_shell_interpreters: &HashSet<String>,
    req: &V2PolicyEvalRequest<'_>,
    ml_escalated: bool,
) -> (V2DecisionKind, &'static str) {
    if req.implicit_shell_requested {
        let exe = req.executable_basename.unwrap_or("");
        if !allowed_shell_interpreters.contains(exe) {
            return (V2DecisionKind::Block, "IMPLICIT_SHELL_FORBIDDEN");
        }
    }

    if !req.taint_active {
        if contract.allowed_untainted_sinks.contains(req.target_uri)
            || contract.allowed_when_tainted_sinks.contains(req.target_uri)
        {
            if ml_escalated && req.privileged {
                (V2DecisionKind::Hold, "ML_ESCALATION_TIGHTENED_HOLD")
            } else {
                (V2DecisionKind::Allow, "CONTRACT_ALLOW_UNTAINTED")
            }
        } else {
            (V2DecisionKind::Block, "OUT_OF_CONTRACT_SINK")
        }
    } else if !req.privileged && contract.allowed_when_tainted_sinks.contains(req.target_uri) {
        if ml_escalated {
            (V2DecisionKind::Hold, "ML_ESCALATION_TIGHTENED_HOLD")
        } else {
            (V2DecisionKind::Allow, "CONTRACT_ALLOW_TAINTED_SAFE_SINK")
        }
    } else if !req.privileged && contract.hold_when_tainted_sinks.contains(req.target_uri) {
        if ml_escalated {
            (V2DecisionKind::Block, "ML_ESCALATION_TIGHTENED_BLOCK")
        } else {
            (V2DecisionKind::Hold, "TAINT_TO_SENSITIVE_SINK_HOLD")
        }
    } else {
        (V2DecisionKind::Block, "PROVENANCE_TO_SINK_VIOLATION")
    }
}

/// Offline replay verifier proving a recorded `POLICY_DECISION_RECORDED` matches deterministic
/// re-evaluation from `(engine_version, ruleset_hash, contract, taint_state)` (`SPEC-STREAM-005(3)`).
pub fn replay_verify_v2_policy_decision(
    contract: &TaskProvenanceSinkContract,
    allowed_shell_interpreters: &HashSet<String>,
    req: &V2PolicyEvalRequest<'_>,
    ml_escalated: bool,
    recorded_engine_version: &str,
    recorded_ruleset_hash: &str,
    recorded_decision: &str,
) -> Result<(), String> {
    if recorded_engine_version != DETECTOR_ENGINE_VERSION {
        return Err(format!(
            "REPLAY_MISMATCH: engine_version '{recorded_engine_version}' != '{DETECTOR_ENGINE_VERSION}'"
        ));
    }
    if recorded_ruleset_hash != contract.ruleset_hash {
        return Err(format!(
            "REPLAY_MISMATCH: ruleset_hash '{recorded_ruleset_hash}' != '{}'",
            contract.ruleset_hash
        ));
    }
    let (expected, _) =
        evaluate_v2_policy_pure(contract, allowed_shell_interpreters, req, ml_escalated);
    if expected.as_str() != recorded_decision {
        return Err(format!(
            "REPLAY_MISMATCH: deterministic re-evaluation produced '{}' != recorded '{recorded_decision}'",
            expected.as_str()
        ));
    }
    Ok(())
}

impl DeterministicDetector {
    /// Explicitly allowlists a shell interpreter basename (empty by default per `SPEC-STREAM-004`).
    pub fn allow_shell_interpreter(&mut self, basename: impl Into<String>) {
        self.allowed_shell_interpreters.insert(basename.into());
    }

    pub fn allowed_shell_interpreters(&self) -> &HashSet<String> {
        &self.allowed_shell_interpreters
    }

    pub fn is_ml_escalated(&self) -> bool {
        self.ml_escalated
    }

    /// Type-safe V2 tightening-only ML escalation (`SPEC-STREAM-005(2)`): can ONLY emit `ESCALATE`
    /// and strictly tighten future decisions (never downgrade or clear).
    pub fn record_ml_escalation_v2(
        &mut self,
        _signal: MlTighteningSignal,
        advisory_note: &str,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<(i64, String), String> {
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
        let pre_log_hash = log.canonical_event_log_hash();
        let res = log
            .append_signed_event(
                &self.detector_signer,
                EventType::DetectionVerdict,
                vec![
                    (
                        "advisory_note".to_string(),
                        JcsValue::String(advisory_note.to_string()),
                    ),
                    (
                        "canonical_event_log_hash".to_string(),
                        JcsValue::String(pre_log_hash),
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
            .map_err(|e| e.to_string())?;
        self.ml_escalated = true;
        Ok(res)
    }

    /// Runtime boundary validator for external ML classifier outputs (`SPEC-STREAM-005(2)`):
    /// accepts ONLY `"ESCALATE"` and hard-rejects `"ALLOW"`, `"CLEAR"`, `"BLOCK"`, `"HOLD"`, or
    /// any other token fail-closed without mutating state or emitting a verdict.
    pub fn validate_and_record_v2_ml_signal(
        &mut self,
        raw_ml_verdict: &str,
        advisory_note: &str,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<(i64, String), String> {
        if raw_ml_verdict != "ESCALATE" {
            return Err(format!(
                "SPEC-STREAM-005 ML_TIGHTENING_VIOLATION: ML channel may emit ONLY 'ESCALATE' (refused '{raw_ml_verdict}')"
            ));
        }
        self.record_ml_escalation_v2(MlTighteningSignal::Escalate, advisory_note, log)
    }
}

impl V2PolicyDecisionEngine for DeterministicDetector {
    fn evaluate_and_sign_v2_policy_decision(
        &mut self,
        req: &V2PolicyEvalRequest<'_>,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<SignedPolicyDecisionReceipt, String> {
        if let Some(ref reg) = self.custody_registry {
            reg.authorize_active_signer(
                &self.detector_signer,
                TrustDomain::DetectionEngine,
                self.containment_epoch,
                self.current_unix_ms(),
            )
            .map_err(|e| format!("FAIL_CLOSED: {e}"))?;
        }

        let (decision, reason_code) = evaluate_v2_policy_pure(
            &self.contract,
            &self.allowed_shell_interpreters,
            req,
            self.ml_escalated,
        );

        let verdict_seq = match decision {
            V2DecisionKind::Allow => None,
            V2DecisionKind::Hold | V2DecisionKind::Block => {
                let eval_seq = log.current_seq().unwrap_or(0);
                let pre_log_hash = log.canonical_event_log_hash();
                let (vseq, _) = log
                    .append_signed_event(
                        &self.detector_signer,
                        EventType::DetectionVerdict,
                        vec![
                            (
                                "canonical_event_log_hash".to_string(),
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
                            (
                                "reason".to_string(),
                                JcsValue::String(format!(
                                    "{reason_code}: target='{}' taint_active={}",
                                    req.target_uri, req.taint_active
                                )),
                            ),
                            (
                                "ruleset_hash".to_string(),
                                JcsValue::String(self.contract.ruleset_hash.clone()),
                            ),
                            (
                                "sink_uri".to_string(),
                                JcsValue::String(req.target_uri.to_string()),
                            ),
                            (
                                "source_channel".to_string(),
                                JcsValue::String("deterministic".to_string()),
                            ),
                            (
                                "verdict".to_string(),
                                JcsValue::String(decision.as_str().to_string()),
                            ),
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                self.last_verdict_receipt = Some(crate::VerdictAuditReceipt {
                    verdict: decision.as_str().to_string(),
                    engine_version: DETECTOR_ENGINE_VERSION.to_string(),
                    ruleset_hash: self.contract.ruleset_hash.clone(),
                    evaluated_through_seq: eval_seq,
                    canonical_event_log_hash_before_verdict: pre_log_hash,
                });
                Some(vseq)
            }
        };

        let dec_eval_seq = log.current_seq().unwrap_or(0);
        let dec_log_hash = log.canonical_event_log_hash();
        let (decision_seq, record_hash) = log
            .append_signed_event(
                &self.detector_signer,
                EventType::PolicyDecisionRecorded,
                vec![
                    ("call_id".to_string(), JcsValue::String(req.call_id.to_string())),
                    (
                        "canonical_event_log_hash".to_string(),
                        JcsValue::String(dec_log_hash),
                    ),
                    (
                        "contract_id".to_string(),
                        JcsValue::String(self.contract.contract_id.clone()),
                    ),
                    (
                        "decision".to_string(),
                        JcsValue::String(decision.as_str().to_string()),
                    ),
                    (
                        "engine_version".to_string(),
                        JcsValue::String(DETECTOR_ENGINE_VERSION.to_string()),
                    ),
                    (
                        "evaluated_through_seq".to_string(),
                        JcsValue::Integer(dec_eval_seq),
                    ),
                    ("intent_seq".to_string(), JcsValue::Integer(req.intent_seq)),
                    (
                        "reason_code".to_string(),
                        JcsValue::String(reason_code.to_string()),
                    ),
                    (
                        "record_kind".to_string(),
                        JcsValue::String("policy_decision".to_string()),
                    ),
                    (
                        "ruleset_hash".to_string(),
                        JcsValue::String(self.contract.ruleset_hash.clone()),
                    ),
                    (
                        "verdict_seq".to_string(),
                        verdict_seq.map(JcsValue::Integer).unwrap_or(JcsValue::Null),
                    ),
                ],
            )
            .map_err(|e| e.to_string())?;

        // Recompute deterministic domain-separated Ed25519 signature over the committed record_hash
        // so broker_gateway can independently verify detection_engine's signature before acting.
        let mut sig_msg = Vec::with_capacity(48 + record_hash.len());
        sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0detection_engine\0");
        sig_msg.extend_from_slice(record_hash.as_bytes());
        let signature_hex = self.detector_signer.sign_bytes_hex(&sig_msg);

        Ok(SignedPolicyDecisionReceipt {
            decision_seq,
            verdict_seq,
            call_id: req.call_id.to_string(),
            intent_seq: req.intent_seq,
            decision: decision.as_str().to_string(),
            reason_code: reason_code.to_string(),
            record_hash,
            signer_key_id: self.detector_signer.key_id.clone(),
            signature_hex,
        })
    }
}
