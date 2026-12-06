// SPDX-License-Identifier: Apache-2.0
//! Deterministic-First Compromise Detection Engine (`ACDCR-SPEC-00` & `SPEC-CHAIN-006`):
//! - Task-scoped provenance-to-sink capability contracts loaded out-of-band (`ruleset_hash`)
//! - Dynamic taint tracking (untrusted external MCP/RAG ingress -> privileged or out-of-contract sink)
//! - Authoritative deterministic `BLOCK` / `HOLD` verdicts
//! - Optional ML channel restricted at the Rust type level to `MlTighteningSignal::Escalate` only
//!   (impossible to emit `CLEAR`, `ALLOW`, or `BLOCK` or relax deterministic restrictions).

use acdcr_broker::{PolicyHookDecision, PreExecEvalContext, PreExecutionInspector};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::EventType;
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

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
        let raw = fs::read(path)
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
    last_verdict_receipt: Option<VerdictAuditReceipt>,
}

impl DeterministicDetector {
    pub fn new(detector_signer: DomainSigner, contract: TaskProvenanceSinkContract) -> Self {
        Self {
            detector_signer,
            contract,
            last_verdict_receipt: None,
        }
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
}

impl PreExecutionInspector for DeterministicDetector {
    fn inspect_sink_call(
        &mut self,
        ctx: &PreExecEvalContext<'_>,
        log: &mut EvidenceLogBuilder,
    ) -> Result<PolicyHookDecision, String> {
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
