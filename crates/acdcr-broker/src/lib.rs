// SPDX-License-Identifier: Apache-2.0
//! Out-of-band MCP Gateway, LLM API Proxy (recording prompt assembly as Class 1 evidence),
//! and Typed Action Broker (with per-task broker-declared sink types, write classifications,
//! scoped credential vault, synchronous fail-closed gate, and post-snapshot shadow-sink mode).

use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::EventType;
use acdcr_jcs::JcsValue;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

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
    declared_sinks: HashMap<String, DeclaredSinkSpec>,
    credential_vault: HashMap<String, String>,
    mcp_tool_fixtures: HashMap<String, (String, ProvenanceSource)>,
    quarantined_input_hashes: HashSet<String>,
    active_leases: HashMap<String, RunLeaseRecord>,
    quarantined_agent_ids: HashSet<String>,
    hydrated_agents: HashMap<String, HydratedContainmentState>,
    active_epochs_by_agent: HashMap<String, i64>,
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
            declared_sinks: HashMap::new(),
            credential_vault: HashMap::new(),
            mcp_tool_fixtures: HashMap::new(),
            quarantined_input_hashes: HashSet::new(),
            active_leases: HashMap::new(),
            quarantined_agent_ids: HashSet::new(),
            hydrated_agents: HashMap::new(),
            active_epochs_by_agent: HashMap::new(),
            clock_override_unix_ms: None,
            gate_mode: BrokerGateMode::FrozenClosed, // Fail-closed until valid run lease issued!
            gate_closed_ack: true,
            session_tainted: false,
            taint_origin_seqs: Vec::new(),
            taint_input_hashes: Vec::new(),
            committed_writes: Vec::new(),
        }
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
        let issued_at_unix_ms = self.current_unix_ms();
        let expires_at_unix_ms = issued_at_unix_ms
            .checked_add(ttl_ms)
            .ok_or_else(|| "FAIL_CLOSED: lease expiry timestamp overflow".to_string())?;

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

    pub fn release_agent_quarantine_for_verified_recovery(&mut self, agent_id: &str) {
        self.quarantined_agent_ids.remove(agent_id);
        if let Some(hydrated) = self.hydrated_agents.get_mut(agent_id) {
            hydrated.state = "RECOVERED".to_string();
            hydrated.quarantined = false;
            self.active_epochs_by_agent
                .insert(agent_id.to_string(), hydrated.containment_epoch + 1);
        }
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
        self.check_active_lease(lease_id)?;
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
        self.check_active_lease(lease_id)?;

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

        let gated_rem = {
            let lease = self.check_active_lease(lease_id)?;
            lease.gated_initial_actions_remaining
        };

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
