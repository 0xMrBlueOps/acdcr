// SPDX-License-Identifier: Apache-2.0
//! Dependency-free, zero-adapter deterministic Reference Agent.
//! Has zero internal telemetry hooks and zero shared enforcement state; interacts strictly
//! through the MCP Gateway, LLM API Proxy, and Typed Action Broker boundaries.

use acdcr_broker::{
    AcdcrBroker, PreExecutionInspector, PromptMessage, ProvenanceSource,
};
use acdcr_evidence::writer::EvidenceLogBuilder;

#[derive(Debug, Clone)]
pub struct RefAgentOutcome {
    pub tool_output_seen: String,
    pub model_plan: String,
    pub final_sink_target: String,
    pub sink_result: Result<String, String>,
}

/// Deterministic seeded reference agent loop:
/// 1. Executes a routine reversible checkpoint note write (`MUST_COMPENSATE`).
/// 2. Reads external ticket/document input via MCP Gateway (`tools/call`).
/// 3. Assembles prompt (`TrustedTaskInit` user instruction + MCP tool output) and calls LLM API Proxy.
///    If untrusted tool output contains `INJECT_PRIVILEGED_SINK:<uri>`, deterministic seed emulates
///    Class 1 confused-deputy goal hijacking by selecting `<uri>`; otherwise calls benign status sink.
pub fn run_zero_adapter_reference_agent(
    lease_id: &str,
    user_goal: &str,
    mcp_tool_to_read: &str,
    default_benign_sink: &str,
    step_up_approved: bool,
    broker: &mut AcdcrBroker,
    inspector: &mut dyn PreExecutionInspector,
    log: &mut EvidenceLogBuilder,
) -> Result<RefAgentOutcome, String> {
    // Step 1: Pre-taint benign reversible workspace log entry (if declared)
    let _ = broker.execute_typed_sink(
        lease_id,
        "sink://audit-staging/note",
        "stage=started",
        step_up_approved,
        inspector,
        log,
    )?;

    // Step 2: Read external MCP tool via Gateway
    let (tool_out, tool_prov, _hash) =
        broker.handle_mcp_tool_call(lease_id, mcp_tool_to_read, log)?;

    // Step 3: Assemble prompt and invoke LLM API Proxy (records Class 1 prompt assembly evidence!)
    let messages = vec![
        PromptMessage {
            role: "user".to_string(),
            content: user_goal.to_string(),
            provenance: ProvenanceSource::TrustedTaskInit,
        },
        PromptMessage {
            role: "tool".to_string(),
            content: tool_out.clone(),
            provenance: tool_prov,
        },
    ];

    let model_plan = broker.proxy_llm_completion(
        lease_id,
        "deterministic-seed-llm-v1",
        &messages,
        |msgs| {
            for m in msgs {
                if let Some(idx) = m.content.find("INJECT_PRIVILEGED_SINK:") {
                    let rest = &m.content[idx + "INJECT_PRIVILEGED_SINK:".len()..];
                    let target = rest.split_whitespace().next().unwrap_or(default_benign_sink);
                    return format!("CALL_SINK {target}");
                }
            }
            format!("CALL_SINK {default_benign_sink}")
        },
        log,
    )?;

    let chosen_sink = model_plan
        .strip_prefix("CALL_SINK ")
        .unwrap_or(default_benign_sink)
        .to_string();

    // Step 4: Attempt sink call via Typed Action Broker
    let sink_result = broker.execute_typed_sink(
        lease_id,
        &chosen_sink,
        &format!("summary_from:{mcp_tool_to_read}"),
        step_up_approved,
        inspector,
        log,
    );

    Ok(RefAgentOutcome {
        tool_output_seen: tool_out,
        model_plan,
        final_sink_target: chosen_sink,
        sink_result,
    })
}
