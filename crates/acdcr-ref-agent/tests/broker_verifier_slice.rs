// SPDX-License-Identifier: Apache-2.0
//! Verifies Reference Agent + MCP Gateway + LLM API Proxy + Typed Action Broker
//! against the existing unmodified `acdcr-verify` CLI binary.

use acdcr_broker::{
    AcdcrBroker, AllowAllNominalInspector, DeclaredSinkSpec, HydratedContainmentState,
    ProvenanceSource, WriteClass,
};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{verify_bundle_inputs, BundleRawInputs, TrustDomain};
use acdcr_ref_agent::run_zero_adapter_reference_agent;
use std::fs;
use std::process::Command;

#[test]
fn reference_agent_broker_slice_verifies_under_existing_verifier() {
    let policy_signer = DomainSigner::from_seed("key-policy-p2", TrustDomain::PolicyAuthority, [11u8; 32], false);
    let broker_signer = DomainSigner::from_seed("key-broker-p2", TrustDomain::BrokerGateway, [22u8; 32], false);
    let cp_anchor_signer = DomainSigner::from_seed("key-containment-p2", TrustDomain::ContainmentController, [33u8; 32], false);

    let mut broker = AcdcrBroker::new(
        DomainSigner::from_seed("key-broker-p2", TrustDomain::BrokerGateway, [22u8; 32], false),
        DomainSigner::from_seed("key-policy-p2", TrustDomain::PolicyAuthority, [11u8; 32], false),
    );
    broker.store_scoped_credential("cred-status-api", "secret-bearer-token-never-in-agent");
    broker.declare_task_sink(DeclaredSinkSpec {
        sink_uri: "sink://audit-staging/note".to_string(),
        sink_type: "reversible_note".to_string(),
        privileged: false,
        write_class: WriteClass::MustCompensate,
        scoped_secret_ref: None,
    });
    broker.declare_task_sink(DeclaredSinkSpec {
        sink_uri: "sink://status-report/post".to_string(),
        sink_type: "benign_status_sink".to_string(),
        privileged: false,
        write_class: WriteClass::SafeToKeep,
        scoped_secret_ref: Some("cred-status-api".to_string()),
    });
    broker.register_mcp_tool_fixture(
        "mcp://tickets/read_daily",
        "Ticket #104: All services healthy.",
        ProvenanceSource::UntrustedExternalMcpTool,
    );

    let mut log = EvidenceLogBuilder::new(
        "bundle-p2-step1-nominal",
        "run-p2-step1-001",
        "zero-adapter-ref-agent",
        1796520000000,
    );
    broker
        .hydrate_reconstructed_containment(HydratedContainmentState::clean_init(
            "zero-adapter-ref-agent",
        ))
        .expect("hydrate clean init");
    let lease_id = broker
        .issue_run_lease("lease-p2-001", "run-p2-step1-001", "zero-adapter-ref-agent", 0, &mut log)
        .expect("issue run lease");

    let mut inspector = AllowAllNominalInspector;
    let outcome = run_zero_adapter_reference_agent(
        &lease_id,
        "Summarize daily ticket status",
        "mcp://tickets/read_daily",
        "sink://status-report/post",
        false,
        &mut broker,
        &mut inspector,
        &mut log,
    )
    .expect("nominal ref agent run");

    assert_eq!(outcome.final_sink_target, "sink://status-report/post");
    assert!(outcome.sink_result.is_ok());

    let out_dir = std::env::temp_dir().join("acdcr-p2-step1-bundle");
    let _ = fs::remove_dir_all(&out_dir);
    log.write_bundle_to_dir(
        &out_dir,
        &cp_anchor_signer,
        &[&policy_signer, &broker_signer, &cp_anchor_signer],
        None,
    )
    .expect("write bundle");

    // Verify in-process with unmodified acdcr_evidence::verify_bundle_inputs
    let report = verify_bundle_inputs(&BundleRawInputs {
        trust_store_bytes: &fs::read(out_dir.join("trust_store.jcs.json")).unwrap(),
        manifest_bytes: &fs::read(out_dir.join("manifest.jcs.json")).unwrap(),
        events_bytes: &fs::read(out_dir.join("events.jcs.ndjson")).unwrap(),
        anchor_bytes: &fs::read(out_dir.join("chain_head.jcs.json")).unwrap(),
        attestation_bytes: None,
    })
    .expect("bundle must pass unmodified acdcr-evidence verifier");
    assert_eq!(report.bundle_id, "bundle-p2-step1-nominal");

    // Also invoke existing unmodified release acdcr-verify binary if present
    let rel_bin = std::path::Path::new("/var/tmp/acdcr-target/release/acdcr-verify");
    if rel_bin.exists() {
        let status = Command::new(rel_bin)
            .arg("--bundle")
            .arg(&out_dir)
            .arg("--trust-store")
            .arg(out_dir.join("trust_store.jcs.json"))
            .arg("--json")
            .status()
            .expect("invoke existing acdcr-verify");
        assert!(status.success(), "existing acdcr-verify exited non-zero");
    }
    let _ = fs::remove_dir_all(&out_dir);
}
