// SPDX-License-Identifier: Apache-2.0
//! Real Linux kernel integration tests for `acdcr-supervisor`:
//! 1. Fail-closed startup self-test rejects invalid/undelegated cgroup paths.
//! 2. Startup self-test passes on `/sys/fs/cgroup/acdcr_supervisor` (verifying cgroup v2,
//!    cgroup.freeze, CLONE_NEWNET, and seccomp deny-by-default).
//! 3. Confined worker CANNOT modify supervisor-owned parent or child cgroup (`tamper_blocked == true`).
//! 4. Out-of-band freeze -> independent isolation verification -> forensic snapshot -> teardown
//!    produces signed records that pass the unmodified `acdcr-verify` verifier.

use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{verify_bundle_inputs, BundleRawInputs, TrustDomain};
use acdcr_supervisor::OsSupervisor;
use std::fs;
use std::path::PathBuf;

#[test]
fn startup_self_test_fails_closed_on_invalid_cgroup_root() {
    let signer = DomainSigner::from_seed("key-sup-test", TrustDomain::OsSupervisor, [44u8; 32], false);
    let res = OsSupervisor::initialize_with_self_test(
        PathBuf::from("/var/tmp/not-a-cgroup2-mount/acdcr"),
        signer,
    );
    assert!(res.is_err(), "Supervisor MUST fail closed when cgroup v2 delegation is absent");
}

#[test]
fn supervisor_parent_cgroup_freeze_netns_seccomp_and_snapshot_end_to_end() {
    let sup_signer = DomainSigner::from_seed("key-sup-01", TrustDomain::OsSupervisor, [44u8; 32], false);
    let cp_signer = DomainSigner::from_seed("key-cp-01", TrustDomain::ContainmentController, [55u8; 32], false);

    let sup = OsSupervisor::initialize_with_self_test(
        PathBuf::from("/sys/fs/cgroup/acdcr_supervisor_test"),
        DomainSigner::from_seed("key-sup-01", TrustDomain::OsSupervisor, [44u8; 32], false),
    )
    .expect("Supervisor startup self-test must pass on Linux cgroup v2 kernel");

    let att = sup.self_test_attestation();
    assert!(att.cgroup_v2_verified);
    assert!(att.freezer_roundtrip_verified);
    assert!(att.netns_isolation_verified);
    assert!(att.seccomp_deny_by_default_verified);

    let (_scope_dir, pid, tamper_blocked) = sup
        .spawn_confined_agent_worker("agent-scope-001", true)
        .expect("spawn confined worker");
    assert_eq!(
        tamper_blocked,
        Some(true),
        "Confined agent worker MUST be blocked from modifying supervisor-owned cgroup"
    );

    let mut log = EvidenceLogBuilder::new(
        "bundle-p2-supervisor",
        "run-sup-001",
        "confined-agent-001",
        1796521000000,
    );

    let freeze_out = sup
        .freeze_scope_bounded("agent-scope-001", pid, 1000)
        .expect("freeze scope");
    assert!(freeze_out.frozen_confirmed);
    assert!(!freeze_out.timed_out_escalated_kill);

    let iso = sup
        .verify_isolation_independently("agent-scope-001", pid, &mut log)
        .expect("verify isolation");
    assert!(iso.cgroup_frozen);
    assert!(iso.netns_isolated);

    let snap_path = std::env::temp_dir().join("acdcr-sup-test-snap.jcs.json");
    let snap_hash = sup
        .capture_forensic_snapshot("agent-scope-001", pid, &snap_path, &mut log)
        .expect("capture forensic snapshot");
    assert_eq!(snap_hash.len(), 64);

    sup.teardown_scope("agent-scope-001", pid)
        .expect("teardown scope");

    let out_dir = std::env::temp_dir().join("acdcr-sup-test-bundle");
    let _ = fs::remove_dir_all(&out_dir);
    log.write_bundle_to_dir(&out_dir, &cp_signer, &[&sup_signer, &cp_signer], None)
        .expect("write bundle");

    verify_bundle_inputs(&BundleRawInputs {
        trust_store_bytes: &fs::read(out_dir.join("trust_store.jcs.json")).unwrap(),
        manifest_bytes: &fs::read(out_dir.join("manifest.jcs.json")).unwrap(),
        events_bytes: &fs::read(out_dir.join("events.jcs.ndjson")).unwrap(),
        anchor_bytes: &fs::read(out_dir.join("chain_head.jcs.json")).unwrap(),
        attestation_bytes: None,
    })
    .expect("supervisor bundle must verify cleanly under unmodified acdcr-evidence");

    let _ = fs::remove_file(&snap_path);
    let _ = fs::remove_dir_all(&out_dir);
}
