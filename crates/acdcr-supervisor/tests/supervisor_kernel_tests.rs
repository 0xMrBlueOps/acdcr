// SPDX-License-Identifier: Apache-2.0
//! Real Linux kernel integration tests for `acdcr-supervisor` (`ACDCR-SPEC-05` / `SPEC-SUP-001`..`005`):
//! 1. Fail-closed startup self-test rejects invalid/undelegated cgroup paths.
//! 2. Deterministic 4-way negative self-test fault injection (`MissingCgroupV2Hierarchy`,
//!    `CgroupFreezeRoundtripFailure`, `CloneNewnetFailure`, `SeccompFilterFailure`).
//! 3. Startup self-test passes on `/sys/fs/cgroup/acdcr_supervisor_test` (verifying cgroup v2,
//!    cgroup.freeze, CLONE_NEWNET, and seccomp deny-by-default).
//! 4. Signed `SupervisorSpawnGrant` (`ACDCR-SPAWN-GRANT-V1\0`) & supervisor containment gate
//!    enforcement (`SPEC-SUP-005`, `SPEC-CONT-003`).
//! 5. Freeze-first orphan child-cgroup sweep (`SPEC-SUP-003`).
//! 6. Exited-PID-safe Steps 3–6 containment completion (`SPEC-CONT-005`).

use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{verify_bundle_inputs, BundleRawInputs, TrustDomain, SPEC_VERSION};
use acdcr_supervisor::{
    verifying_key_from_hex, OsSupervisor, SelfTestFaultInjection, SupervisorError,
    SupervisorSpawnGrant,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_millis() as i64
}

fn make_signed_grant(
    cp_signer: &DomainSigner,
    agent_id: &str,
    run_id: &str,
    lease_id: &str,
    scope_id: &str,
    containment_epoch: i64,
    issued_at_unix_ms: i64,
    expires_at_unix_ms: i64,
) -> SupervisorSpawnGrant {
    let mut grant = SupervisorSpawnGrant {
        spec_version: SPEC_VERSION.to_string(),
        agent_id: agent_id.to_string(),
        run_id: run_id.to_string(),
        lease_id: lease_id.to_string(),
        scope_id: scope_id.to_string(),
        containment_epoch,
        durable_state: "RUNNING".to_string(),
        issued_at_unix_ms,
        expires_at_unix_ms,
        signer_key_id: cp_signer.key_id.clone(),
        signature: String::new(),
    };
    let msg = grant.signing_message().expect("signing_message");
    grant.signature = cp_signer.sign_bytes_hex(&msg);
    grant
}

fn cleanup_cgroup_dir(path: &Path) {
    if let Ok(rd) = fs::read_dir(path) {
        for entry in rd.flatten() {
            if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                let p = entry.path();
                let _ = fs::write(p.join("cgroup.freeze"), b"0\n");
                if let Ok(procs) = fs::read_to_string(p.join("cgroup.procs")) {
                    for line in procs.lines() {
                        if let Ok(pid) = line.trim().parse::<i32>() {
                            if pid > 0 {
                                unsafe {
                                    libc::kill(pid, libc::SIGKILL);
                                    let mut st = 0;
                                    libc::waitpid(pid, &mut st, libc::WNOHANG);
                                }
                            }
                        }
                    }
                }
                let _ = fs::remove_dir(&p);
            }
        }
    }
    let _ = fs::remove_dir(path);
}

#[test]
fn startup_self_test_fails_closed_on_invalid_cgroup_root() {
    let sup_signer = DomainSigner::from_seed("key-sup-test", TrustDomain::OsSupervisor, [44u8; 32], false);
    let cp_signer = DomainSigner::from_seed(
        "key-cp-test",
        TrustDomain::ContainmentController,
        [55u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
    let res = OsSupervisor::initialize_with_self_test(
        PathBuf::from("/var/tmp/not-a-cgroup2-mount/acdcr"),
        sup_signer,
        &cp_signer.key_id,
        cp_vk,
    );
    assert!(
        matches!(res, Err(SupervisorError::SelfTestFailedFailClosed(_))),
        "Supervisor MUST fail closed when cgroup v2 delegation is absent"
    );
}

#[test]
fn startup_self_test_fails_closed_on_each_injected_subcheck_fault() {
    let cp_signer = DomainSigner::from_seed(
        "key-cp-fault",
        TrustDomain::ContainmentController,
        [55u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();

    let faults = [
        (
            "missing_cgroup_v2",
            SelfTestFaultInjection::MissingCgroupV2Hierarchy,
        ),
        (
            "freeze_roundtrip",
            SelfTestFaultInjection::CgroupFreezeRoundtripFailure,
        ),
        ("clone_newnet", SelfTestFaultInjection::CloneNewnetFailure),
        ("seccomp_filter", SelfTestFaultInjection::SeccompFilterFailure),
    ];

    for (idx, (label, fault)) in faults.iter().enumerate() {
        let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_fault_{idx}_{}", std::process::id()));
        cleanup_cgroup_dir(&parent_cg);
        let sup_signer = DomainSigner::from_seed(
            format!("key-sup-fault-{idx}"),
            TrustDomain::OsSupervisor,
            [44u8; 32],
            false,
        );
        let res = OsSupervisor::initialize_with_self_test_and_fault(
            parent_cg.clone(),
            sup_signer,
            &cp_signer.key_id,
            cp_vk,
            *fault,
        );
        cleanup_cgroup_dir(&parent_cg);
        assert!(
            matches!(res, Err(SupervisorError::SelfTestFailedFailClosed(_))),
            "Injected fault '{label}' MUST fail closed with SelfTestFailedFailClosed"
        );
    }
}

#[test]
fn supervisor_parent_cgroup_freeze_netns_seccomp_and_snapshot_end_to_end() {
    let sup_signer = DomainSigner::from_seed("key-sup-01", TrustDomain::OsSupervisor, [44u8; 32], false);
    let cp_signer = DomainSigner::from_seed(
        "key-cp-01",
        TrustDomain::ContainmentController,
        [55u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();

    let parent_cg = PathBuf::from("/sys/fs/cgroup/acdcr_supervisor_test");
    cleanup_cgroup_dir(&parent_cg);

    let sup = OsSupervisor::initialize_with_self_test(
        parent_cg.clone(),
        DomainSigner::from_seed("key-sup-01", TrustDomain::OsSupervisor, [44u8; 32], false),
        &cp_signer.key_id,
        cp_vk,
    )
    .expect("Supervisor startup self-test must pass on Linux cgroup v2 kernel");

    let att = sup.self_test_attestation();
    assert!(att.cgroup_v2_verified);
    assert!(att.freezer_roundtrip_verified);
    assert!(att.netns_isolation_verified);
    assert!(att.seccomp_deny_by_default_verified);
    assert!(att.orphan_scopes_swept.is_empty());

    sup.hydrate_containment_gate("confined-agent-001", false, 1)
        .expect("hydrate containment gate");

    let issued_at = now_unix_ms();
    let grant = make_signed_grant(
        &cp_signer,
        "confined-agent-001",
        "run-sup-001",
        "lease-sup-001",
        "agent-scope-001",
        1,
        issued_at,
        issued_at + 60_000,
    );
    let grant_bytes = grant.to_canonical_json_bytes().expect("canonical grant");
    let decoded_grant =
        SupervisorSpawnGrant::from_canonical_json_bytes(&grant_bytes).expect("decode grant");
    assert_eq!(decoded_grant, grant);

    let (_scope_dir, pid, tamper_blocked) = sup
        .spawn_confined_agent_worker("agent-scope-001", &decoded_grant, true)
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
    assert!(iso.agent_process_alive);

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
    cleanup_cgroup_dir(&parent_cg);
}

#[test]
fn spawn_grant_and_containment_gate_fail_closed_checks() {
    let sup_signer = DomainSigner::from_seed("key-sup-g", TrustDomain::OsSupervisor, [41u8; 32], false);
    let cp_signer = DomainSigner::from_seed(
        "key-cp-g",
        TrustDomain::ContainmentController,
        [51u8; 32],
        false,
    );
    let wrong_signer = DomainSigner::from_seed(
        "key-cp-g",
        TrustDomain::ContainmentController,
        [99u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
    let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_grant_{}", std::process::id()));
    cleanup_cgroup_dir(&parent_cg);

    let sup = OsSupervisor::initialize_with_self_test(
        parent_cg.clone(),
        sup_signer,
        &cp_signer.key_id,
        cp_vk,
    )
    .expect("init supervisor");

    let now = now_unix_ms();
    let valid_grant = make_signed_grant(
        &cp_signer,
        "agent-grant-1",
        "run-g-1",
        "lease-g-1",
        "scope-g-1",
        1,
        now,
        now + 60_000,
    );

    // 1. Rejects unhydrated agent (no child cgroup created)
    assert!(matches!(
        sup.spawn_confined_agent_worker("scope-g-1", &valid_grant, false),
        Err(SupervisorError::ScopeOperationFailed(_))
    ));
    assert!(!parent_cg.join("scope-g-1").exists());

    // Hydrate epoch 1
    sup.hydrate_containment_gate("agent-grant-1", false, 1).unwrap();

    // 2. Rejects forged signature
    let mut forged = valid_grant.clone();
    forged.signature = "0".repeat(128);
    assert!(sup.spawn_confined_agent_worker("scope-g-1", &forged, false).is_err());
    assert!(!parent_cg.join("scope-g-1").exists());

    // 3. Rejects wrong signing key
    let wrong_key_grant = make_signed_grant(
        &wrong_signer,
        "agent-grant-1",
        "run-g-1",
        "lease-g-1",
        "scope-g-1",
        1,
        now,
        now + 60_000,
    );
    assert!(sup
        .spawn_confined_agent_worker("scope-g-1", &wrong_key_grant, false)
        .is_err());

    // 4. Rejects expired grant
    let expired = make_signed_grant(
        &cp_signer,
        "agent-grant-1",
        "run-g-1",
        "lease-g-1",
        "scope-g-1",
        1,
        now - 10_000,
        now - 1,
    );
    assert!(sup
        .spawn_confined_agent_worker("scope-g-1", &expired, false)
        .is_err());

    // 5. Rejects non-RUNNING durable_state
    let mut non_running = valid_grant.clone();
    non_running.durable_state = "FROZEN".to_string();
    non_running.signature = cp_signer.sign_bytes_hex(&non_running.signing_message().unwrap());
    assert!(sup
        .spawn_confined_agent_worker("scope-g-1", &non_running, false)
        .is_err());

    // 6. Rejects wrong scope_id or path traversal / __selftest_
    assert!(sup
        .spawn_confined_agent_worker("other-scope", &valid_grant, false)
        .is_err());
    assert!(sup
        .spawn_confined_agent_worker("../escape", &valid_grant, false)
        .is_err());
    assert!(sup
        .spawn_confined_agent_worker("__selftest_999", &valid_grant, false)
        .is_err());

    // 7. Rejects epoch mismatch
    let stale_epoch = make_signed_grant(
        &cp_signer,
        "agent-grant-1",
        "run-g-1",
        "lease-g-1",
        "scope-g-1",
        2,
        now,
        now + 60_000,
    );
    assert!(sup
        .spawn_confined_agent_worker("scope-g-1", &stale_epoch, false)
        .is_err());

    // 8. Rejects quarantined agent
    sup.quarantine_agent("agent-grant-1");
    assert!(sup
        .spawn_confined_agent_worker("scope-g-1", &valid_grant, false)
        .is_err());
    assert!(!parent_cg.join("scope-g-1").exists());

    cleanup_cgroup_dir(&parent_cg);
}

#[test]
fn orphan_scope_sweep_freezes_kills_and_reaps_preexisting_child_cgroups() {
    let sup_signer = DomainSigner::from_seed("key-sup-orp", TrustDomain::OsSupervisor, [42u8; 32], false);
    let cp_signer = DomainSigner::from_seed(
        "key-cp-orp",
        TrustDomain::ContainmentController,
        [52u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
    let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_orphan_{}", std::process::id()));
    cleanup_cgroup_dir(&parent_cg);
    fs::create_dir_all(&parent_cg).unwrap();

    // Simulate an orphan child cgroup left behind with a live worker process inside
    let orphan_dir = parent_cg.join("orphan-scope-001");
    fs::create_dir(&orphan_dir).unwrap();
    let orphan_pid = unsafe {
        let pid = libc::fork();
        assert!(pid >= 0);
        if pid == 0 {
            loop {
                let req = libc::timespec {
                    tv_sec: 0,
                    tv_nsec: 20_000_000,
                };
                libc::nanosleep(&req, std::ptr::null_mut());
            }
        }
        pid
    };
    fs::write(orphan_dir.join("cgroup.procs"), format!("{orphan_pid}\n")).unwrap();

    // Startup MUST sweep, freeze, SIGKILL, thaw, and rmdir orphan-scope-001 before returning
    let sup = OsSupervisor::initialize_with_self_test(
        parent_cg.clone(),
        DomainSigner::from_seed("key-sup-orp", TrustDomain::OsSupervisor, [42u8; 32], false),
        &cp_signer.key_id,
        cp_vk,
    )
    .expect("supervisor startup with orphan sweep must succeed");

    let att = sup.self_test_attestation();
    assert_eq!(att.orphan_scopes_swept, vec!["orphan-scope-001".to_string()]);
    assert_eq!(att.orphan_sweep_records.len(), 1);
    assert!(att.orphan_sweep_records[0].frozen_confirmed);
    assert!(att.orphan_sweep_records[0].frozen_observed_unix_ms > 0);
    assert!(att.orphan_sweep_records[0].killed_pids.contains(&orphan_pid));
    assert!(
        !orphan_dir.exists(),
        "orphan child cgroup directory must be removed"
    );

    // Ensure child process is dead
    std::thread::sleep(Duration::from_millis(20));
    let mut st: libc::c_int = 0;
    let wrc = unsafe { libc::waitpid(orphan_pid, &mut st, libc::WNOHANG) };
    assert!(
        wrc == orphan_pid || wrc == -1,
        "orphan process must be dead/reaped"
    );

    // Post-crash resume_partial_containment Steps 3-6 on startup-swept orphan scope MUST succeed
    let mut log = EvidenceLogBuilder::new(
        "bundle-orphan-resume",
        "run-orphan-1",
        "agent-orphan-1",
        1796523000000,
    );
    let freeze_res = sup
        .freeze_scope_bounded("orphan-scope-001", orphan_pid, 1000)
        .expect("freeze_scope_bounded on startup-swept scope must succeed");
    assert!(freeze_res.frozen_confirmed);

    let iso = sup
        .verify_isolation_independently("orphan-scope-001", orphan_pid, &mut log)
        .expect("verify_isolation_independently on startup-swept scope must succeed");
    assert!(iso.cgroup_frozen);
    assert!(iso.netns_isolated);
    assert!(!iso.agent_process_alive);
    assert_eq!(iso.agent_netns_id, "exited_pid");

    let snap_path = std::env::temp_dir().join("acdcr-sup-orphan-snap.jcs.json");
    let snap_hash = sup
        .capture_forensic_snapshot("orphan-scope-001", orphan_pid, &snap_path, &mut log)
        .expect("capture_forensic_snapshot on startup-swept scope must succeed");
    assert_eq!(snap_hash.len(), 64);
    let snap_str = fs::read_to_string(&snap_path).unwrap();
    assert!(snap_str.contains("\"agent_process_alive\":false"));
    assert!(snap_str.contains("\"cgroup_events\":\"frozen 1 (swept_on_startup)\""));
    assert!(snap_str.contains("\"cgroup_procs\":\"\""));

    sup.teardown_scope("orphan-scope-001", orphan_pid)
        .expect("teardown_scope on startup-swept scope must succeed");

    let out_dir = std::env::temp_dir().join("acdcr-sup-orphan-bundle");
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
    .expect("orphan-swept bundle must verify cleanly under unmodified acdcr-evidence");

    // Bogus / never-created scope MUST still fail closed across Steps 3-5
    assert!(matches!(
        sup.freeze_scope_bounded("never-created-scope", 0, 100),
        Err(SupervisorError::ScopeOperationFailed(_))
    ));
    assert!(matches!(
        sup.verify_isolation_independently("never-created-scope", 0, &mut log),
        Err(SupervisorError::ScopeOperationFailed(_))
    ));
    assert!(matches!(
        sup.capture_forensic_snapshot("never-created-scope", 0, &snap_path, &mut log),
        Err(SupervisorError::ScopeOperationFailed(_))
    ));

    let _ = fs::remove_file(&snap_path);
    let _ = fs::remove_dir_all(&out_dir);
    cleanup_cgroup_dir(&parent_cg);
}

#[test]
fn exited_pid_mid_containment_completes_steps_3_to_6_cleanly() {
    let sup_signer = DomainSigner::from_seed("key-sup-ex", TrustDomain::OsSupervisor, [43u8; 32], false);
    let cp_signer = DomainSigner::from_seed(
        "key-cp-ex",
        TrustDomain::ContainmentController,
        [53u8; 32],
        false,
    );
    let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
    let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_exited_{}", std::process::id()));
    cleanup_cgroup_dir(&parent_cg);

    let sup = OsSupervisor::initialize_with_self_test(
        parent_cg.clone(),
        DomainSigner::from_seed("key-sup-ex", TrustDomain::OsSupervisor, [43u8; 32], false),
        &cp_signer.key_id,
        cp_vk,
    )
    .expect("init supervisor");

    sup.hydrate_containment_gate("agent-exited-1", false, 1).unwrap();
    let now = now_unix_ms();
    let grant = make_signed_grant(
        &cp_signer,
        "agent-exited-1",
        "run-ex-1",
        "lease-ex-1",
        "scope-ex-1",
        1,
        now,
        now + 60_000,
    );
    let (scope_dir, pid, _) = sup
        .spawn_confined_agent_worker("scope-ex-1", &grant, false)
        .expect("spawn worker");

    // Kill worker mid-run before Steps 3-6 (leave as zombie/reaped)
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    std::thread::sleep(Duration::from_millis(30));

    let mut log = EvidenceLogBuilder::new(
        "bundle-exited-pid",
        "run-ex-1",
        "agent-exited-1",
        1796522000000,
    );

    let freeze_out = sup
        .freeze_scope_bounded("scope-ex-1", pid, 1000)
        .expect("freeze scope with exited pid");
    assert!(freeze_out.frozen_confirmed);

    let iso = sup
        .verify_isolation_independently("scope-ex-1", pid, &mut log)
        .expect("verify isolation with exited pid must succeed");
    assert!(iso.cgroup_frozen);
    assert!(iso.netns_isolated);
    assert!(!iso.agent_process_alive);
    assert_eq!(iso.agent_netns_id, "exited_pid");

    let snap_path = std::env::temp_dir().join("acdcr-sup-exited-snap.jcs.json");
    let snap_hash = sup
        .capture_forensic_snapshot("scope-ex-1", pid, &snap_path, &mut log)
        .expect("capture snapshot for exited pid");
    assert_eq!(snap_hash.len(), 64);

    sup.teardown_scope("scope-ex-1", pid)
        .expect("teardown scope for exited pid");
    assert!(!scope_dir.exists());

    // Verify emitted events include "agent_process_alive":false and pass Stage 1 verifier
    let events_str = String::from_utf8_lossy(log.raw_events_bytes()).to_string();
    assert!(
        events_str.contains("\"agent_process_alive\":false"),
        "OS_SUPERVISOR_OBSERVATION must record agent_process_alive: false"
    );

    let out_dir = std::env::temp_dir().join("acdcr-sup-exited-bundle");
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
    .expect("exited-pid bundle must verify cleanly under unmodified acdcr-evidence");

    let _ = fs::remove_file(&snap_path);
    let _ = fs::remove_dir_all(&out_dir);
    cleanup_cgroup_dir(&parent_cg);
}
