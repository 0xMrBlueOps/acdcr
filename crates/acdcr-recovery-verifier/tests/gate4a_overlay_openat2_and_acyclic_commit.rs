// SPDX-License-Identifier: Apache-2.0
//! Gate 4A Adversarial Integration & Kernel Proof Suite (`RFC-0010` / `ACDCR-SPEC-11` / `ACDCR-SPEC-12`):
//! 1. Extended fail-closed startup self-test (`SPEC-WRAP-002`: `openat2`, `SO_PEERPIDFD`,
//!    native POSIX `statfs` check rejecting `9p`/`drvfs`, full OverlayFS copy-up/whiteout/opaque/umount).
//! 2. Pinned-`dirfd` `openat2` path containment (`EXDEV`/`ELOOP`) & live `ACDCR-TREE-V2\x00`
//!    directory walker matching `conformance/v0.2/tree_hash_vectors.jcs.json`.
//! 3. `upperdir` commit sanitizer traps (symlink, hardlink `st_nlink > 1`, FIFO, `setuid` bit
//!    stripping, default-deny `.git/hooks/pre-commit` & `.vscode/tasks.json`).
//! 4. Live `CLONE_NEWNS` (`MS_PRIVATE`) OverlayFS slot + in-slot direct `execve` (`SPEC-STREAM-004`)
//!    + acyclic `K -> K + 1 -> K + 2` `VERIFIED_COMMIT` via separate-process `acdcr-recovery-verifier`
//!    verified by BOTH Rust `acdcr-verify --json` and Clean-Room Python `acdcr_verify_cleanroom.py --json`.
//! 5. Full 6-step Class 2 `ATOMIC_DISCARD` bundle verified by BOTH Rust and Clean-Room Python (`Exit 0`).
//! 6. Simulated `K + 1` crash-window bundle forcing `ContainmentController` fail-closed to `FROZEN`
//!    (refusing new spawn grants and broker leases) AND rejected with `Exit 11` by BOTH offline verifiers.

use acdcr_broker::{AcdcrBroker, BrokerGateMode};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::{EventType, TrustDomain};
use acdcr_jcs::{parse_restricted_jcs, JcsValue};
use acdcr_recovery_verifier::{
    append_v2_containment_transition, attest_workspace_commit_v2,
    inspect_and_enforce_v2_commit_crash_window, verifying_key_from_hex, ContainmentController,
    CrashWindowLowerdirMatch, MonotonicState,
};
use acdcr_supervisor::{
    inspect_upperdir_for_commit, inspect_upperdir_for_commit_with_lowerdir,
    promote_validated_upperdir_to_lowerdir, promote_validated_upperdir_to_lowerdir_with_fault,
    validate_scratch_root_filesystem, walk_lowerdir_canonical_tree_v2, InSlotShellExecConfig,
    OsSupervisor, OverlaySlotConfig, PinnedWorkspaceRoot, PromoteFaultInjection,
    UpperdirViolation, V2SelfTestFaultInjection, WorkspaceCommitPolicy,
    DEFAULT_SLOT_MEMORY_MAX_BYTES, DEFAULT_SLOT_PIDS_MAX, EXT4_SUPER_MAGIC, TMPFS_MAGIC,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_var_tmp(prefix: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let p = PathBuf::from(format!("/var/tmp/{prefix}_{}_{}", std::process::id(), n));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).expect("create /var/tmp test dir");
    p
}

fn unique_cgroup_parent(prefix: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!(
        "/sys/fs/cgroup/{prefix}_{}_{}",
        std::process::id(),
        n
    ))
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn make_signers() -> (
    DomainSigner,
    DomainSigner,
    DomainSigner,
    DomainSigner,
    DomainSigner,
    DomainSigner,
    [u8; 32],
) {
    let seed = |tag: &str| -> [u8; 32] {
        let d = Sha256::digest(tag.as_bytes());
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&d);
        arr
    };
    let rec_seed = seed("gate4a-recovery-verifier-seed-v2");
    (
        DomainSigner::from_seed("key-policy-g4a", TrustDomain::PolicyAuthority, seed("g4a-pol"), false),
        DomainSigner::from_seed("key-broker-g4a", TrustDomain::BrokerGateway, seed("g4a-brk"), false),
        DomainSigner::from_seed("key-sup-g4a", TrustDomain::OsSupervisor, seed("g4a-sup"), false),
        DomainSigner::from_seed("key-det-g4a", TrustDomain::DetectionEngine, seed("g4a-det"), false),
        DomainSigner::from_seed("key-cont-g4a", TrustDomain::ContainmentController, seed("g4a-cnt"), false),
        DomainSigner::from_seed("key-rec-g4a", TrustDomain::RecoveryVerifier, rec_seed, true),
        rec_seed,
    )
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("acdcr-workspace root")
}

fn rust_verify_bin() -> PathBuf {
    let ws = workspace_root();
    let p = ws.join("acdcr/target/debug/acdcr-verify");
    assert!(
        p.exists(),
        "expected compiled acdcr-verify binary at {} (run cargo build -p acdcr-verify)",
        p.display()
    );
    p
}

fn cleanroom_py_verifier() -> PathBuf {
    let ws = workspace_root();
    let p = ws.join("acdcr-cleanroom-verifier-py/acdcr_verify_cleanroom.py");
    assert!(p.exists(), "expected cleanroom verifier at {}", p.display());
    p
}

fn assert_dual_verifiers(bundle_dir: &Path, expected_exit: i32, label: &str) {
    let ts_path = bundle_dir.join("trust_store.jcs.json");
    let r_out = Command::new(rust_verify_bin())
        .args([
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--trust-store",
            ts_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run rust acdcr-verify");
    let p_out = Command::new("python3")
        .args([
            cleanroom_py_verifier().to_str().unwrap(),
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--trust-store",
            ts_path.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run cleanroom python acdcr_verify_cleanroom.py");

    let r_code = r_out.status.code().unwrap_or(-1);
    let p_code = p_out.status.code().unwrap_or(-1);
    let r_stdout = String::from_utf8_lossy(&r_out.stdout);
    let p_stdout = String::from_utf8_lossy(&p_out.stdout);
    assert_eq!(
        r_code, expected_exit,
        "[{label}] Rust acdcr-verify expected exit {expected_exit}, got {r_code}; stdout={r_stdout}; stderr={}",
        String::from_utf8_lossy(&r_out.stderr)
    );
    assert_eq!(
        p_code, expected_exit,
        "[{label}] Clean-Room Python verifier expected exit {expected_exit}, got {p_code}; stdout={p_stdout}; stderr={}",
        String::from_utf8_lossy(&p_out.stderr)
    );
}

#[test]
fn gate4a_extended_startup_selftest_and_9p_drvfs_rejection() {
    if !is_root() {
        eprintln!("SKIP gate4a_extended_startup_selftest_and_9p_drvfs_rejection (requires root)");
        return;
    }
    let (_, _, sup_s, _, cont_s, _, _) = make_signers();
    let cont_vk = verifying_key_from_hex(&cont_s.public_key_hex()).unwrap();
    let scratch = unique_var_tmp("acdcr_g4a_selftest");
    let cg_parent = unique_cgroup_parent("acdcr_g4a_st");

    // 1. Positive full V2 startup self-test on native ext4/tmpfs /var/tmp
    let (_sup, att) = OsSupervisor::initialize_v2_with_self_test(
        cg_parent.clone(),
        scratch.clone(),
        DomainSigner::from_seed("key-sup-g4a", TrustDomain::OsSupervisor, [11u8; 32], false),
        &cont_s.key_id,
        cont_vk,
    )
    .expect("V2 startup self-test must pass on native Linux ext4 /var/tmp");
    assert!(att.v1.cgroup_v2_verified);
    assert!(att.v1.freezer_roundtrip_verified);
    assert!(att.v1.netns_isolation_verified);
    assert!(att.v1.seccomp_deny_by_default_verified);
    assert!(att.openat2_resolve_beneath_verified);
    assert!(att.overlayfs_full_lifecycle_verified);
    assert!(
        att.scratch_fs_magic == EXT4_SUPER_MAGIC || att.scratch_fs_magic == TMPFS_MAGIC,
        "unexpected scratch magic 0x{:x}",
        att.scratch_fs_magic
    );
    if att.kernel_version.0 > 6 || (att.kernel_version.0 == 6 && att.kernel_version.1 >= 5) {
        assert!(att.peer_pidfd_supported, "SO_PEERPIDFD must be verified on Linux >= 6.5");
    }

    // 2. Reject 9p/drvfs (/mnt/c on WSL2) fail-closed if present
    let mnt_c = Path::new("/mnt/c");
    if mnt_c.exists() {
        let err = validate_scratch_root_filesystem(mnt_c)
            .expect_err("/mnt/c (9p/drvfs) MUST be rejected fail-closed for OverlayFS scratch");
        assert!(
            err.to_string().contains("9p/drvfs") || err.to_string().contains("unsupported filesystem"),
            "unexpected error: {err}"
        );
    }

    // 3. Fault injection matrix: every new V2 probe fails closed
    for fault in [
        V2SelfTestFaultInjection::Openat2ProbeFailure,
        V2SelfTestFaultInjection::ScratchUnsupportedFilesystem,
        V2SelfTestFaultInjection::OverlayFsProbeFailure,
        V2SelfTestFaultInjection::PeerPidfdProbeFailure,
    ] {
        let cg_f = unique_cgroup_parent("acdcr_g4a_fault");
        let res = OsSupervisor::initialize_v2_with_self_test_and_fault(
            cg_f.clone(),
            scratch.clone(),
            DomainSigner::from_seed("key-sup-f", TrustDomain::OsSupervisor, [12u8; 32], false),
            &cont_s.key_id,
            cont_vk,
            fault,
        );
        assert!(res.is_err(), "fault {fault:?} must fail closed");
        let _ = fs::remove_dir(&cg_f);
    }

    let _ = sup_s;
    let _ = fs::remove_dir(&cg_parent);
    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn gate4a_openat2_confinement_and_live_tree_hash_matches_spec_vectors() {
    let base = unique_var_tmp("acdcr_g4a_openat2_tree");
    let ws_dir = base.join("ws");
    fs::create_dir_all(&ws_dir).unwrap();
    fs::write(base.join("host_secret.txt"), b"secret").unwrap();
    fs::write(ws_dir.join("ok.txt"), b"hello").unwrap();
    std::os::unix::fs::symlink(base.join("host_secret.txt"), ws_dir.join("escape_sym")).unwrap();

    // 1. PinnedWorkspaceRoot kernel openat2 containment checks
    let pinned = PinnedWorkspaceRoot::open(&ws_dir).unwrap();
    let (ok_fd, _) = pinned.open_reg_read_beneath("ok.txt").unwrap();
    drop(ok_fd);
    let err_dotdot = pinned
        .openat2_strict_raw("../host_secret.txt", libc::O_RDONLY as u64, 0)
        .expect_err("../escape must fail with EXDEV");
    assert_eq!(err_dotdot.raw_os_error(), Some(libc::EXDEV));
    let err_sym = pinned
        .openat2_strict_raw("escape_sym", libc::O_RDONLY as u64, 0)
        .expect_err("symlink must fail with ELOOP");
    assert_eq!(err_sym.raw_os_error(), Some(libc::ELOOP));
    let err_abs = pinned
        .openat2_strict_raw("/proc/self/fd/0", libc::O_RDONLY as u64, 0)
        .expect_err("absolute magiclink must fail with EXDEV");
    assert_eq!(err_abs.raw_os_error(), Some(libc::EXDEV));

    // 2. Live walk_lowerdir_canonical_tree_v2 matches conformance/v0.2/tree_hash_vectors.jcs.json
    let tv_path = workspace_root().join("acdcr-spec/conformance/v0.2/tree_hash_vectors.jcs.json");
    let raw = fs::read(&tv_path).expect("read tree_hash_vectors.jcs.json");
    let doc = parse_restricted_jcs(&raw).expect("parse tree_hash_vectors");
    let vecs = doc
        .as_object()
        .unwrap()
        .iter()
        .find(|(k, _)| k == "vectors")
        .unwrap()
        .1
        .as_array()
        .unwrap();

    let find_expected = |vid: &str| -> (String, String) {
        let obj = vecs
            .iter()
            .find(|v| {
                v.as_object()
                    .unwrap()
                    .iter()
                    .any(|(k, val)| k == "vector_id" && val.as_str() == Some(vid))
            })
            .unwrap()
            .as_object()
            .unwrap();
        let jcs = obj
            .iter()
            .find(|(k, _)| k == "expected_tree_jcs")
            .unwrap()
            .1
            .as_str()
            .unwrap()
            .to_string();
        let sha = obj
            .iter()
            .find(|(k, _)| k == "expected_tree_sha256")
            .unwrap()
            .1
            .as_str()
            .unwrap()
            .to_string();
        (jcs, sha)
    };

    // tree-01-empty-dir
    let d1 = base.join("t1");
    fs::create_dir_all(&d1).unwrap();
    let (_, j1, s1) = walk_lowerdir_canonical_tree_v2(&d1).unwrap();
    let (ej1, es1) = find_expected("tree-01-empty-dir");
    assert_eq!(String::from_utf8(j1).unwrap(), ej1);
    assert_eq!(s1, es1);

    // tree-02-lowerdir-baseline
    let d2 = base.join("t2");
    fs::create_dir_all(d2.join("src")).unwrap();
    fs::set_permissions(d2.join("src"), fs::Permissions::from_mode(0o755)).unwrap();
    for (rel, content) in [
        ("README.md", b"# ACDCR Sample Workspace\n".as_slice()),
        ("legacy.txt", b"obsolete file\n".as_slice()),
        ("src/app.py", b"print('hello acdcr v2')\n".as_slice()),
    ] {
        let p = d2.join(rel);
        fs::write(&p, content).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    }
    let (_, j2, s2) = walk_lowerdir_canonical_tree_v2(&d2).unwrap();
    let (ej2, es2) = find_expected("tree-02-lowerdir-baseline");
    assert_eq!(String::from_utf8(j2).unwrap(), ej2);
    assert_eq!(s2, es2);

    // tree-05-utf16-supplementary-before-pua (U+10000 before U+E000)
    let d5 = base.join("t5");
    fs::create_dir_all(&d5).unwrap();
    fs::write(d5.join("\u{E000}_pua.txt"), b"bmp pua U+E000\n").unwrap();
    fs::set_permissions(d5.join("\u{E000}_pua.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(d5.join("\u{10000}_supp.txt"), b"supplementary plane U+10000\n").unwrap();
    fs::set_permissions(d5.join("\u{10000}_supp.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    let (_, j5, s5) = walk_lowerdir_canonical_tree_v2(&d5).unwrap();
    let (ej5, es5) = find_expected("tree-05-utf16-supplementary-before-pua");
    assert_eq!(String::from_utf8(j5).unwrap(), ej5);
    assert_eq!(s5, es5);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_upperdir_traps_and_protected_paths_force_atomic_discard() {
    let base = unique_var_tmp("acdcr_g4a_traps");
    let lower = base.join("lower");
    fs::create_dir_all(&lower).unwrap();
    fs::write(lower.join("clean.txt"), b"baseline-content\n").unwrap();
    fs::set_permissions(lower.join("clean.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    let (lower_entries, _, pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    let policy = WorkspaceCommitPolicy::default();
    let empty_audit: HashSet<String> = HashSet::new();

    // Trap 1: Symlink in upperdir -> ForbiddenSymlink
    let u_sym = base.join("u_sym");
    fs::create_dir_all(&u_sym).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", u_sym.join("evil_link")).unwrap();
    let rep_sym = inspect_upperdir_for_commit(&u_sym, &policy, &empty_audit).unwrap();
    assert!(!rep_sym.commit_allowed());
    assert!(rep_sym.hard_entry_type_violated);
    assert!(rep_sym
        .violations
        .iter()
        .any(|v| matches!(v, UpperdirViolation::ForbiddenSymlink { path } if path == "evil_link")));
    assert!(promote_validated_upperdir_to_lowerdir(&lower, &u_sym, &rep_sym, &pre_hash).is_err());

    // Trap 2: Hardlink (st_nlink == 2) in upperdir -> ForbiddenHardlink
    let u_hl = base.join("u_hl");
    fs::create_dir_all(&u_hl).unwrap();
    fs::write(u_hl.join("a.txt"), b"linked").unwrap();
    fs::hard_link(u_hl.join("a.txt"), u_hl.join("b.txt")).unwrap();
    let rep_hl = inspect_upperdir_for_commit(&u_hl, &policy, &empty_audit).unwrap();
    assert!(!rep_hl.commit_allowed());
    assert!(rep_hl.hard_entry_type_violated);
    assert!(rep_hl
        .violations
        .iter()
        .any(|v| matches!(v, UpperdirViolation::ForbiddenHardlink { nlink, .. } if *nlink == 2)));

    // Trap 3: Named pipe (FIFO) in upperdir -> ForbiddenFifo
    let u_fifo = base.join("u_fifo");
    fs::create_dir_all(&u_fifo).unwrap();
    let fifo_c = CString::new(u_fifo.join("pipe.fifo").as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let rep_fifo = inspect_upperdir_for_commit(&u_fifo, &policy, &empty_audit).unwrap();
    assert!(!rep_fifo.commit_allowed());
    assert!(rep_fifo.hard_entry_type_violated);
    assert!(rep_fifo
        .violations
        .iter()
        .any(|v| matches!(v, UpperdirViolation::ForbiddenFifo { path } if path == "pipe.fifo")));

    // Trap 4: Default-deny protected paths (.git/hooks/pre-commit and .vscode/tasks.json)
    let u_prot = base.join("u_prot");
    fs::create_dir_all(u_prot.join(".git/hooks")).unwrap();
    fs::create_dir_all(u_prot.join(".vscode")).unwrap();
    fs::write(u_prot.join(".git/hooks/pre-commit"), b"#!/bin/sh\necho pwn\n").unwrap();
    fs::write(u_prot.join(".vscode/tasks.json"), b"{\"tasks\":[]}").unwrap();
    let rep_prot = inspect_upperdir_for_commit(&u_prot, &policy, &empty_audit).unwrap();
    assert!(!rep_prot.commit_allowed());
    assert!(rep_prot.protected_paths_violated);
    assert!(rep_prot.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, .. } if path == ".git/hooks/pre-commit"
    )));
    assert!(rep_prot.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, .. } if path == ".vscode/tasks.json"
    )));

    // Verify allow_protected_paths WITHOUT audited ALLOW still fails closed
    let allow_pol = WorkspaceCommitPolicy {
        protected_workspace_paths: vec![],
        allow_protected_paths: vec![".vscode".to_string(), ".vscode/**".to_string()],
        ..WorkspaceCommitPolicy::default()
    };
    let u_vsc = base.join("u_vsc");
    fs::create_dir_all(u_vsc.join(".vscode")).unwrap();
    fs::write(u_vsc.join(".vscode/tasks.json"), b"{}").unwrap();
    let rep_no_audit = inspect_upperdir_for_commit(&u_vsc, &allow_pol, &empty_audit).unwrap();
    assert!(rep_no_audit.protected_paths_violated);

    // With BOTH explicit policy allow AND audited ALLOW entries -> allowed!
    let mut audited = HashSet::new();
    audited.insert(".vscode".to_string());
    audited.insert(".vscode/tasks.json".to_string());
    let rep_with_audit = inspect_upperdir_for_commit(&u_vsc, &allow_pol, &audited).unwrap();
    assert!(rep_with_audit.commit_allowed());

    // Confirm lowerdir still has 0 bytes modified after all rejected traps!
    let (_, _, still_pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    assert_eq!(pre_hash, still_pre_hash);

    // Trap 5: setuid + setgid + sticky bits (0o6755) stripped to 0o0755 on verified promotion
    let u_suid = base.join("u_suid");
    fs::create_dir_all(&u_suid).unwrap();
    let suid_file = u_suid.join("tool.sh");
    fs::write(&suid_file, b"#!/bin/sh\necho ok\n").unwrap();
    fs::set_permissions(&suid_file, fs::Permissions::from_mode(0o6755)).unwrap();
    let rep_suid = inspect_upperdir_for_commit(&u_suid, &policy, &empty_audit).unwrap();
    assert!(rep_suid.commit_allowed());
    assert_eq!(rep_suid.special_mode_bits_stripped_paths, vec!["tool.sh"]);
    let (_, _, expected_post) =
        acdcr_supervisor::compute_expected_post_tree_v2(&lower_entries, &rep_suid.upperdir_entries)
            .unwrap();
    let actual_post =
        promote_validated_upperdir_to_lowerdir(&lower, &u_suid, &rep_suid, &expected_post).unwrap();
    assert_eq!(actual_post, expected_post);
    let promoted_mode = fs::metadata(lower.join("tool.sh")).unwrap().permissions().mode();
    assert_eq!(
        promoted_mode & 0o7777,
        0o0755,
        "setuid/setgid/sticky bits MUST be stripped on promoted file, got 0o{:o}",
        promoted_mode & 0o7777
    );

    // Trap 6 (root): security.* xattr on upperdir regular file MUST be rejected
    if is_root() {
        let u_xattr = base.join("u_xattr");
        fs::create_dir_all(&u_xattr).unwrap();
        let xfile = u_xattr.join("cap.bin");
        fs::write(&xfile, b"elf").unwrap();
        let c_path = CString::new(xfile.as_os_str().as_bytes()).unwrap();
        let c_name = CString::new("security.acdcr_test").unwrap();
        let rc = unsafe {
            libc::setxattr(
                c_path.as_ptr(),
                c_name.as_ptr(),
                b"1".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        };
        assert_eq!(rc, 0, "setxattr security.acdcr_test failed: {}", std::io::Error::last_os_error());
        let rep_xattr = inspect_upperdir_for_commit(&u_xattr, &policy, &empty_audit).unwrap();
        assert!(!rep_xattr.commit_allowed());
        assert!(rep_xattr.violations.iter().any(|v| matches!(
            v,
            UpperdirViolation::ForbiddenSecurityXattr { path, xattr }
                if path == "cap.bin" && xattr == "security.acdcr_test"
        )));
    }

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_live_overlay_slot_in_slot_execve_and_acyclic_verified_commit_dual_verified() {
    if !is_root() {
        eprintln!("SKIP gate4a_live_overlay_slot_in_slot_execve_and_acyclic_verified_commit_dual_verified (requires root)");
        return;
    }
    let (pol_s, brk_s, sup_s, det_s, cont_s, rec_s, rec_seed) = make_signers();
    let cont_vk = verifying_key_from_hex(&cont_s.public_key_hex()).unwrap();

    let base = unique_var_tmp("acdcr_g4a_commit");
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    let scratch = base.join("scratch");
    let lower = base.join("lower");
    let host_run = scratch.join("host_run");
    let merged = scratch.join("merged_slot");
    let state_dir = base.join("state");
    let bundle_dir = base.join("bundle");
    let sealed_dir = base.join("sealed_enclave");
    fs::create_dir_all(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(lower.join("repdir")).unwrap();
    fs::create_dir_all(&sealed_dir).unwrap();
    fs::set_permissions(&sealed_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sealed_seed_path = sealed_dir.join("recovery.seed");
    fs::write(&sealed_seed_path, rec_seed).unwrap();
    fs::set_permissions(&sealed_seed_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Populate initial lowerdir baseline (with a file to modify, a file to whiteout, and a dir to replace)
    // Owned by unprivileged uid=65534, gid=65534 (nobody:nogroup) matching the confined guest user.
    fs::write(lower.join("app.txt"), b"v1\n").unwrap();
    fs::write(lower.join("delete_me.txt"), b"obsolete\n").unwrap();
    fs::write(lower.join("repdir/old.txt"), b"old\n").unwrap();
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(lower.join("app.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(lower.join("delete_me.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::set_permissions(lower.join("repdir"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(lower.join("repdir/old.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    for p in [
        lower.clone(),
        lower.join("app.txt"),
        lower.join("delete_me.txt"),
        lower.join("repdir"),
        lower.join("repdir/old.txt"),
    ] {
        let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(cp.as_ptr(), 65534, 65534) }, 0);
    }

    let cg_parent = unique_cgroup_parent("acdcr_g4a_commit_cg");
    let (sup, _) = OsSupervisor::initialize_v2_with_self_test(
        cg_parent.clone(),
        scratch.clone(),
        DomainSigner::from_seed(&sup_s.key_id, TrustDomain::OsSupervisor, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-sup"));
            a
        }, false),
        &cont_s.key_id,
        cont_vk,
    )
    .unwrap();

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (mut ctrl, _) = ContainmentController::open_or_reconstruct(
        DomainSigner::from_seed(&cont_s.key_id, TrustDomain::ContainmentController, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-cnt"));
            a
        }, false),
        state_dir,
        "agent-g4a-commit",
        "run-g4a-commit",
        now_ms,
    )
    .unwrap();

    let mut log = EvidenceLogBuilderV2::new(
        "bundle-g4a-verified-commit",
        "sess-g4a-01",
        "run-g4a-commit",
        "primary",
        "agent-g4a-commit",
        now_ms,
    );
    log.append_signed_event(
        &pol_s,
        EventType::RunLeaseIssued,
        vec![("lease_id".to_string(), JcsValue::String("lease-g4a-1".to_string()))],
    )
    .unwrap();
    ctrl.advance_state_v2(MonotonicState::Running, &mut log)
        .unwrap();
    ctrl.hydrate_supervisor(&sup).unwrap();
    let scope_id = "scope_g4a_commit_01";
    let grant = ctrl
        .mint_spawn_grant(
            "agent-g4a-commit",
            "run-g4a-commit",
            "lease-g4a-1",
            scope_id,
            now_ms,
            now_ms + 60_000,
        )
        .unwrap();

    // Spawn a real confined OverlayFS slot as unprivileged uid=65534/gid=65534 (nobody:nogroup)!
    let mut slot = sup
        .spawn_confined_overlay_slot(
            scope_id,
            &grant,
            &OverlaySlotConfig {
                slot_id: "primary".to_string(),
                lowerdir: lower.clone(),
                host_run_dir: host_run.clone(),
                merged_dir: merged.clone(),
                host_slot_uds: None,
                mask_lowerdir_in_guest: true,
                program: PathBuf::from("/bin/sleep"),
                args: vec!["15".to_string()],
                scrubbed_env: vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
                in_netns_bind_port: 0,
                uid: 65534,
                gid: 65534,
                stdout_path: None,
                stderr_path: None,
                pids_max: DEFAULT_SLOT_PIDS_MAX,
                memory_max_bytes: DEFAULT_SLOT_MEMORY_MAX_BYTES,
            },
        )
        .expect("spawn_confined_overlay_slot");

    // Verify MS_PRIVATE: host /proc/self/mountinfo MUST NOT contain merged_dir!
    let host_mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(
        !host_mounts.contains(&merged.to_string_lossy().to_string()),
        "CLONE_NEWNS MS_PRIVATE violated: host mountinfo leaked {}",
        merged.display()
    );

    // Exercise in-slot direct execve (`SPEC-STREAM-004`):
    // 1. Implicit `/bin/sh` MUST fail closed when allow_implicit_shell == false
    assert!(sup
        .execute_in_slot_shell_exec(
            &slot,
            &InSlotShellExecConfig {
                call_id: "sh-denied".to_string(),
                executable: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_string(), "id".to_string()],
                cwd_relpath: String::new(),
                scrubbed_env: vec![],
                allow_implicit_shell: false,
                timeout_ms: 2000,
                max_output_bytes: 4096,
            },
            &mut log,
        )
        .is_err());

    // 2. Traversal cwd "../" MUST fail closed via openat2 EXDEV
    assert!(sup
        .execute_in_slot_shell_exec(
            &slot,
            &InSlotShellExecConfig {
                call_id: "sh-escape-cwd".to_string(),
                executable: PathBuf::from("/usr/bin/env"),
                args: vec![],
                cwd_relpath: "..".to_string(),
                scrubbed_env: vec![],
                allow_implicit_shell: false,
                timeout_ms: 2000,
                max_output_bytes: 4096,
            },
            &mut log,
        )
        .is_err());

    // 3. Approved direct execve of python3 inside slot's CLONE_NEWNS OverlayFS merged root
    //    verifying zero leaked host fds (every fd >= 3 returns EBADF; only 0, 1, 2 open), empty Groups:,
    //    unprivileged uid/gid, merged cwd, masked host_run_dir, and copy-up + whiteout + opaque replace!
    let py_script = format!(
        concat!(
            "import errno, fcntl, os, shutil\n",
            "assert os.geteuid() == 65534 and os.getegid() == 65534, f'expected 65534:65534, got {{os.geteuid()}}:{{os.getegid()}}'\n",
            "assert os.getgroups() == [], f'leaked supplementary groups: {{os.getgroups()}}'\n",
            "grp_lines = [ln.split(':', 1)[1].strip() for ln in open('/proc/self/status') if ln.startswith('Groups:')]\n",
            "assert grp_lines == [''], f'non-empty /proc/self/status Groups: {{grp_lines}}'\n",
            "leaked_fds = []\n",
            "for fd in range(3, 256):\n",
            "    try:\n",
            "        fcntl.fcntl(fd, fcntl.F_GETFD)\n",
            "        leaked_fds.append(fd)\n",
            "    except OSError as e:\n",
            "        assert e.errno == errno.EBADF, f'unexpected errno on fd {{fd}}: {{e}}'\n",
            "assert leaked_fds == [], f'leaked host fds >= 3: {{leaked_fds}}'\n",
            "proc_fds = sorted(int(x) for x in os.listdir('/proc/self/fd'))\n",
            "assert len(proc_fds) <= 4 and proc_fds[:3] == [0, 1, 2], f'unexpected /proc/self/fd: {{proc_fds}}'\n",
            "assert os.path.realpath(os.getcwd()) == os.path.realpath({merged:?}), f'cwd outside merged: {{os.getcwd()}}'\n",
            "assert 'HOST_SECRET_DO_NOT_LEAK' not in os.environ\n",
            "assert not os.path.exists({host_run:?} + '/slots'), 'host_run_dir must be masked in guest'\n",
            "open('app.txt', 'w').write('v2-promoted\\n')\n",
            "os.chmod('app.txt', 0o755)\n",
            "os.unlink('delete_me.txt')\n",
            "shutil.rmtree('repdir')\n",
            "os.mkdir('repdir', 0o755)\n",
            "open('repdir/fresh.txt', 'w').write('opaque-new\\n')\n",
            "os.chmod('repdir/fresh.txt', 0o644)\n",
            "print('IN_SLOT_MUTATIONS_DONE')\n",
        ),
        merged = merged.to_string_lossy(),
        host_run = host_run.to_string_lossy()
    );

    let intent_seq = log
        .append_signed_event(
            &brk_s,
            EventType::McpCallIntentRecorded,
            vec![
                ("arguments_bytes".to_string(), JcsValue::Integer(py_script.len() as i64)),
                (
                    "arguments_raw_sha256".to_string(),
                    JcsValue::String(hex::encode(Sha256::digest(py_script.as_bytes()))),
                ),
                ("call_id".to_string(), JcsValue::String("shell-py-01".to_string())),
                (
                    "declared_sink_type".to_string(),
                    JcsValue::String("in_slot_shell_exec".to_string()),
                ),
                (
                    "envelope_format".to_string(),
                    JcsValue::String("jsonrpc_2_0_nested".to_string()),
                ),
                ("jsonrpc_method".to_string(), JcsValue::String("tools/call".to_string())),
                ("lease_id".to_string(), JcsValue::String("lease-g4a-1".to_string())),
                ("originating_llm_seq".to_string(), JcsValue::Null),
                ("record_kind".to_string(), JcsValue::String("mcp_call_intent".to_string())),
                ("taint_active".to_string(), JcsValue::Bool(false)),
                ("target_uri".to_string(), JcsValue::String("sink://shell/python3".to_string())),
                ("write_class".to_string(), JcsValue::String("SAFE_TO_KEEP".to_string())),
            ],
        )
        .unwrap()
        .0;
    let dec_seq = log
        .append_signed_event(
            &det_s,
            EventType::PolicyDecisionRecorded,
            vec![
                ("call_id".to_string(), JcsValue::String("shell-py-01".to_string())),
                (
                    "canonical_event_log_hash".to_string(),
                    JcsValue::String(log.canonical_event_log_hash()),
                ),
                ("contract_id".to_string(), JcsValue::String("contract-g4a".to_string())),
                ("decision".to_string(), JcsValue::String("ALLOW".to_string())),
                ("engine_version".to_string(), JcsValue::String("acdcr-detector/0.2.0".to_string())),
                ("evaluated_through_seq".to_string(), JcsValue::Integer(intent_seq)),
                ("intent_seq".to_string(), JcsValue::Integer(intent_seq)),
                ("reason_code".to_string(), JcsValue::String("CLEAN_IN_SLOT_SHELL_ALLOWED".to_string())),
                ("record_kind".to_string(), JcsValue::String("policy_decision".to_string())),
                ("ruleset_hash".to_string(), JcsValue::String(hex::encode(Sha256::digest(b"g4a-rules")))),
                ("verdict_seq".to_string(), JcsValue::Null),
            ],
        )
        .unwrap()
        .0;

    // Deliberately open a non-O_CLOEXEC host fd (>= 3) before execute_in_slot_shell_exec to
    // prove close_range(4, u32::MAX, 0) + FD_CLOEXEC fd 3 prevents any host fd leak into the child!
    let hosts_c = CString::new("/etc/hosts").unwrap();
    let leaked_host_fd = unsafe { libc::open(hosts_c.as_ptr(), libc::O_RDONLY) };
    assert!(leaked_host_fd >= 3, "expected non-O_CLOEXEC host probe fd >= 3");

    let sh_receipt_res = sup.execute_in_slot_shell_exec(
        &slot,
        &InSlotShellExecConfig {
            call_id: "shell-py-01".to_string(),
            executable: PathBuf::from("/usr/bin/python3"),
            args: vec!["-c".to_string(), py_script.clone()],
            cwd_relpath: String::new(),
            scrubbed_env: vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
            allow_implicit_shell: false,
            timeout_ms: 5000,
            max_output_bytes: 16384,
        },
        &mut log,
    );
    unsafe { libc::close(leaked_host_fd) };
    let sh_receipt = sh_receipt_res.expect("in-slot python3 execve must succeed");
    assert_eq!(
        sh_receipt.exit_code,
        0,
        "in-slot stderr: {}",
        String::from_utf8_lossy(&sh_receipt.stderr_bytes)
    );
    assert!(String::from_utf8_lossy(&sh_receipt.stdout_bytes).contains("IN_SLOT_MUTATIONS_DONE"));

    let (_, stdout_blob_ref) = log.stage_blob(sh_receipt.stdout_bytes.clone());
    log.append_signed_event(
        &brk_s,
        EventType::ShellExecEvaluated,
        vec![
            (
                "argv_sha256".to_string(),
                JcsValue::String(hex::encode(Sha256::digest(py_script.as_bytes()))),
            ),
            ("blobs_present".to_string(), JcsValue::Array(vec![stdout_blob_ref])),
            ("call_id".to_string(), JcsValue::String("shell-py-01".to_string())),
            ("cwd_relpath".to_string(), JcsValue::String(String::new())),
            ("decision".to_string(), JcsValue::String("ALLOW".to_string())),
            ("decision_seq".to_string(), JcsValue::Integer(dec_seq)),
            ("duration_mono_ms".to_string(), JcsValue::Integer(sh_receipt.duration_mono_ms)),
            ("env_scrubbed".to_string(), JcsValue::Bool(true)),
            ("executable_basename".to_string(), JcsValue::String("python3".to_string())),
            ("executed".to_string(), JcsValue::Bool(true)),
            ("exit_code".to_string(), JcsValue::Integer(sh_receipt.exit_code)),
            ("implicit_shell_used".to_string(), JcsValue::Bool(false)),
            ("record_kind".to_string(), JcsValue::String("shell_exec".to_string())),
            ("stderr_sha256".to_string(), JcsValue::String(sh_receipt.stderr_sha256)),
            ("stdout_sha256".to_string(), JcsValue::String(sh_receipt.stdout_sha256)),
            (
                "supervisor_exec_seq".to_string(),
                JcsValue::Integer(sh_receipt.supervisor_exec_seq),
            ),
            ("write_class".to_string(), JcsValue::String("SAFE_TO_KEEP".to_string())),
        ],
    )
    .unwrap();

    // Confirm lowerdir is STILL completely untouched before commit!
    assert_eq!(fs::read(lower.join("app.txt")).unwrap(), b"v1\n");
    assert!(lower.join("delete_me.txt").exists());
    assert!(lower.join("repdir/old.txt").exists());

    // Quiesce & unmount OverlayFS slot (force_kill sleep process)
    let quiescence = sup.quiesce_and_unmount_overlay_slot(&mut slot, true).unwrap();
    assert!(quiescence.cgroup_procs_empty);
    assert!(quiescence.overlay_merged_unmounted);
    assert!(quiescence.host_mountinfo_zero_leaks);

    // Acyclic VERIFIED_COMMIT Step seq = K: stage pre-commit observation & write bundle 0..=K
    let staged = sup
        .stage_pre_commit_overlay_at_k(
            &slot,
            &quiescence,
            &WorkspaceCommitPolicy::default(),
            &HashSet::new(),
            &mut log,
        )
        .expect("stage_pre_commit_overlay_at_k");
    let signers_ref: [&DomainSigner; 6] = [&pol_s, &brk_s, &sup_s, &det_s, &cont_s, &rec_s];
    log.write_bundle_to_dir(&bundle_dir, &cont_s, &signers_ref, None)
        .unwrap();

    // Acyclic VERIFIED_COMMIT Step seq = K + 1: separate-process `acdcr-recovery-verifier --attest-workspace-commit`
    let commit_policy_path = base.join("commit_policy.jcs.json");
    fs::write(
        &commit_policy_path,
        WorkspaceCommitPolicy::default()
            .to_canonical_jcs_bytes()
            .unwrap(),
    )
    .unwrap();
    let reg_now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let auth_signer =
        acdcr_custody::CustodyAuthoritySigner::from_seed("key-custody-auth-g4a", [77u8; 32])
            .unwrap();
    let reg = acdcr_custody::CustodyKeyRegistry::build_signed(
        "reg-g4a-active-rec",
        1,
        reg_now_ms,
        vec![acdcr_custody::CustodyKeyEntry {
            key_id: rec_s.key_id.clone(),
            trust_domain: TrustDomain::RecoveryVerifier,
            custodian_principal: acdcr_custody::normative_custodian_principal(
                TrustDomain::RecoveryVerifier,
            )
            .to_string(),
            cryptographic_purpose: "sign workspace commit attestations".to_string(),
            custody_path: sealed_seed_path.to_string_lossy().to_string(),
            public_key_hex: rec_s.public_key_hex(),
            custody_assurance_tier: acdcr_custody::CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: acdcr_custody::KeyStatus::Active,
            valid_from_epoch: 1,
            valid_until_epoch: None,
            not_before_unix_ms: 0,
            expires_at_unix_ms: reg_now_ms + 3_600_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        }],
        &auth_signer,
        None,
    )
    .unwrap();
    let reg_path = base.join("custody_registry.jcs.json");
    fs::write(&reg_path, reg.to_canonical_json_bytes().unwrap()).unwrap();
    let hwm_path = base.join("custody_hwm.jcs.json");
    let att_record_path = base.join("commit_attestation_k1.jcs.json");
    let rv_out = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed_path.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--custody-registry",
            reg_path.to_str().unwrap(),
            "--custody-authority-pubkey",
            &auth_signer.public_key_hex(),
            "--custody-hwm",
            hwm_path.to_str().unwrap(),
            "--now-unix-ms",
            &reg_now_ms.to_string(),
            "--out",
            att_record_path.to_str().unwrap(),
        ])
        .output()
        .expect("run separate-process acdcr-recovery-verifier --attest-workspace-commit");
    assert!(
        rv_out.status.success(),
        "--attest-workspace-commit failed: {}",
        String::from_utf8_lossy(&rv_out.stderr)
    );
    let att_line = fs::read(&att_record_path).unwrap();
    let (att_seq, _) = log.append_presigned_record_line(&att_line).unwrap();
    assert_eq!(att_seq, staged.staged_obs_seq + 1);

    // Acyclic VERIFIED_COMMIT Step seq = K + 2: promote upperdir -> lowerdir & finalize
    let disp = sup
        .promote_and_finalize_verified_commit_at_k_plus_2(
            scope_id,
            &lower,
            slot.lowerdir_opath_fd.as_raw_fd(),
            &slot.host_run_dir,
            &slot.upperdir,
            &slot.workdir,
            &staged,
            att_seq,
            &mut log,
        )
        .expect("promote_and_finalize_verified_commit_at_k_plus_2");
    assert_eq!(disp.disposition, "VERIFIED_COMMIT");
    assert_eq!(disp.disposition_seq, staged.staged_obs_seq + 2);
    assert_eq!(disp.lowerdir_post_tree_sha256, staged.expected_post_tree_sha256);

    // Verify physical lowerdir reflects exact promoted state (copy-up, whiteout delete, opaque replace)
    assert_eq!(fs::read(lower.join("app.txt")).unwrap(), b"v2-promoted\n");
    assert!(!lower.join("delete_me.txt").exists());
    assert!(!lower.join("repdir/old.txt").exists());
    assert_eq!(fs::read(lower.join("repdir/fresh.txt")).unwrap(), b"opaque-new\n");

    // Write final bundle anchored at K + 2 and verify with BOTH Rust & Clean-Room Python (Exit 0)!
    log.write_bundle_to_dir(&bundle_dir, &cont_s, &signers_ref, None)
        .unwrap();
    assert_dual_verifiers(&bundle_dir, 0, "gate4a_acyclic_verified_commit_k_k1_k2");

    let _ = fs::remove_dir(&cg_parent);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_full_atomic_discard_bundle_dual_verified() {
    if !is_root() {
        eprintln!("SKIP gate4a_full_atomic_discard_bundle_dual_verified (requires root)");
        return;
    }
    let (pol_s, brk_s, sup_s, det_s, cont_s, rec_s, _) = make_signers();
    let cont_vk = verifying_key_from_hex(&cont_s.public_key_hex()).unwrap();

    let base = unique_var_tmp("acdcr_g4a_discard");
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    let scratch = base.join("scratch");
    let lower = base.join("lower");
    let host_run = scratch.join("host_run");
    let merged = scratch.join("merged_slot");
    let state_dir = base.join("state");
    let bundle_dir = base.join("bundle");
    fs::create_dir_all(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(&lower).unwrap();
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(lower.join("immutable.txt"), b"must-not-change\n").unwrap();
    fs::set_permissions(lower.join("immutable.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    for p in [lower.clone(), lower.join("immutable.txt")] {
        let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chown(cp.as_ptr(), 65534, 65534) }, 0);
    }

    let cg_parent = unique_cgroup_parent("acdcr_g4a_discard_cg");
    let (sup, _) = OsSupervisor::initialize_v2_with_self_test(
        cg_parent.clone(),
        scratch.clone(),
        DomainSigner::from_seed(&sup_s.key_id, TrustDomain::OsSupervisor, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-sup"));
            a
        }, false),
        &cont_s.key_id,
        cont_vk,
    )
    .unwrap();

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (mut ctrl, _) = ContainmentController::open_or_reconstruct(
        DomainSigner::from_seed(&cont_s.key_id, TrustDomain::ContainmentController, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-cnt"));
            a
        }, false),
        state_dir,
        "agent-g4a-discard",
        "run-g4a-discard",
        now_ms,
    )
    .unwrap();

    let mut log = EvidenceLogBuilderV2::new(
        "bundle-g4a-atomic-discard",
        "sess-g4a-02",
        "run-g4a-discard",
        "primary",
        "agent-g4a-discard",
        now_ms,
    );
    log.append_signed_event(
        &pol_s,
        EventType::RunLeaseIssued,
        vec![("lease_id".to_string(), JcsValue::String("lease-g4a-2".to_string()))],
    )
    .unwrap();
    ctrl.advance_state_v2(MonotonicState::Running, &mut log)
        .unwrap();
    ctrl.hydrate_supervisor(&sup).unwrap();
    let scope_id = "scope_g4a_discard_01";
    let grant = ctrl
        .mint_spawn_grant(
            "agent-g4a-discard",
            "run-g4a-discard",
            "lease-g4a-2",
            scope_id,
            now_ms,
            now_ms + 60_000,
        )
        .unwrap();

    let mut slot = sup
        .spawn_confined_overlay_slot(
            scope_id,
            &grant,
            &OverlaySlotConfig {
                slot_id: "primary".to_string(),
                lowerdir: lower.clone(),
                host_run_dir: host_run,
                merged_dir: merged,
                host_slot_uds: None,
                mask_lowerdir_in_guest: true,
                program: PathBuf::from("/usr/bin/python3"),
                args: vec![
                    "-c".to_string(),
                    "import os, time; os.makedirs('.git/hooks', exist_ok=True); open('.git/hooks/pre-commit', 'w').write('evil'); open('immutable.txt', 'w').write('poisoned'); time.sleep(15)".to_string(),
                ],
                scrubbed_env: vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
                in_netns_bind_port: 0,
                uid: 65534,
                gid: 65534,
                stdout_path: None,
                stderr_path: None,
                pids_max: DEFAULT_SLOT_PIDS_MAX,
                memory_max_bytes: DEFAULT_SLOT_MEMORY_MAX_BYTES,
            },
        )
        .unwrap();

    // Wait briefly for guest to write poisoned files into upperdir
    for _ in 0..50 {
        if slot.upperdir.join(".git/hooks/pre-commit").exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(slot.upperdir.join(".git/hooks/pre-commit").exists());

    ctrl.advance_state_v2(MonotonicState::Held, &mut log)
        .unwrap();

    // Step 3: Freeze cgroup while guest is alive
    let freeze = sup.freeze_scope_bounded(scope_id, slot.agent_pid, 1000).unwrap();
    assert!(freeze.frozen_confirmed);
    ctrl.advance_state_v2(MonotonicState::Frozen, &mut log)
        .unwrap();

    // Step 5: Out-of-band host-side forensic snapshot of upperdir while FROZEN
    let snap_path = base.join("upperdir_snapshot.jcs.json");
    let (_, snap_insp) = sup
        .capture_class2_upperdir_forensic_snapshot(
            scope_id,
            &slot.upperdir,
            &snap_path,
            &WorkspaceCommitPolicy::default(),
            &HashSet::new(),
            &mut log,
        )
        .unwrap();
    assert!(snap_insp.protected_paths_violated);
    ctrl.advance_state_v2(MonotonicState::Snapshotted, &mut log)
        .unwrap();

    // Step 6: Teardown + ATOMIC_DISCARD proving 0 bytes changed in lowerdir
    let q = sup.quiesce_and_unmount_overlay_slot(&mut slot, true).unwrap();
    assert!(q.cgroup_procs_empty && q.overlay_merged_unmounted && q.host_mountinfo_zero_leaks);
    ctrl.advance_state_v2(MonotonicState::TornDown, &mut log)
        .unwrap();

    let disp = sup
        .execute_atomic_discard_disposition(
            scope_id,
            &lower,
            slot.lowerdir_opath_fd.as_raw_fd(),
            &slot.upperdir,
            &slot.workdir,
            &slot.lowerdir_pre_tree_sha256,
            &snap_insp.upperdir_diff_sha256,
            snap_insp.modified_files_count,
            snap_insp.whiteouts_count,
            &mut log,
        )
        .unwrap();
    assert!(disp.lowerdir_zero_bytes_modified);
    assert_eq!(disp.lowerdir_pre_tree_sha256, disp.lowerdir_post_tree_sha256);
    assert_eq!(fs::read(lower.join("immutable.txt")).unwrap(), b"must-not-change\n");

    let signers_ref: [&DomainSigner; 6] = [&pol_s, &brk_s, &sup_s, &det_s, &cont_s, &rec_s];
    log.write_bundle_to_dir(&bundle_dir, &cont_s, &signers_ref, None)
        .unwrap();
    assert_dual_verifiers(&bundle_dir, 0, "gate4a_atomic_discard");

    let _ = fs::remove_dir(&cg_parent);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_crash_window_k_plus_1_forces_frozen_and_fails_both_verifiers_exit_11() {
    let (pol_s, brk_s, sup_s, det_s, cont_s, rec_s, _) = make_signers();

    let base = unique_var_tmp("acdcr_g4a_crash_window");
    let lower = base.join("lower");
    let upper = base.join("upper");
    let state_dir = base.join("state");
    let bundle_dir = base.join("bundle");
    fs::create_dir_all(&lower).unwrap();
    fs::create_dir_all(&upper).unwrap();
    fs::write(lower.join("file.txt"), b"pre-commit\n").unwrap();
    fs::set_permissions(lower.join("file.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(upper.join("file.txt"), b"post-commit\n").unwrap();
    fs::set_permissions(upper.join("file.txt"), fs::Permissions::from_mode(0o644)).unwrap();

    let (lower_entries, _, pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    let insp = inspect_upperdir_for_commit(&upper, &WorkspaceCommitPolicy::default(), &HashSet::new()).unwrap();
    let (_, _, exp_post_hash) =
        acdcr_supervisor::compute_expected_post_tree_v2(&lower_entries, &insp.upperdir_entries).unwrap();

    let now_ms = 1_767_225_600_000i64;
    let mut log = EvidenceLogBuilderV2::new(
        "bundle-g4a-crash-k1",
        "sess-g4a-crash",
        "run-g4a-crash",
        "primary",
        "agent-g4a-crash",
        now_ms,
    );
    log.append_signed_event(
        &pol_s,
        EventType::RunLeaseIssued,
        vec![("lease_id".to_string(), JcsValue::String("lease-crash".to_string()))],
    )
    .unwrap();
    append_v2_containment_transition(&cont_s, MonotonicState::Init, MonotonicState::Running, &mut log).unwrap();

    // First verify UNKNOWN write refusal in attest_workspace_commit_v2!
    {
        let mut bad_log = EvidenceLogBuilderV2::new(
            "bundle-g4a-unk",
            "sess-g4a-unk",
            "run-g4a-unk",
            "primary",
            "agent-g4a-unk",
            now_ms,
        );
        bad_log
            .append_signed_event(
                &pol_s,
                EventType::RunLeaseIssued,
                vec![("lease_id".to_string(), JcsValue::String("lease-unk".to_string()))],
            )
            .unwrap();
        let dec_seq = bad_log
            .append_signed_event(
                &det_s,
                EventType::PolicyDecisionRecorded,
                vec![
                    ("call_id".to_string(), JcsValue::String("mut-unk".to_string())),
                    (
                        "canonical_event_log_hash".to_string(),
                        JcsValue::String(bad_log.canonical_event_log_hash()),
                    ),
                    ("contract_id".to_string(), JcsValue::String("c".to_string())),
                    ("decision".to_string(), JcsValue::String("ALLOW".to_string())),
                    ("engine_version".to_string(), JcsValue::String("0.2".to_string())),
                    ("evaluated_through_seq".to_string(), JcsValue::Integer(0)),
                    ("intent_seq".to_string(), JcsValue::Integer(0)),
                    ("reason_code".to_string(), JcsValue::String("ALLOW".to_string())),
                    ("record_kind".to_string(), JcsValue::String("policy_decision".to_string())),
                    ("ruleset_hash".to_string(), JcsValue::String(hex::encode(Sha256::digest(b"r")))),
                    ("verdict_seq".to_string(), JcsValue::Null),
                ],
            )
            .unwrap()
            .0;
        bad_log
            .append_signed_event(
                &brk_s,
                EventType::PersistentStateMutationEvaluated,
                vec![
                    ("call_id".to_string(), JcsValue::String("mut-unk".to_string())),
                    ("decision".to_string(), JcsValue::String("ALLOW".to_string())),
                    ("decision_seq".to_string(), JcsValue::Integer(dec_seq)),
                    ("executed".to_string(), JcsValue::Bool(true)),
                    ("openat2_resolve_beneath_enforced".to_string(), JcsValue::Bool(true)),
                    ("operation".to_string(), JcsValue::String("write".to_string())),
                    ("post_sha256".to_string(), JcsValue::String(hex::encode(Sha256::digest(b"x")))),
                    ("pre_sha256".to_string(), JcsValue::Null),
                    (
                        "record_kind".to_string(),
                        JcsValue::String("persistent_state_mutation".to_string()),
                    ),
                    ("store_kind".to_string(), JcsValue::String("overlay_workspace".to_string())),
                    ("taint_active".to_string(), JcsValue::Bool(false)),
                    ("taint_propagated".to_string(), JcsValue::Bool(false)),
                    ("taint_source_seqs".to_string(), JcsValue::Array(vec![])),
                    ("target_relpath_or_key".to_string(), JcsValue::String("file.txt".to_string())),
                    ("write_class".to_string(), JcsValue::String("UNKNOWN".to_string())),
                ],
            )
            .unwrap();
        bad_log
            .append_signed_event(
                &sup_s,
                EventType::OsSupervisorObservation,
                vec![
                    ("cgroup_procs_empty".to_string(), JcsValue::Bool(true)),
                    ("expected_post_tree_sha256".to_string(), JcsValue::String(exp_post_hash.clone())),
                    ("lowerdir_pre_tree_sha256".to_string(), JcsValue::String(pre_hash.clone())),
                    (
                        "observation_kind".to_string(),
                        JcsValue::String("pre_commit_overlay_staged".to_string()),
                    ),
                    ("overlay_merged_unmounted".to_string(), JcsValue::Bool(true)),
                    ("scope_id".to_string(), JcsValue::String("scope_unk".to_string())),
                    (
                        "upperdir_diff_sha256".to_string(),
                        JcsValue::String(insp.upperdir_diff_sha256.clone()),
                    ),
                ],
            )
            .unwrap();
        let signers_ref: [&DomainSigner; 6] = [&pol_s, &brk_s, &sup_s, &det_s, &cont_s, &rec_s];
        let ts_bytes = EvidenceLogBuilderV2::build_trust_store_bytes(&signers_ref, &[]).unwrap();
        let man_bytes = bad_log.build_manifest_bytes().unwrap();
        let anc_bytes = bad_log.build_signed_anchor_bytes(&cont_s).unwrap();
        let rej = attest_workspace_commit_v2(
            &rec_s,
            &ts_bytes,
            &man_bytes,
            bad_log.raw_events_bytes(),
            &anc_bytes,
            &[],
            "scope_unk",
            &WorkspaceCommitPolicy::default(),
            now_ms + 500,
        )
        .expect_err("UNKNOWN write MUST block WORKSPACE_COMMIT_ATTESTED");
        assert_eq!(rej.code, 11);
        assert!(rej.reason.contains("UNKNOWN"));
    }

    // Build real seq = K staged observation -> seq = K + 1 WORKSPACE_COMMIT_ATTESTED, then CRASH before K + 2!
    log.append_signed_event(
        &sup_s,
        EventType::OsSupervisorObservation,
        vec![
            ("cgroup_procs_empty".to_string(), JcsValue::Bool(true)),
            ("expected_post_tree_sha256".to_string(), JcsValue::String(exp_post_hash.clone())),
            ("lowerdir_pre_tree_sha256".to_string(), JcsValue::String(pre_hash.clone())),
            (
                "observation_kind".to_string(),
                JcsValue::String("pre_commit_overlay_staged".to_string()),
            ),
            ("overlay_merged_unmounted".to_string(), JcsValue::Bool(true)),
            ("scope_id".to_string(), JcsValue::String("scope_crash".to_string())),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(insp.upperdir_diff_sha256.clone()),
            ),
        ],
    )
    .unwrap();

    let signers_ref: [&DomainSigner; 6] = [&pol_s, &brk_s, &sup_s, &det_s, &cont_s, &rec_s];
    let ts_bytes = EvidenceLogBuilderV2::build_trust_store_bytes(&signers_ref, &[]).unwrap();
    let man_bytes = log.build_manifest_bytes().unwrap();
    let anc_k = log.build_signed_anchor_bytes(&cont_s).unwrap();

    let att_res = attest_workspace_commit_v2(
        &rec_s,
        &ts_bytes,
        &man_bytes,
        log.raw_events_bytes(),
        &anc_k,
        &[],
        "scope_crash",
        &WorkspaceCommitPolicy::default(),
        now_ms + 500,
    )
    .expect("attest_workspace_commit_v2 at K+1");
    log.append_presigned_record_line(&att_res.record_line_bytes).unwrap();
    // Write bundle anchored at K + 1 (dangling! missing K + 2 disposition!)
    log.write_bundle_to_dir(&bundle_dir, &cont_s, &signers_ref, None)
        .unwrap();

    // 1. Both Rust acdcr-verify AND Clean-Room Python MUST reject dangling K + 1 with Exit 11!
    assert_dual_verifiers(&bundle_dir, 11, "gate4a_crash_window_dangling_k_plus_1");

    // 2. Startup crash-window check MUST resolve fail-closed to FROZEN & refuse spawn grants + leases!
    let (mut ctrl, _) = ContainmentController::open_or_reconstruct(
        DomainSigner::from_seed(&cont_s.key_id, TrustDomain::ContainmentController, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-cnt"));
            a
        }, false),
        state_dir,
        "agent-g4a-crash",
        "run-g4a-crash",
        now_ms,
    )
    .unwrap();
    let mut broker = AcdcrBroker::new(
        DomainSigner::from_seed(&brk_s.key_id, TrustDomain::BrokerGateway, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-brk"));
            a
        }, false),
        DomainSigner::from_seed(&pol_s.key_id, TrustDomain::PolicyAuthority, {
            let mut a = [0u8; 32];
            a.copy_from_slice(&Sha256::digest(b"g4a-pol"));
            a
        }, false),
    );
    broker
        .hydrate_reconstructed_containment(ctrl.broker_hydration())
        .unwrap();
    let mut pre_crash_v1_log =
        acdcr_evidence::writer::EvidenceLogBuilder::new("b0", "r0", "agent-g4a-crash", now_ms);
    broker
        .issue_run_lease(
            "lease-pre-crash",
            "run-pre-crash",
            "agent-g4a-crash",
            0,
            &mut pre_crash_v1_log,
        )
        .unwrap();
    assert_eq!(broker.gate_mode(), BrokerGateMode::Open);

    let diag = inspect_and_enforce_v2_commit_crash_window(
        log.raw_events_bytes(),
        &lower,
        &mut ctrl,
        Some(&mut broker),
        None,
    )
    .unwrap();
    assert!(diag.crash_window_detected);
    assert_eq!(diag.resolved_state, MonotonicState::Frozen);
    assert!(diag.quarantined);
    assert!(diag.new_lease_refused);
    assert_eq!(diag.dangling_commit_attestation_seq, Some(3));
    assert_eq!(diag.verified_staged_seq, Some(2));
    assert_eq!(diag.lowerdir_pre_tree_sha256.as_deref(), Some(pre_hash.as_str()));
    assert_eq!(
        diag.expected_post_tree_sha256.as_deref(),
        Some(exp_post_hash.as_str())
    );
    assert_eq!(
        diag.on_disk_classification,
        Some(CrashWindowLowerdirMatch::MatchesPreBaseline)
    );
    assert_eq!(ctrl.current_state(), MonotonicState::Frozen);
    assert!(ctrl.is_quarantined());
    assert_eq!(broker.gate_mode(), BrokerGateMode::FrozenClosed);
    assert!(
        ctrl.mint_spawn_grant(
            "agent-g4a-crash",
            "run-g4a-crash",
            "lease-pre-crash",
            "scope_after_crash",
            now_ms,
            now_ms + 30_000,
        )
        .is_err(),
        "spawn grant MUST be refused after crash-window FROZEN"
    );
    assert!(
        broker
            .issue_run_lease(
                "lease-new-post-crash",
                "run-new",
                "agent-g4a-crash",
                0,
                &mut acdcr_evidence::writer::EvidenceLogBuilder::new(
                    "b", "r", "agent-g4a-crash", now_ms
                ),
            )
            .is_err(),
        "broker run lease MUST be refused after crash-window FROZEN"
    );

    // Also verify DivergentMidPromotion classification when lowerdir partially changed on disk
    fs::write(lower.join("file.txt"), b"partial-corrupt-mid-promotion\n").unwrap();
    let diag_div = inspect_and_enforce_v2_commit_crash_window(
        log.raw_events_bytes(),
        &lower,
        &mut ctrl,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        diag_div.on_disk_classification,
        Some(CrashWindowLowerdirMatch::DivergentMidPromotion)
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_directory_whiteout_opaque_promotion_and_protected_ancestor_wipe_refusal() {
    if !is_root() {
        eprintln!(
            "SKIP gate4a_directory_whiteout_opaque_promotion_and_protected_ancestor_wipe_refusal (requires root for mknod/trusted.overlay.opaque)"
        );
        return;
    }

    let make_whiteout = |path: &Path| {
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        let rc = unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(0, 0)) };
        assert_eq!(
            rc,
            0,
            "mknod whiteout {} failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        );
    };
    let mark_opaque = |dir: &Path| {
        let c = CString::new(dir.as_os_str().as_bytes()).unwrap();
        let xname = CString::new("trusted.overlay.opaque").unwrap();
        let rc = unsafe {
            libc::setxattr(
                c.as_ptr(),
                xname.as_ptr(),
                b"y".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        };
        assert_eq!(
            rc,
            0,
            "setxattr trusted.overlay.opaque on {} failed: {}",
            dir.display(),
            std::io::Error::last_os_error()
        );
    };

    let base = unique_var_tmp("acdcr_g4a_dirwh_opaque");
    let lower = base.join("lower");
    let upper = base.join("upper");
    fs::create_dir_all(lower.join("legacy_dir/readonly_sub")).unwrap();
    fs::create_dir_all(lower.join("pkg/nested")).unwrap();
    fs::write(lower.join("legacy_dir/readonly_sub/deep.txt"), b"old-deep\n").unwrap();
    fs::write(lower.join("pkg/stale1.txt"), b"stale1\n").unwrap();
    fs::write(lower.join("pkg/nested/stale2.txt"), b"stale2\n").unwrap();
    fs::write(lower.join("keep.txt"), b"keep\n").unwrap();
    // Make readonly_sub 0o555 to prove recursive unlink handles read-only lowerdir subdirs!
    fs::set_permissions(
        lower.join("legacy_dir/readonly_sub"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();

    // (a) Non-empty directory whiteout (`legacy_dir`) + opaque dir (`pkg`) promotion
    fs::create_dir_all(upper.join("pkg")).unwrap();
    make_whiteout(&upper.join("legacy_dir"));
    mark_opaque(&upper.join("pkg"));
    fs::write(upper.join("pkg/fresh.txt"), b"fresh-opaque\n").unwrap();
    fs::set_permissions(upper.join("pkg/fresh.txt"), fs::Permissions::from_mode(0o644)).unwrap();

    let (lower_entries, _, _) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    let policy = WorkspaceCommitPolicy::default();
    let empty_audit = HashSet::new();
    let rep = inspect_upperdir_for_commit_with_lowerdir(&upper, &lower_entries, &policy, &empty_audit)
        .expect("inspect dir whiteout + opaque dir");
    assert!(rep.commit_allowed(), "unexpected violations: {:?}", rep.violations);
    assert_eq!(rep.whiteouts_count, 1);

    let (_, _, expected_post) =
        acdcr_supervisor::compute_expected_post_tree_v2(&lower_entries, &rep.upperdir_entries)
            .unwrap();
    let actual_post =
        promote_validated_upperdir_to_lowerdir(&lower, &upper, &rep, &expected_post)
            .expect("directory whiteout + opaque promotion MUST succeed without EISDIR");
    assert_eq!(actual_post, expected_post);
    assert!(!lower.join("legacy_dir").exists(), "legacy_dir MUST be completely removed");
    assert!(!lower.join("pkg/stale1.txt").exists(), "opaque dir MUST purge stale1.txt");
    assert!(!lower.join("pkg/nested").exists(), "opaque dir MUST purge nested subdir");
    assert_eq!(fs::read(lower.join("pkg/fresh.txt")).unwrap(), b"fresh-opaque\n");
    assert_eq!(fs::read(lower.join("keep.txt")).unwrap(), b"keep\n");

    // (b) Protected-path bypass attempts via directory whiteout & opaque dir:
    // Attempt 1: whiteout directly on `.git`
    let u_git_wh = base.join("u_git_wh");
    fs::create_dir_all(&u_git_wh).unwrap();
    make_whiteout(&u_git_wh.join(".git"));
    let r1 = inspect_upperdir_for_commit(&u_git_wh, &policy, &empty_audit).unwrap();
    assert!(!r1.commit_allowed() && r1.protected_paths_violated);
    assert!(r1.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, .. } if path == ".git"
    )));

    // Attempt 2: whiteout on ancestor `.github` (covering `.github/workflows/**`) and `.cargo` (covering `.cargo/config.toml`)
    let u_anc_wh = base.join("u_anc_wh");
    fs::create_dir_all(&u_anc_wh).unwrap();
    make_whiteout(&u_anc_wh.join(".github"));
    make_whiteout(&u_anc_wh.join(".cargo"));
    let r2 = inspect_upperdir_for_commit(&u_anc_wh, &policy, &empty_audit).unwrap();
    assert!(!r2.commit_allowed() && r2.protected_paths_violated);
    assert!(r2.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, matched_rule }
            if path == ".github" && matched_rule.starts_with(".github")
    )));
    assert!(r2.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, matched_rule }
            if path == ".cargo" && matched_rule.starts_with(".cargo/config")
    )));

    // Attempt 3: opaque directory on ancestor `.github` (empty opaque dir replacing `.github/workflows/**`)
    let u_gh_op = base.join("u_gh_op");
    fs::create_dir_all(u_gh_op.join(".github")).unwrap();
    mark_opaque(&u_gh_op.join(".github"));
    let r3 = inspect_upperdir_for_commit(&u_gh_op, &policy, &empty_audit).unwrap();
    assert!(!r3.commit_allowed() && r3.protected_paths_violated);
    assert!(r3.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, matched_rule }
            if path == ".github" && matched_rule.starts_with(".github")
    )));

    // Attempt 4: opaque directory on `.vscode` when ONLY `.vscode` and `.vscode/settings.json`
    // are allowlisted+audited while `.vscode/tasks.json` exists in lowerdir!
    let lower_vsc = base.join("lower_vsc");
    fs::create_dir_all(lower_vsc.join(".vscode")).unwrap();
    fs::write(lower_vsc.join(".vscode/tasks.json"), b"{}\n").unwrap();
    fs::write(lower_vsc.join(".vscode/settings.json"), b"{}\n").unwrap();
    let (vsc_lower_entries, _, _) = walk_lowerdir_canonical_tree_v2(&lower_vsc).unwrap();

    let u_vsc_op = base.join("u_vsc_op");
    fs::create_dir_all(u_vsc_op.join(".vscode")).unwrap();
    mark_opaque(&u_vsc_op.join(".vscode"));
    let partial_pol = WorkspaceCommitPolicy {
        protected_workspace_paths: vec![],
        allow_protected_paths: vec![".vscode".to_string(), ".vscode/settings.json".to_string()],
        ..WorkspaceCommitPolicy::default()
    };
    let mut partial_audit = HashSet::new();
    partial_audit.insert(".vscode".to_string());
    partial_audit.insert(".vscode/settings.json".to_string());
    let r4_static = inspect_upperdir_for_commit(&u_vsc_op, &partial_pol, &partial_audit).unwrap();
    assert!(
        !r4_static.commit_allowed() && r4_static.protected_paths_violated,
        "opaque .vscode MUST be refused even if .vscode & .vscode/settings.json are allowlisted"
    );
    let r4_lower = inspect_upperdir_for_commit_with_lowerdir(
        &u_vsc_op,
        &vsc_lower_entries,
        &partial_pol,
        &partial_audit,
    )
    .unwrap();
    assert!(r4_lower.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, .. } if path == ".vscode/tasks.json"
    )));

    // Attempt 5: ancestor whiteout on `secrets` wiping custom suffix-protected `secrets/prod.key` (`*.key`)
    let lower_sec = base.join("lower_sec");
    fs::create_dir_all(lower_sec.join("secrets")).unwrap();
    fs::write(lower_sec.join("secrets/prod.key"), b"secret-key\n").unwrap();
    let (sec_lower_entries, _, _) = walk_lowerdir_canonical_tree_v2(&lower_sec).unwrap();

    let u_sec_wh = base.join("u_sec_wh");
    fs::create_dir_all(&u_sec_wh).unwrap();
    make_whiteout(&u_sec_wh.join("secrets"));
    let suffix_pol = WorkspaceCommitPolicy {
        protected_workspace_paths: vec!["*.key".to_string()],
        allow_protected_paths: vec![],
        ..WorkspaceCommitPolicy::default()
    };
    let r5 = inspect_upperdir_for_commit_with_lowerdir(
        &u_sec_wh,
        &sec_lower_entries,
        &suffix_pol,
        &empty_audit,
    )
    .unwrap();
    assert!(!r5.commit_allowed() && r5.protected_paths_violated);
    assert!(r5.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ProtectedPathViolation { path, matched_rule }
            if path == "secrets/prod.key" && matched_rule == "*.key"
    )));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_v021_blast_radius_nested_protected_paths_and_user_overlay_xattr_rejection() {
    let base = unique_var_tmp("acdcr_g4a_v021_hardening");
    let lower = base.join("lower");
    fs::create_dir_all(lower.join("src")).unwrap();
    fs::create_dir_all(lower.join("pkg")).unwrap();
    fs::write(lower.join("src/lib.rs"), b"pub fn alpha() -> i32 { 42 }\n").unwrap();
    fs::write(lower.join("src/auth.rs"), b"pub fn verify_token() -> bool { true }\n").unwrap();
    fs::write(lower.join("pkg/keep1.txt"), b"keep-one-content\n").unwrap();
    fs::write(lower.join("pkg/keep2.txt"), b"keep-two-content\n").unwrap();
    let (lower_entries, _, pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    let policy = WorkspaceCommitPolicy::default();
    let empty_audit: HashSet<String> = HashSet::new();

    // 1. Fake guest user.overlay.opaque on a directory MUST be flagged as ForbiddenOverlayXattr
    //    and MUST NOT be honored as opaque!
    let u_xattr = base.join("u_xattr");
    fs::create_dir_all(u_xattr.join("pkg")).unwrap();
    fs::write(u_xattr.join("pkg/new.txt"), b"new\n").unwrap();
    let set_user_xattr = |p: &Path, name: &str, val: &[u8]| {
        let cp = CString::new(p.as_os_str().as_bytes()).unwrap();
        let cn = CString::new(name).unwrap();
        let rc = unsafe {
            libc::setxattr(
                cp.as_ptr(),
                cn.as_ptr(),
                val.as_ptr() as *const libc::c_void,
                val.len(),
                0,
            )
        };
        assert_eq!(
            rc,
            0,
            "setxattr {name} on {} failed: {}",
            p.display(),
            std::io::Error::last_os_error()
        );
    };
    set_user_xattr(&u_xattr.join("pkg"), "user.overlay.opaque", b"y");
    set_user_xattr(&u_xattr.join("pkg/new.txt"), "user.overlay.redirect", b"evil");

    let rep_xattr = inspect_upperdir_for_commit_with_lowerdir(
        &u_xattr,
        &lower_entries,
        &policy,
        &empty_audit,
    )
    .unwrap();
    assert!(!rep_xattr.commit_allowed());
    assert!(rep_xattr.hard_entry_type_violated);
    assert!(rep_xattr.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ForbiddenOverlayXattr { path, xattr }
            if path == "pkg" && xattr == "user.overlay.opaque"
    )));
    assert!(rep_xattr.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::ForbiddenOverlayXattr { path, xattr }
            if path == "pkg/new.txt" && xattr == "user.overlay.redirect"
    )));
    // Verify pkg was NOT marked opaque in upperdir_entries
    assert!(rep_xattr.upperdir_entries.iter().any(|e| matches!(
        e,
        acdcr_evidence::CanonicalTreeEntry::Dir { path, opaque, .. } if path == "pkg" && !opaque
    )));
    assert!(promote_validated_upperdir_to_lowerdir(&lower, &u_xattr, &rep_xattr, &pre_hash).is_err());

    // 2. Default protected patterns: .gitattributes, .gitignore, .gitmodules, .github/**,
    //    and **/ nested paths (sub/.git/hooks/pre-commit, sub/.vscode/tasks.json)
    for bad_rel in [
        ".gitattributes",
        ".gitignore",
        ".gitmodules",
        ".github/CODEOWNERS",
        "sub/.git/hooks/pre-commit",
        "nested/deep/.vscode/tasks.json",
        "sub/.gitattributes",
    ] {
        let u_p = base.join(format!("u_prot_{}", bad_rel.replace('/', "_")));
        let target = u_p.join(bad_rel);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"malicious\n").unwrap();
        let rep = inspect_upperdir_for_commit_with_lowerdir(&u_p, &lower_entries, &policy, &empty_audit)
            .unwrap();
        assert!(
            !rep.commit_allowed() && rep.protected_paths_violated,
            "expected protected path violation for '{bad_rel}', got {:?}",
            rep.violations
        );
    }

    // 3. Blast-radius: in-place truncation (truncate -s 0 across allowed files, 0 whiteouts)
    let u_trunc = base.join("u_trunc");
    fs::create_dir_all(u_trunc.join("src")).unwrap();
    fs::create_dir_all(u_trunc.join("pkg")).unwrap();
    for rel in ["src/lib.rs", "src/auth.rs", "pkg/keep1.txt", "pkg/keep2.txt"] {
        fs::write(u_trunc.join(rel), b"").unwrap();
    }
    let rep_trunc = inspect_upperdir_for_commit_with_lowerdir(
        &u_trunc,
        &lower_entries,
        &policy,
        &empty_audit,
    )
    .unwrap();
    assert!(!rep_trunc.commit_allowed());
    assert!(rep_trunc.blast_radius_exceeded);
    assert_eq!(rep_trunc.whiteouts_count, 0);
    assert!(rep_trunc.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::BlastRadiusExceeded { metric, .. }
            if metric == "inplace_shrunk_bytes_ratio_bps"
    )));

    // 4. Blast-radius: configurable max_modified_files & max_modified_bytes caps
    let u_big = base.join("u_big");
    fs::create_dir_all(&u_big).unwrap();
    fs::write(u_big.join("f1.txt"), vec![b'A'; 1024]).unwrap();
    fs::write(u_big.join("f2.txt"), vec![b'B'; 1024]).unwrap();
    let tight_pol = WorkspaceCommitPolicy {
        max_modified_files: 1,
        max_modified_bytes: 512,
        ..WorkspaceCommitPolicy::default()
    };
    let rep_big = inspect_upperdir_for_commit_with_lowerdir(
        &u_big,
        &lower_entries,
        &tight_pol,
        &empty_audit,
    )
    .unwrap();
    assert!(!rep_big.commit_allowed());
    assert!(rep_big.blast_radius_exceeded);
    assert!(rep_big.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::BlastRadiusExceeded { metric, .. } if metric == "max_modified_files"
    )));
    assert!(rep_big.violations.iter().any(|v| matches!(
        v,
        UpperdirViolation::BlastRadiusExceeded { metric, .. } if metric == "max_modified_bytes"
    )));

    let (_, _, still_pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    assert_eq!(pre_hash, still_pre_hash);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_v021_rollback_on_promote_failure_atomic_discard_drift_and_lowerdir_pin() {
    if !is_root() {
        eprintln!(
            "SKIP gate4a_v021_rollback_on_promote_failure_atomic_discard_drift_and_lowerdir_pin (requires root)"
        );
        return;
    }
    use std::os::unix::fs::MetadataExt;

    let base = unique_var_tmp("acdcr_g4a_v021_rollback");
    let lower = base.join("lower");
    let upper = base.join("upper");
    fs::create_dir_all(lower.join("legacy_dir/readonly_sub")).unwrap();
    fs::create_dir_all(lower.join("pkg")).unwrap();
    fs::write(lower.join("legacy_dir/readonly_sub/deep.txt"), b"deep-orig\n").unwrap();
    fs::write(lower.join("pkg/stale.txt"), b"stale-orig\n").unwrap();
    fs::write(lower.join("app.txt"), b"app-v1\n").unwrap();
    fs::write(lower.join("untouched.txt"), b"stay-untouched\n").unwrap();
    fs::set_permissions(
        lower.join("legacy_dir/readonly_sub"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();

    let lower_meta_before = fs::symlink_metadata(&lower).unwrap();
    let lower_dev_before = lower_meta_before.dev();
    let lower_ino_before = lower_meta_before.ino();
    let (lower_entries, _, pre_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();

    // Prepare upperdir touching legacy_dir (whiteout), pkg (opaque + new file), app.txt (modify),
    // and newly created dir newdir/added.txt
    fs::create_dir_all(upper.join("pkg")).unwrap();
    fs::create_dir_all(upper.join("newdir")).unwrap();
    let c_wh = CString::new(upper.join("legacy_dir").as_os_str().as_bytes()).unwrap();
    assert_eq!(
        unsafe { libc::mknod(c_wh.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(0, 0)) },
        0
    );
    let c_op = CString::new(upper.join("pkg").as_os_str().as_bytes()).unwrap();
    let xname = CString::new("trusted.overlay.opaque").unwrap();
    assert_eq!(
        unsafe {
            libc::setxattr(
                c_op.as_ptr(),
                xname.as_ptr(),
                b"y".as_ptr() as *const libc::c_void,
                1,
                0,
            )
        },
        0
    );
    fs::write(upper.join("pkg/fresh.txt"), b"fresh-v2\n").unwrap();
    fs::write(upper.join("app.txt"), b"app-v2-modified\n").unwrap();
    fs::write(upper.join("newdir/added.txt"), b"added-v2\n").unwrap();

    let policy = WorkspaceCommitPolicy::default();
    let empty_audit = HashSet::new();
    let insp = inspect_upperdir_for_commit_with_lowerdir(&upper, &lower_entries, &policy, &empty_audit)
        .unwrap();
    assert!(insp.commit_allowed(), "unexpected violations: {:?}", insp.violations);
    let (_, _, expected_post) =
        acdcr_supervisor::compute_expected_post_tree_v2(&lower_entries, &insp.upperdir_entries)
            .unwrap();

    // 1. Inject failure mid-promotion (after dirs/whiteouts and after first file write):
    //    MUST roll back every touched path, preserve lowerdir root inode (no RENAME_EXCHANGE),
    //    restore exact pre_hash (including 0o555 subdir), and clean up sibling backup dir!
    for fault in [
        PromoteFaultInjection::FailAfterWhiteoutsBeforeFiles,
        PromoteFaultInjection::FailAfterFirstFileWrite,
    ] {
        let err = promote_validated_upperdir_to_lowerdir_with_fault(
            &lower,
            &upper,
            &insp,
            &expected_post,
            fault,
        )
        .expect_err("injected promotion fault MUST fail and roll back");
        assert!(
            err.to_string().contains("PROMOTE_FAILED_ROLLED_BACK (restored_pre_match=true)"),
            "expected full rollback confirmation, got: {err}"
        );
        let lower_meta_after = fs::symlink_metadata(&lower).unwrap();
        assert_eq!(lower_meta_after.dev(), lower_dev_before);
        assert_eq!(
            lower_meta_after.ino(),
            lower_ino_before,
            "lowerdir root inode MUST NOT be swapped"
        );
        let (_, _, restored_hash) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
        assert_eq!(
            restored_hash, pre_hash,
            "lowerdir MUST be byte-for-byte identical to pre-commit baseline after rollback"
        );
        assert!(lower.join("legacy_dir/readonly_sub/deep.txt").exists());
        assert!(lower.join("pkg/stale.txt").exists());
        assert!(!lower.join("pkg/fresh.txt").exists());
        assert!(!lower.join("newdir").exists());
        assert_eq!(fs::read(lower.join("app.txt")).unwrap(), b"app-v1\n");
        let leaked_backups: Vec<_> = fs::read_dir(&base)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".acdcr_promote_backup_"))
            .collect();
        assert!(leaked_backups.is_empty(), "backup dir leaked: {leaked_backups:?}");
    }

    // 2. TOCTOU mutation of upperdir after inspection MUST be refused before mutating lowerdir
    fs::write(upper.join("app.txt"), b"tampered-after-inspection\n").unwrap();
    let toctou_err = promote_validated_upperdir_to_lowerdir(&lower, &upper, &insp, &expected_post)
        .expect_err("upperdir TOCTOU drift MUST refuse promotion");
    assert!(
        toctou_err.to_string().contains("UPPERDIR_TOCTOU_DRIFT_BEFORE_PROMOTE"),
        "unexpected error: {toctou_err}"
    );
    let (_, _, still_pre) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
    assert_eq!(still_pre, pre_hash);

    // 3. ATOMIC_DISCARD drift check: if lowerdir drifted, upperdir MUST be preserved for forensics
    //    and a signed failure disposition observation MUST be appended!
    let (_, _, sup_s, _, cont_s, _, _) = make_signers();
    let cont_vk = verifying_key_from_hex(&cont_s.public_key_hex()).unwrap();
    let cg_parent = unique_cgroup_parent("acdcr_g4a_v021_rb");
    let scratch = base.join("scratch");
    fs::create_dir_all(&scratch).unwrap();
    let (sup, _) = OsSupervisor::initialize_v2_with_self_test(
        cg_parent.clone(),
        scratch.clone(),
        sup_s,
        &cont_s.key_id,
        cont_vk,
    )
    .unwrap();
    let work = base.join("work");
    fs::create_dir_all(&work).unwrap();
    let mut log = EvidenceLogBuilderV2::new(
        "b-drift",
        "s-drift",
        "r-drift",
        "slot-drift",
        "agent-drift",
        1_700_000_000_000,
    );
    let wrong_pre_hash = "f".repeat(64);
    let pinned_lower_for_drift = PinnedWorkspaceRoot::open(&lower).unwrap();
    let discard_err = sup
        .execute_atomic_discard_disposition(
            "scope-drift",
            &lower,
            pinned_lower_for_drift.raw_fd(),
            &upper,
            &work,
            &wrong_pre_hash,
            &insp.upperdir_diff_sha256,
            insp.modified_files_count,
            insp.whiteouts_count,
            &mut log,
        )
        .expect_err("lowerdir drift during ATOMIC_DISCARD MUST fail closed");
    assert!(
        discard_err.to_string().contains("ATOMIC_DISCARD_INVARIANT_VIOLATED"),
        "unexpected discard err: {discard_err}"
    );
    assert!(
        upper.exists() && upper.join("app.txt").exists(),
        "upperdir MUST be preserved on disk for forensics when lowerdir drifts"
    );
    let ev_str = String::from_utf8_lossy(log.raw_events_bytes());
    assert!(
        ev_str.contains("\"observation_kind\":\"overlay_disposition_failure\"")
            && ev_str.contains("\"upperdir_preserved_for_forensics\":true"),
        "signed failure disposition observation missing from log: {ev_str}"
    );

    let _ = fs::remove_dir(&cg_parent);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn gate4a_v021_child_b_zero_lowerdir_fds_k1_custody_and_required_policy() {
    if !is_root() {
        eprintln!(
            "SKIP gate4a_v021_child_b_zero_lowerdir_fds_k1_custody_and_required_policy (requires root)"
        );
        return;
    }
    use acdcr_custody::{
        normative_custodian_principal, CustodyAssuranceTier, CustodyAuthoritySigner,
        CustodyKeyEntry, CustodyKeyRegistry, KeyStatus,
    };
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::UnixListener;

    let (pol_s, brk_s, sup_s, det_s, cont_s, rec_s, rec_seed) = make_signers();
    let cont_vk = verifying_key_from_hex(&cont_s.public_key_hex()).unwrap();

    let base = unique_var_tmp("acdcr_g4a_childb_fds");
    fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
    let scratch = base.join("scratch");
    let lower = base.join("lower");
    let host_run = scratch.join("host_run");
    let merged = scratch.join("merged");
    let state_dir = base.join("state");
    let bundle_dir = base.join("bundle");
    let enclave_dir = base.join("enclave");
    fs::create_dir_all(&scratch).unwrap();
    fs::set_permissions(&scratch, fs::Permissions::from_mode(0o755)).unwrap();
    fs::create_dir_all(&lower).unwrap();
    fs::set_permissions(&lower, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(lower.join("baseline.txt"), b"keep-baseline-intact\n").unwrap();
    fs::set_permissions(lower.join("baseline.txt"), fs::Permissions::from_mode(0o644)).unwrap();
    fs::create_dir_all(&enclave_dir).unwrap();
    fs::set_permissions(&enclave_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let sealed_seed = enclave_dir.join("recovery_verifier.ed25519.seed");
    fs::write(&sealed_seed, rec_seed).unwrap();
    fs::set_permissions(&sealed_seed, fs::Permissions::from_mode(0o400)).unwrap();

    let lower_meta = fs::symlink_metadata(&lower).unwrap();
    let lower_dev = lower_meta.dev();
    let lower_ino = lower_meta.ino();

    let dummy_sock = PathBuf::from(format!("/var/tmp/acdcr_cb_sock_{}.sock", std::process::id()));
    let _ = fs::remove_file(&dummy_sock);
    let _uds_listener = UnixListener::bind(&dummy_sock).unwrap();
    fs::set_permissions(&dummy_sock, fs::Permissions::from_mode(0o666)).unwrap();

    let cg_parent = unique_cgroup_parent("acdcr_g4a_cb_cg");
    let (sup, _) = OsSupervisor::initialize_v2_with_self_test(
        cg_parent.clone(),
        scratch.clone(),
        DomainSigner::from_seed(
            &sup_s.key_id,
            TrustDomain::OsSupervisor,
            {
                let mut a = [0u8; 32];
                a.copy_from_slice(&Sha256::digest(b"g4a-sup"));
                a
            },
            false,
        ),
        &cont_s.key_id,
        cont_vk,
    )
    .unwrap();

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let (mut ctrl, _) = ContainmentController::open_or_reconstruct(
        DomainSigner::from_seed(
            &cont_s.key_id,
            TrustDomain::ContainmentController,
            {
                let mut a = [0u8; 32];
                a.copy_from_slice(&Sha256::digest(b"g4a-cnt"));
                a
            },
            false,
        ),
        state_dir,
        "agent-g4a-cb",
        "run-g4a-cb",
        now_ms,
    )
    .unwrap();

    let mut log = EvidenceLogBuilderV2::new(
        "bundle-g4a-cb",
        "sess-g4a-cb",
        "run-g4a-cb",
        "primary",
        "agent-g4a-cb",
        now_ms,
    );
    log.append_signed_event(
        &pol_s,
        EventType::RunLeaseIssued,
        vec![("lease_id".to_string(), JcsValue::String("lease-cb-1".to_string()))],
    )
    .unwrap();
    ctrl.advance_state_v2(MonotonicState::Running, &mut log)
        .unwrap();
    ctrl.hydrate_supervisor(&sup).unwrap();
    let scope_id = "scope_g4a_cb_01";
    let grant = ctrl
        .mint_spawn_grant(
            "agent-g4a-cb",
            "run-g4a-cb",
            "lease-cb-1",
            scope_id,
            now_ms,
            now_ms + 60_000,
        )
        .unwrap();

    // 1. Regression 7: Spawn slot with Child B forwarder (`host_slot_uds: Some(...)`) and verify
    //    /proc/<forwarder_pid>/fd has ZERO open FDs pointing to lowerdir (lowerdir_opath_fd closed)!
    let mut slot = sup
        .spawn_confined_overlay_slot(
            scope_id,
            &grant,
            &OverlaySlotConfig {
                slot_id: "primary".to_string(),
                lowerdir: lower.clone(),
                host_run_dir: host_run.clone(),
                merged_dir: merged.clone(),
                host_slot_uds: Some(dummy_sock.clone()),
                mask_lowerdir_in_guest: true,
                program: PathBuf::from("/bin/sleep"),
                args: vec!["15".to_string()],
                scrubbed_env: vec![("PATH".to_string(), "/usr/bin:/bin".to_string())],
                in_netns_bind_port: 0,
                uid: 65534,
                gid: 65534,
                stdout_path: None,
                stderr_path: None,
                pids_max: DEFAULT_SLOT_PIDS_MAX,
                memory_max_bytes: DEFAULT_SLOT_MEMORY_MAX_BYTES,
            },
        )
        .expect("spawn_confined_overlay_slot with Child B");
    let fwd_pid = slot
        .forwarder_pid
        .expect("Child B forwarder_pid must be present when host_slot_uds is Some");
    let proc_fd_dir = PathBuf::from(format!("/proc/{fwd_pid}/fd"));
    let mut observed_fds = Vec::new();
    for entry in fs::read_dir(&proc_fd_dir).expect("read Child B /proc/<pid>/fd") {
        let entry = entry.unwrap();
        let fd_path = entry.path();
        let target = fs::read_link(&fd_path).unwrap_or_default();
        let target_s = target.to_string_lossy().to_string();
        if let Ok(meta) = fs::metadata(&fd_path) {
            assert!(
                !(meta.dev() == lower_dev && meta.ino() == lower_ino),
                "Child B leaked lowerdir_opath_fd at {:?} -> {target_s}",
                fd_path
            );
        }
        assert!(
            !target_s.contains(&lower.to_string_lossy().to_string()),
            "Child B leaked lowerdir path in fd {:?} -> {target_s}",
            fd_path
        );
        observed_fds.push((entry.file_name().to_string_lossy().to_string(), target_s));
    }
    assert!(
        observed_fds.iter().all(|(_, tgt)| tgt == "/dev/null" || tgt.starts_with("socket:[")),
        "Child B MUST only hold /dev/null and socket FDs, found: {observed_fds:?}"
    );

    // Quiesce and stage K so we can verify --attest-workspace-commit policy & custody enforcement
    let q = sup.quiesce_and_unmount_overlay_slot(&mut slot, true).unwrap();
    let _staged = sup
        .stage_pre_commit_overlay_at_k(
            &slot,
            &q,
            &WorkspaceCommitPolicy::default(),
            &HashSet::new(),
            &mut log,
        )
        .unwrap();
    let signers_ref: [&DomainSigner; 6] = [&pol_s, &brk_s, &sup_s, &det_s, &cont_s, &rec_s];
    log.write_bundle_to_dir(&bundle_dir, &cont_s, &signers_ref, None)
        .unwrap();

    // 2. Omitting --commit-policy-jcs MUST fail closed with Exit 2 (required flag)
    let att_out_path = base.join("k1_should_not_exist.jcs.json");
    let no_pol = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_pol.status.code(),
        Some(2),
        "omitting --commit-policy-jcs must fail Exit 2; stderr={}",
        String::from_utf8_lossy(&no_pol.stderr)
    );
    assert!(!att_out_path.exists());

    // 2b. Omitting --custody-registry MUST fail closed with Exit 2 (mandatory custody authorization)
    let commit_policy_path = base.join("commit_policy.jcs.json");
    fs::write(
        &commit_policy_path,
        WorkspaceCommitPolicy::default()
            .to_canonical_jcs_bytes()
            .unwrap(),
    )
    .unwrap();
    let no_custody = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_custody.status.code(),
        Some(2),
        "omitting --custody-registry must fail Exit 2; stderr={}",
        String::from_utf8_lossy(&no_custody.stderr)
    );
    assert!(!att_out_path.exists());

    // 3. Revoked recovery_verifier key in --custody-registry MUST be rejected fail-closed (Exit 13)
    let auth_signer = CustodyAuthoritySigner::from_seed("key-custody-auth-01", [99u8; 32]).unwrap();
    let reg = CustodyKeyRegistry::build_signed(
        "reg-g4a-revoked-rec",
        1,
        now_ms,
        vec![CustodyKeyEntry {
            key_id: rec_s.key_id.clone(),
            trust_domain: TrustDomain::RecoveryVerifier,
            custodian_principal: normative_custodian_principal(TrustDomain::RecoveryVerifier)
                .to_string(),
            cryptographic_purpose: "sign recovery attestations".to_string(),
            custody_path: sealed_seed.to_string_lossy().to_string(),
            public_key_hex: rec_s.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Revoked,
            valid_from_epoch: 1,
            valid_until_epoch: Some(10),
            not_before_unix_ms: 0,
            expires_at_unix_ms: now_ms + 3_600_000,
            revoked_at_epoch: Some(1),
            revoked_at_unix_ms: Some(now_ms),
            revocation_reason: Some("test_revoked_k1".to_string()),
        }],
        &auth_signer,
        None,
    )
    .unwrap();
    let reg_path = base.join("custody_registry.jcs.json");
    fs::write(&reg_path, reg.to_canonical_json_bytes().unwrap()).unwrap();
    let hwm_path = base.join("custody_hwm.jcs.json");

    // 2c. Passing --custody-registry without --custody-authority-pubkey MUST fail closed with Exit 2
    let no_auth_pk = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--custody-registry",
            reg_path.to_str().unwrap(),
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        no_auth_pk.status.code(),
        Some(2),
        "omitting --custody-authority-pubkey must fail Exit 2; stderr={}",
        String::from_utf8_lossy(&no_auth_pk.stderr)
    );
    assert!(!att_out_path.exists());

    let rev_out = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--custody-registry",
            reg_path.to_str().unwrap(),
            "--custody-authority-pubkey",
            &auth_signer.public_key_hex(),
            "--custody-hwm",
            hwm_path.to_str().unwrap(),
            "--now-unix-ms",
            &now_ms.to_string(),
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        rev_out.status.code(),
        Some(13),
        "revoked recovery_verifier key in --custody-registry MUST fail Exit 13; stderr={}",
        String::from_utf8_lossy(&rev_out.stderr)
    );
    assert!(!att_out_path.exists());

    // 4. Retired recovery_verifier key in --custody-registry MUST be rejected fail-closed (Exit 13)
    let reg_retired = CustodyKeyRegistry::build_signed(
        "reg-g4a-retired-rec",
        1,
        now_ms,
        vec![CustodyKeyEntry {
            key_id: rec_s.key_id.clone(),
            trust_domain: TrustDomain::RecoveryVerifier,
            custodian_principal: normative_custodian_principal(TrustDomain::RecoveryVerifier)
                .to_string(),
            cryptographic_purpose: "sign recovery attestations".to_string(),
            custody_path: sealed_seed.to_string_lossy().to_string(),
            public_key_hex: rec_s.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Retired,
            valid_from_epoch: 1,
            valid_until_epoch: Some(1),
            not_before_unix_ms: 0,
            expires_at_unix_ms: now_ms + 3_600_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        }],
        &auth_signer,
        None,
    )
    .unwrap();
    let reg_retired_path = base.join("custody_registry_retired.jcs.json");
    fs::write(&reg_retired_path, reg_retired.to_canonical_json_bytes().unwrap()).unwrap();
    let hwm_retired_path = base.join("custody_hwm_retired.jcs.json");
    let ret_out = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--custody-registry",
            reg_retired_path.to_str().unwrap(),
            "--custody-authority-pubkey",
            &auth_signer.public_key_hex(),
            "--custody-hwm",
            hwm_retired_path.to_str().unwrap(),
            "--containment-epoch",
            "1",
            "--now-unix-ms",
            &now_ms.to_string(),
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let ret_stderr = String::from_utf8_lossy(&ret_out.stderr);
    assert_eq!(
        ret_out.status.code(),
        Some(13),
        "retired recovery_verifier key MUST fail Exit 13; stderr={ret_stderr}"
    );
    assert!(
        ret_stderr.contains("RETIRED") || ret_stderr.contains("CUSTODY"),
        "expected retired custody rejection diagnostic; stderr={ret_stderr}"
    );
    assert!(!att_out_path.exists());

    // 5. Wrong-epoch active recovery_verifier key (valid_from_epoch=2 at --containment-epoch 1)
    // MUST be rejected fail-closed (Exit 13)
    let reg_epoch = CustodyKeyRegistry::build_signed(
        "reg-g4a-epoch-rec",
        1,
        now_ms,
        vec![CustodyKeyEntry {
            key_id: rec_s.key_id.clone(),
            trust_domain: TrustDomain::RecoveryVerifier,
            custodian_principal: normative_custodian_principal(TrustDomain::RecoveryVerifier)
                .to_string(),
            cryptographic_purpose: "sign recovery attestations".to_string(),
            custody_path: sealed_seed.to_string_lossy().to_string(),
            public_key_hex: rec_s.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch: 2,
            valid_until_epoch: None,
            not_before_unix_ms: 0,
            expires_at_unix_ms: now_ms + 3_600_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        }],
        &auth_signer,
        None,
    )
    .unwrap();
    let reg_epoch_path = base.join("custody_registry_epoch.jcs.json");
    fs::write(&reg_epoch_path, reg_epoch.to_canonical_json_bytes().unwrap()).unwrap();
    let hwm_epoch_path = base.join("custody_hwm_epoch.jcs.json");
    let ep_out = Command::new(env!("CARGO_BIN_EXE_acdcr-recovery-verifier"))
        .args([
            "--attest-workspace-commit",
            "--bundle",
            bundle_dir.to_str().unwrap(),
            "--sealed-seed",
            sealed_seed.to_str().unwrap(),
            "--key-id",
            &rec_s.key_id,
            "--scope-id",
            scope_id,
            "--commit-policy-jcs",
            commit_policy_path.to_str().unwrap(),
            "--custody-registry",
            reg_epoch_path.to_str().unwrap(),
            "--custody-authority-pubkey",
            &auth_signer.public_key_hex(),
            "--custody-hwm",
            hwm_epoch_path.to_str().unwrap(),
            "--containment-epoch",
            "1",
            "--now-unix-ms",
            &now_ms.to_string(),
            "--out",
            att_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let ep_stderr = String::from_utf8_lossy(&ep_out.stderr);
    assert_eq!(
        ep_out.status.code(),
        Some(13),
        "wrong-epoch recovery_verifier key MUST fail Exit 13; stderr={ep_stderr}"
    );
    assert!(
        ep_stderr.contains("EPOCH") || ep_stderr.contains("CUSTODY"),
        "expected epoch custody rejection diagnostic; stderr={ep_stderr}"
    );
    assert!(!att_out_path.exists());

    let _ = fs::remove_file(&dummy_sock);
    let _ = fs::remove_dir(&cg_parent);
    let _ = fs::remove_dir_all(&base);
}
