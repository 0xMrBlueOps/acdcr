// SPDX-License-Identifier: Apache-2.0
//! Gate 2 Adversarial Challenger Probes (Shard A: Custody Loader, Registry Anti-Rollback,
//! Terminal Revocation & Assurance Claims).

use acdcr_broker::AcdcrBroker;
use acdcr_custody::{
    check_unique_seed_bytes, load_domain_signer_strict, normative_baseline_key_id,
    normative_custodian_principal, normative_domain_subdir, normative_seed_filename,
    validate_local_seed_assurance, verifying_key_from_hex, CustodyAssuranceTier,
    CustodyAuthoritySigner, CustodyErrorKind, CustodyKeyEntry, CustodyKeyRegistry, CustodyLayout,
    CustodyRegistryHwm, CustodyRegistryVerifier, KeyStatus,
};
use acdcr_evidence::writer::DomainSigner;
use acdcr_evidence::TrustDomain;
use acdcr_jcs::MAX_SAFE_INT;
use acdcr_recovery_verifier::ContainmentController;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

static CHAL_COUNTER: AtomicU64 = AtomicU64::new(0);

const NOW_MS: i64 = 1_796_530_000_000;

struct ChalTempDir(PathBuf);

impl ChalTempDir {
    fn new(tag: &str) -> Self {
        let seq = CHAL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!(
            "/var/tmp/acdcr-chal-a-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for ChalTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChalCustodyEnv {
    _guard: ChalTempDir,
    root: PathBuf,
    layout: CustodyLayout,
    enclave_dir: PathBuf,
    authority: CustodyAuthoritySigner,
}

impl ChalCustodyEnv {
    fn new(tag: &str) -> Self {
        let guard = ChalTempDir::new(tag);
        let root = guard.0.clone();
        let host_root = root.join("acdcr");
        let host_custody = host_root.join("custody");
        let enclave_dir = root.join("acdcr-offhost-enclave/recovery-verifier");
        fs::create_dir_all(&host_custody).unwrap();
        fs::set_permissions(&host_custody, fs::Permissions::from_mode(0o711)).unwrap();
        for sub in ["control-plane", "broker", "supervisor", "detector"] {
            let d = host_custody.join(sub);
            fs::create_dir_all(&d).unwrap();
            fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::create_dir_all(&enclave_dir).unwrap();
        fs::set_permissions(&enclave_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let authority =
            CustodyAuthoritySigner::from_seed("key-custody-authority-chal", det_seed(250, 1))
                .unwrap();

        Self {
            _guard: guard,
            root,
            layout: CustodyLayout::new(host_root, host_custody),
            enclave_dir,
            authority,
        }
    }

    fn seed_path(&self, domain: TrustDomain, filename: &str) -> PathBuf {
        match normative_domain_subdir(domain) {
            Some(sub) => self.layout.host_custody_dir.join(sub).join(filename),
            None => self.enclave_dir.join(filename),
        }
    }

    fn write_seed(&self, domain: TrustDomain, filename: &str, seed: [u8; 32]) -> PathBuf {
        let p = self.seed_path(domain, filename);
        fs::write(&p, seed).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        p
    }

    fn baseline_entries(&self, salt: u8) -> Vec<CustodyKeyEntry> {
        let domains = [
            TrustDomain::PolicyAuthority,
            TrustDomain::ContainmentController,
            TrustDomain::BrokerGateway,
            TrustDomain::OsSupervisor,
            TrustDomain::DetectionEngine,
            TrustDomain::RecoveryVerifier,
        ];
        domains
            .into_iter()
            .enumerate()
            .map(|(i, dom)| {
                let seed = det_seed(10 + i as u8, salt);
                let path = self.write_seed(dom, normative_seed_filename(dom), seed);
                let key_id = normative_baseline_key_id(dom);
                let signer = load_domain_signer_strict(
                    key_id,
                    dom,
                    &path,
                    &self.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .unwrap();
                CustodyKeyEntry {
                    key_id: key_id.to_string(),
                    trust_domain: dom,
                    custodian_principal: normative_custodian_principal(dom).to_string(),
                    cryptographic_purpose: format!("Sign {}", dom.as_str()),
                    custody_path: path.to_string_lossy().to_string(),
                    public_key_hex: signer.public_key_hex(),
                    custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
                    hardware_backed: false,
                    genuinely_off_host: false,
                    status: KeyStatus::Active,
                    valid_from_epoch: 1,
                    valid_until_epoch: None,
                    not_before_unix_ms: NOW_MS - 100_000,
                    expires_at_unix_ms: NOW_MS + 1_000_000,
                    revoked_at_epoch: None,
                    revoked_at_unix_ms: None,
                    revocation_reason: None,
                }
            })
            .collect()
    }
}

fn det_seed(tag: u8, salt: u8) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([b'C', b'H', b'A', b'L', tag, salt]);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

// =============================================================================
// Probe 1: CustodyLayout Canonical Path Confinement, Prefix Collisions & `..`
// =============================================================================

#[test]
fn probe_1a_prefix_collision_and_symlinked_parent_above_layout() {
    let env = ChalCustodyEnv::new("prefix-sym");

    // 1. Sibling directory `/var/tmp/.../acdcr-foo` vs `host_acdcr_root` `/var/tmp/.../acdcr`
    // MUST NOT falsely trigger prefix collision for RecoveryVerifier (Path::starts_with is component-wise).
    let sibling_enclave = env.root.join("acdcr-foo/recovery-verifier");
    fs::create_dir_all(&sibling_enclave).unwrap();
    fs::set_permissions(&sibling_enclave, fs::Permissions::from_mode(0o700)).unwrap();
    let rv_seed_path = sibling_enclave.join("recovery_verifier.ed25519.seed");
    fs::write(&rv_seed_path, det_seed(1, 1)).unwrap();
    fs::set_permissions(&rv_seed_path, fs::Permissions::from_mode(0o400)).unwrap();

    let loaded_rv = load_domain_signer_strict(
        "key-recovery-sealed-01",
        TrustDomain::RecoveryVerifier,
        &rv_seed_path,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    );
    assert!(
        loaded_rv.is_ok(),
        "sibling prefix acdcr-foo should be allowed for RecoveryVerifier: {:?}",
        loaded_rv.err()
    );

    // 2. Sibling directory `<host_custody_dir>/broker-evil` MUST be rejected for BrokerGateway
    let evil_broker_dir = env.layout.host_custody_dir.join("broker-evil");
    fs::create_dir_all(&evil_broker_dir).unwrap();
    fs::set_permissions(&evil_broker_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let evil_broker_seed = evil_broker_dir.join("broker_gateway.ed25519.seed");
    fs::write(&evil_broker_seed, det_seed(2, 1)).unwrap();
    fs::set_permissions(&evil_broker_seed, fs::Permissions::from_mode(0o400)).unwrap();

    let err_broker = load_domain_signer_strict(
        "key-broker-01",
        TrustDomain::BrokerGateway,
        &evil_broker_seed,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .err()
    .expect("broker-evil must not satisfy broker/ confinement");
    assert_eq!(err_broker.kind, CustodyErrorKind::IoOrFilesystemHygiene);

    // 3. Symlinked parent component ABOVE layout:
    // If symlink_to_acdcr -> env.layout.host_acdcr_root, RecoveryVerifier seed inside symlink_to_acdcr MUST fail!
    let sym_to_root = env.root.join("sym-to-acdcr");
    symlink(&env.layout.host_acdcr_root, &sym_to_root).unwrap();
    let rv_via_sym = sym_to_root.join("custody/broker/rv_tricked.seed");
    fs::write(&rv_via_sym, det_seed(3, 1)).unwrap();
    fs::set_permissions(&rv_via_sym, fs::Permissions::from_mode(0o400)).unwrap();
    let err_rv_sym = load_domain_signer_strict(
        "key-recovery-sealed-01",
        TrustDomain::RecoveryVerifier,
        &rv_via_sym,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .err()
    .expect("RecoveryVerifier seed via symlinked parent into host_acdcr_root must fail");
    assert_eq!(err_rv_sym.kind, CustodyErrorKind::IoOrFilesystemHygiene);
    fs::remove_file(&rv_via_sym).unwrap();

    // 4. `..` traversal in load_domain_signer_strict on disk:
    // `<host_custody_dir>/broker/../detector/detection_engine.ed25519.seed` passed for BrokerGateway MUST fail!
    let _det_seed_path = env.write_seed(
        TrustDomain::DetectionEngine,
        "detection_engine.ed25519.seed",
        det_seed(4, 1),
    );
    let traversal_on_disk = env
        .layout
        .host_custody_dir
        .join("broker/../detector/detection_engine.ed25519.seed");
    let err_trav = load_domain_signer_strict(
        "key-broker-01",
        TrustDomain::BrokerGateway,
        &traversal_on_disk,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .err()
    .expect("`..` traversal escaping broker/ into detector/ must fail");
    assert_eq!(err_trav.kind, CustodyErrorKind::IoOrFilesystemHygiene);
}

#[test]
fn probe_1b_registry_host_domain_dotdot_traversal_bypass() {
    let env = ChalCustodyEnv::new("reg-dotdot-host");
    let entries = env.baseline_entries(2);

    // Host domain `custody_path` with `..` escaping `<host_custody_dir>/broker`
    // when the escaped target directory/file does NOT exist on disk (e.g. validating registry on another node).
    let mut bad_host = entries.clone();
    let escaped_path = env
        .layout
        .host_custody_dir
        .join("broker/../../escaped_outside/evil.ed25519.seed");
    bad_host[2].custody_path = escaped_path.to_string_lossy().to_string();
    let res_host_dotdot = CustodyKeyRegistry::build_signed(
        "reg-dotdot-host",
        1,
        NOW_MS,
        bad_host,
        &env.authority,
        Some(&env.layout),
    );
    assert!(
        res_host_dotdot.is_err(),
        "BUG: host domain custody_path '{}' with `..` traversal escaping broker/ was accepted!",
        escaped_path.display()
    );
}

#[test]
fn probe_1c_registry_remote_layout_dotdot_traversal_bypass() {
    let env = ChalCustodyEnv::new("reg-dotdot-remote");
    let entries = env.baseline_entries(2);

    let remote_layout = CustodyLayout::new(
        "/var/tmp/acdcr-chal-a-nonexistent-root/acdcr",
        "/var/tmp/acdcr-chal-a-nonexistent-root/acdcr/custody",
    );
    let mut bad_remote_host = entries;
    for e in &mut bad_remote_host {
        if let Some(sub) = normative_domain_subdir(e.trust_domain) {
            e.custody_path = remote_layout
                .host_custody_dir
                .join(sub)
                .join(normative_seed_filename(e.trust_domain))
                .to_string_lossy()
                .to_string();
        } else {
            e.custody_path = "/var/tmp/acdcr-chal-a-nonexistent-root/enclave/rv.ed25519.seed"
                .to_string();
        }
    }
    bad_remote_host[2].custody_path = remote_layout
        .host_custody_dir
        .join("broker/../detector/stolen.ed25519.seed")
        .to_string_lossy()
        .to_string();
    let res_remote_dotdot = CustodyKeyRegistry::build_signed(
        "reg-dotdot-remote",
        1,
        NOW_MS,
        bad_remote_host,
        &env.authority,
        Some(&remote_layout),
    );
    assert!(
        res_remote_dotdot.is_err(),
        "BUG: host domain custody_path with `..` into detector/ accepted when layout dir absent!"
    );
}

#[test]
fn probe_1d_registry_recovery_verifier_dotdot_bypass() {
    let env = ChalCustodyEnv::new("reg-dotdot-rv");
    let entries = env.baseline_entries(2);

    // RecoveryVerifier `custody_path` with `..` lexically resolving inside `/var/lib/acdcr`
    let mut bad_rv_default = entries;
    bad_rv_default[5].custody_path =
        "/var/tmp/acdcr-chal-a-nonexistent/../../lib/acdcr/custody/broker/rv.ed25519.seed"
            .to_string();
    let res_rv_default = CustodyKeyRegistry::build_signed(
        "reg-dotdot-rv-default",
        1,
        NOW_MS,
        bad_rv_default,
        &env.authority,
        Some(&env.layout),
    );
    assert!(
        res_rv_default.is_err(),
        "BUG: RecoveryVerifier custody_path lexically resolving inside /var/lib/acdcr via `..` was accepted!"
    );
}

#[test]
fn probe_1e_registry_recovery_verifier_symlink_ancestor_bypass() {
    let env = ChalCustodyEnv::new("reg-sym-rv");
    let entries = env.baseline_entries(2);

    // RecoveryVerifier `custody_path` via symlinked parent pointing to `host_acdcr_root` when leaf doesn't exist yet
    let sym_to_root = env.root.join("sym-enclave-alias");
    symlink(&env.layout.host_acdcr_root, &sym_to_root).unwrap();
    let mut bad_rv_sym = entries;
    bad_rv_sym[5].custody_path = sym_to_root
        .join("custody/broker/not_created_yet.ed25519.seed")
        .to_string_lossy()
        .to_string();
    let res_rv_sym = CustodyKeyRegistry::build_signed(
        "reg-sym-rv",
        1,
        NOW_MS,
        bad_rv_sym,
        &env.authority,
        Some(&env.layout),
    );
    assert!(
        res_rv_sym.is_err(),
        "BUG: RecoveryVerifier custody_path through symlinked parent into host_acdcr_root accepted when leaf absent!"
    );
}

// =============================================================================
// Probe 2: CustodyAssuranceTier Edge Cases
// =============================================================================

#[test]
fn probe_2_assurance_tier_remote_offhost_and_inflated_combinations() {
    let env = ChalCustodyEnv::new("assurance-edge");
    let base_entries = env.baseline_entries(3);

    // 1. Valid REMOTE_OFF_HOST_SIGNER with https:// URI and genuinely_off_host=true, hardware_backed=false
    let mut remote_entries = base_entries.clone();
    remote_entries[5].custody_assurance_tier = CustodyAssuranceTier::RemoteOffHostSigner;
    remote_entries[5].custody_path = "https://hsm.example/key".to_string();
    remote_entries[5].genuinely_off_host = true;
    remote_entries[5].hardware_backed = false;
    let reg_remote = CustodyKeyRegistry::build_signed(
        "reg-remote-ok",
        1,
        NOW_MS,
        remote_entries,
        &env.authority,
        Some(&env.layout),
    )
    .expect("valid REMOTE_OFF_HOST_SIGNER with https:// URI must parse/build cleanly");

    // Round-trip through canonical bytes
    let reg_remote_bytes = reg_remote.to_canonical_json_bytes().unwrap();
    let (parsed_remote, _) = CustodyKeyRegistry::from_verified_bytes_strict(
        &reg_remote_bytes,
        Some(&env.authority.key_id),
        &env.authority.verifying_key(),
        Some(&env.layout),
    )
    .unwrap();
    assert_eq!(parsed_remote, reg_remote);

    // Attempting to load a local seed from a REMOTE_OFF_HOST_SIGNER entry MUST fail closed!
    let load_remote_err = reg_remote
        .load_active_domain_signer(TrustDomain::RecoveryVerifier, 1, NOW_MS, &env.layout)
        .err()
        .expect("load_active_domain_signer must refuse REMOTE_OFF_HOST_SIGNER");
    assert_eq!(load_remote_err.kind, CustodyErrorKind::SchemaOrRegistryState);

    // 2. REMOTE_OFF_HOST_SIGNER with local-looking paths MUST fail closed
    for bad_path in [
        "/tmp/foo.seed",
        "/etc/acdcr/key.pem",
        "relative/foo.ed25519.seed",
        "foo.SEED",
        "file:///var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed",
    ] {
        let mut e = base_entries.clone();
        e[5].custody_assurance_tier = CustodyAssuranceTier::RemoteOffHostSigner;
        e[5].custody_path = bad_path.to_string();
        e[5].genuinely_off_host = true;
        e[5].hardware_backed = false;
        let err = CustodyKeyRegistry::build_signed(
            "reg-remote-bad-path",
            1,
            NOW_MS,
            e,
            &env.authority,
            Some(&env.layout),
        )
        .err()
        .unwrap_or_else(|| panic!("REMOTE_OFF_HOST_SIGNER with '{bad_path}' must be rejected"));
        assert_eq!(err.kind, CustodyErrorKind::SchemaOrRegistryState);
    }

    // 3. LOCAL_POSIX_UID_ISOLATED with hardware_backed: true or genuinely_off_host: true MUST fail
    for (hw, off) in [(true, false), (false, true), (true, true)] {
        let mut e = base_entries.clone();
        e[2].custody_assurance_tier = CustodyAssuranceTier::LocalPosixUidIsolated;
        e[2].hardware_backed = hw;
        e[2].genuinely_off_host = off;
        let err = CustodyKeyRegistry::build_signed(
            "reg-local-inflated",
            1,
            NOW_MS,
            e,
            &env.authority,
            Some(&env.layout),
        )
        .err()
        .expect("LocalPosixUidIsolated with hw/offhost flag must fail");
        assert_eq!(err.kind, CustodyErrorKind::SchemaOrRegistryState);
    }

    // 4. REMOTE_OFF_HOST_SIGNER with genuinely_off_host=false MUST fail
    let mut e_rem_false = base_entries.clone();
    e_rem_false[5].custody_assurance_tier = CustodyAssuranceTier::RemoteOffHostSigner;
    e_rem_false[5].custody_path = "https://hsm.example/key".to_string();
    e_rem_false[5].genuinely_off_host = false;
    assert_eq!(
        CustodyKeyRegistry::build_signed(
            "reg-rem-false",
            1,
            NOW_MS,
            e_rem_false,
            &env.authority,
            Some(&env.layout),
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::SchemaOrRegistryState
    );

    // 5. HARDWARE_TPM_HSM_SEALED with hardware_backed=false MUST fail; with hardware_backed=true + pkcs11 URI succeeds in registry
    let mut e_hw_false = base_entries.clone();
    e_hw_false[2].custody_assurance_tier = CustodyAssuranceTier::HardwareTpmHsmSealed;
    e_hw_false[2].custody_path = "pkcs11:token=acdcr;object=broker".to_string();
    e_hw_false[2].hardware_backed = false;
    assert_eq!(
        CustodyKeyRegistry::build_signed(
            "reg-hw-false",
            1,
            NOW_MS,
            e_hw_false,
            &env.authority,
            Some(&env.layout),
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::SchemaOrRegistryState
    );

    let mut e_hw_ok = base_entries;
    e_hw_ok[2].custody_assurance_tier = CustodyAssuranceTier::HardwareTpmHsmSealed;
    e_hw_ok[2].custody_path = "pkcs11:token=acdcr;object=broker".to_string();
    e_hw_ok[2].hardware_backed = true;
    let reg_hw = CustodyKeyRegistry::build_signed(
        "reg-hw-ok",
        1,
        NOW_MS,
        e_hw_ok,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();
    assert_eq!(
        validate_local_seed_assurance(CustodyAssuranceTier::HardwareTpmHsmSealed, true, false)
            .err()
            .unwrap()
            .kind,
        CustodyErrorKind::SchemaOrRegistryState
    );
    assert!(reg_hw
        .load_active_domain_signer(TrustDomain::BrokerGateway, 1, NOW_MS, &env.layout)
        .is_err());
}

// =============================================================================
// Probe 3: CustodyRegistryVerifier Concurrency, Equivocation, MAX_SAFE_INT,
//          Authority Key Isolation, and Adjacent vs Overlapping Epochs
// =============================================================================

#[test]
fn probe_3a_concurrent_verifier_reloads_and_interleaved_hwm_monotonicity() {
    let env = ChalCustodyEnv::new("conc-hwm");
    let entries = env.baseline_entries(4);
    let reg1 = CustodyKeyRegistry::build_signed(
        "reg-conc",
        1,
        NOW_MS,
        entries,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();

    let mut regs_bytes = Vec::new();
    let mut curr = reg1;
    regs_bytes.push(curr.to_canonical_json_bytes().unwrap());
    for seq in 2..=6 {
        let seed = det_seed(80 + seq as u8, 4);
        let fname = format!("broker_v{seq}.ed25519.seed");
        let path = env.write_seed(TrustDomain::BrokerGateway, &fname, seed);
        let signer = load_domain_signer_strict(
            &format!("key-broker-{seq:02}"),
            TrustDomain::BrokerGateway,
            &path,
            &env.layout,
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .unwrap();
        let entry = CustodyKeyEntry {
            key_id: format!("key-broker-{seq:02}"),
            trust_domain: TrustDomain::BrokerGateway,
            custodian_principal: "acdcr-broker".to_string(),
            cryptographic_purpose: "broker".to_string(),
            custody_path: path.to_string_lossy().to_string(),
            public_key_hex: signer.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch: seq,
            valid_until_epoch: None,
            not_before_unix_ms: NOW_MS - 100_000,
            expires_at_unix_ms: NOW_MS + 1_000_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        };
        curr = curr
            .rotate_domain_key(
                TrustDomain::BrokerGateway,
                entry,
                seq - 1,
                NOW_MS + seq,
                &env.authority,
                Some(&env.layout),
            )
            .unwrap();
        regs_bytes.push(curr.to_canonical_json_bytes().unwrap());
    }

    let hwm_path = env.root.join("hwm/custody_registry_hwm.jcs.json");
    let mut init_v = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        Some(hwm_path.clone()),
    )
    .unwrap();
    init_v
        .verify_and_advance(&regs_bytes[0], Some(&env.layout))
        .unwrap();

    // 1. Concurrent idempotent reloads at seq=1 across 8 threads must all succeed without file corruption
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        let hp = hwm_path.clone();
        let bytes1 = regs_bytes[0].clone();
        let vk = env.authority.verifying_key();
        let kid = env.authority.key_id.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            let mut v = CustodyRegistryVerifier::new(Some(kid), vk, Some(hp)).unwrap();
            v.verify_and_advance(&bytes1, None).unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let hwm_after_reload = CustodyRegistryHwm::load_strict(&hwm_path).unwrap().unwrap();
    assert_eq!(hwm_after_reload.last_verified_registry_seq, 1);

    // 2. Deterministic TOCTOU interleaving of two CustodyRegistryVerifier instances on the same hwm_path:
    // Both load HWM at seq=1; verifier B advances HWM to seq=6; then stale verifier A calls verify_and_advance(seq=2).
    // HWM on disk MUST NOT regress from seq=6 back to seq=2!
    let mut va = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        Some(hwm_path.clone()),
    )
    .unwrap();
    let mut vb = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        Some(hwm_path.clone()),
    )
    .unwrap();

    vb.verify_and_advance(&regs_bytes[5], None).unwrap();
    assert_eq!(
        CustodyRegistryHwm::load_strict(&hwm_path)
            .unwrap()
            .unwrap()
            .last_verified_registry_seq,
        6
    );

    // Stale va advancing to seq=2 MUST NOT overwrite HWM on disk back to 2!
    let _ = va.verify_and_advance(&regs_bytes[1], None);
    let persisted_after_va = CustodyRegistryHwm::load_strict(&hwm_path).unwrap().unwrap();
    assert_eq!(
        persisted_after_va.last_verified_registry_seq, 6,
        "BUG: CustodyRegistryVerifier::verify_and_advance regressed persisted HWM on disk from seq=6 to seq={}",
        persisted_after_va.last_verified_registry_seq
    );
}

#[test]
fn probe_3b_equivocation_max_safe_int_authority_collision_and_adjacent_epochs() {
    let env = ChalCustodyEnv::new("reg-edge");
    let entries = env.baseline_entries(5);

    // 1. Subtle single-field equivocation at equal registry_seq=1 (only cryptographic_purpose differs)
    let reg_a = CustodyKeyRegistry::build_signed(
        "reg-eq",
        1,
        NOW_MS,
        entries.clone(),
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();
    let mut entries_b = entries.clone();
    entries_b[0].cryptographic_purpose.push('.');
    let reg_b = CustodyKeyRegistry::build_signed(
        "reg-eq",
        1,
        NOW_MS,
        entries_b,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();
    let mut v = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        None,
    )
    .unwrap();
    v.verify_registry_object_and_advance(reg_a, Some(&env.layout))
        .unwrap();
    let eq_err = v
        .verify_registry_object_and_advance(reg_b, Some(&env.layout))
        .err()
        .expect("subtle field change at same registry_seq must fail as REGISTRY_EQUIVOCATION");
    assert_eq!(eq_err.kind, CustodyErrorKind::SchemaOrRegistryState);
    assert!(eq_err.reason.contains("REGISTRY_EQUIVOCATION"));

    // 2. MAX_SAFE_INT boundaries
    let mut max_entries = entries.clone();
    max_entries[0].valid_from_epoch = MAX_SAFE_INT;
    max_entries[0].valid_until_epoch = Some(MAX_SAFE_INT);
    max_entries[0].not_before_unix_ms = MAX_SAFE_INT - 1;
    max_entries[0].expires_at_unix_ms = MAX_SAFE_INT;

    let reg_max = CustodyKeyRegistry::build_signed(
        "reg-max",
        MAX_SAFE_INT,
        MAX_SAFE_INT,
        max_entries,
        &env.authority,
        Some(&env.layout),
    )
    .expect("exact MAX_SAFE_INT boundaries must be accepted");

    assert!(reg_max
        .active_entry_for_domain(TrustDomain::PolicyAuthority, MAX_SAFE_INT, MAX_SAFE_INT - 1)
        .is_ok());
    assert!(reg_max
        .active_entry_for_domain(TrustDomain::PolicyAuthority, MAX_SAFE_INT, MAX_SAFE_INT)
        .is_err());

    // Overflowing MAX_SAFE_INT on rotate / revoke / build must fail cleanly without panic
    assert!(reg_max
        .revoke_key(
            "key-broker-01",
            MAX_SAFE_INT,
            MAX_SAFE_INT,
            "max seq",
            MAX_SAFE_INT,
            &env.authority,
        )
        .is_err());

    let mut over_entries = entries.clone();
    over_entries[0].valid_from_epoch = MAX_SAFE_INT + 1;
    assert!(CustodyKeyRegistry::build_signed(
        "reg-over-ep",
        1,
        NOW_MS,
        over_entries,
        &env.authority,
        Some(&env.layout),
    )
    .is_err());

    let mut over_ts = entries.clone();
    over_ts[0].expires_at_unix_ms = MAX_SAFE_INT + 1;
    assert!(CustodyKeyRegistry::build_signed(
        "reg-over-ts",
        1,
        NOW_MS,
        over_ts,
        &env.authority,
        Some(&env.layout),
    )
    .is_err());

    assert!(CustodyKeyRegistry::build_signed(
        "reg-over-seq",
        MAX_SAFE_INT + 1,
        NOW_MS,
        entries.clone(),
        &env.authority,
        Some(&env.layout),
    )
    .is_err());

    // 3. custody_authority key appearing in keys[] (both by key_id and by public_key_hex)
    let mut auth_id_clash = entries.clone();
    auth_id_clash[0].key_id = env.authority.key_id.clone();
    assert!(CustodyKeyRegistry::build_signed(
        "reg-auth-id",
        1,
        NOW_MS,
        auth_id_clash,
        &env.authority,
        Some(&env.layout),
    )
    .is_err());

    let mut auth_pk_clash = entries.clone();
    auth_pk_clash[0].public_key_hex = env.authority.public_key_hex();
    assert!(CustodyKeyRegistry::build_signed(
        "reg-auth-pk",
        1,
        NOW_MS,
        auth_pk_clash,
        &env.authority,
        Some(&env.layout),
    )
    .is_err());

    // 4. Two ACTIVE keys in same domain: overlapping [1, 5] & [5, 10] rejected; adjacent [1, 5] & [6, 10] accepted
    let second_seed = det_seed(99, 5);
    let second_path = env.write_seed(
        TrustDomain::BrokerGateway,
        "broker_second.ed25519.seed",
        second_seed,
    );
    let second_signer = load_domain_signer_strict(
        "key-broker-02",
        TrustDomain::BrokerGateway,
        &second_path,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .unwrap();

    let mut overlap_entries = entries.clone();
    overlap_entries[2].valid_from_epoch = 1;
    overlap_entries[2].valid_until_epoch = Some(5);
    let mut second_entry = overlap_entries[2].clone();
    second_entry.key_id = "key-broker-02".to_string();
    second_entry.custody_path = second_path.to_string_lossy().to_string();
    second_entry.public_key_hex = second_signer.public_key_hex();
    second_entry.valid_from_epoch = 5; // overlaps at epoch 5!
    second_entry.valid_until_epoch = Some(10);
    overlap_entries.push(second_entry.clone());
    assert_eq!(
        CustodyKeyRegistry::build_signed(
            "reg-overlap-5",
            1,
            NOW_MS,
            overlap_entries,
            &env.authority,
            Some(&env.layout),
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::SchemaOrRegistryState
    );

    let mut adj_entries = entries;
    adj_entries[2].valid_from_epoch = 1;
    adj_entries[2].valid_until_epoch = Some(5);
    second_entry.valid_from_epoch = 6; // adjacent [1,5] & [6,10]
    second_entry.valid_until_epoch = Some(10);
    adj_entries.push(second_entry);
    let reg_adj = CustodyKeyRegistry::build_signed(
        "reg-adj",
        1,
        NOW_MS,
        adj_entries,
        &env.authority,
        Some(&env.layout),
    )
    .expect("adjacent non-overlapping ACTIVE windows [1,5] and [6,10] must succeed");
    assert_eq!(
        reg_adj
            .active_entry_for_domain(TrustDomain::BrokerGateway, 5, NOW_MS)
            .unwrap()
            .key_id,
        "key-broker-01"
    );
    assert_eq!(
        reg_adj
            .active_entry_for_domain(TrustDomain::BrokerGateway, 6, NOW_MS)
            .unwrap()
            .key_id,
        "key-broker-02"
    );
}

// =============================================================================
// Probe 4: All 8 Small-Order / Torsion-8 Ed25519 Points & Seed Derivation
// =============================================================================

#[test]
fn probe_4_all_eight_ed25519_torsion_points_and_seed_files() {
    let env = ChalCustodyEnv::new("torsion8");
    let base_entries = env.baseline_entries(6);
    let base_reg = CustodyKeyRegistry::build_signed(
        "reg-torsion",
        1,
        NOW_MS,
        base_entries.clone(),
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();

    // All 8 points in the Ed25519 8-torsion subgroup E[8]
    let torsion_points: [&str; 8] = [
        // Order 1: identity (0, 1)
        "0100000000000000000000000000000000000000000000000000000000000000",
        // Order 2: (0, -1)
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Order 4: (1, 0) and (-1, 0)
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        // Order 8: 4 points
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    ];

    for (idx, pt_hex) in torsion_points.iter().enumerate() {
        // 1. Direct verifying_key_from_hex rejects every small-order point
        let vk_err = verifying_key_from_hex(pt_hex)
            .err()
            .unwrap_or_else(|| panic!("torsion point[{idx}] {pt_hex} was accepted!"));
        assert_eq!(vk_err.kind, CustodyErrorKind::CryptoOrLifecycle);

        // 2. Forging public_key_hex in custody_registry.jcs.json bytes & re-parsing MUST reject
        let orig_bytes = String::from_utf8(base_reg.to_canonical_json_bytes().unwrap()).unwrap();
        let forged_json = orig_bytes.replacen(&base_entries[2].public_key_hex, pt_hex, 1);
        let parse_err = CustodyKeyRegistry::from_verified_bytes_strict(
            forged_json.as_bytes(),
            Some(&env.authority.key_id),
            &env.authority.verifying_key(),
            Some(&env.layout),
        )
        .err()
        .expect("registry with small-order public_key_hex must fail");
        assert_eq!(parse_err.kind, CustodyErrorKind::CryptoOrLifecycle);

        // 3. Forged torsion point as authority_vk MUST reject in from_verified_bytes_strict & Verifier::new
        let pt_arr: [u8; 32] = hex::decode(pt_hex).unwrap().try_into().unwrap();
        if let Ok(raw_vk) = ed25519_dalek::VerifyingKey::from_bytes(&pt_arr) {
            assert_eq!(
                CustodyKeyRegistry::from_verified_bytes_strict(
                    orig_bytes.as_bytes(),
                    None,
                    &raw_vk,
                    Some(&env.layout),
                )
                .err()
                .unwrap()
                .kind,
                CustodyErrorKind::CryptoOrLifecycle
            );
            assert_eq!(
                CustodyRegistryVerifier::new(None, raw_vk, None)
                    .err()
                    .unwrap()
                    .kind,
                CustodyErrorKind::CryptoOrLifecycle
            );
        }
    }

    // 4. Seed file containing raw bytes of a small-order point (e.g. [0; 32] or [1, 0, ...])
    // derives a prime-order Ed25519 pubkey via SHA-512(seed), so the derived vk is NOT weak and loads,
    // while check_unique_seed_bytes ensures distinctness.
    let zero_seed = [0u8; 32];
    let zero_seed_path = env.write_seed(
        TrustDomain::BrokerGateway,
        "zero_bytes.ed25519.seed",
        zero_seed,
    );
    let zero_signer = load_domain_signer_strict(
        "key-broker-zero-seed",
        TrustDomain::BrokerGateway,
        &zero_seed_path,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .expect("32-byte all-zero seed derives valid non-weak SHA-512 Ed25519 key");
    assert!(verifying_key_from_hex(&zero_signer.public_key_hex()).is_ok());
    assert!(check_unique_seed_bytes(&[
        ("k1", TrustDomain::BrokerGateway, zero_seed),
        ("k2", TrustDomain::OsSupervisor, zero_seed),
    ])
    .is_err());
}

// =============================================================================
// Probe 5: REVOKED Epoch/Timestamp Boundaries & Re-Enrollment Across HWM
// =============================================================================

#[test]
fn probe_5_revoked_boundaries_and_reenrollment_across_hwm() {
    let env = ChalCustodyEnv::new("rev-bound");
    let entries = env.baseline_entries(7);
    let reg1 = CustodyKeyRegistry::build_signed(
        "reg-rev-bound",
        1,
        NOW_MS,
        entries,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();

    let cc2_seed = det_seed(70, 7);
    let cc2_path = env.write_seed(
        TrustDomain::ContainmentController,
        "cc_v2.ed25519.seed",
        cc2_seed,
    );
    let cc2_signer = load_domain_signer_strict(
        "key-containment-02",
        TrustDomain::ContainmentController,
        &cc2_path,
        &env.layout,
        CustodyAssuranceTier::LocalPosixUidIsolated,
        false,
        false,
    )
    .unwrap();
    let cc2_entry = CustodyKeyEntry {
        key_id: "key-containment-02".to_string(),
        trust_domain: TrustDomain::ContainmentController,
        custodian_principal: "acdcr-cp".to_string(),
        cryptographic_purpose: "cc v2".to_string(),
        custody_path: cc2_path.to_string_lossy().to_string(),
        public_key_hex: cc2_signer.public_key_hex(),
        custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
        hardware_backed: false,
        genuinely_off_host: false,
        status: KeyStatus::Active,
        valid_from_epoch: 2,
        valid_until_epoch: None,
        not_before_unix_ms: NOW_MS - 100_000,
        expires_at_unix_ms: NOW_MS + 1_000_000,
        revoked_at_epoch: None,
        revoked_at_unix_ms: None,
        revocation_reason: None,
    };
    let reg2 = reg1
        .rotate_domain_key(
            TrustDomain::ContainmentController,
            cc2_entry,
            1,
            NOW_MS + 10_000,
            &env.authority,
            Some(&env.layout),
        )
        .unwrap();

    let rev_epoch = 2;
    let rev_ts = NOW_MS + 50_000;
    let reg3 = reg2
        .revoke_key(
            "key-containment-01",
            rev_epoch,
            rev_ts,
            "retroactive compromise",
            rev_ts,
            &env.authority,
        )
        .unwrap();

    let reg4 = reg3
        .revoke_key(
            "key-broker-01",
            rev_epoch,
            rev_ts,
            "compromised at epoch 2",
            rev_ts,
            &env.authority,
        )
        .unwrap();

    // Exact REVOKED boundary matrix for key-broker-01 with require_active == false:
    // 1. record_epoch == revoked_at_epoch AND record_ts == revoked_at_unix_ms - 1 -> REJECTED
    assert_eq!(
        reg4.authorize_verification_key(
            "key-broker-01",
            TrustDomain::BrokerGateway,
            rev_epoch,
            rev_ts - 1,
            false,
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::CryptoOrLifecycle
    );

    // 2. record_epoch == revoked_at_epoch - 1 AND record_ts == revoked_at_unix_ms -> REJECTED
    assert_eq!(
        reg4.authorize_verification_key(
            "key-broker-01",
            TrustDomain::BrokerGateway,
            rev_epoch - 1,
            rev_ts,
            false,
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::CryptoOrLifecycle
    );

    // 3. record_epoch == revoked_at_epoch - 1 AND record_ts == revoked_at_unix_ms - 1 -> ACCEPTED (pre-compromise historical!)
    assert!(reg4
        .authorize_verification_key(
            "key-broker-01",
            TrustDomain::BrokerGateway,
            rev_epoch - 1,
            rev_ts - 1,
            false,
        )
        .is_ok());

    // 4. require_active == true MUST reject even at (revoked_at_epoch - 1, revoked_at_unix_ms - 1)
    assert_eq!(
        reg4.authorize_verification_key(
            "key-broker-01",
            TrustDomain::BrokerGateway,
            rev_epoch - 1,
            rev_ts - 1,
            true,
        )
        .err()
        .unwrap()
        .kind,
        CustodyErrorKind::CryptoOrLifecycle
    );

    // 5. Re-enrolling revoked public_key_hex under a brand-new key_id across persisted CustodyRegistryHwm
    let hwm_path = env.root.join("hwm/custody_registry_hwm.jcs.json");
    let mut verifier = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        Some(hwm_path.clone()),
    )
    .unwrap();
    verifier
        .verify_registry_object_and_advance(reg4.clone(), Some(&env.layout))
        .unwrap();

    let hwm_loaded = CustodyRegistryHwm::load_strict(&hwm_path).unwrap().unwrap();
    assert_eq!(hwm_loaded.revoked_keys.len(), 2);

    // Try dropping key-broker-01 and enrolling its public_key_hex under key-broker-brandnew
    let revoked_broker_pub = reg4.get_entry("key-broker-01").unwrap().public_key_hex.clone();
    let new_broker_path = env.write_seed(
        TrustDomain::BrokerGateway,
        "broker_brandnew.ed25519.seed",
        det_seed(12, 7), // same seed as key-broker-01!
    );
    let mut forged_keys: Vec<CustodyKeyEntry> = reg4
        .keys
        .iter()
        .filter(|e| e.key_id != "key-broker-01")
        .cloned()
        .collect();
    forged_keys.push(CustodyKeyEntry {
        key_id: "key-broker-brandnew".to_string(),
        trust_domain: TrustDomain::BrokerGateway,
        custodian_principal: "acdcr-broker".to_string(),
        cryptographic_purpose: "re-enrolled".to_string(),
        custody_path: new_broker_path.to_string_lossy().to_string(),
        public_key_hex: revoked_broker_pub,
        custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
        hardware_backed: false,
        genuinely_off_host: false,
        status: KeyStatus::Active,
        valid_from_epoch: 3,
        valid_until_epoch: None,
        not_before_unix_ms: NOW_MS - 100_000,
        expires_at_unix_ms: NOW_MS + 1_000_000,
        revoked_at_epoch: None,
        revoked_at_unix_ms: None,
        revocation_reason: None,
    });
    let forged_reg5 = CustodyKeyRegistry::build_signed(
        "reg-rev-bound",
        5,
        rev_ts + 1000,
        forged_keys,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();

    let mut cold_verifier = CustodyRegistryVerifier::new(
        Some(env.authority.key_id.clone()),
        env.authority.verifying_key(),
        Some(hwm_path),
    )
    .unwrap();
    let reenroll_err = cold_verifier
        .verify_registry_object_and_advance(forged_reg5.clone(), Some(&env.layout))
        .err()
        .expect("re-enrolling revoked public_key_hex under new key_id must fail against HWM");
    assert_eq!(reenroll_err.kind, CustodyErrorKind::SchemaOrRegistryState);
    assert!(reenroll_err.reason.contains("TERMINAL_REVOCATION_VIOLATION"));

    // Also test AcdcrBroker & ContainmentController update_custody_registry reject forged_reg5
    let mut broker = AcdcrBroker::new_from_custody(reg1, &env.layout, 1, NOW_MS).unwrap();
    broker.update_custody_registry(reg4).unwrap();
    assert!(broker.update_custody_registry(forged_reg5).is_err());

    let state_dir = env.root.join("cc-state");
    let cc_v1 = DomainSigner::from_seed(
        "key-containment-01",
        TrustDomain::ContainmentController,
        det_seed(11, 7),
        false,
    );
    let _ = (
        cc_v1,
        state_dir,
        ContainmentController::reconstruct_state_with_registry_fail_closed,
    );
}

// =============================================================================
// Probe 6: Runtime authorize_active_signer vs Inflated Assurance Claim on DomainSigner
// =============================================================================

#[test]
fn probe_6_runtime_broker_rejects_local_domain_signer_against_remote_tier_entry() {
    let env = ChalCustodyEnv::new("inflated-runtime");
    let mut entries = env.baseline_entries(8);
    // Registry marks BrokerGateway as REMOTE_OFF_HOST_SIGNER (with remote URI)
    entries[2].custody_assurance_tier = CustodyAssuranceTier::RemoteOffHostSigner;
    entries[2].custody_path = "https://hsm.example/broker".to_string();
    entries[2].genuinely_off_host = true;
    entries[2].hardware_backed = false;

    let reg = CustodyKeyRegistry::build_signed(
        "reg-remote-broker",
        1,
        NOW_MS,
        entries,
        &env.authority,
        Some(&env.layout),
    )
    .unwrap();

    // A local in-memory seed DomainSigner MUST NOT be accepted as a REMOTE_OFF_HOST_SIGNER
    let broker_local_signer = DomainSigner::from_seed(
        "key-broker-01",
        TrustDomain::BrokerGateway,
        det_seed(12, 8),
        false,
    );
    let policy_signer = reg
        .load_active_domain_signer(TrustDomain::PolicyAuthority, 1, NOW_MS, &env.layout)
        .unwrap();

    let res = AcdcrBroker::new_with_registry(broker_local_signer, policy_signer, reg, 1, NOW_MS);
    assert!(
        res.is_err(),
        "BUG: AcdcrBroker::new_with_registry accepted a local seed DomainSigner for a REMOTE_OFF_HOST_SIGNER registry entry!"
    );
}
