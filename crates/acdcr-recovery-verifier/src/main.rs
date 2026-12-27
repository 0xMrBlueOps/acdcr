// SPDX-License-Identifier: Apache-2.0
//! Separate-process Independent Recovery Verifier executable (`acdcr-recovery-verifier`).
//! Runs outside the single-node enforcement daemon process using the off-host/enclave-sealed
//! `recovery_verifier` Ed25519 seed (`SPEC-REC-002..006`), validates pre-recovery bundle
//! integrity (`TORN_DOWN`), enforces log-derived taint bounds & 1:1 side-effect ledger
//! reconciliation, commits anti-replay records before emitting `recovery_authorization.jcs.json`,
//! and emits deterministically re-runnable `recovery_attestation.jcs.json` artifacts.

use acdcr_custody::{
    load_domain_signer_strict, CustodyAssuranceTier, CustodyKeyRegistry, CustodyLayout,
    CustodyRegistryVerifier,
};
use acdcr_evidence::writer::DomainSigner;
use acdcr_evidence::{ObservedBlob, TrustDomain, MAX_BLOB_BYTES, MAX_BUNDLE_BLOBS_TOTAL_BYTES};
use acdcr_jcs::{MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES, MAX_SAFE_INT};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use acdcr_recovery_verifier::{
    acquire_exclusive_registry_lock, append_recovery_op_durable, atomic_write_file,
    attest_v2_recovered_bundle, attest_verified_bundle, attest_verified_bundle_with_registry,
    attest_workspace_commit_v2_with_registry, authorize_recovery_bundle,
    authorize_recovery_bundle_with_registry, authorize_v2_recovery_bundle_with_registry,
    check_regular_file_existence, load_sealed_recovery_signer, read_bounded_regular_file_strict,
    validate_non_symlink_dir, ContentAddressedBaselineStore,
};
use acdcr_supervisor::WorkspaceCommitPolicy;
use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

fn usage_exit(msg: &str) -> ! {
    eprintln!("CLI_USAGE_ERROR: {msg}");
    eprintln!(
        "Usage:\n  acdcr-recovery-verifier --authorize-recovery --bundle <dir> --sealed-seed <path> --key-id <id> --request-jcs <path> --baseline-store <dir> --side-effect-ledger <path> --ops-registry <path> --out <path> [--trust-store <path>] [--custody-registry <path> --custody-authority-pubkey <64-hex> [--custody-authority-key-id <id>] [--custody-hwm <path>] [--now-unix-ms <i64>]]\n  acdcr-recovery-verifier --attest-bundle --bundle <dir> --sealed-seed <path> --key-id <id> --request-jcs <path> --baseline-store <dir> --side-effect-ledger <path> --out <path> [--trust-store <path>] [--authorization <path>] [--custody-registry <path> --custody-authority-pubkey <64-hex> [--custody-authority-key-id <id>] [--custody-hwm <path>] [--now-unix-ms <i64>]]\n  acdcr-recovery-verifier --attest-workspace-commit --bundle <dir> --sealed-seed <path> --key-id <id> --scope-id <id> --commit-policy-jcs <path> --custody-registry <path> --custody-authority-pubkey <64-hex> --out <path> [--trust-store <path>] [--custody-authority-key-id <id>] [--custody-hwm <path>] [--containment-epoch <i64>] [--now-unix-ms <i64>] [--protected-paths-jcs <path>] [--allow-protected-paths-jcs <path>]\n  acdcr-recovery-verifier --authorize-recovery-v2 --bundle <dir> --sealed-seed <path> --key-id <id> --request-jcs <path> --ops-registry <path> --custody-registry <path> --custody-authority-pubkey <64-hex> --out <path> [--trust-store <path>] [--workspace <dir>] [--custody-authority-key-id <id>] [--custody-hwm <path>] [--now-unix-ms <i64>]"
    );
    process::exit(2);
}

fn parse_flag_map(args: &[String], allowed_flags: &[&str]) -> HashMap<String, String> {
    if args.len() % 2 != 0 {
        usage_exit("each flag must be followed by a value");
    }
    let allowed: HashSet<&str> = allowed_flags.iter().copied().collect();
    let mut map = HashMap::new();
    for pair in args.chunks_exact(2) {
        let flag = &pair[0];
        let val = &pair[1];
        if !flag.starts_with("--") || !allowed.contains(flag.as_str()) {
            usage_exit(&format!("unknown or disallowed flag '{flag}'"));
        }
        if val.is_empty() {
            usage_exit(&format!("flag '{flag}' requires a non-empty value"));
        }
        if map.insert(flag.clone(), val.clone()).is_some() {
            usage_exit(&format!("duplicate flag '{flag}'"));
        }
    }
    map
}

fn req_flag(map: &HashMap<String, String>, flag: &str) -> String {
    map.get(flag)
        .cloned()
        .unwrap_or_else(|| usage_exit(&format!("missing required flag '{flag}'")))
}

fn read_input_strict(path: &Path, max_bytes: usize, label: &str) -> Vec<u8> {
    read_bounded_regular_file_strict(path, max_bytes).unwrap_or_else(|e| {
        if e.contains("exceeds bounded limit") {
            eprintln!("SIZE_LIMIT_EXCEEDED ({label}): {e}");
            process::exit(10);
        }
        eprintln!("INPUT_IO_ERROR ({label}): {e}");
        process::exit(2);
    })
}

fn wall_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

struct CustodyCliConfig {
    registry: CustodyKeyRegistry,
    now_unix_ms: i64,
}

fn parse_and_verify_custody_cli(
    flags: &HashMap<String, String>,
    default_hwm_path: Option<PathBuf>,
) -> Option<CustodyCliConfig> {
    parse_and_verify_custody_cli_inner(flags, default_hwm_path, false)
}

fn parse_and_verify_custody_cli_inner(
    flags: &HashMap<String, String>,
    default_hwm_path: Option<PathBuf>,
    allow_standalone_now_ms: bool,
) -> Option<CustodyCliConfig> {
    let has_registry = flags.contains_key("--custody-registry");
    if !has_registry {
        let mut orphans: Vec<&str> = vec![
            "--custody-authority-pubkey",
            "--custody-authority-key-id",
            "--custody-hwm",
        ];
        if !allow_standalone_now_ms {
            orphans.push("--now-unix-ms");
        }
        for orphan in orphans {
            if flags.contains_key(orphan) {
                usage_exit(&format!(
                    "orphan flag '{orphan}' requires '--custody-registry <path>'"
                ));
            }
        }
        return None;
    }

    let registry_path = PathBuf::from(req_flag(flags, "--custody-registry"));
    let pubkey_hex = flags.get("--custody-authority-pubkey").cloned().unwrap_or_else(|| {
        usage_exit("'--custody-authority-pubkey <64-hex>' is required when '--custody-registry' is passed")
    });
    if pubkey_hex.len() != 64
        || !pubkey_hex
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        usage_exit("'--custody-authority-pubkey' must be 64-char lowercase hex");
    }
    let authority_vk = acdcr_custody::verifying_key_from_hex(&pubkey_hex).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(e.exit_code());
    });
    let authority_key_id = flags.get("--custody-authority-key-id").cloned();
    let hwm_path = flags
        .get("--custody-hwm")
        .map(PathBuf::from)
        .or(default_hwm_path);
    let now_unix_ms = match flags.get("--now-unix-ms") {
        Some(raw) => {
            let ts: i64 = raw.parse().unwrap_or_else(|_| {
                usage_exit(&format!("invalid '--now-unix-ms' integer '{raw}'"))
            });
            if !(0..=MAX_SAFE_INT).contains(&ts) {
                usage_exit(&format!(
                    "'--now-unix-ms' ({ts}) out of range [0, {MAX_SAFE_INT}]"
                ));
            }
            ts
        }
        None => wall_unix_ms(),
    };

    let lock_target = hwm_path.as_deref().unwrap_or(&registry_path);
    let _custody_lock = acquire_exclusive_registry_lock(lock_target).unwrap_or_else(|e| {
        eprintln!("CUSTODY_LOCK_ERR: {e}");
        process::exit(2);
    });

    let reg_bytes = read_input_strict(&registry_path, MAX_ENCODED_DOC_BYTES, "custody-registry");
    let mut verifier =
        CustodyRegistryVerifier::new(authority_key_id, authority_vk, hwm_path).unwrap_or_else(
            |e| {
                eprintln!("{e}");
                process::exit(e.exit_code());
            },
        );
    let registry = verifier.verify_and_advance(&reg_bytes, None).unwrap_or_else(|e| {
        eprintln!("{e}");
        process::exit(e.exit_code());
    });

    Some(CustodyCliConfig {
        registry,
        now_unix_ms,
    })
}

fn load_verifier_signer(
    key_id: &str,
    seed_path: &Path,
    custody_enabled: bool,
) -> DomainSigner {
    if custody_enabled {
        load_domain_signer_strict(
            key_id,
            TrustDomain::RecoveryVerifier,
            seed_path,
            &CustodyLayout::default(),
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .unwrap_or_else(|e| {
            eprintln!("VERIFIER_KEY_ERR: {e}");
            process::exit(2);
        })
    } else {
        load_sealed_recovery_signer(key_id, seed_path).unwrap_or_else(|e| {
            eprintln!("VERIFIER_KEY_ERR: {e}");
            process::exit(2);
        })
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");

    match mode {
        "--authorize-recovery" => {
            let flags = parse_flag_map(
                &args[1..],
                &[
                    "--bundle",
                    "--sealed-seed",
                    "--key-id",
                    "--request-jcs",
                    "--baseline-store",
                    "--side-effect-ledger",
                    "--ops-registry",
                    "--out",
                    "--trust-store",
                    "--custody-registry",
                    "--custody-authority-pubkey",
                    "--custody-authority-key-id",
                    "--custody-hwm",
                    "--now-unix-ms",
                ],
            );
            let bundle_dir = PathBuf::from(req_flag(&flags, "--bundle"));
            let seed_path = PathBuf::from(req_flag(&flags, "--sealed-seed"));
            let key_id = req_flag(&flags, "--key-id");
            let req_path = PathBuf::from(req_flag(&flags, "--request-jcs"));
            let baseline_dir = PathBuf::from(req_flag(&flags, "--baseline-store"));
            let ledger_path = PathBuf::from(req_flag(&flags, "--side-effect-ledger"));
            let ops_registry_path = PathBuf::from(req_flag(&flags, "--ops-registry"));
            let out_path = PathBuf::from(req_flag(&flags, "--out"));
            let trust_store_path = flags
                .get("--trust-store")
                .map(PathBuf::from)
                .unwrap_or_else(|| bundle_dir.join("trust_store.jcs.json"));

            let ops_parent = match ops_registry_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let default_hwm_path = ops_parent.join("custody_registry_hwm.jcs.json");
            let custody_cfg = parse_and_verify_custody_cli(&flags, Some(default_hwm_path));

            // Step 1: Validate sealed seed custody & directory hygiene (Exit 2)
            let signer = load_verifier_signer(&key_id, &seed_path, custody_cfg.is_some());
            validate_non_symlink_dir(&bundle_dir).unwrap_or_else(|e| {
                eprintln!("BUNDLE_DIR_ERR: {e}");
                process::exit(2);
            });
            validate_non_symlink_dir(&baseline_dir).unwrap_or_else(|e| {
                eprintln!("BASELINE_DIR_ERR: {e}");
                process::exit(2);
            });

            // Step 2: Strict bounded regular-file reads (no --out touch yet)
            let trust_store_bytes =
                read_input_strict(&trust_store_path, MAX_ENCODED_DOC_BYTES, "trust_store");
            let manifest_bytes = read_input_strict(
                &bundle_dir.join("manifest.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "manifest",
            );
            let events_bytes = read_input_strict(
                &bundle_dir.join("events.jcs.ndjson"),
                MAX_ENCODED_NDJSON_BYTES,
                "events",
            );
            let chain_head_bytes = read_input_strict(
                &bundle_dir.join("chain_head.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "chain_head",
            );
            let request_bytes = read_input_strict(&req_path, MAX_ENCODED_DOC_BYTES, "request-jcs");
            let side_effect_ledger_bytes = read_input_strict(
                &ledger_path,
                MAX_ENCODED_DOC_BYTES,
                "side-effect-ledger",
            );
            if let Err(e) = check_regular_file_existence(&ops_registry_path) {
                eprintln!("OPS_REGISTRY_ERR: {e}");
                process::exit(2);
            }

            let baseline_store = ContentAddressedBaselineStore::new(baseline_dir);
            let recorded_at_unix_ms = custody_cfg
                .as_ref()
                .map(|c| c.now_unix_ms)
                .unwrap_or_else(wall_unix_ms);

            // Serialize read-validate-append across parallel processes with exclusive flock(LOCK_EX)
            let auth_bytes = {
                let _ops_lock = acquire_exclusive_registry_lock(&ops_registry_path).unwrap_or_else(
                    |e| {
                        eprintln!("OPS_REGISTRY_LOCK_ERR: {e}");
                        process::exit(2);
                    },
                );
                let existing_ops_bytes = match check_regular_file_existence(&ops_registry_path) {
                    Ok(true) => Some(read_input_strict(
                        &ops_registry_path,
                        MAX_ENCODED_NDJSON_BYTES,
                        "ops-registry",
                    )),
                    Ok(false) => None,
                    Err(e) => {
                        drop(_ops_lock);
                        eprintln!("OPS_REGISTRY_ERR: {e}");
                        process::exit(2);
                    }
                };

                // Steps 3-4: Full bundle, taint, baseline, side-effect, signing & anti-replay checks
                let (auth_bytes, ops_record) = match custody_cfg.as_ref() {
                    Some(cfg) => authorize_recovery_bundle_with_registry(
                        &signer,
                        &trust_store_bytes,
                        &manifest_bytes,
                        &events_bytes,
                        &chain_head_bytes,
                        &request_bytes,
                        &side_effect_ledger_bytes,
                        &baseline_store,
                        existing_ops_bytes.as_deref(),
                        recorded_at_unix_ms,
                        &cfg.registry,
                        cfg.now_unix_ms,
                    ),
                    None => authorize_recovery_bundle(
                        &signer,
                        &trust_store_bytes,
                        &manifest_bytes,
                        &events_bytes,
                        &chain_head_bytes,
                        &request_bytes,
                        &side_effect_ledger_bytes,
                        &baseline_store,
                        existing_ops_bytes.as_deref(),
                        recorded_at_unix_ms,
                    ),
                }
                .unwrap_or_else(|rej| {
                    eprintln!("{rej}");
                    process::exit(rej.code);
                });

                // Step 5: Commit-Before-Emit — durably fsync ops-registry strictly before touching --out
                append_recovery_op_durable(&ops_registry_path, &ops_record).unwrap_or_else(|e| {
                    eprintln!("OPS_REGISTRY_COMMIT_ERR: {e}");
                    process::exit(2);
                });

                auth_bytes
            };

            // Step 6: Atomic 4-step write to --out
            atomic_write_file(&out_path, &auth_bytes).unwrap_or_else(|e| {
                eprintln!("ATOMIC_OUT_WRITE_ERR: {e}");
                process::exit(2);
            });
        }
        "--attest-bundle" => {
            let flags = parse_flag_map(
                &args[1..],
                &[
                    "--bundle",
                    "--sealed-seed",
                    "--key-id",
                    "--request-jcs",
                    "--baseline-store",
                    "--side-effect-ledger",
                    "--out",
                    "--trust-store",
                    "--authorization",
                    "--custody-registry",
                    "--custody-authority-pubkey",
                    "--custody-authority-key-id",
                    "--custody-hwm",
                    "--now-unix-ms",
                ],
            );
            let bundle_dir = PathBuf::from(req_flag(&flags, "--bundle"));
            let seed_path = PathBuf::from(req_flag(&flags, "--sealed-seed"));
            let key_id = req_flag(&flags, "--key-id");
            let req_path = PathBuf::from(req_flag(&flags, "--request-jcs"));
            let baseline_dir = PathBuf::from(req_flag(&flags, "--baseline-store"));
            let ledger_path = PathBuf::from(req_flag(&flags, "--side-effect-ledger"));
            let out_path = PathBuf::from(req_flag(&flags, "--out"));
            let trust_store_path = flags
                .get("--trust-store")
                .map(PathBuf::from)
                .unwrap_or_else(|| bundle_dir.join("trust_store.jcs.json"));
            let auth_path = flags.get("--authorization").map(PathBuf::from);

            let custody_cfg = parse_and_verify_custody_cli(&flags, None);

            // Step 1: Validate sealed seed custody & directory hygiene (Exit 2)
            let signer = load_verifier_signer(&key_id, &seed_path, custody_cfg.is_some());
            validate_non_symlink_dir(&bundle_dir).unwrap_or_else(|e| {
                eprintln!("BUNDLE_DIR_ERR: {e}");
                process::exit(2);
            });
            validate_non_symlink_dir(&baseline_dir).unwrap_or_else(|e| {
                eprintln!("BASELINE_DIR_ERR: {e}");
                process::exit(2);
            });

            // Step 2: Strict bounded regular-file reads (no --out touch yet)
            let trust_store_bytes =
                read_input_strict(&trust_store_path, MAX_ENCODED_DOC_BYTES, "trust_store");
            let manifest_bytes = read_input_strict(
                &bundle_dir.join("manifest.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "manifest",
            );
            let events_bytes = read_input_strict(
                &bundle_dir.join("events.jcs.ndjson"),
                MAX_ENCODED_NDJSON_BYTES,
                "events",
            );
            let chain_head_bytes = read_input_strict(
                &bundle_dir.join("chain_head.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "chain_head",
            );
            let request_bytes = read_input_strict(&req_path, MAX_ENCODED_DOC_BYTES, "request-jcs");
            let side_effect_ledger_bytes = read_input_strict(
                &ledger_path,
                MAX_ENCODED_DOC_BYTES,
                "side-effect-ledger",
            );
            let auth_bytes = auth_path
                .as_deref()
                .map(|p| read_input_strict(p, MAX_ENCODED_DOC_BYTES, "authorization"));

            let baseline_store = ContentAddressedBaselineStore::new(baseline_dir);

            // Steps 3-5: Full verification, independent taint/ledger derivation, signing & verify_bundle_inputs(..., Some(&att_bytes))
            let att_bytes = match custody_cfg.as_ref() {
                Some(cfg) => attest_verified_bundle_with_registry(
                    &signer,
                    &trust_store_bytes,
                    &manifest_bytes,
                    &events_bytes,
                    &chain_head_bytes,
                    &request_bytes,
                    &side_effect_ledger_bytes,
                    &baseline_store,
                    auth_bytes.as_deref(),
                    &cfg.registry,
                    cfg.now_unix_ms,
                ),
                None => attest_verified_bundle(
                    &signer,
                    &trust_store_bytes,
                    &manifest_bytes,
                    &events_bytes,
                    &chain_head_bytes,
                    &request_bytes,
                    &side_effect_ledger_bytes,
                    &baseline_store,
                    auth_bytes.as_deref(),
                ),
            }
            .unwrap_or_else(|rej| {
                eprintln!("{rej}");
                process::exit(rej.code);
            });

            // Step 6: Atomic 4-step write to --out ONLY after all verification succeeds
            atomic_write_file(&out_path, &att_bytes).unwrap_or_else(|e| {
                eprintln!("ATOMIC_OUT_WRITE_ERR: {e}");
                process::exit(2);
            });
        }
        "--attest-workspace-commit" => {
            let flags = parse_flag_map(
                &args[1..],
                &[
                    "--bundle",
                    "--sealed-seed",
                    "--key-id",
                    "--scope-id",
                    "--out",
                    "--trust-store",
                    "--now-unix-ms",
                    "--commit-policy-jcs",
                    "--protected-paths-jcs",
                    "--allow-protected-paths-jcs",
                    "--custody-registry",
                    "--custody-authority-pubkey",
                    "--custody-authority-key-id",
                    "--custody-hwm",
                    "--containment-epoch",
                ],
            );
            let bundle_dir = PathBuf::from(req_flag(&flags, "--bundle"));
            let seed_path = PathBuf::from(req_flag(&flags, "--sealed-seed"));
            let key_id = req_flag(&flags, "--key-id");
            let scope_id = req_flag(&flags, "--scope-id");
            let out_path = PathBuf::from(req_flag(&flags, "--out"));
            let commit_policy_path = PathBuf::from(req_flag(&flags, "--commit-policy-jcs"));
            let _ = req_flag(&flags, "--custody-registry");
            let _ = req_flag(&flags, "--custody-authority-pubkey");
            let trust_store_path = flags
                .get("--trust-store")
                .map(PathBuf::from)
                .unwrap_or_else(|| bundle_dir.join("trust_store.jcs.json"));
            let containment_epoch = match flags.get("--containment-epoch") {
                Some(raw) => {
                    let ep: i64 = raw.parse().unwrap_or_else(|_| {
                        usage_exit(&format!("invalid '--containment-epoch' integer '{raw}'"))
                    });
                    if !(1..=MAX_SAFE_INT).contains(&ep) {
                        usage_exit(&format!(
                            "'--containment-epoch' ({ep}) out of range [1, {MAX_SAFE_INT}]"
                        ));
                    }
                    ep
                }
                None => 1,
            };
            let out_parent = match out_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let default_hwm_path = out_parent.join("custody_registry_hwm.jcs.json");
            let custody_cfg = parse_and_verify_custody_cli_inner(
                &flags,
                Some(default_hwm_path),
                true,
            )
            .unwrap_or_else(|| {
                usage_exit(
                    "'--custody-registry' and '--custody-authority-pubkey' are required for '--attest-workspace-commit'",
                )
            });
            let attested_at_unix_ms = custody_cfg.now_unix_ms;

            let signer = load_verifier_signer(&key_id, &seed_path, true);
            validate_non_symlink_dir(&bundle_dir).unwrap_or_else(|e| {
                eprintln!("BUNDLE_DIR_ERR: {e}");
                process::exit(2);
            });

            let trust_store_bytes =
                read_input_strict(&trust_store_path, MAX_ENCODED_DOC_BYTES, "trust_store");
            let manifest_bytes = read_input_strict(
                &bundle_dir.join("manifest.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "manifest",
            );
            let events_bytes = read_input_strict(
                &bundle_dir.join("events.jcs.ndjson"),
                MAX_ENCODED_NDJSON_BYTES,
                "events",
            );
            let chain_head_bytes = read_input_strict(
                &bundle_dir.join("chain_head.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "chain_head",
            );

            let mut observed_blobs: Vec<ObservedBlob> = Vec::new();
            let blobs_root = bundle_dir.join("blobs");
            if fs::symlink_metadata(&blobs_root).is_ok() {
                validate_non_symlink_dir(&blobs_root).unwrap_or_else(|e| {
                    eprintln!("BLOBS_DIR_ERR: {e}");
                    process::exit(2);
                });
                let sha_dir = blobs_root.join("sha256");
                if fs::symlink_metadata(&sha_dir).is_ok() {
                    validate_non_symlink_dir(&sha_dir).unwrap_or_else(|e| {
                        eprintln!("BLOBS_SHA256_DIR_ERR: {e}");
                        process::exit(2);
                    });
                    let mut total_blob_bytes: u64 = 0;
                    let rd = fs::read_dir(&sha_dir).unwrap_or_else(|e| {
                        eprintln!("BLOBS_READDIR_ERR: {e}");
                        process::exit(2);
                    });
                    for entry in rd {
                        let entry = entry.unwrap_or_else(|e| {
                            eprintln!("BLOBS_ENTRY_ERR: {e}");
                            process::exit(2);
                        });
                        let fname = entry.file_name().to_string_lossy().to_string();
                        if !fname.ends_with(".bin") || fname.len() != 68 {
                            eprintln!("BLOBS_NAME_ERR: invalid blob filename '{fname}'");
                            process::exit(2);
                        }
                        let hex_part = &fname[..64];
                        if !hex_part
                            .bytes()
                            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                        {
                            eprintln!("BLOBS_NAME_ERR: non-hex64 blob filename '{fname}'");
                            process::exit(2);
                        }
                        let p = entry.path();
                        let lmeta = fs::symlink_metadata(&p).unwrap_or_else(|e| {
                            eprintln!("BLOBS_LSTAT_ERR: {e}");
                            process::exit(2);
                        });
                        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                            eprintln!("BLOBS_TYPE_ERR: non-regular or symlink blob '{fname}'");
                            process::exit(2);
                        }
                        let mut opts = OpenOptions::new();
                        opts.read(true);
                        #[cfg(unix)]
                        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                        let mut f = opts.open(&p).unwrap_or_else(|e| {
                            eprintln!("BLOBS_OPEN_ERR: {e}");
                            process::exit(2);
                        });
                        let mut hasher = Sha256::new();
                        let mut sz: u64 = 0;
                        let mut buf = [0u8; 65536];
                        loop {
                            let n = f.read(&mut buf).unwrap_or_else(|e| {
                                eprintln!("BLOBS_READ_ERR: {e}");
                                process::exit(2);
                            });
                            if n == 0 {
                                break;
                            }
                            sz += n as u64;
                            total_blob_bytes += n as u64;
                            if sz > MAX_BLOB_BYTES || total_blob_bytes > MAX_BUNDLE_BLOBS_TOTAL_BYTES
                            {
                                eprintln!("BLOBS_SIZE_CAP_EXCEEDED");
                                process::exit(10);
                            }
                            hasher.update(&buf[..n]);
                        }
                        observed_blobs.push(ObservedBlob {
                            sha256_filename_hex: hex_part.to_string(),
                            size_bytes: sz,
                            computed_sha256_hex: hex::encode(hasher.finalize()),
                        });
                    }
                }
            }

            let cp_bytes = read_input_strict(
                &commit_policy_path,
                MAX_ENCODED_DOC_BYTES,
                "--commit-policy-jcs",
            );
            let mut commit_policy = WorkspaceCommitPolicy::from_canonical_jcs_bytes(&cp_bytes)
                .unwrap_or_else(|e| {
                    eprintln!("COMMIT_POLICY_JCS_ERR: {e}");
                    process::exit(11);
                });
            let parse_str_array_jcs_file = |flag_name: &str| -> Option<Vec<String>> {
                let p_str = flags.get(flag_name)?;
                let bytes = read_input_strict(Path::new(p_str), MAX_ENCODED_DOC_BYTES, flag_name);
                let doc = acdcr_jcs::parse_wire_canonical_doc(&bytes).unwrap_or_else(|e| {
                    eprintln!("POLICY_JCS_ERR ({flag_name}): {e}");
                    process::exit(10);
                });
                let arr = doc.as_array().unwrap_or_else(|| {
                    eprintln!("POLICY_JCS_ERR ({flag_name}): expected JSON array of strings");
                    process::exit(11);
                });
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().unwrap_or_else(|| {
                        eprintln!("POLICY_JCS_ERR ({flag_name}): array item must be string");
                        process::exit(11);
                    });
                    out.push(s.to_string());
                }
                Some(out)
            };
            if let Some(prot) = parse_str_array_jcs_file("--protected-paths-jcs") {
                commit_policy.protected_workspace_paths = prot;
            }
            if let Some(allow) = parse_str_array_jcs_file("--allow-protected-paths-jcs") {
                commit_policy.allow_protected_paths = allow;
            }

            let res = attest_workspace_commit_v2_with_registry(
                &signer,
                &trust_store_bytes,
                &manifest_bytes,
                &events_bytes,
                &chain_head_bytes,
                &observed_blobs,
                &scope_id,
                &commit_policy,
                attested_at_unix_ms,
                &custody_cfg.registry,
                containment_epoch,
                custody_cfg.now_unix_ms,
            )
            .unwrap_or_else(|rej| {
                eprintln!("{rej}");
                process::exit(rej.code);
            });

            atomic_write_file(&out_path, &res.record_line_bytes).unwrap_or_else(|e| {
                eprintln!("ATOMIC_OUT_WRITE_ERR: {e}");
                process::exit(2);
            });
        }
        "--authorize-recovery-v2" => {
            let flags = parse_flag_map(
                &args[1..],
                &[
                    "--bundle",
                    "--sealed-seed",
                    "--key-id",
                    "--request-jcs",
                    "--ops-registry",
                    "--out",
                    "--trust-store",
                    "--workspace",
                    "--custody-registry",
                    "--custody-authority-pubkey",
                    "--custody-authority-key-id",
                    "--custody-hwm",
                    "--now-unix-ms",
                ],
            );
            let bundle_dir = PathBuf::from(req_flag(&flags, "--bundle"));
            let seed_path = PathBuf::from(req_flag(&flags, "--sealed-seed"));
            let key_id = req_flag(&flags, "--key-id");
            let req_path = PathBuf::from(req_flag(&flags, "--request-jcs"));
            let ops_registry_path = PathBuf::from(req_flag(&flags, "--ops-registry"));
            let out_path = PathBuf::from(req_flag(&flags, "--out"));
            let _ = req_flag(&flags, "--custody-registry");
            let _ = req_flag(&flags, "--custody-authority-pubkey");
            let trust_store_path = flags
                .get("--trust-store")
                .map(PathBuf::from)
                .unwrap_or_else(|| bundle_dir.join("trust_store.jcs.json"));
            let workspace_dir = flags.get("--workspace").map(PathBuf::from);

            let ops_parent = match ops_registry_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            };
            let default_hwm_path = ops_parent.join("custody_registry_hwm.jcs.json");
            let custody_cfg = parse_and_verify_custody_cli_inner(
                &flags,
                Some(default_hwm_path),
                true,
            )
            .unwrap_or_else(|| {
                usage_exit(
                    "'--custody-registry' and '--custody-authority-pubkey' are required for '--authorize-recovery-v2'",
                )
            });

            let signer = load_verifier_signer(&key_id, &seed_path, true);
            validate_non_symlink_dir(&bundle_dir).unwrap_or_else(|e| {
                eprintln!("BUNDLE_DIR_ERR: {e}");
                process::exit(2);
            });

            let trust_store_bytes =
                read_input_strict(&trust_store_path, MAX_ENCODED_DOC_BYTES, "trust_store");
            let manifest_bytes = read_input_strict(
                &bundle_dir.join("manifest.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "manifest",
            );
            let events_bytes = read_input_strict(
                &bundle_dir.join("events.jcs.ndjson"),
                MAX_ENCODED_NDJSON_BYTES,
                "events",
            );
            let chain_head_bytes = read_input_strict(
                &bundle_dir.join("chain_head.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "chain_head",
            );
            let request_bytes =
                read_input_strict(&req_path, MAX_ENCODED_DOC_BYTES, "v2_recovery_request");
            let observed_blobs = scan_bundle_blobs_strict(&bundle_dir);

            let _ops_lock = acquire_exclusive_registry_lock(&ops_registry_path).unwrap_or_else(|e| {
                eprintln!("OPS_LOCK_ERR: {e}");
                process::exit(2);
            });
            let existing_ops = match check_regular_file_existence(&ops_registry_path) {
                Ok(true) => Some(read_input_strict(
                    &ops_registry_path,
                    MAX_ENCODED_NDJSON_BYTES,
                    "ops_registry",
                )),
                Ok(false) => None,
                Err(e) => {
                    eprintln!("OPS_REGISTRY_ERR: {e}");
                    process::exit(2);
                }
            };

            let res = authorize_v2_recovery_bundle_with_registry(
                &signer,
                &trust_store_bytes,
                &manifest_bytes,
                &events_bytes,
                &chain_head_bytes,
                &observed_blobs,
                &request_bytes,
                existing_ops.as_deref(),
                workspace_dir.as_deref(),
                &custody_cfg.registry,
                custody_cfg.now_unix_ms,
            )
            .unwrap_or_else(|rej| {
                eprintln!("{rej}");
                process::exit(rej.code);
            });

            // SPEC-REC-006: durably commit ops registry strictly BEFORE atomic --out
            append_recovery_op_durable(&ops_registry_path, &res.ops_record).unwrap_or_else(|e| {
                eprintln!("OPS_REGISTRY_COMMIT_ERR: {e}");
                process::exit(2);
            });
            atomic_write_file(&out_path, &res.auth_jcs_bytes).unwrap_or_else(|e| {
                eprintln!("ATOMIC_OUT_WRITE_ERR: {e}");
                process::exit(2);
            });
        }
        "--attest-bundle-v2" => {
            let flags = parse_flag_map(
                &args[1..],
                &[
                    "--bundle",
                    "--sealed-seed",
                    "--key-id",
                    "--authorization",
                    "--out",
                    "--trust-store",
                ],
            );
            let bundle_dir = PathBuf::from(req_flag(&flags, "--bundle"));
            let seed_path = PathBuf::from(req_flag(&flags, "--sealed-seed"));
            let key_id = req_flag(&flags, "--key-id");
            let auth_path = PathBuf::from(req_flag(&flags, "--authorization"));
            let out_path = PathBuf::from(req_flag(&flags, "--out"));
            let trust_store_path = flags
                .get("--trust-store")
                .map(PathBuf::from)
                .unwrap_or_else(|| bundle_dir.join("trust_store.jcs.json"));

            let signer = load_verifier_signer(&key_id, &seed_path, true);
            validate_non_symlink_dir(&bundle_dir).unwrap_or_else(|e| {
                eprintln!("BUNDLE_DIR_ERR: {e}");
                process::exit(2);
            });

            let trust_store_bytes =
                read_input_strict(&trust_store_path, MAX_ENCODED_DOC_BYTES, "trust_store");
            let manifest_bytes = read_input_strict(
                &bundle_dir.join("manifest.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "manifest",
            );
            let events_bytes = read_input_strict(
                &bundle_dir.join("events.jcs.ndjson"),
                MAX_ENCODED_NDJSON_BYTES,
                "events",
            );
            let chain_head_bytes = read_input_strict(
                &bundle_dir.join("chain_head.jcs.json"),
                MAX_ENCODED_DOC_BYTES,
                "chain_head",
            );
            let auth_bytes =
                read_input_strict(&auth_path, MAX_ENCODED_DOC_BYTES, "v2_authorization");
            let observed_blobs = scan_bundle_blobs_strict(&bundle_dir);

            let att_bytes = attest_v2_recovered_bundle(
                &signer,
                &trust_store_bytes,
                &manifest_bytes,
                &events_bytes,
                &chain_head_bytes,
                &observed_blobs,
                &auth_bytes,
            )
            .unwrap_or_else(|rej| {
                eprintln!("{rej}");
                process::exit(rej.code);
            });

            atomic_write_file(&out_path, &att_bytes).unwrap_or_else(|e| {
                eprintln!("ATOMIC_OUT_WRITE_ERR: {e}");
                process::exit(2);
            });
        }
        _ => {
            usage_exit(&format!("unsupported or missing mode '{mode}'"));
        }
    }
}

fn scan_bundle_blobs_strict(bundle_dir: &Path) -> Vec<ObservedBlob> {
    let mut observed_blobs: Vec<ObservedBlob> = Vec::new();
    let blobs_root = bundle_dir.join("blobs");
    if fs::symlink_metadata(&blobs_root).is_ok() {
        validate_non_symlink_dir(&blobs_root).unwrap_or_else(|e| {
            eprintln!("BLOBS_DIR_ERR: {e}");
            process::exit(2);
        });
        let sha_dir = blobs_root.join("sha256");
        if fs::symlink_metadata(&sha_dir).is_ok() {
            validate_non_symlink_dir(&sha_dir).unwrap_or_else(|e| {
                eprintln!("BLOBS_SHA256_DIR_ERR: {e}");
                process::exit(2);
            });
            let mut total_blob_bytes: u64 = 0;
            let rd = fs::read_dir(&sha_dir).unwrap_or_else(|e| {
                eprintln!("BLOBS_READDIR_ERR: {e}");
                process::exit(2);
            });
            for entry in rd {
                let entry = entry.unwrap_or_else(|e| {
                    eprintln!("BLOBS_ENTRY_ERR: {e}");
                    process::exit(2);
                });
                let fname = entry.file_name().to_string_lossy().to_string();
                if !fname.ends_with(".bin") || fname.len() != 68 {
                    eprintln!("BLOBS_NAME_ERR: invalid blob filename '{fname}'");
                    process::exit(2);
                }
                let hex_part = &fname[..64];
                if !hex_part
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                {
                    eprintln!("BLOBS_NAME_ERR: non-hex64 blob filename '{fname}'");
                    process::exit(2);
                }
                let p = entry.path();
                let lmeta = fs::symlink_metadata(&p).unwrap_or_else(|e| {
                    eprintln!("BLOBS_LSTAT_ERR: {e}");
                    process::exit(2);
                });
                if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
                    eprintln!("BLOBS_TYPE_ERR: non-regular or symlink blob '{fname}'");
                    process::exit(2);
                }
                let mut opts = OpenOptions::new();
                opts.read(true);
                #[cfg(unix)]
                opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
                let mut f = opts.open(&p).unwrap_or_else(|e| {
                    eprintln!("BLOBS_OPEN_ERR: {e}");
                    process::exit(2);
                });
                let mut hasher = Sha256::new();
                let mut sz: u64 = 0;
                let mut buf = [0u8; 65536];
                loop {
                    let n = f.read(&mut buf).unwrap_or_else(|e| {
                        eprintln!("BLOBS_READ_ERR: {e}");
                        process::exit(2);
                    });
                    if n == 0 {
                        break;
                    }
                    sz += n as u64;
                    total_blob_bytes += n as u64;
                    if sz > MAX_BLOB_BYTES || total_blob_bytes > MAX_BUNDLE_BLOBS_TOTAL_BYTES {
                        eprintln!("BLOBS_SIZE_CAP_EXCEEDED");
                        process::exit(10);
                    }
                    hasher.update(&buf[..n]);
                }
                observed_blobs.push(ObservedBlob {
                    sha256_filename_hex: hex_part.to_string(),
                    size_bytes: sz,
                    computed_sha256_hex: hex::encode(hasher.finalize()),
                });
            }
        }
    }
    observed_blobs
}
