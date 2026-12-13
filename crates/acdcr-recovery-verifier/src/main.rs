// SPDX-License-Identifier: Apache-2.0
//! Separate-process Independent Recovery Verifier executable (`acdcr-recovery-verifier`).
//! Runs outside the single-node enforcement daemon process using the off-host/enclave-sealed
//! `recovery_verifier` Ed25519 seed (`SPEC-REC-002..006`), validates pre-recovery bundle
//! integrity (`TORN_DOWN`), enforces log-derived taint bounds & 1:1 side-effect ledger
//! reconciliation, commits anti-replay records before emitting `recovery_authorization.jcs.json`,
//! and emits deterministically re-runnable `recovery_attestation.jcs.json` artifacts.

use acdcr_jcs::{MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES};
use acdcr_recovery_verifier::{
    acquire_exclusive_registry_lock, append_recovery_op_durable, atomic_write_file,
    attest_verified_bundle, authorize_recovery_bundle, check_regular_file_existence,
    load_sealed_recovery_signer, read_bounded_regular_file_strict, validate_non_symlink_dir,
    ContentAddressedBaselineStore,
};
use std::collections::{HashMap, HashSet};
use std::env;
use std::path::{Path, PathBuf};
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

fn usage_exit(msg: &str) -> ! {
    eprintln!("CLI_USAGE_ERROR: {msg}");
    eprintln!(
        "Usage:\n  acdcr-recovery-verifier --authorize-recovery --bundle <dir> --sealed-seed <path> --key-id <id> --request-jcs <path> --baseline-store <dir> --side-effect-ledger <path> --ops-registry <path> --out <path> [--trust-store <path>]\n  acdcr-recovery-verifier --attest-bundle --bundle <dir> --sealed-seed <path> --key-id <id> --request-jcs <path> --baseline-store <dir> --side-effect-ledger <path> --out <path> [--trust-store <path>] [--authorization <path>]"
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

            // Step 1: Validate sealed seed custody & directory hygiene (Exit 2)
            let signer = load_sealed_recovery_signer(&key_id, &seed_path).unwrap_or_else(|e| {
                eprintln!("VERIFIER_KEY_ERR: {e}");
                process::exit(2);
            });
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
            let recorded_at_unix_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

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
                let (auth_bytes, ops_record) = authorize_recovery_bundle(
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
                )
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

            // Step 1: Validate sealed seed custody & directory hygiene (Exit 2)
            let signer = load_sealed_recovery_signer(&key_id, &seed_path).unwrap_or_else(|e| {
                eprintln!("VERIFIER_KEY_ERR: {e}");
                process::exit(2);
            });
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
            let att_bytes = attest_verified_bundle(
                &signer,
                &trust_store_bytes,
                &manifest_bytes,
                &events_bytes,
                &chain_head_bytes,
                &request_bytes,
                &side_effect_ledger_bytes,
                &baseline_store,
                auth_bytes.as_deref(),
            )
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
        _ => {
            usage_exit(&format!("unsupported or missing mode '{mode}'"));
        }
    }
}
