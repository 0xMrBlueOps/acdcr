// SPDX-License-Identifier: Apache-2.0
//! Separate-process Independent Recovery Verifier executable (`acdcr-recovery-verifier`).
//! Runs outside the single-node enforcement daemon process using the off-host/enclave-sealed
//! `recovery_verifier` Ed25519 seed, validates pre-recovery bundle integrity (`TORN_DOWN`),
//! enforces pre-taint baseline & write-reconciliation invariants, and emits deterministically
//! re-runnable signed `RECOVERY_ATTESTATION` / `recovery_attestation.jcs.json` artifacts.

use acdcr_evidence::writer::DomainSigner;
use acdcr_evidence::{parse_anchor_head_for_verifier, TrustDomain};
use acdcr_jcs::parse_wire_canonical_doc;
use acdcr_recovery_verifier::{build_signed_recovery_attestation_bytes, RecoveryAttestationRequest};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mode = args.first().map(|s| s.as_str()).unwrap_or("");

    match mode {
        "--sign-event-hash" => {
            // Signs an in-log RECOVERY_ATTESTATION record_hash in an isolated verifier process
            let seed_path = PathBuf::from(get_arg(&args, "--sealed-seed").expect("--sealed-seed"));
            let key_id = get_arg(&args, "--key-id").expect("--key-id");
            let record_hash = get_arg(&args, "--record-hash").expect("--record-hash");
            let signer = DomainSigner::from_custody_file(
                key_id,
                TrustDomain::RecoveryVerifier,
                &seed_path,
                true,
            )
            .unwrap_or_else(|e| {
                eprintln!("VERIFIER_KEY_ERR: {e}");
                process::exit(2);
            });
            let mut msg = Vec::new();
            msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0recovery_verifier\0");
            msg.extend_from_slice(record_hash.as_bytes());
            println!("{}", signer.sign_bytes_hex(&msg));
        }
        "--attest-bundle" => {
            let bundle_dir = PathBuf::from(get_arg(&args, "--bundle").expect("--bundle"));
            let seed_path = PathBuf::from(get_arg(&args, "--sealed-seed").expect("--sealed-seed"));
            let key_id = get_arg(&args, "--key-id").expect("--key-id");
            let req_path = PathBuf::from(get_arg(&args, "--request-jcs").expect("--request-jcs"));
            let out_path = PathBuf::from(get_arg(&args, "--out").expect("--out"));

            let signer = DomainSigner::from_custody_file(
                key_id,
                TrustDomain::RecoveryVerifier,
                &seed_path,
                true,
            )
            .unwrap_or_else(|e| {
                eprintln!("VERIFIER_KEY_ERR: {e}");
                process::exit(2);
            });

            // Read & verify chain_head.jcs.json from bundle_dir
            let anchor_raw = fs::read(bundle_dir.join("chain_head.jcs.json")).unwrap_or_else(|e| {
                eprintln!("MISSING_ANCHOR: {e}");
                process::exit(14);
            });
            let (bundle_id, run_id, head_seq, head_hash) =
                parse_anchor_head_for_verifier(&anchor_raw).unwrap_or_else(|e| {
                    eprintln!("INVALID_ANCHOR: {e}");
                    process::exit(14);
                });

            let req_raw = fs::read(&req_path).expect("read request-jcs");
            let req_doc = parse_wire_canonical_doc(&req_raw).unwrap_or_else(|e| {
                eprintln!("NON_CANONICAL_REQ: {e}");
                process::exit(10);
            });
            let entries = req_doc.as_object().expect("req object");
            let get_s = |k: &str| -> String {
                entries
                    .iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_str())
                    .expect(k)
                    .to_string()
            };
            let get_i = |k: &str| -> i64 {
                entries
                    .iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_i64())
                    .expect(k)
            };
            let ft_opt = entries
                .iter()
                .find(|(ek, _)| ek == "first_tainted_seq")
                .and_then(|(_, v)| v.as_i64());
            let q_hashes: Vec<String> = entries
                .iter()
                .find(|(ek, _)| ek == "quarantined_input_hashes")
                .and_then(|(_, v)| v.as_array())
                .expect("quarantined_input_hashes")
                .iter()
                .map(|x| x.as_str().expect("hex").to_string())
                .collect();

            let req = RecoveryAttestationRequest {
                bundle_id,
                run_id,
                verified_head_seq: head_seq,
                verified_head_record_hash: head_hash,
                restored_baseline_hash: get_s("restored_baseline_hash"),
                baseline_created_seq: get_i("baseline_created_seq"),
                first_tainted_seq: ft_opt,
                must_compensate: get_i("must_compensate") as usize,
                compensated: get_i("compensated") as usize,
                safe_to_keep: get_i("safe_to_keep") as usize,
                unknown: get_i("unknown") as usize,
                prior_leases_revoked: entries
                    .iter()
                    .find(|(ek, _)| ek == "prior_leases_revoked")
                    .and_then(|(_, v)| v.as_bool())
                    .expect("prior_leases_revoked"),
                new_run_lease_id: get_s("new_run_lease_id"),
                gated_initial_actions_count: get_i("gated_initial_actions_count") as usize,
                quarantined_input_hashes: q_hashes,
                attested_at_unix_ms: get_i("attested_at_unix_ms"),
            };

            let att_bytes = build_signed_recovery_attestation_bytes(&req, &signer)
                .unwrap_or_else(|e| {
                    eprintln!("RECOVERY_REJECTED: {e}");
                    process::exit(11);
                });
            fs::write(&out_path, &att_bytes).expect("write recovery_attestation.jcs.json");

            // Verify bundle + newly signed attestation end-to-end before returning 0!
            let ts_bytes = fs::read(bundle_dir.join("trust_store.jcs.json")).expect("trust_store");
            let man_bytes = fs::read(bundle_dir.join("manifest.jcs.json")).expect("manifest");
            let ev_bytes = fs::read(bundle_dir.join("events.jcs.ndjson")).expect("events");
            acdcr_evidence::verify_bundle_inputs(&acdcr_evidence::BundleRawInputs {
                trust_store_bytes: &ts_bytes,
                manifest_bytes: &man_bytes,
                events_bytes: &ev_bytes,
                anchor_bytes: &anchor_raw,
                attestation_bytes: Some(&att_bytes),
            })
            .unwrap_or_else(|e| {
                let _ = fs::remove_file(&out_path);
                eprintln!("BUNDLE_VERIFY_FAILED: {e}");
                process::exit(e.code as i32);
            });
        }
        _ => {
            eprintln!("Usage: acdcr-recovery-verifier --sign-event-hash | --attest-bundle ...");
            process::exit(2);
        }
    }
}
