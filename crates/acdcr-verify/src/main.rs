// SPDX-License-Identifier: Apache-2.0
//! `acdcr-verify` — Standalone zero-network offline verifier CLI (`ACDCR-SPEC-03`).

use acdcr_evidence::{verify_bundle_inputs, BundleRawInputs, ExitCode, VerifyError};
use acdcr_jcs::{to_canonical_bytes, JcsValue};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process;

struct CliArgs {
    bundle_dir: PathBuf,
    trust_store_path: PathBuf,
    anchor_path: Option<PathBuf>,
    attestation_path: Option<PathBuf>,
    json_output: bool,
}

fn parse_cli() -> Result<CliArgs, (VerifyError, bool)> {
    let args: Vec<String> = env::args().skip(1).collect();
    let json_flag_present = args.iter().any(|a| a == "--json");

    let mut bundle_dir: Option<PathBuf> = None;
    let mut trust_store_path: Option<PathBuf> = None;
    let mut anchor_path: Option<PathBuf> = None;
    let mut attestation_path: Option<PathBuf> = None;
    let mut json_output = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--bundle" => {
                i += 1;
                if i >= args.len() {
                    return Err((
                        VerifyError::new(ExitCode::CliUsageError, "missing value for --bundle"),
                        json_flag_present,
                    ));
                }
                bundle_dir = Some(PathBuf::from(&args[i]));
            }
            "--trust-store" => {
                i += 1;
                if i >= args.len() {
                    return Err((
                        VerifyError::new(ExitCode::CliUsageError, "missing value for --trust-store"),
                        json_flag_present,
                    ));
                }
                trust_store_path = Some(PathBuf::from(&args[i]));
            }
            "--anchor" => {
                i += 1;
                if i >= args.len() {
                    return Err((
                        VerifyError::new(ExitCode::CliUsageError, "missing value for --anchor"),
                        json_flag_present,
                    ));
                }
                anchor_path = Some(PathBuf::from(&args[i]));
            }
            "--attestation" => {
                i += 1;
                if i >= args.len() {
                    return Err((
                        VerifyError::new(
                            ExitCode::CliUsageError,
                            "missing value for --attestation",
                        ),
                        json_flag_present,
                    ));
                }
                attestation_path = Some(PathBuf::from(&args[i]));
            }
            "--json" => {
                json_output = true;
            }
            other => {
                return Err((
                    VerifyError::new(
                        ExitCode::CliUsageError,
                        format!("unrecognized CLI flag '{other}'"),
                    ),
                    json_flag_present,
                ));
            }
        }
        i += 1;
    }

    let bundle_dir = bundle_dir.ok_or_else(|| {
        (
            VerifyError::new(ExitCode::CliUsageError, "required flag --bundle missing"),
            json_flag_present,
        )
    })?;
    let trust_store_path = trust_store_path.ok_or_else(|| {
        (
            VerifyError::new(
                ExitCode::CliUsageError,
                "required flag --trust-store missing",
            ),
            json_flag_present,
        )
    })?;

    Ok(CliArgs {
        bundle_dir,
        trust_store_path,
        anchor_path,
        attestation_path,
        json_output,
    })
}

fn emit_error_and_exit(err: VerifyError, json_output: bool) -> ! {
    let exit_code = err.code as i32;
    if json_output {
        let obj = JcsValue::Object(vec![
            (
                "error_code".to_string(),
                JcsValue::String(err.code.symbolic_name().to_string()),
            ),
            ("exit_code".to_string(), JcsValue::Integer(exit_code as i64)),
            ("reason".to_string(), JcsValue::String(err.reason)),
            ("status".to_string(), JcsValue::String("INVALID".to_string())),
        ]);
        if let Ok(bytes) = to_canonical_bytes(&obj) {
            println!("{}", String::from_utf8_lossy(&bytes));
        }
    } else {
        eprintln!("{err}");
    }
    process::exit(exit_code);
}

fn run(cli: &CliArgs) -> Result<acdcr_evidence::VerificationReport, VerifyError> {
    // Phase A: Required file presence (SPEC-CLI-003)
    if !cli.bundle_dir.is_dir() {
        return Err(VerifyError::new(
            ExitCode::CliUsageError,
            format!("bundle directory not found: {}", cli.bundle_dir.display()),
        ));
    }
    let manifest_path = cli.bundle_dir.join("manifest.jcs.json");
    let events_path = cli.bundle_dir.join("events.jcs.ndjson");

    let trust_store_bytes = fs::read(&cli.trust_store_path).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("unreadable --trust-store: {}", cli.trust_store_path.display()),
        )
    })?;
    let manifest_bytes = fs::read(&manifest_path).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("unreadable manifest.jcs.json: {}", manifest_path.display()),
        )
    })?;
    let events_bytes = fs::read(&events_path).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("unreadable events.jcs.ndjson: {}", events_path.display()),
        )
    })?;

    let attestation_bytes = if let Some(ref explicit_att) = cli.attestation_path {
        Some(fs::read(explicit_att).map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!("unreadable --attestation: {}", explicit_att.display()),
            )
        })?)
    } else {
        let default_att = cli.bundle_dir.join("recovery_attestation.jcs.json");
        if default_att.exists() {
            Some(fs::read(&default_att).map_err(|_| {
                VerifyError::new(
                    ExitCode::CliUsageError,
                    format!(
                        "unreadable recovery_attestation.jcs.json: {}",
                        default_att.display()
                    ),
                )
            })?)
        } else {
            None
        }
    };

    let effective_anchor_path = cli
        .anchor_path
        .clone()
        .unwrap_or_else(|| cli.bundle_dir.join("chain_head.jcs.json"));
    let anchor_bytes = fs::read(&effective_anchor_path).map_err(|_| {
        VerifyError::new(
            ExitCode::AnchorOrAttestationMismatch,
            format!(
                "missing or unreadable chain-head anchor: {}",
                effective_anchor_path.display()
            ),
        )
    })?;

    verify_bundle_inputs(&BundleRawInputs {
        trust_store_bytes: &trust_store_bytes,
        manifest_bytes: &manifest_bytes,
        events_bytes: &events_bytes,
        anchor_bytes: &anchor_bytes,
        attestation_bytes: attestation_bytes.as_deref(),
    })
}

fn main() {
    let cli = match parse_cli() {
        Ok(c) => c,
        Err((err, json_out)) => emit_error_and_exit(err, json_out),
    };

    match run(&cli) {
        Ok(report) => {
            if cli.json_output {
                let obj = JcsValue::Object(vec![
                    ("bundle_id".to_string(), JcsValue::String(report.bundle_id)),
                    ("exit_code".to_string(), JcsValue::Integer(0)),
                    (
                        "head_record_hash".to_string(),
                        JcsValue::String(report.head_record_hash),
                    ),
                    ("head_seq".to_string(), JcsValue::Integer(report.head_seq)),
                    (
                        "recovery_verified".to_string(),
                        JcsValue::Bool(report.recovery_verified),
                    ),
                    ("run_id".to_string(), JcsValue::String(report.run_id)),
                    ("status".to_string(), JcsValue::String("VALID".to_string())),
                ]);
                let bytes = to_canonical_bytes(&obj).expect("canonical report");
                println!("{}", String::from_utf8_lossy(&bytes));
            } else {
                println!(
                    "VALID: bundle={} run={} head_seq={} head_hash={} recovery_verified={}",
                    report.bundle_id,
                    report.run_id,
                    report.head_seq,
                    report.head_record_hash,
                    report.recovery_verified
                );
            }
            process::exit(0);
        }
        Err(err) => emit_error_and_exit(err, cli.json_output),
    }
}
