// SPDX-License-Identifier: Apache-2.0
//! `acdcr-verify` — Standalone zero-network offline verifier CLI (`ACDCR-SPEC-03` `v0.1-draft+a2`).

use acdcr_evidence::{verify_bundle_inputs, BundleRawInputs, ExitCode, VerifyError};
use acdcr_jcs::{
    to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES,
};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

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
                        VerifyError::new(
                            ExitCode::CliUsageError,
                            "missing value for --trust-store",
                        ),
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

/// Validates `--bundle <DIR>` under `SPEC-CLI-006`: must exist, must NOT be a terminal symlink,
/// and must be a real directory (`S_ISDIR`).
fn validate_non_symlink_directory(path: &Path) -> Result<(), VerifyError> {
    let lmeta = fs::symlink_metadata(path).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("bundle directory not found: {}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(VerifyError::new(
            ExitCode::CliUsageError,
            format!(
                "bundle path is a symbolic link, prohibited by SPEC-CLI-006: {}",
                path.display()
            ),
        ));
    }
    if !lmeta.file_type().is_dir() {
        return Err(VerifyError::new(
            ExitCode::CliUsageError,
            format!("bundle path is not a directory: {}", path.display()),
        ));
    }
    Ok(())
}

/// Enforces `SPEC-CLI-006` + `SPEC-JCS-017`:
/// 1. `lstat` (`symlink_metadata`): rejects missing paths, symbolic links, directories, FIFOs,
///    sockets, and device nodes before calling `open`.
/// 2. Opens with `O_NOFOLLOW | O_NONBLOCK` on Unix so concurrent TOCTOU swaps to symlinks or
///    writerless named pipes never follow symlinks or block indefinitely.
/// 3. Verifies `fstat` (`file.metadata().file_type().is_file()`) on the opened descriptor.
/// 4. Reads at most `max_bytes + 1` bytes so oversized files fail in Phase B (`Exit 10`) in bounded memory.
fn read_bounded_regular_file(
    path: &Path,
    max_bytes: usize,
    missing_or_type_code: ExitCode,
    label: &str,
) -> Result<Vec<u8>, VerifyError> {
    let lmeta = fs::symlink_metadata(path).map_err(|_| {
        VerifyError::new(
            missing_or_type_code,
            format!("missing or unreadable {label}: {}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() {
        return Err(VerifyError::new(
            missing_or_type_code,
            format!(
                "{label} is a symbolic link, prohibited by SPEC-CLI-006: {}",
                path.display()
            ),
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(VerifyError::new(
            missing_or_type_code,
            format!(
                "{label} is not a regular file (SPEC-CLI-006): {}",
                path.display()
            ),
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }

    let file = opts.open(path).map_err(|_| {
        VerifyError::new(
            missing_or_type_code,
            format!("failed non-blocking regular-file open on {label}: {}", path.display()),
        )
    })?;

    let fmeta = file.metadata().map_err(|_| {
        VerifyError::new(
            missing_or_type_code,
            format!("fstat failed on {label}: {}", path.display()),
        )
    })?;
    if !fmeta.file_type().is_file() {
        return Err(VerifyError::new(
            missing_or_type_code,
            format!(
                "{label} descriptor is not a regular file after open (TOCTOU rejected): {}",
                path.display()
            ),
        ));
    }

    let cap = (fmeta.len() as usize).min(max_bytes + 1);
    let mut buf = Vec::with_capacity(cap);
    file.take((max_bytes + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| {
            VerifyError::new(
                missing_or_type_code,
                format!("read error on {label}: {}", path.display()),
            )
        })?;
    Ok(buf)
}

fn run(cli: &CliArgs) -> Result<acdcr_evidence::VerificationReport, VerifyError> {
    // Phase A: Regular-file, no-symlink & bounded ingestion (`SPEC-CLI-003` + `SPEC-CLI-006` + `SPEC-JCS-017`)
    validate_non_symlink_directory(&cli.bundle_dir)?;

    let manifest_path = cli.bundle_dir.join("manifest.jcs.json");
    let events_path = cli.bundle_dir.join("events.jcs.ndjson");

    let trust_store_bytes = read_bounded_regular_file(
        &cli.trust_store_path,
        MAX_ENCODED_DOC_BYTES,
        ExitCode::CliUsageError,
        "--trust-store",
    )?;
    let manifest_bytes = read_bounded_regular_file(
        &manifest_path,
        MAX_ENCODED_DOC_BYTES,
        ExitCode::CliUsageError,
        "manifest.jcs.json",
    )?;
    let events_bytes = read_bounded_regular_file(
        &events_path,
        MAX_ENCODED_NDJSON_BYTES,
        ExitCode::CliUsageError,
        "events.jcs.ndjson",
    )?;

    let attestation_bytes = if let Some(ref explicit_att) = cli.attestation_path {
        Some(read_bounded_regular_file(
            explicit_att,
            MAX_ENCODED_DOC_BYTES,
            ExitCode::CliUsageError,
            "--attestation",
        )?)
    } else {
        let default_att = cli.bundle_dir.join("recovery_attestation.jcs.json");
        // Use symlink_metadata (lstat) so broken symlinks at recovery_attestation.jcs.json are caught!
        if fs::symlink_metadata(&default_att).is_ok() {
            Some(read_bounded_regular_file(
                &default_att,
                MAX_ENCODED_DOC_BYTES,
                ExitCode::CliUsageError,
                "recovery_attestation.jcs.json",
            )?)
        } else {
            None
        }
    };

    let effective_anchor_path = cli
        .anchor_path
        .clone()
        .unwrap_or_else(|| cli.bundle_dir.join("chain_head.jcs.json"));
    let anchor_bytes = read_bounded_regular_file(
        &effective_anchor_path,
        MAX_ENCODED_DOC_BYTES,
        ExitCode::AnchorOrAttestationMismatch,
        "chain-head anchor",
    )?;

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
