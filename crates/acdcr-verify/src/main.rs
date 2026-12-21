// SPDX-License-Identifier: Apache-2.0
//! `acdcr-verify` — Standalone zero-network offline verifier CLI (`ACDCR-SPEC-03` `v0.1-draft+a2`).

use acdcr_evidence::{
    verify_bundle_inputs_with_blobs, BundleRawInputs, ExitCode, ObservedBlob, VerifyError,
    MAX_BLOB_BYTES, MAX_BUNDLE_BLOBS_TOTAL_BYTES,
};
use acdcr_jcs::{
    to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES,
};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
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

const BLOB_STREAM_CHUNK_BYTES: usize = 65_536;

fn is_valid_blob_filename(name: &str) -> Option<&str> {
    let hex_part = name.strip_suffix(".bin")?;
    if hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        Some(hex_part)
    } else {
        None
    }
}

/// Phase A (`SPEC-V2-ENV-004`): Validates `<bundle>/blobs/` and `<bundle>/blobs/sha256/*.bin`
/// using `symlink_metadata`, strict filename matching (`^[0-9a-f]{64}\.bin$`),
/// `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` open, and `fstat` regular-file checks.
fn open_and_validate_blobs_phase_a(bundle_dir: &Path) -> Result<Vec<(String, File)>, VerifyError> {
    let blobs_dir = bundle_dir.join("blobs");
    let blobs_lmeta = match fs::symlink_metadata(&blobs_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(VerifyError::new(
                ExitCode::CliUsageError,
                format!("unreadable blobs directory: {}", blobs_dir.display()),
            ));
        }
    };
    if blobs_lmeta.file_type().is_symlink() || !blobs_lmeta.file_type().is_dir() {
        return Err(VerifyError::new(
            ExitCode::CliUsageError,
            format!(
                "blobs path must be a non-symlink directory (SPEC-V2-ENV-004): {}",
                blobs_dir.display()
            ),
        ));
    }

    let mut has_sha256_dir = false;
    let dir_iter = fs::read_dir(&blobs_dir).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("failed reading blobs directory: {}", blobs_dir.display()),
        )
    })?;
    for entry_res in dir_iter {
        let entry = entry_res.map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!("failed enumerating blobs directory: {}", blobs_dir.display()),
            )
        })?;
        if entry.file_name() != "sha256" {
            return Err(VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "unexpected entry inside blobs/ directory (SPEC-V2-ENV-004): {}",
                    entry.path().display()
                ),
            ));
        }
        has_sha256_dir = true;
    }

    if !has_sha256_dir {
        return Ok(Vec::new());
    }

    let sha256_dir = blobs_dir.join("sha256");
    let sha256_lmeta = fs::symlink_metadata(&sha256_dir).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("unreadable blobs/sha256 directory: {}", sha256_dir.display()),
        )
    })?;
    if sha256_lmeta.file_type().is_symlink() || !sha256_lmeta.file_type().is_dir() {
        return Err(VerifyError::new(
            ExitCode::CliUsageError,
            format!(
                "blobs/sha256 must be a non-symlink directory (SPEC-V2-ENV-004): {}",
                sha256_dir.display()
            ),
        ));
    }

    let mut raw_entries: Vec<(String, PathBuf)> = Vec::new();
    let sha_iter = fs::read_dir(&sha256_dir).map_err(|_| {
        VerifyError::new(
            ExitCode::CliUsageError,
            format!("failed reading blobs/sha256 directory: {}", sha256_dir.display()),
        )
    })?;
    for entry_res in sha_iter {
        let entry = entry_res.map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "failed enumerating blobs/sha256 directory: {}",
                    sha256_dir.display()
                ),
            )
        })?;
        let fname_os = entry.file_name();
        let fname = fname_os.to_str().ok_or_else(|| {
            VerifyError::new(
                ExitCode::CliUsageError,
                "non-UTF-8 filename inside blobs/sha256/ (SPEC-V2-ENV-004)",
            )
        })?;
        let hex64 = is_valid_blob_filename(fname).ok_or_else(|| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!("invalid blob filename '{fname}' inside blobs/sha256/ (SPEC-V2-ENV-004)"),
            )
        })?;
        raw_entries.push((hex64.to_string(), entry.path()));
    }

    raw_entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut opened: Vec<(String, File)> = Vec::with_capacity(raw_entries.len());
    for (hex64, entry_path) in raw_entries {
        let lmeta = fs::symlink_metadata(&entry_path).map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!("failed lstat on blob: {}", entry_path.display()),
            )
        })?;
        if lmeta.file_type().is_symlink() {
            return Err(VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "blob is a symbolic link, prohibited by SPEC-V2-ENV-004: {}",
                    entry_path.display()
                ),
            ));
        }
        if !lmeta.file_type().is_file() {
            return Err(VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "blob is not a regular file (SPEC-V2-ENV-004): {}",
                    entry_path.display()
                ),
            ));
        }

        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&entry_path).map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "failed non-blocking regular-file open on blob: {}",
                    entry_path.display()
                ),
            )
        })?;
        let fmeta = file.metadata().map_err(|_| {
            VerifyError::new(
                ExitCode::CliUsageError,
                format!("fstat failed on blob: {}", entry_path.display()),
            )
        })?;
        if !fmeta.file_type().is_file() {
            return Err(VerifyError::new(
                ExitCode::CliUsageError,
                format!(
                    "blob descriptor is not a regular file after open (TOCTOU rejected): {}",
                    entry_path.display()
                ),
            ));
        }
        opened.push((hex64, file));
    }

    Ok(opened)
}

/// Phase B (`SPEC-V2-ENV-004`): Streams each validated blob descriptor in fixed 64 KiB chunks
/// (`O(1)` memory), computing incremental SHA-256 and exact byte count while enforcing
/// `<= 64 MiB` per blob and `<= 256 MiB` aggregate bundle blobs (`Exit 10`).
fn stream_and_hash_blobs_phase_b(
    opened_blobs: Vec<(String, File)>,
) -> Result<Vec<ObservedBlob>, VerifyError> {
    if opened_blobs.is_empty() {
        return Ok(Vec::new());
    }
    let mut chunk = vec![0u8; BLOB_STREAM_CHUNK_BYTES];
    let mut total_bytes: u64 = 0;
    let mut observed = Vec::with_capacity(opened_blobs.len());

    for (hex64, mut file) in opened_blobs {
        let mut hasher = Sha256::new();
        let mut blob_bytes: u64 = 0;
        loop {
            match file.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    blob_bytes = blob_bytes.saturating_add(n as u64);
                    if blob_bytes > MAX_BLOB_BYTES {
                        return Err(VerifyError::new(
                            ExitCode::JcsCanonicalizationError,
                            format!(
                                "blob '{hex64}.bin' exceeds MAX_BLOB_BYTES ({MAX_BLOB_BYTES} B) (SPEC-V2-ENV-004)"
                            ),
                        ));
                    }
                    total_bytes = total_bytes.saturating_add(n as u64);
                    if total_bytes > MAX_BUNDLE_BLOBS_TOTAL_BYTES {
                        return Err(VerifyError::new(
                            ExitCode::JcsCanonicalizationError,
                            format!(
                                "aggregate bundle blobs exceed MAX_BUNDLE_BLOBS_TOTAL_BYTES ({MAX_BUNDLE_BLOBS_TOTAL_BYTES} B) (SPEC-V2-ENV-004)"
                            ),
                        ));
                    }
                    hasher.update(&chunk[..n]);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(VerifyError::new(
                        ExitCode::CliUsageError,
                        format!("read error on blob '{hex64}.bin'"),
                    ));
                }
            }
        }
        observed.push(ObservedBlob {
            sha256_filename_hex: hex64,
            size_bytes: blob_bytes,
            computed_sha256_hex: hex::encode(hasher.finalize()),
        });
    }

    Ok(observed)
}

fn run(cli: &CliArgs) -> Result<acdcr_evidence::VerificationReport, VerifyError> {
    // Phase A: Regular-file, no-symlink & bounded ingestion (`SPEC-CLI-003` + `SPEC-CLI-006` + `SPEC-V2-ENV-004`)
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

    // Phase A (`SPEC-V2-ENV-004`): validate `<bundle>/blobs/` before opening `chain_head.jcs.json`
    let opened_blobs = open_and_validate_blobs_phase_a(&cli.bundle_dir)?;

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

    // Phase B (`SPEC-V2-ENV-004`): streaming fixed-chunk blob size-cap & SHA-256 verification
    let observed_blobs = stream_and_hash_blobs_phase_b(opened_blobs)?;

    verify_bundle_inputs_with_blobs(
        &BundleRawInputs {
            trust_store_bytes: &trust_store_bytes,
            manifest_bytes: &manifest_bytes,
            events_bytes: &events_bytes,
            anchor_bytes: &anchor_bytes,
            attestation_bytes: attestation_bytes.as_deref(),
        },
        &observed_blobs,
    )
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
