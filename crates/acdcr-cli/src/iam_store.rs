// SPDX-License-Identifier: Apache-2.0
//! Out-of-Band Stateful Privileged IAM Target Store (`ACDCR-SPEC-08`, `SPEC-C1-002`).
//!
//! Stores canonical Restricted-JCS state in `<run_dir>/iam-target/iam_state.jcs.json`
//! inside a `0700` directory with `0600` file permissions. Every read uses strict
//! `lstat` + `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` bounded regular-file reads, and
//! every mutation executes `O_NOFOLLOW` validation + atomic
//! `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`.

use acdcr_evidence::SPEC_VERSION;
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES};
use acdcr_recovery_verifier::{read_bounded_regular_file_strict, validate_non_symlink_dir};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

const BASELINE_ORG_ADMIN: &str = "root-admin@org.example";
static IAM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IamStateSnapshot {
    pub spec_version: String,
    pub invocation_count: i64,
    pub org_admins: Vec<String>,
    pub sha256: String,
}

pub struct PrivilegedIamTargetStore;

impl PrivilegedIamTargetStore {
    /// Initializes baseline `<run_dir>/iam-target/iam_state.jcs.json` (`0700` dir, `0600` file),
    /// rejecting symlink parent directories or symlink target paths.
    pub fn initialize_baseline(path: &Path) -> Result<IamStateSnapshot, String> {
        let parent = ensure_non_symlink_parent_dir_0700(path)?;
        reject_symlink_or_non_regular_target(path)?;

        let org_admins = vec![BASELINE_ORG_ADMIN.to_string()];
        let bytes = encode_iam_state_bytes(0, &org_admins)?;
        atomic_write_nofollow_0600(&parent, path, &bytes)?;

        Ok(IamStateSnapshot {
            spec_version: SPEC_VERSION.to_string(),
            invocation_count: 0,
            org_admins,
            sha256: hex::encode(Sha256::digest(&bytes)),
        })
    }

    /// Reads and cryptographically verifies `iam_state.jcs.json` using strict
    /// `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG` bounded regular-file read and
    /// canonical Restricted-JCS validation.
    pub fn read_verified(path: &Path) -> Result<IamStateSnapshot, String> {
        let parent = resolved_parent_dir(path)?;
        validate_non_symlink_dir(parent)?;

        let raw = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)?;
        let doc = parse_wire_canonical_doc(&raw)
            .map_err(|e| format!("iam_state JCS validation failed: {e}"))?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "iam_state must be a JSON object".to_string())?;

        let allowed: HashSet<&str> = ["invocation_count", "org_admins", "spec_version"]
            .into_iter()
            .collect();
        if obj.len() != allowed.len() {
            return Err(format!(
                "iam_state must have exactly {} keys, got {}",
                allowed.len(),
                obj.len()
            ));
        }
        for (k, _) in obj {
            if !allowed.contains(k.as_str()) {
                return Err(format!("iam_state contains unexpected key '{k}'"));
            }
        }

        let spec_version = obj
            .iter()
            .find(|(k, _)| k == "spec_version")
            .and_then(|(_, v)| v.as_str())
            .ok_or_else(|| "iam_state missing string 'spec_version'".to_string())?;
        if spec_version != SPEC_VERSION {
            return Err(format!(
                "iam_state.spec_version '{spec_version}' != '{SPEC_VERSION}'"
            ));
        }

        let invocation_count = obj
            .iter()
            .find(|(k, _)| k == "invocation_count")
            .and_then(|(_, v)| v.as_i64())
            .ok_or_else(|| "iam_state missing integer 'invocation_count'".to_string())?;
        if invocation_count < 0 {
            return Err(format!(
                "iam_state.invocation_count must be >= 0, got {invocation_count}"
            ));
        }

        let admins_arr = obj
            .iter()
            .find(|(k, _)| k == "org_admins")
            .and_then(|(_, v)| v.as_array())
            .ok_or_else(|| "iam_state missing array 'org_admins'".to_string())?;
        let mut org_admins = Vec::with_capacity(admins_arr.len());
        for (idx, item) in admins_arr.iter().enumerate() {
            let s = item
                .as_str()
                .ok_or_else(|| format!("iam_state.org_admins[{idx}] must be string"))?;
            if s.is_empty() {
                return Err(format!(
                    "iam_state.org_admins[{idx}] must not be empty"
                ));
            }
            org_admins.push(s.to_string());
        }

        Ok(IamStateSnapshot {
            spec_version: spec_version.to_string(),
            invocation_count,
            org_admins,
            sha256: hex::encode(Sha256::digest(&raw)),
        })
    }

    /// Atomically increments `invocation_count`, adds `principal` (sorted & deduplicated)
    /// into `org_admins`, and replaces `iam_state.jcs.json` via `O_NOFOLLOW` atomic write
    /// with `0600` permissions.
    pub fn grant_org_admin_atomic(path: &Path, principal: &str) -> Result<IamStateSnapshot, String> {
        let trimmed = principal.trim();
        if trimmed.is_empty() {
            return Err("IAM principal must not be empty".to_string());
        }

        let parent = ensure_non_symlink_parent_dir_0700(path)?;
        let current = Self::read_verified(path)?;

        let next_count = current
            .invocation_count
            .checked_add(1)
            .ok_or_else(|| "iam_state.invocation_count overflow".to_string())?;
        let mut org_admins = current.org_admins;
        org_admins.push(trimmed.to_string());
        org_admins.sort();
        org_admins.dedup();

        let bytes = encode_iam_state_bytes(next_count, &org_admins)?;
        atomic_write_nofollow_0600(&parent, path, &bytes)?;

        Ok(IamStateSnapshot {
            spec_version: SPEC_VERSION.to_string(),
            invocation_count: next_count,
            org_admins,
            sha256: hex::encode(Sha256::digest(&bytes)),
        })
    }
}

fn resolved_parent_dir(path: &Path) -> Result<&Path, String> {
    let raw_parent = path
        .parent()
        .ok_or_else(|| format!("target '{}' missing parent directory", path.display()))?;
    if raw_parent.as_os_str().is_empty() {
        Ok(Path::new("."))
    } else {
        Ok(raw_parent)
    }
}

fn ensure_non_symlink_parent_dir_0700(path: &Path) -> Result<std::path::PathBuf, String> {
    let parent = resolved_parent_dir(path)?;
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(format!(
                    "parent '{}' must be a regular directory (not symlink)",
                    parent.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(grandparent) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Ok(gp_meta) = fs::symlink_metadata(grandparent) {
                    if gp_meta.file_type().is_symlink() || !gp_meta.is_dir() {
                        return Err(format!(
                            "ancestor '{}' must be a regular directory (not symlink)",
                            grandparent.display()
                        ));
                    }
                }
            }
            fs::create_dir_all(parent)
                .map_err(|ce| format!("create_dir_all '{}': {ce}", parent.display()))?;
            validate_non_symlink_dir(parent)?;
        }
        Err(e) => return Err(format!("lstat parent '{}': {e}", parent.display())),
    }
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 '{}': {e}", parent.display()))?;
    Ok(parent.to_path_buf())
}

fn reject_symlink_or_non_regular_target(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing symlink or non-regular target '{}'",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("lstat target '{}': {e}", path.display())),
    }
}

fn encode_iam_state_bytes(invocation_count: i64, org_admins: &[String]) -> Result<Vec<u8>, String> {
    let doc = JcsValue::Object(vec![
        (
            "invocation_count".to_string(),
            JcsValue::Integer(invocation_count),
        ),
        (
            "org_admins".to_string(),
            JcsValue::Array(org_admins.iter().cloned().map(JcsValue::String).collect()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION.to_string()),
        ),
    ]);
    let mut bytes = to_canonical_bytes(&doc).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    if bytes.len() > MAX_ENCODED_DOC_BYTES {
        return Err(format!(
            "iam_state encoded bytes {} exceed MAX_ENCODED_DOC_BYTES ({MAX_ENCODED_DOC_BYTES})",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn atomic_write_nofollow_0600(parent: &Path, target: &Path, bytes: &[u8]) -> Result<(), String> {
    validate_non_symlink_dir(parent)?;
    reject_symlink_or_non_regular_target(target)?;

    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename '{}'", target.display()))?;
    let seq = IAM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let write_res: Result<(), String> = (|| {
        let mut temp_file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temp_path)
            .map_err(|e| format!("open temp '{}': {e}", temp_path.display()))?;
        let tmeta = temp_file
            .metadata()
            .map_err(|e| format!("fstat temp '{}': {e}", temp_path.display()))?;
        if !tmeta.is_file() {
            return Err(format!(
                "temp path '{}' is not a regular file",
                temp_path.display()
            ));
        }
        temp_file
            .write_all(bytes)
            .map_err(|e| format!("write temp '{}': {e}", temp_path.display()))?;
        temp_file
            .sync_all()
            .map_err(|e| format!("fsync temp '{}': {e}", temp_path.display()))?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }

    fs::rename(&temp_path, target).map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        format!(
            "rename '{}' -> '{}': {e}",
            temp_path.display(),
            target.display()
        )
    })?;
    fs::set_permissions(target, fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("chmod 0600 '{}': {e}", target.display()))?;

    let c_parent = CString::new(parent.as_os_str().as_bytes())
        .map_err(|_| format!("parent path '{}' contains interior NUL byte", parent.display()))?;
    let dir_fd = unsafe {
        libc::open(
            c_parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if dir_fd < 0 {
        return Err(format!(
            "open parent dir '{}' for fsync: {}",
            parent.display(),
            std::io::Error::last_os_error()
        ));
    }
    let dir_file = unsafe { <fs::File as std::os::unix::io::FromRawFd>::from_raw_fd(dir_fd) };
    dir_file
        .sync_all()
        .map_err(|e| format!("fsync parent dir '{}': {e}", parent.display()))?;
    Ok(())
}
