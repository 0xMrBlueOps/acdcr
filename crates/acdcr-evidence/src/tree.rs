// SPDX-License-Identifier: Apache-2.0
//! Normative `ACDCR-TREE-V2\x00` canonical directory-tree hash (`ACDCR-SPEC-12` `SPEC-C2-001`).

use crate::{is_lower_hex_len, ExitCode, VerifyError};
use acdcr_jcs::{cmp_utf16_code_units, is_strict_nfc, to_canonical_bytes, JcsValue, MAX_SAFE_INT};
use sha2::{Digest, Sha256};

const TREE_SCHEMA_V2: &str = "acdcr-tree-v2";
const TREE_DOMAIN_PREFIX: &[u8] = b"ACDCR-TREE-V2\0";
const MAX_POSIX_MODE: u32 = 0o777;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanonicalTreeEntry {
    File {
        path: String,
        mode: u32,
        size_bytes: u64,
        content_sha256: String,
    },
    Dir {
        path: String,
        mode: u32,
        opaque: bool,
    },
    Whiteout {
        path: String,
    },
}

impl CanonicalTreeEntry {
    pub fn path(&self) -> &str {
        match self {
            Self::File { path, .. } | Self::Dir { path, .. } | Self::Whiteout { path } => path,
        }
    }
}

fn validate_canonical_relpath(path: &str) -> Result<(), VerifyError> {
    if path.is_empty() {
        return Err(VerifyError::new(
            ExitCode::SchemaValidationError,
            "ACDCR-TREE-V2 entry path must not be empty",
        ));
    }
    if path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        return Err(VerifyError::new(
            ExitCode::SchemaValidationError,
            format!("ACDCR-TREE-V2 entry path '{path}' has invalid slashes or NUL byte"),
        ));
    }
    if !is_strict_nfc(path) {
        return Err(VerifyError::new(
            ExitCode::JcsCanonicalizationError,
            format!("ACDCR-TREE-V2 entry path '{path}' is not Unicode NFC normalized"),
        ));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                format!("ACDCR-TREE-V2 entry path '{path}' contains invalid segment '{seg}'"),
            ));
        }
    }
    Ok(())
}

/// Computes canonical Restricted-JCS bytes and lowercase hex `SHA-256` digest under
/// `"ACDCR-TREE-V2\x00"` (`ACDCR-SPEC-12` `SPEC-C2-001`).
pub fn compute_canonical_tree_v2(
    entries: &[CanonicalTreeEntry],
) -> Result<(Vec<u8>, String), VerifyError> {
    let mut sorted: Vec<&CanonicalTreeEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        validate_canonical_relpath(entry.path())?;
        match entry {
            CanonicalTreeEntry::File {
                path,
                mode,
                size_bytes,
                content_sha256,
            } => {
                if *mode > MAX_POSIX_MODE {
                    return Err(VerifyError::new(
                        ExitCode::SchemaValidationError,
                        format!("ACDCR-TREE-V2 file '{path}' mode {mode} exceeds 0o777"),
                    ));
                }
                if *size_bytes > MAX_SAFE_INT as u64 {
                    return Err(VerifyError::new(
                        ExitCode::JcsCanonicalizationError,
                        format!("ACDCR-TREE-V2 file '{path}' size_bytes exceeds MAX_SAFE_INT"),
                    ));
                }
                if !is_lower_hex_len(content_sha256, 64) {
                    return Err(VerifyError::new(
                        ExitCode::SchemaValidationError,
                        format!("ACDCR-TREE-V2 file '{path}' invalid content_sha256"),
                    ));
                }
            }
            CanonicalTreeEntry::Dir { path, mode, .. } => {
                if *mode > MAX_POSIX_MODE {
                    return Err(VerifyError::new(
                        ExitCode::SchemaValidationError,
                        format!("ACDCR-TREE-V2 dir '{path}' mode {mode} exceeds 0o777"),
                    ));
                }
            }
            CanonicalTreeEntry::Whiteout { .. } => {}
        }
        sorted.push(entry);
    }

    sorted.sort_by(|a, b| cmp_utf16_code_units(a.path(), b.path()));
    for pair in sorted.windows(2) {
        if pair[0].path() == pair[1].path() {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                format!("ACDCR-TREE-V2 duplicate entry path '{}'", pair[0].path()),
            ));
        }
    }

    let jcs_entries: Vec<JcsValue> = sorted
        .into_iter()
        .map(|entry| match entry {
            CanonicalTreeEntry::File {
                path,
                mode,
                size_bytes,
                content_sha256,
            } => JcsValue::Object(vec![
                (
                    "content_sha256".to_string(),
                    JcsValue::String(content_sha256.clone()),
                ),
                ("kind".to_string(), JcsValue::String("file".to_string())),
                ("mode".to_string(), JcsValue::Integer(*mode as i64)),
                ("path".to_string(), JcsValue::String(path.clone())),
                (
                    "size_bytes".to_string(),
                    JcsValue::Integer(*size_bytes as i64),
                ),
            ]),
            CanonicalTreeEntry::Dir { path, mode, opaque } => JcsValue::Object(vec![
                ("kind".to_string(), JcsValue::String("dir".to_string())),
                ("mode".to_string(), JcsValue::Integer(*mode as i64)),
                ("opaque".to_string(), JcsValue::Bool(*opaque)),
                ("path".to_string(), JcsValue::String(path.clone())),
            ]),
            CanonicalTreeEntry::Whiteout { path } => JcsValue::Object(vec![
                ("kind".to_string(), JcsValue::String("whiteout".to_string())),
                ("path".to_string(), JcsValue::String(path.clone())),
            ]),
        })
        .collect();

    let root = JcsValue::Object(vec![
        ("entries".to_string(), JcsValue::Array(jcs_entries)),
        (
            "tree_schema".to_string(),
            JcsValue::String(TREE_SCHEMA_V2.to_string()),
        ),
    ]);

    let tree_jcs_bytes = to_canonical_bytes(&root)
        .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;

    let mut hasher = Sha256::new();
    hasher.update(TREE_DOMAIN_PREFIX);
    hasher.update(&tree_jcs_bytes);
    let tree_sha256 = hex::encode(hasher.finalize());

    Ok((tree_jcs_bytes, tree_sha256))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_nfc_duplicate_traversal_and_invalid_mode() {
        let zero_hash = "0".repeat(64);
        assert!(compute_canonical_tree_v2(&[CanonicalTreeEntry::Whiteout {
            path: "cafe\u{0301}.txt".to_string(),
        }])
        .is_err());
        assert!(compute_canonical_tree_v2(&[CanonicalTreeEntry::Whiteout {
            path: "../escape.txt".to_string(),
        }])
        .is_err());
        assert!(compute_canonical_tree_v2(&[
            CanonicalTreeEntry::Whiteout {
                path: "a.txt".to_string(),
            },
            CanonicalTreeEntry::Whiteout {
                path: "a.txt".to_string(),
            },
        ])
        .is_err());
        assert!(compute_canonical_tree_v2(&[CanonicalTreeEntry::File {
            path: "suid.bin".to_string(),
            mode: 0o4755,
            size_bytes: 10,
            content_sha256: zero_hash,
        }])
        .is_err());
    }
}
