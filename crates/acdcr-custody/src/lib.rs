// SPDX-License-Identifier: Apache-2.0
//! Hardened Ed25519 key custody, honest assurance classification, monotonic
//! rollback-resistant custody registry, multi-epoch rotation, and irreversible
//! terminal revocation (`ACDCR-SPEC-04 v0.1-draft+a1` / `RFC-0005`).

use acdcr_evidence::writer::DomainSigner;
use acdcr_evidence::{TrustDomain, SPEC_VERSION};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_ENCODED_DOC_BYTES, MAX_SAFE_INT};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const DEFAULT_HOST_ACDCR_ROOT: &str = "/var/lib/acdcr";
pub const DEFAULT_HOST_CUSTODY_DIR: &str = "/var/lib/acdcr/custody";
pub const DEFAULT_RECOVERY_ENCLAVE_DIR: &str = "/var/lib/acdcr-offhost-enclave/recovery-verifier";
pub const CUSTODY_REGISTRY_SIG_DOMAIN: &[u8] = b"ACDCR-CUSTODY-REGISTRY-V1\0";

static ATOMIC_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Normative OS custodian principal for each of the 6 `TrustDomain`s (`SPEC-CUST-001`).
pub fn normative_custodian_principal(domain: TrustDomain) -> &'static str {
    match domain {
        TrustDomain::PolicyAuthority => "acdcr-cp",
        TrustDomain::ContainmentController => "acdcr-cp",
        TrustDomain::BrokerGateway => "acdcr-broker",
        TrustDomain::OsSupervisor => "acdcr-supervisor",
        TrustDomain::DetectionEngine => "acdcr-detector",
        TrustDomain::RecoveryVerifier => "acdcr-verifier",
    }
}

/// Normative subdirectory under `host_custody_dir` for host-daemon domains, or `None` for
/// `RecoveryVerifier` (which must reside strictly outside `host_acdcr_root` and `/var/lib/acdcr`).
pub fn normative_domain_subdir(domain: TrustDomain) -> Option<&'static str> {
    match domain {
        TrustDomain::PolicyAuthority => Some("control-plane"),
        TrustDomain::ContainmentController => Some("control-plane"),
        TrustDomain::BrokerGateway => Some("broker"),
        TrustDomain::OsSupervisor => Some("supervisor"),
        TrustDomain::DetectionEngine => Some("detector"),
        TrustDomain::RecoveryVerifier => None,
    }
}

/// Normative baseline `.ed25519.seed` filename for each `TrustDomain`.
pub fn normative_seed_filename(domain: TrustDomain) -> &'static str {
    match domain {
        TrustDomain::PolicyAuthority => "policy_authority.ed25519.seed",
        TrustDomain::ContainmentController => "containment_controller.ed25519.seed",
        TrustDomain::BrokerGateway => "broker_gateway.ed25519.seed",
        TrustDomain::OsSupervisor => "os_supervisor.ed25519.seed",
        TrustDomain::DetectionEngine => "detection_engine.ed25519.seed",
        TrustDomain::RecoveryVerifier => "recovery_verifier.ed25519.seed",
    }
}

/// Normative baseline `key_id` for each `TrustDomain`.
pub fn normative_baseline_key_id(domain: TrustDomain) -> &'static str {
    match domain {
        TrustDomain::PolicyAuthority => "key-policy-01",
        TrustDomain::ContainmentController => "key-containment-01",
        TrustDomain::BrokerGateway => "key-broker-01",
        TrustDomain::OsSupervisor => "key-supervisor-01",
        TrustDomain::DetectionEngine => "key-detector-01",
        TrustDomain::RecoveryVerifier => "key-recovery-sealed-01",
    }
}

/// Configured filesystem custody roots for strict path-confinement validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyLayout {
    pub host_acdcr_root: PathBuf,
    pub host_custody_dir: PathBuf,
}

impl Default for CustodyLayout {
    fn default() -> Self {
        Self {
            host_acdcr_root: PathBuf::from(DEFAULT_HOST_ACDCR_ROOT),
            host_custody_dir: PathBuf::from(DEFAULT_HOST_CUSTODY_DIR),
        }
    }
}

impl CustodyLayout {
    pub fn new(
        host_acdcr_root: impl Into<PathBuf>,
        host_custody_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            host_acdcr_root: host_acdcr_root.into(),
            host_custody_dir: host_custody_dir.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyErrorKind {
    IoOrFilesystemHygiene,
    JcsCanonicalization,
    SchemaOrRegistryState,
    CryptoOrLifecycle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyError {
    pub kind: CustodyErrorKind,
    pub reason: String,
}

impl CustodyError {
    pub fn new(kind: CustodyErrorKind, reason: impl Into<String>) -> Self {
        Self {
            kind,
            reason: reason.into(),
        }
    }

    pub fn exit_code(&self) -> i32 {
        match self.kind {
            CustodyErrorKind::IoOrFilesystemHygiene => 2,
            CustodyErrorKind::JcsCanonicalization => 10,
            CustodyErrorKind::SchemaOrRegistryState => 11,
            CustodyErrorKind::CryptoOrLifecycle => 13,
        }
    }
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "CUSTODY_ERROR (exit {}): {}",
            self.exit_code(),
            self.reason
        )
    }
}

impl std::error::Error for CustodyError {}

/// Closed taxonomy of honest custody assurance tiers (`SPEC-CUST-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyAssuranceTier {
    LocalPosixUidIsolated,
    RemoteOffHostSigner,
    HardwareTpmHsmSealed,
}

impl CustodyAssuranceTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalPosixUidIsolated => "LOCAL_POSIX_UID_ISOLATED",
            Self::RemoteOffHostSigner => "REMOTE_OFF_HOST_SIGNER",
            Self::HardwareTpmHsmSealed => "HARDWARE_TPM_HSM_SEALED",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "LOCAL_POSIX_UID_ISOLATED" => Some(Self::LocalPosixUidIsolated),
            "REMOTE_OFF_HOST_SIGNER" => Some(Self::RemoteOffHostSigner),
            "HARDWARE_TPM_HSM_SEALED" => Some(Self::HardwareTpmHsmSealed),
            _ => None,
        }
    }
}

/// Validates that a local `.ed25519.seed` file does not claim hardware or remote off-host
/// assurance (`SPEC-CUST-002(2)`).
pub fn validate_local_seed_assurance(
    tier: CustodyAssuranceTier,
    hardware_backed: bool,
    genuinely_off_host: bool,
) -> Result<(), CustodyError> {
    if tier != CustodyAssuranceTier::LocalPosixUidIsolated || hardware_backed || genuinely_off_host
    {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!(
                "INFLATED_ASSURANCE_CLAIM: local seed custody must be LOCAL_POSIX_UID_ISOLATED with hardware_backed=false and genuinely_off_host=false (got tier={}, hardware_backed={hardware_backed}, genuinely_off_host={genuinely_off_host})",
                tier.as_str()
            ),
        ));
    }
    Ok(())
}

fn validate_tier_booleans(
    tier: CustodyAssuranceTier,
    hardware_backed: bool,
    genuinely_off_host: bool,
    ctx: &str,
) -> Result<(), CustodyError> {
    match tier {
        CustodyAssuranceTier::LocalPosixUidIsolated => {
            if hardware_backed || genuinely_off_host {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}: LOCAL_POSIX_UID_ISOLATED requires hardware_backed=false and genuinely_off_host=false"
                    ),
                ));
            }
        }
        CustodyAssuranceTier::RemoteOffHostSigner => {
            if !genuinely_off_host {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}: REMOTE_OFF_HOST_SIGNER requires genuinely_off_host=true"),
                ));
            }
        }
        CustodyAssuranceTier::HardwareTpmHsmSealed => {
            if !hardware_backed {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}: HARDWARE_TPM_HSM_SEALED requires hardware_backed=true"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_non_local_custody_path(
    custody_path: &str,
    tier: CustodyAssuranceTier,
    hardware_backed: bool,
    genuinely_off_host: bool,
    layout: Option<&CustodyLayout>,
    ctx: &str,
) -> Result<(), CustodyError> {
    if tier == CustodyAssuranceTier::LocalPosixUidIsolated && !hardware_backed && !genuinely_off_host
    {
        return Ok(());
    }
    let p = Path::new(custody_path);
    let lower = custody_path.to_ascii_lowercase();
    let looks_local_seed = custody_path.starts_with('/')
        || lower.ends_with(".seed")
        || lower.contains(".ed25519.seed")
        || p.starts_with(Path::new("/var/lib/acdcr"))
        || p.starts_with(Path::new("/var/lib/acdcr-offhost-enclave"))
        || layout.is_some_and(|l| {
            p.starts_with(&l.host_acdcr_root) || p.starts_with(&l.host_custody_dir)
        })
        || fs::symlink_metadata(p).is_ok();
    if looks_local_seed {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!(
                "{ctx}: INFLATED_ASSURANCE_CLAIM: custody_path '{custody_path}' references local POSIX path or .seed file while claiming tier={}, hardware_backed={hardware_backed}, genuinely_off_host={genuinely_off_host}",
                tier.as_str()
            ),
        ));
    }
    Ok(())
}

/// Key lifecycle status (`SPEC-CUST-003`, `SPEC-CUST-004`, `SPEC-CUST-006`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Retired,
    Revoked,
}

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Retired => "RETIRED",
            Self::Revoked => "REVOKED",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "ACTIVE" => Some(Self::Active),
            "RETIRED" => Some(Self::Retired),
            "REVOKED" => Some(Self::Revoked),
            _ => None,
        }
    }
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Validates and decodes a 64-char lowercase hex Ed25519 verifying key, rejecting weak/torsion keys.
pub fn verifying_key_from_hex(pub_hex: &str) -> Result<VerifyingKey, CustodyError> {
    if !is_lower_hex_len(pub_hex, 64) {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "expected 64-char lowercase hex Ed25519 public key",
        ));
    }
    let bytes = hex::decode(pub_hex).map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "invalid Ed25519 public key hex",
        )
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "Ed25519 public key must be 32 bytes",
        )
    })?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "invalid Ed25519 public key bytes",
        )
    })?;
    if vk.is_weak() {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "weak Ed25519 verifying key rejected",
        ));
    }
    Ok(vk)
}

fn verify_strict_ed25519(
    vk: &VerifyingKey,
    msg: &[u8],
    sig_hex: &str,
    ctx: &str,
) -> Result<(), CustodyError> {
    if vk.is_weak() {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!("{ctx}: weak Ed25519 verifying key rejected"),
        ));
    }
    if !is_lower_hex_len(sig_hex, 128) {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!("{ctx}: expected 128-char lowercase hex signature"),
        ));
    }
    let sig_vec = hex::decode(sig_hex).map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!("{ctx}: invalid signature hex"),
        )
    })?;
    let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!("{ctx}: signature length != 64"),
        )
    })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig).map_err(|_| {
        CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!("{ctx}: Ed25519 strict signature verification failed"),
        )
    })
}

/// Validates that `path` exists and is a regular non-symlink directory (`lstat`).
pub fn validate_non_symlink_dir(path: &Path) -> Result<(), CustodyError> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("lstat directory '{}': {e}", path.display()),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "path '{}' must be a regular directory (not symlink)",
                path.display()
            ),
        ));
    }
    Ok(())
}

/// Safe bounded regular-file read (`lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` + `LIMIT + 1`).
pub fn read_bounded_regular_file_strict(
    path: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, CustodyError> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("lstat '{}': {e}", path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("refusing symlink or non-regular file '{}'", path.display()),
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("open '{}': {e}", path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fstat '{}': {e}", path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fstat '{}' is not a regular file", path.display()),
        ));
    }

    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("read '{}': {e}", path.display()),
            )
        })?;
    if buf.len() > max_bytes {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "file '{}' exceeds bounded limit of {max_bytes} bytes",
                path.display()
            ),
        ));
    }
    Ok(buf)
}

/// Strict four-step atomic file replacement:
/// `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`.
pub fn atomic_write_file(target_path: &Path, bytes: &[u8]) -> Result<(), CustodyError> {
    let raw_parent = target_path.parent().ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "target_path '{}' missing parent directory",
                target_path.display()
            ),
        )
    })?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };
    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!(
                        "parent '{}' must be a regular directory (not symlink)",
                        parent.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            fs::create_dir_all(parent).map_err(|ce| {
                CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!("create_dir_all '{}': {ce}", parent.display()),
                )
            })?;
            validate_non_symlink_dir(parent)?;
        }
        Err(e) => {
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("lstat parent '{}': {e}", parent.display()),
            ));
        }
    }

    match fs::symlink_metadata(target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!(
                        "refusing to overwrite symlink or non-regular target '{}'",
                        target_path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("lstat target '{}': {e}", target_path.display()),
            ));
        }
    }

    let fname = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("invalid target filename '{}'", target_path.display()),
            )
        })?;
    let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let write_res: Result<(), CustodyError> = (|| {
        let mut temp_file = opts.open(&temp_path).map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("open temp '{}': {e}", temp_path.display()),
            )
        })?;
        let tmeta = temp_file.metadata().map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("fstat temp '{}': {e}", temp_path.display()),
            )
        })?;
        if !tmeta.is_file() {
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("temp path '{}' is not a regular file", temp_path.display()),
            ));
        }
        temp_file.write_all(bytes).map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("write temp '{}': {e}", temp_path.display()),
            )
        })?;
        temp_file.sync_all().map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("fsync temp '{}': {e}", temp_path.display()),
            )
        })?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(e);
    }

    fs::rename(&temp_path, target_path).map_err(|e| {
        let _ = fs::remove_file(&temp_path);
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "rename '{}' -> '{}': {e}",
                temp_path.display(),
                target_path.display()
            ),
        )
    })?;

    let parent_dir = fs::File::open(parent).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("open parent dir '{}' for fsync: {e}", parent.display()),
        )
    })?;
    parent_dir.sync_all().map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fsync parent dir '{}': {e}", parent.display()),
        )
    })?;
    Ok(())
}

fn read_strict_seed_file(seed_path: &Path) -> Result<([u8; 32], PathBuf, PathBuf), CustodyError> {
    let parent_dir = seed_path.parent().ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("seed path '{}' missing parent directory", seed_path.display()),
        )
    })?;
    let parent_dir = if parent_dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent_dir
    };

    let dir_meta = fs::symlink_metadata(parent_dir).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("lstat parent directory '{}': {e}", parent_dir.display()),
        )
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "parent directory '{}' must be a regular non-symlink directory",
                parent_dir.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dir_mode = dir_meta.mode();
        if (dir_mode & 0o077) != 0 {
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!(
                    "parent directory '{}' has permissive group/other mode 0o{:o} (must have mode & 0o077 == 0)",
                    parent_dir.display(),
                    dir_mode & 0o777
                ),
            ));
        }
    }

    let lmeta = fs::symlink_metadata(seed_path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("lstat seed '{}': {e}", seed_path.display()),
        )
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "refusing symlink or non-regular seed file '{}'",
                seed_path.display()
            ),
        ));
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(seed_path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("open seed '{}': {e}", seed_path.display()),
        )
    })?;
    let fmeta = file.metadata().map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fstat seed '{}': {e}", seed_path.display()),
        )
    })?;
    if !fmeta.is_file() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fstat seed '{}' is not a regular file", seed_path.display()),
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file_mode = fmeta.mode();
        if (file_mode & 0o077) != 0 {
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!(
                    "seed '{}' has permissive group/other mode 0o{:o} (must have mode & 0o077 == 0)",
                    seed_path.display(),
                    file_mode & 0o777
                ),
            ));
        }
    }

    let mut buf = Vec::new();
    file.take(33).read_to_end(&mut buf).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("read seed '{}': {e}", seed_path.display()),
        )
    })?;
    let seed_arr: [u8; 32] = buf.try_into().map_err(|v: Vec<u8>| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!(
                "seed '{}' must be exactly 32 bytes (got {} bytes)",
                seed_path.display(),
                if v.len() > 32 {
                    ">32".to_string()
                } else {
                    v.len().to_string()
                }
            ),
        )
    })?;

    let canon_seed = fs::canonicalize(seed_path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("canonicalize seed '{}': {e}", seed_path.display()),
        )
    })?;
    let canon_parent = fs::canonicalize(parent_dir).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("canonicalize parent '{}': {e}", parent_dir.display()),
        )
    })?;

    Ok((seed_arr, canon_seed, canon_parent))
}

fn normalize_path_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                stack.push(comp);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(stack.last(), Some(Component::Normal(_))) {
                    stack.pop();
                } else if matches!(stack.last(), Some(Component::RootDir)) {
                    // POSIX root `/..` stays `/`
                } else {
                    stack.push(comp);
                }
            }
            Component::Normal(_) => {
                stack.push(comp);
            }
        }
    }
    if stack.is_empty() {
        PathBuf::from(".")
    } else {
        stack.into_iter().collect()
    }
}

fn canonicalize_with_nonexistent_suffix(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut comps: Vec<Component<'_>> = path.components().collect();
    let mut suffix: Vec<Component<'_>> = Vec::new();
    while !comps.is_empty() {
        let probe: PathBuf = comps.iter().collect();
        match fs::canonicalize(&probe) {
            Ok(canon_ancestor) => {
                let mut combined = canon_ancestor;
                for c in suffix.into_iter().rev() {
                    combined.push(c.as_os_str());
                }
                return Some(normalize_path_lexical(&combined));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Ok(lmeta) = fs::symlink_metadata(&probe) {
                    if lmeta.file_type().is_symlink() {
                        return None;
                    }
                }
                if let Some(last) = comps.pop() {
                    suffix.push(last);
                }
            }
            Err(_) => return None,
        }
    }
    if !path.is_absolute() {
        if let Ok(canon_cwd) = fs::canonicalize(".") {
            let mut combined = canon_cwd;
            for c in suffix.into_iter().rev() {
                combined.push(c.as_os_str());
            }
            return Some(normalize_path_lexical(&combined));
        }
    }
    None
}

fn path_is_under(candidate: &Path, root: &Path) -> bool {
    let norm_cand = normalize_path_lexical(candidate);
    let norm_root = normalize_path_lexical(root);
    if norm_cand.starts_with(&norm_root) {
        return true;
    }
    if let (Some(c_cand), Some(c_root)) = (
        canonicalize_with_nonexistent_suffix(candidate),
        canonicalize_with_nonexistent_suffix(root),
    ) {
        return c_cand.starts_with(&c_root);
    }
    false
}

/// Strictly loads an Ed25519 signing seed for any of the 6 `TrustDomain`s (`SPEC-CUST-001`, `SPEC-CUST-002`).
pub fn load_domain_signer_strict(
    key_id: &str,
    trust_domain: TrustDomain,
    seed_path: &Path,
    layout: &CustodyLayout,
    assurance: CustodyAssuranceTier,
    hardware_backed: bool,
    genuinely_off_host: bool,
) -> Result<DomainSigner, CustodyError> {
    if key_id.is_empty() {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            "domain signer key_id must not be empty",
        ));
    }
    validate_local_seed_assurance(assurance, hardware_backed, genuinely_off_host)?;

    let (seed_arr, canon_seed, canon_parent) = read_strict_seed_file(seed_path)?;

    let off_host_sealed = match normative_domain_subdir(trust_domain) {
        None => {
            // RecoveryVerifier: strictly outside /var/lib/acdcr, layout.host_acdcr_root, and layout.host_custody_dir
            let forbidden_default = Path::new(DEFAULT_HOST_ACDCR_ROOT);
            if path_is_under(seed_path, forbidden_default)
                || path_is_under(&canon_seed, forbidden_default)
                || path_is_under(seed_path, &layout.host_acdcr_root)
                || path_is_under(&canon_seed, &layout.host_acdcr_root)
                || path_is_under(seed_path, &layout.host_custody_dir)
                || path_is_under(&canon_seed, &layout.host_custody_dir)
            {
                return Err(CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!(
                        "recovery_verifier seed '{}' resolves inside forbidden host custody root (SPEC-CUST-001(2))",
                        canon_seed.display()
                    ),
                ));
            }
            true
        }
        Some(subdir) => {
            validate_non_symlink_dir(&layout.host_custody_dir)?;
            let expected_domain_dir = layout.host_custody_dir.join(subdir);
            validate_non_symlink_dir(&expected_domain_dir)?;
            let canon_expected = fs::canonicalize(&expected_domain_dir).map_err(|e| {
                CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!(
                        "canonicalize domain custody dir '{}': {e}",
                        expected_domain_dir.display()
                    ),
                )
            })?;
            if !canon_seed.starts_with(&canon_expected)
                || canon_seed == canon_expected
                || !canon_parent.starts_with(&canon_expected)
            {
                return Err(CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!(
                        "seed '{}' for domain '{}' must resolve inside '{}' (got '{}')",
                        seed_path.display(),
                        trust_domain.as_str(),
                        canon_expected.display(),
                        canon_seed.display()
                    ),
                ));
            }
            false
        }
    };

    let signer = DomainSigner::from_seed(key_id, trust_domain, seed_arr, off_host_sealed);
    let _vk = verifying_key_from_hex(&signer.public_key_hex())?;
    Ok(signer)
}

/// Rejects duplicate `key_id` or duplicate `public_key_hex` across domains or key generations (`SPEC-CUST-001(3)`).
pub fn check_unique_signers(signers: &[&DomainSigner]) -> Result<(), CustodyError> {
    let mut seen_ids = HashSet::with_capacity(signers.len());
    let mut seen_pubs = HashSet::with_capacity(signers.len());
    for s in signers {
        if s.key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "signer key_id must not be empty",
            ));
        }
        let pub_hex = s.public_key_hex();
        let _vk = verifying_key_from_hex(&pub_hex)?;
        if !seen_ids.insert(s.key_id.as_str()) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "DUPLICATE_KEY_ID: key_id '{}' appears more than once (SPEC-CUST-001(3))",
                    s.key_id
                ),
            ));
        }
        if !seen_pubs.insert(pub_hex.clone()) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "SEED_REUSE_FORBIDDEN: duplicate public_key_hex '{pub_hex}' for key_id '{}' (SPEC-CUST-001(3))",
                    s.key_id
                ),
            ));
        }
    }
    Ok(())
}

/// Rejects duplicate `key_id`, weak keys, or 32-byte seed reuse across domains/generations (`SPEC-CUST-001(3)`).
pub fn check_unique_seed_bytes(seeds: &[(&str, TrustDomain, [u8; 32])]) -> Result<(), CustodyError> {
    let mut seen_ids = HashSet::with_capacity(seeds.len());
    let mut seen_pubs = HashSet::with_capacity(seeds.len());
    for (key_id, domain, seed) in seeds {
        if key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "seed key_id must not be empty",
            ));
        }
        if !seen_ids.insert(*key_id) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("DUPLICATE_KEY_ID: key_id '{key_id}' reused (SPEC-CUST-001(3))"),
            ));
        }
        let sk = SigningKey::from_bytes(seed);
        let pub_hex = hex::encode(sk.verifying_key().to_bytes());
        let _vk = verifying_key_from_hex(&pub_hex)?;
        if !seen_pubs.insert(pub_hex.clone()) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "SEED_REUSE_FORBIDDEN: key_id '{key_id}' (domain '{}') reuses 32-byte Ed25519 seed (SPEC-CUST-001(3))",
                    domain.as_str()
                ),
            ));
        }
    }
    Ok(())
}

/// Out-of-band operator `custody_authority` Ed25519 signer for `custody_registry.jcs.json`.
pub struct CustodyAuthoritySigner {
    pub key_id: String,
    signing_key: SigningKey,
}

impl CustodyAuthoritySigner {
    pub fn from_seed(key_id: impl Into<String>, seed: [u8; 32]) -> Result<Self, CustodyError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "custody_authority key_id must not be empty",
            ));
        }
        let signing_key = SigningKey::from_bytes(&seed);
        if signing_key.verifying_key().is_weak() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "weak Ed25519 custody_authority key rejected",
            ));
        }
        Ok(Self {
            key_id,
            signing_key,
        })
    }

    pub fn from_custody_file_strict(
        key_id: impl Into<String>,
        seed_path: &Path,
    ) -> Result<Self, CustodyError> {
        let key_id = key_id.into();
        if key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "custody_authority key_id must not be empty",
            ));
        }
        let (seed_arr, _, _) = read_strict_seed_file(seed_path)?;
        Self::from_seed(key_id, seed_arr)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_bytes_hex(&self, msg: &[u8]) -> String {
        hex::encode(self.signing_key.sign(msg).to_bytes())
    }
}

/// Exact 17-field entry in `custody_registry.jcs.json` (`SPEC-CUST-003(1)`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyKeyEntry {
    pub key_id: String,
    pub trust_domain: TrustDomain,
    pub custodian_principal: String,
    pub cryptographic_purpose: String,
    pub custody_path: String,
    pub public_key_hex: String,
    pub custody_assurance_tier: CustodyAssuranceTier,
    pub hardware_backed: bool,
    pub genuinely_off_host: bool,
    pub status: KeyStatus,
    pub valid_from_epoch: i64,
    pub valid_until_epoch: Option<i64>,
    pub not_before_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub revoked_at_epoch: Option<i64>,
    pub revoked_at_unix_ms: Option<i64>,
    pub revocation_reason: Option<String>,
}

impl CustodyKeyEntry {
    fn to_jcs_value(&self) -> JcsValue {
        let valid_until_val = match self.valid_until_epoch {
            Some(e) => JcsValue::Integer(e),
            None => JcsValue::Null,
        };
        let rev_epoch_val = match self.revoked_at_epoch {
            Some(e) => JcsValue::Integer(e),
            None => JcsValue::Null,
        };
        let rev_ts_val = match self.revoked_at_unix_ms {
            Some(t) => JcsValue::Integer(t),
            None => JcsValue::Null,
        };
        let rev_reason_val = match &self.revocation_reason {
            Some(r) => JcsValue::String(r.clone()),
            None => JcsValue::Null,
        };
        JcsValue::Object(vec![
            (
                "cryptographic_purpose".to_string(),
                JcsValue::String(self.cryptographic_purpose.clone()),
            ),
            (
                "custodian_principal".to_string(),
                JcsValue::String(self.custodian_principal.clone()),
            ),
            (
                "custody_assurance_tier".to_string(),
                JcsValue::String(self.custody_assurance_tier.as_str().to_string()),
            ),
            (
                "custody_path".to_string(),
                JcsValue::String(self.custody_path.clone()),
            ),
            (
                "expires_at_unix_ms".to_string(),
                JcsValue::Integer(self.expires_at_unix_ms),
            ),
            (
                "genuinely_off_host".to_string(),
                JcsValue::Bool(self.genuinely_off_host),
            ),
            (
                "hardware_backed".to_string(),
                JcsValue::Bool(self.hardware_backed),
            ),
            ("key_id".to_string(), JcsValue::String(self.key_id.clone())),
            (
                "not_before_unix_ms".to_string(),
                JcsValue::Integer(self.not_before_unix_ms),
            ),
            (
                "public_key_hex".to_string(),
                JcsValue::String(self.public_key_hex.clone()),
            ),
            ("revocation_reason".to_string(), rev_reason_val),
            ("revoked_at_epoch".to_string(), rev_epoch_val),
            ("revoked_at_unix_ms".to_string(), rev_ts_val),
            (
                "status".to_string(),
                JcsValue::String(self.status.as_str().to_string()),
            ),
            (
                "trust_domain".to_string(),
                JcsValue::String(self.trust_domain.as_str().to_string()),
            ),
            (
                "valid_from_epoch".to_string(),
                JcsValue::Integer(self.valid_from_epoch),
            ),
            ("valid_until_epoch".to_string(), valid_until_val),
        ])
    }

    fn validate_self(&self, layout: Option<&CustodyLayout>, ctx: &str) -> Result<(), CustodyError> {
        if self.key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("{ctx}.key_id must not be empty"),
            ));
        }
        if self.cryptographic_purpose.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("{ctx}.cryptographic_purpose must not be empty"),
            ));
        }
        if self.custody_path.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("{ctx}.custody_path must not be empty"),
            ));
        }
        let expected_principal = normative_custodian_principal(self.trust_domain);
        if self.custodian_principal != expected_principal {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "{ctx}.custodian_principal '{}' != normative principal '{expected_principal}' for '{}'",
                    self.custodian_principal,
                    self.trust_domain.as_str()
                ),
            ));
        }
        let _vk = verifying_key_from_hex(&self.public_key_hex)?;

        validate_tier_booleans(
            self.custody_assurance_tier,
            self.hardware_backed,
            self.genuinely_off_host,
            ctx,
        )?;
        validate_non_local_custody_path(
            &self.custody_path,
            self.custody_assurance_tier,
            self.hardware_backed,
            self.genuinely_off_host,
            layout,
            ctx,
        )?;

        if !(1..=MAX_SAFE_INT).contains(&self.valid_from_epoch) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "{ctx}.valid_from_epoch ({}) out of range [1, {MAX_SAFE_INT}]",
                    self.valid_from_epoch
                ),
            ));
        }
        if let Some(u) = self.valid_until_epoch {
            if u < self.valid_from_epoch || u > MAX_SAFE_INT {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}.valid_until_epoch ({u}) must satisfy valid_from_epoch ({}) <= u <= {MAX_SAFE_INT}",
                        self.valid_from_epoch
                    ),
                ));
            }
        }
        if !(0..=MAX_SAFE_INT).contains(&self.not_before_unix_ms) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "{ctx}.not_before_unix_ms ({}) out of range [0, {MAX_SAFE_INT}]",
                    self.not_before_unix_ms
                ),
            ));
        }
        if self.expires_at_unix_ms <= self.not_before_unix_ms
            || self.expires_at_unix_ms > MAX_SAFE_INT
        {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "{ctx}.expires_at_unix_ms ({}) must satisfy not_before_unix_ms ({}) < expires <= {MAX_SAFE_INT}",
                    self.expires_at_unix_ms, self.not_before_unix_ms
                ),
            ));
        }

        match self.status {
            KeyStatus::Active => {
                if self.revoked_at_epoch.is_some()
                    || self.revoked_at_unix_ms.is_some()
                    || self.revocation_reason.is_some()
                {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: ACTIVE entry must have null revocation fields"),
                    ));
                }
            }
            KeyStatus::Retired => {
                if self.valid_until_epoch.is_none() {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: RETIRED entry requires non-null valid_until_epoch"),
                    ));
                }
                if self.revoked_at_epoch.is_some()
                    || self.revoked_at_unix_ms.is_some()
                    || self.revocation_reason.is_some()
                {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: RETIRED entry must have null revocation fields"),
                    ));
                }
            }
            KeyStatus::Revoked => {
                let rev_ep = self.revoked_at_epoch.ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: REVOKED entry requires non-null revoked_at_epoch"),
                    )
                })?;
                if !(1..=MAX_SAFE_INT).contains(&rev_ep) {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}.revoked_at_epoch ({rev_ep}) out of range [1, {MAX_SAFE_INT}]"),
                    ));
                }
                let rev_ts = self.revoked_at_unix_ms.ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: REVOKED entry requires non-null revoked_at_unix_ms"),
                    )
                })?;
                if !(0..=MAX_SAFE_INT).contains(&rev_ts) {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!(
                            "{ctx}.revoked_at_unix_ms ({rev_ts}) out of range [0, {MAX_SAFE_INT}]"
                        ),
                    ));
                }
                let reason = self.revocation_reason.as_deref().ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}: REVOKED entry requires non-null revocation_reason"),
                    )
                })?;
                if reason.is_empty() {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("{ctx}.revocation_reason must not be empty"),
                    ));
                }
            }
        }

        // Domain custody_path confinement (`SPEC-CUST-001(2)`)
        let entry_path = Path::new(&self.custody_path);
        if self.custody_assurance_tier == CustodyAssuranceTier::LocalPosixUidIsolated {
            if !entry_path.is_absolute() {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}: custody_path '{}' for LOCAL_POSIX_UID_ISOLATED must be an absolute path",
                        self.custody_path
                    ),
                ));
            }
            if canonicalize_with_nonexistent_suffix(entry_path).is_none() {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}: custody_path '{}' could not be safely resolved",
                        self.custody_path
                    ),
                ));
            }
        }
        match normative_domain_subdir(self.trust_domain) {
            None => {
                let default_root = Path::new(DEFAULT_HOST_ACDCR_ROOT);
                if path_is_under(entry_path, default_root) {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!(
                            "{ctx}: recovery_verifier custody_path '{}' must be strictly outside '/var/lib/acdcr'",
                            self.custody_path
                        ),
                    ));
                }
                if let Some(l) = layout {
                    if path_is_under(entry_path, &l.host_acdcr_root)
                        || path_is_under(entry_path, &l.host_custody_dir)
                    {
                        return Err(CustodyError::new(
                            CustodyErrorKind::SchemaOrRegistryState,
                            format!(
                                "{ctx}: recovery_verifier custody_path '{}' must be strictly outside host custody root",
                                self.custody_path
                            ),
                        ));
                    }
                }
            }
            Some(subdir) => {
                if let Some(l) = layout {
                    if self.custody_assurance_tier == CustodyAssuranceTier::LocalPosixUidIsolated {
                        let expected_dir = l.host_custody_dir.join(subdir);
                        let norm_entry = normalize_path_lexical(entry_path);
                        let norm_dir = normalize_path_lexical(&expected_dir);
                        let lexical_ok = norm_entry.starts_with(&norm_dir) && norm_entry != norm_dir;
                        let canonical_ok = match (
                            canonicalize_with_nonexistent_suffix(entry_path),
                            canonicalize_with_nonexistent_suffix(&expected_dir),
                        ) {
                            (Some(c_entry), Some(c_dir)) => {
                                c_entry.starts_with(&c_dir) && c_entry != c_dir
                            }
                            _ => false,
                        };
                        if !lexical_ok || !canonical_ok {
                            return Err(CustodyError::new(
                                CustodyErrorKind::SchemaOrRegistryState,
                                format!(
                                    "{ctx}: custody_path '{}' for domain '{}' must reside inside '{}'",
                                    self.custody_path,
                                    self.trust_domain.as_str(),
                                    expected_dir.display()
                                ),
                            ));
                        }
                    }
                }
            }
        }

        Ok(())
    }
}

/// Signed canonical 7-field custody lifecycle registry (`custody_registry.jcs.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyKeyRegistry {
    pub spec_version: String,
    pub registry_id: String,
    pub registry_seq: i64,
    pub updated_at_unix_ms: i64,
    pub signer_key_id: String,
    pub keys: Vec<CustodyKeyEntry>,
    pub signature: String,
}

impl CustodyKeyRegistry {
    fn to_unsigned_entries(&self) -> Vec<(String, JcsValue)> {
        let key_vals: Vec<JcsValue> = self.keys.iter().map(CustodyKeyEntry::to_jcs_value).collect();
        vec![
            ("keys".to_string(), JcsValue::Array(key_vals)),
            (
                "registry_id".to_string(),
                JcsValue::String(self.registry_id.clone()),
            ),
            (
                "registry_seq".to_string(),
                JcsValue::Integer(self.registry_seq),
            ),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.signer_key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
            (
                "updated_at_unix_ms".to_string(),
                JcsValue::Integer(self.updated_at_unix_ms),
            ),
        ]
    }

    fn to_unsigned_jcs_value(&self) -> JcsValue {
        JcsValue::Object(self.to_unsigned_entries())
    }

    fn to_jcs_value(&self) -> JcsValue {
        let mut entries = self.to_unsigned_entries();
        entries.push((
            "signature".to_string(),
            JcsValue::String(self.signature.clone()),
        ));
        JcsValue::Object(entries)
    }

    pub fn canonical_sha256(&self) -> Result<String, CustodyError> {
        let bytes = to_canonical_bytes(&self.to_jcs_value()).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, CustodyError> {
        let mut bytes = to_canonical_bytes(&self.to_jcs_value()).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), CustodyError> {
        let bytes = self.to_canonical_json_bytes()?;
        atomic_write_file(path, &bytes)
    }

    fn validate_invariants(
        &self,
        authority_vk: Option<&VerifyingKey>,
        layout: Option<&CustodyLayout>,
    ) -> Result<(), CustodyError> {
        if self.spec_version != SPEC_VERSION {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "custody_registry.spec_version: expected '{SPEC_VERSION}', got '{}'",
                    self.spec_version
                ),
            ));
        }
        if self.registry_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "custody_registry.registry_id must not be empty",
            ));
        }
        if !(1..=MAX_SAFE_INT).contains(&self.registry_seq) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "custody_registry.registry_seq ({}) out of range [1, {MAX_SAFE_INT}]",
                    self.registry_seq
                ),
            ));
        }
        if !(0..=MAX_SAFE_INT).contains(&self.updated_at_unix_ms) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "custody_registry.updated_at_unix_ms ({}) out of range [0, {MAX_SAFE_INT}]",
                    self.updated_at_unix_ms
                ),
            ));
        }
        if self.signer_key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "custody_registry.signer_key_id must not be empty",
            ));
        }
        if self.keys.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "custody_registry.keys must not be empty",
            ));
        }
        if !is_lower_hex_len(&self.signature, 128) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "custody_registry.signature: expected 128-char lowercase hex",
            ));
        }

        let auth_pub_hex = authority_vk.map(|vk| hex::encode(vk.to_bytes()));
        let mut seen_ids = HashSet::with_capacity(self.keys.len());
        let mut seen_pubs = HashSet::with_capacity(self.keys.len());
        let mut active_windows: HashMap<TrustDomain, Vec<(i64, i64, &str)>> = HashMap::new();

        for (idx, entry) in self.keys.iter().enumerate() {
            let ctx = format!("custody_registry.keys[{idx}]");
            entry.validate_self(layout, &ctx)?;

            if entry.key_id == self.signer_key_id {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}: workload key_id '{}' must not collide with custody_authority signer_key_id",
                        entry.key_id
                    ),
                ));
            }
            if let Some(ref auth_hex) = auth_pub_hex {
                if &entry.public_key_hex == auth_hex {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!(
                            "{ctx}: workload public_key_hex '{}' must not collide with custody_authority key",
                            entry.public_key_hex
                        ),
                    ));
                }
            }
            if !seen_ids.insert(entry.key_id.as_str()) {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}: duplicate key_id '{}'", entry.key_id),
                ));
            }
            if !seen_pubs.insert(entry.public_key_hex.as_str()) {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "{ctx}: SEED_REUSE_FORBIDDEN: duplicate public_key_hex '{}'",
                        entry.public_key_hex
                    ),
                ));
            }
            if entry.status == KeyStatus::Active {
                let start = entry.valid_from_epoch;
                let end = entry.valid_until_epoch.unwrap_or(MAX_SAFE_INT);
                let windows = active_windows.entry(entry.trust_domain).or_default();
                for (prev_s, prev_e, prev_id) in windows.iter() {
                    if start <= *prev_e && *prev_s <= end {
                        return Err(CustodyError::new(
                            CustodyErrorKind::SchemaOrRegistryState,
                            format!(
                                "{ctx}: overlapping ACTIVE epoch window [{start}, {end}] for domain '{}' with '{prev_id}' [{prev_s}, {prev_e}] (SPEC-CUST-004(2))",
                                entry.trust_domain.as_str()
                            ),
                        ));
                    }
                }
                windows.push((start, end, entry.key_id.as_str()));
            }
        }
        Ok(())
    }

    /// Constructs and signs a canonical `CustodyKeyRegistry` (`SPEC-CUST-003(1)`).
    pub fn build_signed(
        registry_id: impl Into<String>,
        registry_seq: i64,
        updated_at_unix_ms: i64,
        keys: Vec<CustodyKeyEntry>,
        authority: &CustodyAuthoritySigner,
        layout: Option<&CustodyLayout>,
    ) -> Result<Self, CustodyError> {
        let auth_vk = authority.verifying_key();
        if auth_vk.is_weak() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "weak custody_authority key rejected",
            ));
        }
        let mut reg = Self {
            spec_version: SPEC_VERSION.to_string(),
            registry_id: registry_id.into(),
            registry_seq,
            updated_at_unix_ms,
            signer_key_id: authority.key_id.clone(),
            keys,
            signature: "0".repeat(128),
        };
        reg.validate_invariants(Some(&auth_vk), layout)?;

        let unsigned_bytes = to_canonical_bytes(&reg.to_unsigned_jcs_value()).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        let mut msg = Vec::with_capacity(CUSTODY_REGISTRY_SIG_DOMAIN.len() + unsigned_bytes.len());
        msg.extend_from_slice(CUSTODY_REGISTRY_SIG_DOMAIN);
        msg.extend_from_slice(&unsigned_bytes);
        reg.signature = authority.sign_bytes_hex(&msg);
        Ok(reg)
    }

    /// Rotates a domain's active key at epoch boundary `retire_at_epoch -> retire_at_epoch + 1`,
    /// bumping `registry_seq` by `+1` and re-signing (`SPEC-CUST-004(3)`).
    pub fn rotate_domain_key(
        &self,
        trust_domain: TrustDomain,
        new_entry: CustodyKeyEntry,
        retire_at_epoch: i64,
        updated_at_unix_ms: i64,
        authority: &CustodyAuthoritySigner,
        layout: Option<&CustodyLayout>,
    ) -> Result<Self, CustodyError> {
        if new_entry.trust_domain != trust_domain {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "rotate_domain_key: new_entry.trust_domain '{}' != requested '{}'",
                    new_entry.trust_domain.as_str(),
                    trust_domain.as_str()
                ),
            ));
        }
        if new_entry.status != KeyStatus::Active {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "rotate_domain_key: new_entry must have status ACTIVE",
            ));
        }
        let min_new_epoch = retire_at_epoch.checked_add(1).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "retire_at_epoch overflow",
            )
        })?;
        if new_entry.valid_from_epoch < min_new_epoch {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "rotate_domain_key: new_entry.valid_from_epoch ({}) must be >= retire_at_epoch + 1 ({min_new_epoch})",
                    new_entry.valid_from_epoch
                ),
            ));
        }

        let mut updated_keys = self.keys.clone();
        let mut retired_count = 0usize;
        for entry in &mut updated_keys {
            if entry.trust_domain == trust_domain && entry.status == KeyStatus::Active {
                let covers_retire = entry.valid_from_epoch <= retire_at_epoch
                    && entry.valid_until_epoch.is_none_or(|u| retire_at_epoch <= u);
                if covers_retire {
                    entry.status = KeyStatus::Retired;
                    entry.valid_until_epoch = Some(retire_at_epoch);
                    retired_count += 1;
                }
            }
        }
        if retired_count != 1 {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "rotate_domain_key: expected exactly 1 ACTIVE key for '{}' covering retire_at_epoch ({retire_at_epoch}), found {retired_count}",
                    trust_domain.as_str()
                ),
            ));
        }
        updated_keys.push(new_entry);

        let next_seq = self.registry_seq.checked_add(1).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "registry_seq overflow",
            )
        })?;
        let next_reg = Self::build_signed(
            self.registry_id.clone(),
            next_seq,
            updated_at_unix_ms,
            updated_keys,
            authority,
            layout,
        )?;
        CustodyRegistryVerifier::verify_consecutive_transition(self, &next_reg)?;
        Ok(next_reg)
    }

    /// Irreversibly transitions an `ACTIVE` or `RETIRED` key to terminal `REVOKED` (`SPEC-CUST-006`).
    pub fn revoke_key(
        &self,
        target_key_id: &str,
        revoked_at_epoch: i64,
        revoked_at_unix_ms: i64,
        revocation_reason: impl Into<String>,
        updated_at_unix_ms: i64,
        authority: &CustodyAuthoritySigner,
    ) -> Result<Self, CustodyError> {
        let reason = revocation_reason.into();
        if target_key_id.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "revoke_key: target_key_id must not be empty",
            ));
        }
        if reason.is_empty() {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "revoke_key: revocation_reason must not be empty",
            ));
        }
        if !(1..=MAX_SAFE_INT).contains(&revoked_at_epoch) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("revoke_key: revoked_at_epoch ({revoked_at_epoch}) out of range"),
            ));
        }
        if !(0..=MAX_SAFE_INT).contains(&revoked_at_unix_ms) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("revoke_key: revoked_at_unix_ms ({revoked_at_unix_ms}) out of range"),
            ));
        }

        let mut updated_keys = self.keys.clone();
        let target = updated_keys
            .iter_mut()
            .find(|e| e.key_id == target_key_id)
            .ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    format!("revoke_key: unknown key_id '{target_key_id}'"),
                )
            })?;
        if target.status == KeyStatus::Revoked {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "TERMINAL_REVOCATION_VIOLATION: key '{target_key_id}' is already REVOKED"
                ),
            ));
        }
        target.status = KeyStatus::Revoked;
        target.revoked_at_epoch = Some(revoked_at_epoch);
        target.revoked_at_unix_ms = Some(revoked_at_unix_ms);
        target.revocation_reason = Some(reason);

        let next_seq = self.registry_seq.checked_add(1).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "registry_seq overflow",
            )
        })?;
        let next_reg = Self::build_signed(
            self.registry_id.clone(),
            next_seq,
            updated_at_unix_ms,
            updated_keys,
            authority,
            None,
        )?;
        CustodyRegistryVerifier::verify_consecutive_transition(self, &next_reg)?;
        Ok(next_reg)
    }

    /// Parses, schema-validates, and strictly verifies a canonical `custody_registry.jcs.json` byte buffer.
    pub fn from_verified_bytes_strict(
        bytes: &[u8],
        expected_authority_key_id: Option<&str>,
        authority_vk: &VerifyingKey,
        layout: Option<&CustodyLayout>,
    ) -> Result<(Self, String), CustodyError> {
        if authority_vk.is_weak() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "weak custody_authority verifying key rejected",
            ));
        }
        if let Some(exp_id) = expected_authority_key_id {
            if exp_id.is_empty() {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    "expected_authority_key_id must not be empty",
                ));
            }
        }

        let doc = parse_wire_canonical_doc(bytes).map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::JcsCanonicalization,
                format!("custody_registry canonical JCS error: {e}"),
            )
        })?;
        let top = get_exact_object(
            &doc,
            &[
                "keys",
                "registry_id",
                "registry_seq",
                "signature",
                "signer_key_id",
                "spec_version",
                "updated_at_unix_ms",
            ],
            "custody_registry",
        )?;
        let spec_version = req_nonempty_str(&top, "spec_version", "custody_registry")?.to_string();
        let registry_id = req_nonempty_str(&top, "registry_id", "custody_registry")?.to_string();
        let registry_seq = req_int_range(&top, "registry_seq", 1, MAX_SAFE_INT, "custody_registry")?;
        let updated_at_unix_ms =
            req_int_range(&top, "updated_at_unix_ms", 0, MAX_SAFE_INT, "custody_registry")?;
        let signer_key_id =
            req_nonempty_str(&top, "signer_key_id", "custody_registry")?.to_string();
        let signature = req_hex(&top, "signature", 128, "custody_registry")?.to_string();

        if let Some(exp_id) = expected_authority_key_id {
            if signer_key_id != exp_id {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    format!(
                        "custody_registry.signer_key_id '{signer_key_id}' != expected '{exp_id}'"
                    ),
                ));
            }
        }

        let keys_arr = top
            .get("keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    "custody_registry.keys: expected array",
                )
            })?;
        let mut keys = Vec::with_capacity(keys_arr.len());
        for (idx, item) in keys_arr.iter().enumerate() {
            let ctx = format!("custody_registry.keys[{idx}]");
            let km = get_exact_object(
                item,
                &[
                    "cryptographic_purpose",
                    "custodian_principal",
                    "custody_assurance_tier",
                    "custody_path",
                    "expires_at_unix_ms",
                    "genuinely_off_host",
                    "hardware_backed",
                    "key_id",
                    "not_before_unix_ms",
                    "public_key_hex",
                    "revocation_reason",
                    "revoked_at_epoch",
                    "revoked_at_unix_ms",
                    "status",
                    "trust_domain",
                    "valid_from_epoch",
                    "valid_until_epoch",
                ],
                &ctx,
            )?;
            let key_id = req_nonempty_str(&km, "key_id", &ctx)?.to_string();
            let dom_str = req_nonempty_str(&km, "trust_domain", &ctx)?;
            let trust_domain = TrustDomain::from_str(dom_str).ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}.trust_domain: invalid domain '{dom_str}'"),
                )
            })?;
            let custodian_principal =
                req_nonempty_str(&km, "custodian_principal", &ctx)?.to_string();
            let cryptographic_purpose =
                req_nonempty_str(&km, "cryptographic_purpose", &ctx)?.to_string();
            let custody_path = req_nonempty_str(&km, "custody_path", &ctx)?.to_string();
            let public_key_hex = req_hex(&km, "public_key_hex", 64, &ctx)?.to_string();
            let tier_str = req_nonempty_str(&km, "custody_assurance_tier", &ctx)?;
            let custody_assurance_tier = CustodyAssuranceTier::from_str(tier_str).ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}.custody_assurance_tier: invalid tier '{tier_str}'"),
                )
            })?;
            let hardware_backed = req_bool(&km, "hardware_backed", &ctx)?;
            let genuinely_off_host = req_bool(&km, "genuinely_off_host", &ctx)?;
            let status_str = req_nonempty_str(&km, "status", &ctx)?;
            let status = KeyStatus::from_str(status_str).ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}.status: invalid status '{status_str}'"),
                )
            })?;
            let valid_from_epoch =
                req_int_range(&km, "valid_from_epoch", 1, MAX_SAFE_INT, &ctx)?;
            let valid_until_epoch =
                req_opt_int_range(&km, "valid_until_epoch", 1, MAX_SAFE_INT, &ctx)?;
            let not_before_unix_ms =
                req_int_range(&km, "not_before_unix_ms", 0, MAX_SAFE_INT, &ctx)?;
            let expires_at_unix_ms =
                req_int_range(&km, "expires_at_unix_ms", 1, MAX_SAFE_INT, &ctx)?;
            let revoked_at_epoch =
                req_opt_int_range(&km, "revoked_at_epoch", 1, MAX_SAFE_INT, &ctx)?;
            let revoked_at_unix_ms =
                req_opt_int_range(&km, "revoked_at_unix_ms", 0, MAX_SAFE_INT, &ctx)?;
            let revocation_reason = req_opt_nonempty_str(&km, "revocation_reason", &ctx)?;

            keys.push(CustodyKeyEntry {
                key_id,
                trust_domain,
                custodian_principal,
                cryptographic_purpose,
                custody_path,
                public_key_hex,
                custody_assurance_tier,
                hardware_backed,
                genuinely_off_host,
                status,
                valid_from_epoch,
                valid_until_epoch,
                not_before_unix_ms,
                expires_at_unix_ms,
                revoked_at_epoch,
                revoked_at_unix_ms,
                revocation_reason,
            });
        }

        let reg = Self {
            spec_version,
            registry_id,
            registry_seq,
            updated_at_unix_ms,
            signer_key_id,
            keys,
            signature,
        };
        reg.validate_invariants(Some(authority_vk), layout)?;
        reg.verify_signature(expected_authority_key_id, authority_vk)?;
        let sha = reg.canonical_sha256()?;
        Ok((reg, sha))
    }

    pub fn from_verified_file_strict(
        path: &Path,
        expected_authority_key_id: Option<&str>,
        authority_vk: &VerifyingKey,
        layout: Option<&CustodyLayout>,
    ) -> Result<(Self, String), CustodyError> {
        let bytes = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)?;
        Self::from_verified_bytes_strict(&bytes, expected_authority_key_id, authority_vk, layout)
    }

    pub fn verify_signature(
        &self,
        expected_authority_key_id: Option<&str>,
        authority_vk: &VerifyingKey,
    ) -> Result<(), CustodyError> {
        if let Some(exp_id) = expected_authority_key_id {
            if self.signer_key_id != exp_id {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    format!(
                        "custody_registry.signer_key_id '{}' != expected '{exp_id}'",
                        self.signer_key_id
                    ),
                ));
            }
        }
        let unsigned_bytes = to_canonical_bytes(&self.to_unsigned_jcs_value()).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        let mut msg = Vec::with_capacity(CUSTODY_REGISTRY_SIG_DOMAIN.len() + unsigned_bytes.len());
        msg.extend_from_slice(CUSTODY_REGISTRY_SIG_DOMAIN);
        msg.extend_from_slice(&unsigned_bytes);
        verify_strict_ed25519(authority_vk, &msg, &self.signature, "custody_registry")
    }

    /// Enforces monotonic `registry_seq` (`next >= prev`), equal-seq SHA-256 equality,
    /// and irreversible terminal `REVOKED` preservation across multi-step updates.
    pub fn verify_monotonic_update(prev: &Self, next: &Self) -> Result<(), CustodyError> {
        next.validate_invariants(None, None)?;
        if next.registry_id != prev.registry_id {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "REGISTRY_ID_MISMATCH: next registry_id '{}' != prev '{}'",
                    next.registry_id, prev.registry_id
                ),
            ));
        }
        if next.registry_seq < prev.registry_seq {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "ROLLBACK_DETECTED: next registry_seq ({}) < prev ({})",
                    next.registry_seq, prev.registry_seq
                ),
            ));
        }
        if next.registry_seq == prev.registry_seq {
            let prev_sha = prev.canonical_sha256()?;
            let next_sha = next.canonical_sha256()?;
            if next_sha != prev_sha {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "REGISTRY_EQUIVOCATION: equal registry_seq ({}) with differing canonical SHA-256 ('{next_sha}' != '{prev_sha}')",
                        next.registry_seq
                    ),
                ));
            }
        }
        verify_terminal_revoked_preserved(&prev.keys, &next.keys)
    }

    pub fn get_entry(&self, key_id: &str) -> Option<&CustodyKeyEntry> {
        self.keys.iter().find(|e| e.key_id == key_id)
    }

    pub fn active_entry_for_domain(
        &self,
        domain: TrustDomain,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<&CustodyKeyEntry, CustodyError> {
        let mut saw_domain_active = false;
        let mut domain_reason: Option<String> = None;

        for entry in &self.keys {
            if entry.trust_domain != domain {
                continue;
            }
            if entry.status != KeyStatus::Active {
                continue;
            }
            saw_domain_active = true;
            if epoch < entry.valid_from_epoch {
                domain_reason.get_or_insert_with(|| {
                    format!(
                        "key '{}' valid_from_epoch ({}) > epoch ({epoch})",
                        entry.key_id, entry.valid_from_epoch
                    )
                });
                continue;
            }
            if let Some(u) = entry.valid_until_epoch {
                if epoch > u {
                    domain_reason.get_or_insert_with(|| {
                        format!(
                            "key '{}' valid_until_epoch ({u}) < epoch ({epoch})",
                            entry.key_id
                        )
                    });
                    continue;
                }
            }
            if now_unix_ms < entry.not_before_unix_ms {
                domain_reason.get_or_insert_with(|| {
                    format!(
                        "KEY_NOT_YET_VALID: key '{}' not_before_unix_ms ({}) > now ({now_unix_ms})",
                        entry.key_id, entry.not_before_unix_ms
                    )
                });
                continue;
            }
            if now_unix_ms >= entry.expires_at_unix_ms {
                domain_reason.get_or_insert_with(|| {
                    format!(
                        "KEY_EXPIRED: key '{}' expires_at_unix_ms ({}) <= now ({now_unix_ms})",
                        entry.key_id, entry.expires_at_unix_ms
                    )
                });
                continue;
            }
            return Ok(entry);
        }

        let msg = if saw_domain_active {
            domain_reason.unwrap_or_else(|| {
                format!(
                    "no ACTIVE key for domain '{}' valid at epoch {epoch}, ts {now_unix_ms}",
                    domain.as_str()
                )
            })
        } else {
            format!(
                "no ACTIVE key registered for domain '{}'",
                domain.as_str()
            )
        };
        Err(CustodyError::new(CustodyErrorKind::CryptoOrLifecycle, msg))
    }

    pub fn authorize_active_signer(
        &self,
        signer: &DomainSigner,
        required_domain: TrustDomain,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<&CustodyKeyEntry, CustodyError> {
        if signer.trust_domain != required_domain {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "WRONG_TRUST_DOMAIN: signer '{}' has domain '{}', expected '{}'",
                    signer.key_id,
                    signer.trust_domain.as_str(),
                    required_domain.as_str()
                ),
            ));
        }
        let expected_off_host = required_domain == TrustDomain::RecoveryVerifier;
        if signer.off_host_sealed != expected_off_host {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "OFF_HOST_SEALED_MISMATCH: signer '{}' has off_host_sealed={}, expected {expected_off_host}",
                    signer.key_id, signer.off_host_sealed
                ),
            ));
        }

        let entry = self.get_entry(&signer.key_id).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!("UNKNOWN_KEY_ID: signer '{}' not in custody registry", signer.key_id),
            )
        })?;
        if entry.trust_domain != required_domain {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "WRONG_TRUST_DOMAIN: registry entry '{}' has domain '{}', expected '{}'",
                    entry.key_id,
                    entry.trust_domain.as_str(),
                    required_domain.as_str()
                ),
            ));
        }
        validate_local_seed_assurance(
            entry.custody_assurance_tier,
            entry.hardware_backed,
            entry.genuinely_off_host,
        )?;
        let signer_pub = signer.public_key_hex();
        let _vk = verifying_key_from_hex(&signer_pub)?;
        if entry.public_key_hex != signer_pub {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "PUBLIC_KEY_MISMATCH: signer '{}' public key does not match custody registry",
                    signer.key_id
                ),
            ));
        }
        match entry.status {
            KeyStatus::Active => {}
            KeyStatus::Retired => {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    format!(
                        "KEY_RETIRED: signer '{}' is RETIRED and cannot sign new artifacts",
                        entry.key_id
                    ),
                ));
            }
            KeyStatus::Revoked => {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    format!(
                        "KEY_REVOKED: signer '{}' is terminally REVOKED",
                        entry.key_id
                    ),
                ));
            }
        }
        check_validity_windows(entry, epoch, now_unix_ms)?;
        Ok(entry)
    }

    /// Authorizes a verification key for `required_domain`, unconditionally enforcing BOTH
    /// epoch and timestamp validity windows for both `require_active == true` and `false` (`SPEC-CUST-004..006`).
    pub fn authorize_verification_key(
        &self,
        key_id: &str,
        required_domain: TrustDomain,
        record_epoch: i64,
        record_ts_unix_ms: i64,
        require_active: bool,
    ) -> Result<VerifyingKey, CustodyError> {
        let entry = self.get_entry(key_id).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!("UNKNOWN_KEY_ID: '{key_id}' not found in custody registry"),
            )
        })?;
        if entry.trust_domain != required_domain {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "WRONG_TRUST_DOMAIN: key '{key_id}' belongs to '{}', expected '{}'",
                    entry.trust_domain.as_str(),
                    required_domain.as_str()
                ),
            ));
        }
        check_validity_windows(entry, record_epoch, record_ts_unix_ms)?;

        match entry.status {
            KeyStatus::Active => {}
            KeyStatus::Retired => {
                if require_active {
                    return Err(CustodyError::new(
                        CustodyErrorKind::CryptoOrLifecycle,
                        format!(
                            "KEY_RETIRED: key '{key_id}' is RETIRED and rejected for active authorization"
                        ),
                    ));
                }
            }
            KeyStatus::Revoked => {
                if require_active {
                    return Err(CustodyError::new(
                        CustodyErrorKind::CryptoOrLifecycle,
                        format!("KEY_REVOKED: key '{key_id}' is terminally REVOKED"),
                    ));
                }
                let rev_epoch = entry.revoked_at_epoch.ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("REVOKED key '{key_id}' missing revoked_at_epoch"),
                    )
                })?;
                let rev_ts = entry.revoked_at_unix_ms.ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!("REVOKED key '{key_id}' missing revoked_at_unix_ms"),
                    )
                })?;
                if record_epoch >= rev_epoch || record_ts_unix_ms >= rev_ts {
                    return Err(CustodyError::new(
                        CustodyErrorKind::CryptoOrLifecycle,
                        format!(
                            "KEY_REVOKED: key '{key_id}' was revoked at epoch={rev_epoch}, ts={rev_ts} (record at epoch={record_epoch}, ts={record_ts_unix_ms})"
                        ),
                    ));
                }
            }
        }

        verifying_key_from_hex(&entry.public_key_hex)
    }

    pub fn load_active_domain_signer(
        &self,
        domain: TrustDomain,
        epoch: i64,
        now_unix_ms: i64,
        layout: &CustodyLayout,
    ) -> Result<DomainSigner, CustodyError> {
        let entry = self.active_entry_for_domain(domain, epoch, now_unix_ms)?;
        validate_local_seed_assurance(
            entry.custody_assurance_tier,
            entry.hardware_backed,
            entry.genuinely_off_host,
        )?;
        let signer = load_domain_signer_strict(
            &entry.key_id,
            domain,
            Path::new(&entry.custody_path),
            layout,
            entry.custody_assurance_tier,
            entry.hardware_backed,
            entry.genuinely_off_host,
        )?;
        if signer.public_key_hex() != entry.public_key_hex {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "PUBLIC_KEY_MISMATCH: loaded seed for '{}' does not match registry public_key_hex",
                    entry.key_id
                ),
            ));
        }
        Ok(signer)
    }

    /// Exports operational `trust_store.jcs.json` containing ONLY `ACTIVE` keys (never `RETIRED` or `REVOKED`).
    pub fn export_operational_trust_store_jcs(&self) -> Result<Vec<u8>, CustodyError> {
        self.export_trust_store_filtered(|e| e.status == KeyStatus::Active)
    }

    /// Exports archive/historical `trust_store.jcs.json` containing `ACTIVE` and `RETIRED` keys (never `REVOKED`).
    pub fn export_historical_trust_store_jcs(&self) -> Result<Vec<u8>, CustodyError> {
        self.export_trust_store_filtered(|e| matches!(e.status, KeyStatus::Active | KeyStatus::Retired))
    }

    fn export_trust_store_filtered<F>(&self, predicate: F) -> Result<Vec<u8>, CustodyError>
    where
        F: Fn(&CustodyKeyEntry) -> bool,
    {
        let mut selected: Vec<&CustodyKeyEntry> =
            self.keys.iter().filter(|e| predicate(e)).collect();
        selected.sort_by(|a, b| a.key_id.cmp(&b.key_id));

        let keys_jcs: Vec<JcsValue> = selected
            .into_iter()
            .map(|entry| {
                let off_host_sealed = entry.trust_domain == TrustDomain::RecoveryVerifier;
                JcsValue::Object(vec![
                    ("key_id".to_string(), JcsValue::String(entry.key_id.clone())),
                    (
                        "off_host_sealed".to_string(),
                        JcsValue::Bool(off_host_sealed),
                    ),
                    (
                        "public_key_hex".to_string(),
                        JcsValue::String(entry.public_key_hex.clone()),
                    ),
                    (
                        "trust_domain".to_string(),
                        JcsValue::String(entry.trust_domain.as_str().to_string()),
                    ),
                ])
            })
            .collect();

        let ts_obj = JcsValue::Object(vec![
            ("keys".to_string(), JcsValue::Array(keys_jcs)),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
        ]);
        let mut bytes = to_canonical_bytes(&ts_obj).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

fn check_validity_windows(
    entry: &CustodyKeyEntry,
    epoch: i64,
    ts_unix_ms: i64,
) -> Result<(), CustodyError> {
    if epoch < entry.valid_from_epoch {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!(
                "EPOCH_NOT_YET_VALID: key '{}' valid_from_epoch ({}) > epoch ({epoch})",
                entry.key_id, entry.valid_from_epoch
            ),
        ));
    }
    if let Some(u) = entry.valid_until_epoch {
        if epoch > u {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                format!(
                    "EPOCH_EXPIRED: key '{}' valid_until_epoch ({u}) < epoch ({epoch})",
                    entry.key_id
                ),
            ));
        }
    }
    if ts_unix_ms < entry.not_before_unix_ms {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!(
                "KEY_NOT_YET_VALID: key '{}' not_before_unix_ms ({}) > ts ({ts_unix_ms})",
                entry.key_id, entry.not_before_unix_ms
            ),
        ));
    }
    if ts_unix_ms >= entry.expires_at_unix_ms {
        return Err(CustodyError::new(
            CustodyErrorKind::CryptoOrLifecycle,
            format!(
                "KEY_EXPIRED: key '{}' expires_at_unix_ms ({}) <= ts ({ts_unix_ms})",
                entry.key_id, entry.expires_at_unix_ms
            ),
        ));
    }
    Ok(())
}

/// Durable pin for a terminally revoked key (`custody_registry_hwm.jcs.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedKeyPin {
    pub key_id: String,
    pub public_key_hex: String,
    pub trust_domain: TrustDomain,
    pub revoked_at_epoch: i64,
    pub revoked_at_unix_ms: i64,
    pub revocation_reason: String,
}

impl RevokedKeyPin {
    fn from_entry(entry: &CustodyKeyEntry) -> Result<Self, CustodyError> {
        if entry.status != KeyStatus::Revoked {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("RevokedKeyPin requires REVOKED entry, got {:?}", entry.status),
            ));
        }
        Ok(Self {
            key_id: entry.key_id.clone(),
            public_key_hex: entry.public_key_hex.clone(),
            trust_domain: entry.trust_domain,
            revoked_at_epoch: entry.revoked_at_epoch.ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("REVOKED key '{}' missing revoked_at_epoch", entry.key_id),
                )
            })?,
            revoked_at_unix_ms: entry.revoked_at_unix_ms.ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("REVOKED key '{}' missing revoked_at_unix_ms", entry.key_id),
                )
            })?,
            revocation_reason: entry.revocation_reason.clone().ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("REVOKED key '{}' missing revocation_reason", entry.key_id),
                )
            })?,
        })
    }

    fn to_jcs_value(&self) -> JcsValue {
        JcsValue::Object(vec![
            ("key_id".to_string(), JcsValue::String(self.key_id.clone())),
            (
                "public_key_hex".to_string(),
                JcsValue::String(self.public_key_hex.clone()),
            ),
            (
                "revocation_reason".to_string(),
                JcsValue::String(self.revocation_reason.clone()),
            ),
            (
                "revoked_at_epoch".to_string(),
                JcsValue::Integer(self.revoked_at_epoch),
            ),
            (
                "revoked_at_unix_ms".to_string(),
                JcsValue::Integer(self.revoked_at_unix_ms),
            ),
            (
                "trust_domain".to_string(),
                JcsValue::String(self.trust_domain.as_str().to_string()),
            ),
        ])
    }
}

fn verify_terminal_revoked_preserved(
    prev_keys: &[CustodyKeyEntry],
    next_keys: &[CustodyKeyEntry],
) -> Result<(), CustodyError> {
    let pins: Vec<RevokedKeyPin> = prev_keys
        .iter()
        .filter(|e| e.status == KeyStatus::Revoked)
        .map(RevokedKeyPin::from_entry)
        .collect::<Result<Vec<_>, _>>()?;
    verify_pins_against_keys(&pins, next_keys)
}

fn verify_pins_against_keys(
    pins: &[RevokedKeyPin],
    next_keys: &[CustodyKeyEntry],
) -> Result<(), CustodyError> {
    for pin in pins {
        let mut matched_count = 0usize;
        for entry in next_keys {
            if entry.key_id == pin.key_id {
                matched_count += 1;
                if entry.status != KeyStatus::Revoked
                    || entry.public_key_hex != pin.public_key_hex
                    || entry.trust_domain != pin.trust_domain
                    || entry.revoked_at_epoch != Some(pin.revoked_at_epoch)
                    || entry.revoked_at_unix_ms != Some(pin.revoked_at_unix_ms)
                    || entry.revocation_reason.as_deref() != Some(pin.revocation_reason.as_str())
                {
                    return Err(CustodyError::new(
                        CustodyErrorKind::SchemaOrRegistryState,
                        format!(
                            "TERMINAL_REVOCATION_VIOLATION: revoked key '{}' altered or un-revoked",
                            pin.key_id
                        ),
                    ));
                }
            } else if entry.public_key_hex == pin.public_key_hex {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!(
                        "TERMINAL_REVOCATION_VIOLATION: revoked public_key_hex '{}' re-enrolled under key_id '{}'",
                        pin.public_key_hex, entry.key_id
                    ),
                ));
            }
        }
        if matched_count != 1 {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "TERMINAL_REVOCATION_VIOLATION: revoked key '{}' missing from subsequent registry state",
                    pin.key_id
                ),
            ));
        }
    }
    Ok(())
}

/// Durable anti-rollback & terminal-revocation high-water mark (`custody_registry_hwm.jcs.json`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyRegistryHwm {
    pub spec_version: String,
    pub registry_id: String,
    pub last_verified_registry_seq: i64,
    pub last_verified_registry_sha256: String,
    pub signer_key_id: String,
    pub revoked_keys: Vec<RevokedKeyPin>,
    pub updated_at_unix_ms: i64,
}

impl CustodyRegistryHwm {
    pub fn from_registry(
        reg: &CustodyKeyRegistry,
        canonical_sha256: &str,
    ) -> Result<Self, CustodyError> {
        if !is_lower_hex_len(canonical_sha256, 64) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "canonical_sha256 must be 64-char lowercase hex",
            ));
        }
        let mut revoked_keys: Vec<RevokedKeyPin> = reg
            .keys
            .iter()
            .filter(|e| e.status == KeyStatus::Revoked)
            .map(RevokedKeyPin::from_entry)
            .collect::<Result<Vec<_>, _>>()?;
        revoked_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));

        Ok(Self {
            spec_version: SPEC_VERSION.to_string(),
            registry_id: reg.registry_id.clone(),
            last_verified_registry_seq: reg.registry_seq,
            last_verified_registry_sha256: canonical_sha256.to_string(),
            signer_key_id: reg.signer_key_id.clone(),
            revoked_keys,
            updated_at_unix_ms: reg.updated_at_unix_ms,
        })
    }

    pub fn check_registry(
        &self,
        next_reg: &CustodyKeyRegistry,
        next_sha256: &str,
    ) -> Result<(), CustodyError> {
        if next_reg.registry_id != self.registry_id {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "REGISTRY_ID_MISMATCH: registry_id '{}' != HWM '{}'",
                    next_reg.registry_id, self.registry_id
                ),
            ));
        }
        if next_reg.registry_seq < self.last_verified_registry_seq {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "ROLLBACK_DETECTED: registry_seq ({}) < last_verified_registry_seq ({})",
                    next_reg.registry_seq, self.last_verified_registry_seq
                ),
            ));
        }
        if next_reg.registry_seq == self.last_verified_registry_seq
            && next_sha256 != self.last_verified_registry_sha256
        {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "REGISTRY_EQUIVOCATION: equal registry_seq ({}) with different SHA-256 ('{next_sha256}' != '{}')",
                    next_reg.registry_seq, self.last_verified_registry_sha256
                ),
            ));
        }
        verify_pins_against_keys(&self.revoked_keys, &next_reg.keys)
    }

    pub fn verify_and_advance(
        &mut self,
        next_reg: &CustodyKeyRegistry,
        next_sha256: &str,
    ) -> Result<(), CustodyError> {
        self.check_registry(next_reg, next_sha256)?;
        *self = Self::from_registry(next_reg, next_sha256)?;
        Ok(())
    }

    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, CustodyError> {
        let mut sorted_pins = self.revoked_keys.clone();
        sorted_pins.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let pins_val = JcsValue::Array(sorted_pins.iter().map(RevokedKeyPin::to_jcs_value).collect());
        let doc = JcsValue::Object(vec![
            (
                "last_verified_registry_seq".to_string(),
                JcsValue::Integer(self.last_verified_registry_seq),
            ),
            (
                "last_verified_registry_sha256".to_string(),
                JcsValue::String(self.last_verified_registry_sha256.clone()),
            ),
            (
                "registry_id".to_string(),
                JcsValue::String(self.registry_id.clone()),
            ),
            ("revoked_keys".to_string(), pins_val),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.signer_key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
            (
                "updated_at_unix_ms".to_string(),
                JcsValue::Integer(self.updated_at_unix_ms),
            ),
        ]);
        let mut bytes = to_canonical_bytes(&doc).map_err(|e| {
            CustodyError::new(CustodyErrorKind::JcsCanonicalization, e.to_string())
        })?;
        bytes.push(b'\n');
        Ok(bytes)
    }

    pub fn from_canonical_bytes_strict(bytes: &[u8]) -> Result<Self, CustodyError> {
        let doc = parse_wire_canonical_doc(bytes).map_err(|e| {
            CustodyError::new(
                CustodyErrorKind::JcsCanonicalization,
                format!("custody_registry_hwm canonical JCS error: {e}"),
            )
        })?;
        let map = get_exact_object(
            &doc,
            &[
                "last_verified_registry_seq",
                "last_verified_registry_sha256",
                "registry_id",
                "revoked_keys",
                "signer_key_id",
                "spec_version",
                "updated_at_unix_ms",
            ],
            "custody_registry_hwm",
        )?;
        let spec_version =
            req_nonempty_str(&map, "spec_version", "custody_registry_hwm")?.to_string();
        if spec_version != SPEC_VERSION {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "custody_registry_hwm.spec_version: expected '{SPEC_VERSION}', got '{spec_version}'"
                ),
            ));
        }
        let registry_id =
            req_nonempty_str(&map, "registry_id", "custody_registry_hwm")?.to_string();
        let last_verified_registry_seq = req_int_range(
            &map,
            "last_verified_registry_seq",
            1,
            MAX_SAFE_INT,
            "custody_registry_hwm",
        )?;
        let last_verified_registry_sha256 = req_hex(
            &map,
            "last_verified_registry_sha256",
            64,
            "custody_registry_hwm",
        )?
        .to_string();
        let signer_key_id =
            req_nonempty_str(&map, "signer_key_id", "custody_registry_hwm")?.to_string();
        let updated_at_unix_ms =
            req_int_range(&map, "updated_at_unix_ms", 0, MAX_SAFE_INT, "custody_registry_hwm")?;

        let arr = map
            .get("revoked_keys")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    "custody_registry_hwm.revoked_keys: expected array",
                )
            })?;
        let mut revoked_keys = Vec::with_capacity(arr.len());
        let mut seen_ids = HashSet::with_capacity(arr.len());
        let mut seen_pubs = HashSet::with_capacity(arr.len());
        for (idx, item) in arr.iter().enumerate() {
            let ctx = format!("custody_registry_hwm.revoked_keys[{idx}]");
            let pm = get_exact_object(
                item,
                &[
                    "key_id",
                    "public_key_hex",
                    "revocation_reason",
                    "revoked_at_epoch",
                    "revoked_at_unix_ms",
                    "trust_domain",
                ],
                &ctx,
            )?;
            let key_id = req_nonempty_str(&pm, "key_id", &ctx)?.to_string();
            let public_key_hex = req_hex(&pm, "public_key_hex", 64, &ctx)?.to_string();
            let _vk = verifying_key_from_hex(&public_key_hex)?;
            let dom_str = req_nonempty_str(&pm, "trust_domain", &ctx)?;
            let trust_domain = TrustDomain::from_str(dom_str).ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}.trust_domain: invalid domain '{dom_str}'"),
                )
            })?;
            let revoked_at_epoch = req_int_range(&pm, "revoked_at_epoch", 1, MAX_SAFE_INT, &ctx)?;
            let revoked_at_unix_ms =
                req_int_range(&pm, "revoked_at_unix_ms", 0, MAX_SAFE_INT, &ctx)?;
            let revocation_reason = req_nonempty_str(&pm, "revocation_reason", &ctx)?.to_string();

            if !seen_ids.insert(key_id.clone()) {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}: duplicate revoked key_id '{key_id}'"),
                ));
            }
            if !seen_pubs.insert(public_key_hex.clone()) {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    format!("{ctx}: duplicate revoked public_key_hex '{public_key_hex}'"),
                ));
            }
            revoked_keys.push(RevokedKeyPin {
                key_id,
                public_key_hex,
                trust_domain,
                revoked_at_epoch,
                revoked_at_unix_ms,
                revocation_reason,
            });
        }
        for w in revoked_keys.windows(2) {
            if w[0].key_id >= w[1].key_id {
                return Err(CustodyError::new(
                    CustodyErrorKind::SchemaOrRegistryState,
                    "custody_registry_hwm.revoked_keys must be sorted ascending by key_id",
                ));
            }
        }

        Ok(Self {
            spec_version,
            registry_id,
            last_verified_registry_seq,
            last_verified_registry_sha256,
            signer_key_id,
            revoked_keys,
            updated_at_unix_ms,
        })
    }

    pub fn load_strict(path: &Path) -> Result<Option<Self>, CustodyError> {
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                    return Err(CustodyError::new(
                        CustodyErrorKind::IoOrFilesystemHygiene,
                        format!(
                            "HWM path '{}' is a symlink or non-regular file",
                            path.display()
                        ),
                    ));
                }
                let bytes = read_bounded_regular_file_strict(path, MAX_ENCODED_DOC_BYTES)?;
                Ok(Some(Self::from_canonical_bytes_strict(&bytes)?))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("lstat HWM '{}': {e}", path.display()),
            )),
        }
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), CustodyError> {
        let bytes = self.to_canonical_json_bytes()?;
        atomic_write_file(path, &bytes)
    }
}

/// Stateful verifier enforcing signature authenticity, monotonic `registry_seq`,
/// durable HWM persistence, and terminal `REVOKED` continuity (`SPEC-CUST-003`, `SPEC-CUST-006`).
pub struct CustodyRegistryVerifier {
    authority_key_id: Option<String>,
    authority_vk: VerifyingKey,
    hwm: Option<CustodyRegistryHwm>,
    hwm_path: Option<PathBuf>,
}

impl CustodyRegistryVerifier {
    pub fn new(
        authority_key_id: Option<String>,
        authority_vk: VerifyingKey,
        hwm_path: Option<PathBuf>,
    ) -> Result<Self, CustodyError> {
        if authority_vk.is_weak() {
            return Err(CustodyError::new(
                CustodyErrorKind::CryptoOrLifecycle,
                "weak custody_authority verifying key rejected",
            ));
        }
        if let Some(ref kid) = authority_key_id {
            if kid.is_empty() {
                return Err(CustodyError::new(
                    CustodyErrorKind::CryptoOrLifecycle,
                    "authority_key_id must not be empty",
                ));
            }
        }
        let hwm = match hwm_path {
            Some(ref p) => CustodyRegistryHwm::load_strict(p)?,
            None => None,
        };
        Ok(Self {
            authority_key_id,
            authority_vk,
            hwm,
            hwm_path,
        })
    }

    pub fn hwm(&self) -> Option<&CustodyRegistryHwm> {
        self.hwm.as_ref()
    }

    pub fn verify_and_advance(
        &mut self,
        bytes: &[u8],
        layout: Option<&CustodyLayout>,
    ) -> Result<CustodyKeyRegistry, CustodyError> {
        let (reg, sha) = CustodyKeyRegistry::from_verified_bytes_strict(
            bytes,
            self.authority_key_id.as_deref(),
            &self.authority_vk,
            layout,
        )?;
        self.check_and_persist_hwm(&reg, &sha)?;
        Ok(reg)
    }

    pub fn verify_registry_object_and_advance(
        &mut self,
        reg: CustodyKeyRegistry,
        layout: Option<&CustodyLayout>,
    ) -> Result<CustodyKeyRegistry, CustodyError> {
        reg.validate_invariants(Some(&self.authority_vk), layout)?;
        reg.verify_signature(self.authority_key_id.as_deref(), &self.authority_vk)?;
        let sha = reg.canonical_sha256()?;
        self.check_and_persist_hwm(&reg, &sha)?;
        Ok(reg)
    }

    /// Enforces single-step `+1` sequence progression and terminal `REVOKED` preservation.
    pub fn verify_consecutive_transition(
        prev: &CustodyKeyRegistry,
        next: &CustodyKeyRegistry,
    ) -> Result<(), CustodyError> {
        next.validate_invariants(None, None)?;
        if next.registry_id != prev.registry_id {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "REGISTRY_ID_MISMATCH: next registry_id '{}' != prev '{}'",
                    next.registry_id, prev.registry_id
                ),
            ));
        }
        let expected_seq = prev.registry_seq.checked_add(1).ok_or_else(|| {
            CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                "registry_seq overflow",
            )
        })?;
        if next.registry_seq != expected_seq {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!(
                    "NON_CONSECUTIVE_REGISTRY_SEQ: expected {expected_seq}, got {}",
                    next.registry_seq
                ),
            ));
        }
        verify_terminal_revoked_preserved(&prev.keys, &next.keys)
    }

    fn check_and_persist_hwm(
        &mut self,
        reg: &CustodyKeyRegistry,
        sha: &str,
    ) -> Result<(), CustodyError> {
        if let Some(ref existing) = self.hwm {
            existing.check_registry(reg, sha)?;
        }
        let next_hwm = CustodyRegistryHwm::from_registry(reg, sha)?;
        if let Some(ref path) = self.hwm_path {
            let raw_parent = path.parent().ok_or_else(|| {
                CustodyError::new(
                    CustodyErrorKind::IoOrFilesystemHygiene,
                    format!("HWM path '{}' missing parent directory", path.display()),
                )
            })?;
            let parent = if raw_parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                raw_parent
            };
            match fs::symlink_metadata(parent) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_dir() {
                        return Err(CustodyError::new(
                            CustodyErrorKind::IoOrFilesystemHygiene,
                            format!(
                                "HWM parent '{}' must be a regular directory (not symlink)",
                                parent.display()
                            ),
                        ));
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    fs::create_dir_all(parent).map_err(|ce| {
                        CustodyError::new(
                            CustodyErrorKind::IoOrFilesystemHygiene,
                            format!("create_dir_all '{}': {ce}", parent.display()),
                        )
                    })?;
                    validate_non_symlink_dir(parent)?;
                }
                Err(e) => {
                    return Err(CustodyError::new(
                        CustodyErrorKind::IoOrFilesystemHygiene,
                        format!("lstat HWM parent '{}': {e}", parent.display()),
                    ));
                }
            }
            let fname = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| {
                    CustodyError::new(
                        CustodyErrorKind::IoOrFilesystemHygiene,
                        format!("invalid HWM filename '{}'", path.display()),
                    )
                })?;
            let lock_path = parent.join(format!(".{fname}.hwm.lock"));
            let _flock = acquire_exclusive_flock(&lock_path)?;

            if let Some(disk_hwm) = CustodyRegistryHwm::load_strict(path)? {
                disk_hwm.check_registry(reg, sha)?;
            }
            next_hwm.save_atomic(path)?;
        }
        self.hwm = Some(next_hwm);
        Ok(())
    }
}

#[cfg(unix)]
struct FlockGuard {
    file: fs::File,
}

#[cfg(unix)]
impl Drop for FlockGuard {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = libc::flock(fd, libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
struct FlockGuard;

fn acquire_exclusive_flock(lock_path: &Path) -> Result<FlockGuard, CustodyError> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let lock_file = opts.open(lock_path).map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("open HWM lock file '{}': {e}", lock_path.display()),
        )
    })?;
    let meta = lock_file.metadata().map_err(|e| {
        CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("fstat HWM lock file '{}': {e}", lock_path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(CustodyError::new(
            CustodyErrorKind::IoOrFilesystemHygiene,
            format!("HWM lock path '{}' is not a regular file", lock_path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let fd = lock_file.as_raw_fd();
        loop {
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
            if rc == 0 {
                return Ok(FlockGuard { file: lock_file });
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(CustodyError::new(
                CustodyErrorKind::IoOrFilesystemHygiene,
                format!("flock LOCK_EX '{}': {err}", lock_path.display()),
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = lock_file;
        Ok(FlockGuard)
    }
}

fn get_exact_object<'a>(
    val: &'a JcsValue,
    expected_keys: &[&str],
    ctx: &str,
) -> Result<HashMap<&'a str, &'a JcsValue>, CustodyError> {
    let entries = val.as_object().ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}: expected JSON object"),
        )
    })?;
    let allowed: HashSet<&str> = expected_keys.iter().copied().collect();
    let mut map = HashMap::with_capacity(entries.len());
    for (k, v) in entries {
        if !allowed.contains(k.as_str()) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("{ctx}: unknown field '{k}'"),
            ));
        }
        map.insert(k.as_str(), v);
    }
    for &req in expected_keys {
        if !map.contains_key(req) {
            return Err(CustodyError::new(
                CustodyErrorKind::SchemaOrRegistryState,
                format!("{ctx}: missing required field '{req}'"),
            ));
        }
    }
    Ok(map)
}

fn req_nonempty_str<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str, CustodyError> {
    let s = map.get(field).and_then(|v| v.as_str()).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected string"),
        )
    })?;
    if s.is_empty() {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: string must not be empty"),
        ));
    }
    Ok(s)
}

fn req_opt_nonempty_str(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<Option<String>, CustodyError> {
    let val = *map.get(field).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: missing"),
        )
    })?;
    if val.is_null() {
        return Ok(None);
    }
    let s = val.as_str().ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected string or null"),
        )
    })?;
    if s.is_empty() {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: string must not be empty when non-null"),
        ));
    }
    Ok(Some(s.to_string()))
}

fn req_bool(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    ctx: &str,
) -> Result<bool, CustodyError> {
    map.get(field).and_then(|v| v.as_bool()).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected boolean"),
        )
    })
}

fn req_int_range(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    min_val: i64,
    max_val: i64,
    ctx: &str,
) -> Result<i64, CustodyError> {
    let n = map.get(field).and_then(|v| v.as_i64()).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected integer"),
        )
    })?;
    if n < min_val || n > max_val {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: integer {n} out of range [{min_val}, {max_val}]"),
        ));
    }
    Ok(n)
}

fn req_opt_int_range(
    map: &HashMap<&str, &JcsValue>,
    field: &str,
    min_val: i64,
    max_val: i64,
    ctx: &str,
) -> Result<Option<i64>, CustodyError> {
    let val = *map.get(field).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: missing"),
        )
    })?;
    if val.is_null() {
        return Ok(None);
    }
    let n = val.as_i64().ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected integer or null"),
        )
    })?;
    if n < min_val || n > max_val {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: integer {n} out of range [{min_val}, {max_val}]"),
        ));
    }
    Ok(Some(n))
}

fn req_hex<'a>(
    map: &HashMap<&'a str, &'a JcsValue>,
    field: &str,
    len: usize,
    ctx: &str,
) -> Result<&'a str, CustodyError> {
    let s = map.get(field).and_then(|v| v.as_str()).ok_or_else(|| {
        CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected hex string"),
        )
    })?;
    if !is_lower_hex_len(s, len) {
        return Err(CustodyError::new(
            CustodyErrorKind::SchemaOrRegistryState,
            format!("{ctx}.{field}: expected {len}-char lowercase hex"),
        ));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    struct TempCustodyTree {
        root: PathBuf,
        layout: CustodyLayout,
        enclave_dir: PathBuf,
    }

    impl TempCustodyTree {
        fn new(label: &str) -> Self {
            let seq = ATOMIC_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = PathBuf::from(format!(
                "/var/tmp/acdcr-stage4-unit-{label}-{}-{seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&root);
            let host_acdcr_root = root.join("acdcr");
            let host_custody_dir = host_acdcr_root.join("custody");
            let enclave_dir = root.join("acdcr-offhost-enclave/recovery-verifier");
            fs::create_dir_all(&host_custody_dir).unwrap();
            fs::set_permissions(&host_custody_dir, fs::Permissions::from_mode(0o711)).unwrap();
            for sub in ["control-plane", "broker", "supervisor", "detector"] {
                let d = host_custody_dir.join(sub);
                fs::create_dir_all(&d).unwrap();
                fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
            }
            fs::create_dir_all(&enclave_dir).unwrap();
            fs::set_permissions(&enclave_dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                root,
                layout: CustodyLayout::new(host_acdcr_root, host_custody_dir),
                enclave_dir,
            }
        }

        fn seed_path_for(&self, domain: TrustDomain, filename: &str) -> PathBuf {
            match normative_domain_subdir(domain) {
                Some(sub) => self.layout.host_custody_dir.join(sub).join(filename),
                None => self.enclave_dir.join(filename),
            }
        }

        fn write_seed(&self, domain: TrustDomain, filename: &str, seed: [u8; 32]) -> PathBuf {
            let p = self.seed_path_for(domain, filename);
            fs::write(&p, seed).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
            p
        }
    }

    impl Drop for TempCustodyTree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn all_domains() -> [TrustDomain; 6] {
        [
            TrustDomain::PolicyAuthority,
            TrustDomain::ContainmentController,
            TrustDomain::BrokerGateway,
            TrustDomain::OsSupervisor,
            TrustDomain::DetectionEngine,
            TrustDomain::RecoveryVerifier,
        ]
    }

    fn sample_seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[31] = tag.wrapping_add(17);
        s[15] = 0x5A;
        s
    }

    fn build_baseline_entries(
        tree: &TempCustodyTree,
        base_tag: u8,
    ) -> (Vec<CustodyKeyEntry>, Vec<DomainSigner>) {
        let mut entries = Vec::new();
        let mut signers = Vec::new();
        for (i, dom) in all_domains().into_iter().enumerate() {
            let seed = sample_seed(base_tag + i as u8);
            let fname = normative_seed_filename(dom);
            let path = tree.write_seed(dom, fname, seed);
            let key_id = normative_baseline_key_id(dom);
            let signer = load_domain_signer_strict(
                key_id,
                dom,
                &path,
                &tree.layout,
                CustodyAssuranceTier::LocalPosixUidIsolated,
                false,
                false,
            )
            .unwrap();
            entries.push(CustodyKeyEntry {
                key_id: key_id.to_string(),
                trust_domain: dom,
                custodian_principal: normative_custodian_principal(dom).to_string(),
                cryptographic_purpose: format!("Sign {} artifacts", dom.as_str()),
                custody_path: path.to_string_lossy().to_string(),
                public_key_hex: signer.public_key_hex(),
                custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
                hardware_backed: false,
                genuinely_off_host: false,
                status: KeyStatus::Active,
                valid_from_epoch: 1,
                valid_until_epoch: None,
                not_before_unix_ms: 1_000_000,
                expires_at_unix_ms: 9_000_000,
                revoked_at_epoch: None,
                revoked_at_unix_ms: None,
                revocation_reason: None,
            });
            signers.push(signer);
        }
        (entries, signers)
    }

    #[test]
    fn strict_loader_enforces_hygiene_modes_symlinks_fifos_and_confinement() {
        let tree = TempCustodyTree::new("hygiene");
        for (i, dom) in all_domains().into_iter().enumerate() {
            let seed = sample_seed(10 + i as u8);
            let path = tree.write_seed(dom, normative_seed_filename(dom), seed);
            let key_id = normative_baseline_key_id(dom);

            let loaded = load_domain_signer_strict(
                key_id,
                dom,
                &path,
                &tree.layout,
                CustodyAssuranceTier::LocalPosixUidIsolated,
                false,
                false,
            )
            .unwrap();
            assert_eq!(
                loaded.off_host_sealed,
                dom == TrustDomain::RecoveryVerifier
            );

            // Permissive file mode (0640, 0604, 0644) must fail closed
            for bad_mode in [0o640, 0o604, 0o644] {
                fs::set_permissions(&path, fs::Permissions::from_mode(bad_mode)).unwrap();
                let err = load_domain_signer_strict(
                    key_id,
                    dom,
                    &path,
                    &tree.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .err()
                .unwrap();
                assert_eq!(err.kind, CustodyErrorKind::IoOrFilesystemHygiene);
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();

            // Permissive parent directory (0755) must fail closed
            let parent = path.parent().unwrap();
            fs::set_permissions(parent, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(
                load_domain_signer_strict(
                    key_id,
                    dom,
                    &path,
                    &tree.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .err()
                .unwrap()
                .kind,
                CustodyErrorKind::IoOrFilesystemHygiene
            );
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).unwrap();

            // Symlink seed file must fail closed
            let sym_seed = parent.join("sym.seed");
            symlink(&path, &sym_seed).unwrap();
            assert_eq!(
                load_domain_signer_strict(
                    key_id,
                    dom,
                    &sym_seed,
                    &tree.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .err()
                .unwrap()
                .kind,
                CustodyErrorKind::IoOrFilesystemHygiene
            );
            fs::remove_file(&sym_seed).unwrap();

            // Symlink parent dir must fail closed
            let sym_dir = tree.root.join(format!("sym-dir-{i}"));
            symlink(parent, &sym_dir).unwrap();
            assert_eq!(
                load_domain_signer_strict(
                    key_id,
                    dom,
                    &sym_dir.join(normative_seed_filename(dom)),
                    &tree.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .err()
                .unwrap()
                .kind,
                CustodyErrorKind::IoOrFilesystemHygiene
            );
            fs::remove_file(&sym_dir).unwrap();

            // Writerless FIFO must fail closed immediately without blocking
            let fifo_path = parent.join("pipe.seed");
            let c_fifo = std::ffi::CString::new(fifo_path.to_str().unwrap()).unwrap();
            let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o400) };
            assert_eq!(rc, 0);
            assert_eq!(
                load_domain_signer_strict(
                    key_id,
                    dom,
                    &fifo_path,
                    &tree.layout,
                    CustodyAssuranceTier::LocalPosixUidIsolated,
                    false,
                    false,
                )
                .err()
                .unwrap()
                .kind,
                CustodyErrorKind::IoOrFilesystemHygiene
            );
            fs::remove_file(&fifo_path).unwrap();

            // Wrong byte lengths (31 and 33 bytes) must fail closed
            for wrong_len in [31usize, 33usize] {
                let bad_len_path = parent.join(format!("bad-{wrong_len}.seed"));
                fs::write(&bad_len_path, vec![7u8; wrong_len]).unwrap();
                fs::set_permissions(&bad_len_path, fs::Permissions::from_mode(0o400)).unwrap();
                assert_eq!(
                    load_domain_signer_strict(
                        key_id,
                        dom,
                        &bad_len_path,
                        &tree.layout,
                        CustodyAssuranceTier::LocalPosixUidIsolated,
                        false,
                        false,
                    )
                    .err()
                    .unwrap()
                    .kind,
                    CustodyErrorKind::IoOrFilesystemHygiene
                );
                fs::remove_file(&bad_len_path).unwrap();
            }
        }

        // Cross-directory confinement: recovery_verifier inside host_acdcr_root must fail
        let bad_rv = tree.layout.host_custody_dir.join("broker/rv_inside.seed");
        fs::write(&bad_rv, sample_seed(99)).unwrap();
        fs::set_permissions(&bad_rv, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            load_domain_signer_strict(
                "key-recovery-sealed-01",
                TrustDomain::RecoveryVerifier,
                &bad_rv,
                &tree.layout,
                CustodyAssuranceTier::LocalPosixUidIsolated,
                false,
                false,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::IoOrFilesystemHygiene
        );

        // Host domain in another domain's subdir must fail
        let broker_in_detector = tree
            .layout
            .host_custody_dir
            .join("detector/broker_wrong.seed");
        fs::write(&broker_in_detector, sample_seed(98)).unwrap();
        fs::set_permissions(&broker_in_detector, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            load_domain_signer_strict(
                "key-broker-01",
                TrustDomain::BrokerGateway,
                &broker_in_detector,
                &tree.layout,
                CustodyAssuranceTier::LocalPosixUidIsolated,
                false,
                false,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::IoOrFilesystemHygiene
        );
    }

    #[test]
    fn weak_key_and_inflated_assurance_claims_rejected() {
        // Known small-order torsion Ed25519 point (identity element compressed: 010000...00)
        let mut identity_hex = String::from("01");
        identity_hex.push_str(&"00".repeat(31));
        assert_eq!(
            verifying_key_from_hex(&identity_hex).err().unwrap().kind,
            CustodyErrorKind::CryptoOrLifecycle
        );

        assert!(validate_local_seed_assurance(
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false
        )
        .is_ok());
        assert_eq!(
            validate_local_seed_assurance(CustodyAssuranceTier::HardwareTpmHsmSealed, true, false)
                .err()
                .unwrap()
                .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );
        assert_eq!(
            validate_local_seed_assurance(CustodyAssuranceTier::RemoteOffHostSigner, false, true)
                .err()
                .unwrap()
                .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );
        assert_eq!(
            validate_local_seed_assurance(CustodyAssuranceTier::LocalPosixUidIsolated, false, true)
                .err()
                .unwrap()
                .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );

        let tree = TempCustodyTree::new("assurance");
        let rv_path = tree.write_seed(
            TrustDomain::RecoveryVerifier,
            "recovery_verifier.ed25519.seed",
            sample_seed(50),
        );
        assert_eq!(
            load_domain_signer_strict(
                "key-recovery-sealed-01",
                TrustDomain::RecoveryVerifier,
                &rv_path,
                &tree.layout,
                CustodyAssuranceTier::HardwareTpmHsmSealed,
                true,
                false,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );
    }

    #[test]
    fn seed_reuse_and_authority_isolation_rejected() {
        let s1 = sample_seed(1);
        let s2 = sample_seed(2);
        assert!(check_unique_seed_bytes(&[
            ("k1", TrustDomain::PolicyAuthority, s1),
            ("k2", TrustDomain::ContainmentController, s2),
        ])
        .is_ok());
        assert_eq!(
            check_unique_seed_bytes(&[
                ("k1", TrustDomain::PolicyAuthority, s1),
                ("k2", TrustDomain::ContainmentController, s1),
            ])
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );

        let d1 = DomainSigner::from_seed("k1", TrustDomain::PolicyAuthority, s1, false);
        let d2 = DomainSigner::from_seed("k2", TrustDomain::BrokerGateway, s1, false);
        assert_eq!(
            check_unique_signers(&[&d1, &d2]).err().unwrap().kind,
            CustodyErrorKind::SchemaOrRegistryState
        );
    }

    #[test]
    fn signed_registry_hwm_rotation_windows_and_terminal_revocation() {
        let tree = TempCustodyTree::new("registry");
        let (entries, signers) = build_baseline_entries(&tree, 30);
        let authority = CustodyAuthoritySigner::from_seed("custody-auth-01", sample_seed(200)).unwrap();

        let reg1 = CustodyKeyRegistry::build_signed(
            "reg-unit-01",
            1,
            2_000_000,
            entries,
            &authority,
            Some(&tree.layout),
        )
        .unwrap();

        let reg_path = tree.root.join("custody_registry.jcs.json");
        let hwm_path = tree.root.join("custody_registry_hwm.jcs.json");
        reg1.save_atomic(&reg_path).unwrap();

        let (verified_reg1, _) = CustodyKeyRegistry::from_verified_file_strict(
            &reg_path,
            Some("custody-auth-01"),
            &authority.verifying_key(),
            Some(&tree.layout),
        )
        .unwrap();
        assert_eq!(verified_reg1, reg1);

        let mut verifier = CustodyRegistryVerifier::new(
            Some("custody-auth-01".to_string()),
            authority.verifying_key(),
            Some(hwm_path.clone()),
        )
        .unwrap();
        let bytes1 = reg1.to_canonical_json_bytes().unwrap();
        verifier
            .verify_and_advance(&bytes1, Some(&tree.layout))
            .unwrap();

        // Authorize active signer & verification key
        let containment_signer = &signers[1];
        assert!(reg1
            .authorize_active_signer(
                containment_signer,
                TrustDomain::ContainmentController,
                1,
                2_000_000,
            )
            .is_ok());
        // Wrong domain fails
        assert_eq!(
            reg1.authorize_active_signer(
                containment_signer,
                TrustDomain::BrokerGateway,
                1,
                2_000_000,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::CryptoOrLifecycle
        );
        // Before not_before & at/after expires_at fail (even when require_active == false)
        assert_eq!(
            reg1.authorize_verification_key(
                "key-containment-01",
                TrustDomain::ContainmentController,
                1,
                999_999,
                false,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::CryptoOrLifecycle
        );
        assert_eq!(
            reg1.authorize_verification_key(
                "key-containment-01",
                TrustDomain::ContainmentController,
                1,
                9_000_000,
                false,
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::CryptoOrLifecycle
        );

        // Rotate containment_controller from epoch 1 -> epoch 2
        let new_seed = sample_seed(77);
        let new_path = tree.write_seed(
            TrustDomain::ContainmentController,
            "containment_controller_v2.ed25519.seed",
            new_seed,
        );
        let new_signer = load_domain_signer_strict(
            "key-containment-02",
            TrustDomain::ContainmentController,
            &new_path,
            &tree.layout,
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .unwrap();
        let new_entry = CustodyKeyEntry {
            key_id: "key-containment-02".to_string(),
            trust_domain: TrustDomain::ContainmentController,
            custodian_principal: "acdcr-cp".to_string(),
            cryptographic_purpose: "Sign containment epoch 2".to_string(),
            custody_path: new_path.to_string_lossy().to_string(),
            public_key_hex: new_signer.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch: 2,
            valid_until_epoch: None,
            not_before_unix_ms: 2_000_000,
            expires_at_unix_ms: 12_000_000,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        };
        let reg2 = reg1
            .rotate_domain_key(
                TrustDomain::ContainmentController,
                new_entry,
                1,
                2_500_000,
                &authority,
                Some(&tree.layout),
            )
            .unwrap();
        assert_eq!(reg2.registry_seq, 2);
        CustodyKeyRegistry::verify_monotonic_update(&reg1, &reg2).unwrap();
        verifier
            .verify_registry_object_and_advance(reg2.clone(), Some(&tree.layout))
            .unwrap();

        // Rollback to reg1 MUST fail closed
        let rollback_err = verifier.verify_and_advance(&bytes1, Some(&tree.layout)).err().unwrap();
        assert_eq!(rollback_err.kind, CustodyErrorKind::SchemaOrRegistryState);
        assert!(rollback_err.reason.contains("ROLLBACK_DETECTED"));

        // Historical verification of retired key-containment-01 succeeds in epoch 1, fails in epoch 2,
        // and active authorization of retired key fails
        assert!(reg2
            .authorize_verification_key(
                "key-containment-01",
                TrustDomain::ContainmentController,
                1,
                2_000_000,
                false,
            )
            .is_ok());
        assert!(reg2
            .authorize_verification_key(
                "key-containment-01",
                TrustDomain::ContainmentController,
                2,
                2_600_000,
                false,
            )
            .is_err());
        assert!(reg2
            .authorize_verification_key(
                "key-containment-01",
                TrustDomain::ContainmentController,
                1,
                2_000_000,
                true,
            )
            .is_err());

        // Operational vs historical trust store export
        let op_ts = String::from_utf8(reg2.export_operational_trust_store_jcs().unwrap()).unwrap();
        assert!(!op_ts.contains("key-containment-01"));
        assert!(op_ts.contains("key-containment-02"));
        let hist_ts = String::from_utf8(reg2.export_historical_trust_store_jcs().unwrap()).unwrap();
        assert!(hist_ts.contains("key-containment-01"));
        assert!(hist_ts.contains("key-containment-02"));

        // Terminal revocation of key-broker-01
        let reg3 = reg2
            .revoke_key(
                "key-broker-01",
                2,
                3_000_000,
                "compromised host",
                3_000_000,
                &authority,
            )
            .unwrap();
        verifier
            .verify_registry_object_and_advance(reg3.clone(), Some(&tree.layout))
            .unwrap();

        // Reload verifier from HWM on disk & verify cold anti-rollback + terminal REVOKED
        let mut reloaded_verifier = CustodyRegistryVerifier::new(
            Some("custody-auth-01".to_string()),
            authority.verifying_key(),
            Some(hwm_path),
        )
        .unwrap();
        assert_eq!(reloaded_verifier.hwm().unwrap().last_verified_registry_seq, 3);
        assert!(reloaded_verifier
            .verify_registry_object_and_advance(reg2.clone(), Some(&tree.layout))
            .is_err());

        // Forged registry attempting to un-revoke key-broker-01 at seq 4 MUST fail closed
        let mut unrevoke_keys = reg3.keys.clone();
        let bk = unrevoke_keys
            .iter_mut()
            .find(|e| e.key_id == "key-broker-01")
            .unwrap();
        bk.status = KeyStatus::Active;
        bk.revoked_at_epoch = None;
        bk.revoked_at_unix_ms = None;
        bk.revocation_reason = None;
        let bad_reg4 = CustodyKeyRegistry::build_signed(
            "reg-unit-01",
            4,
            3_100_000,
            unrevoke_keys,
            &authority,
            Some(&tree.layout),
        )
        .unwrap();
        assert_eq!(
            reloaded_verifier
                .verify_registry_object_and_advance(bad_reg4, Some(&tree.layout))
                .err()
                .unwrap()
                .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );

        // Revoked key excluded from both operational & historical exports and blocked at >= revoked epoch/ts
        let op_ts3 = String::from_utf8(reg3.export_operational_trust_store_jcs().unwrap()).unwrap();
        let hist_ts3 = String::from_utf8(reg3.export_historical_trust_store_jcs().unwrap()).unwrap();
        assert!(!op_ts3.contains("key-broker-01"));
        assert!(!hist_ts3.contains("key-broker-01"));
        assert!(reg3
            .authorize_verification_key("key-broker-01", TrustDomain::BrokerGateway, 2, 2_999_999, false)
            .is_err());
        assert!(reg3
            .authorize_verification_key("key-broker-01", TrustDomain::BrokerGateway, 1, 3_000_000, false)
            .is_err());
        assert!(reg3
            .authorize_verification_key("key-broker-01", TrustDomain::BrokerGateway, 1, 2_500_000, false)
            .is_ok());

        // Multi-step verify_monotonic_update (seq 1 -> seq 3) and terminal re-enrollment refusal
        CustodyKeyRegistry::verify_monotonic_update(&reg1, &reg3).unwrap();
        let mut reenroll_keys = reg3.keys.clone();
        let revoked_pub = reenroll_keys
            .iter()
            .find(|e| e.key_id == "key-broker-01")
            .unwrap()
            .public_key_hex
            .clone();
        let mut cloned_entry = reenroll_keys[0].clone();
        cloned_entry.key_id = "key-broker-reenrolled".to_string();
        cloned_entry.trust_domain = TrustDomain::BrokerGateway;
        cloned_entry.custodian_principal = "acdcr-broker".to_string();
        cloned_entry.custody_path = tree
            .seed_path_for(TrustDomain::BrokerGateway, "broker_v2.ed25519.seed")
            .to_string_lossy()
            .to_string();
        cloned_entry.public_key_hex = revoked_pub;
        cloned_entry.valid_from_epoch = 3;
        reenroll_keys.push(cloned_entry);
        // Same pubkey in same registry fails build_signed uniqueness AND re-enrollment
        assert_eq!(
            CustodyKeyRegistry::build_signed(
                "reg-unit-01",
                4,
                3_100_000,
                reenroll_keys,
                &authority,
                Some(&tree.layout),
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );
    }

    #[test]
    fn load_active_signer_authority_file_equivocation_and_overlap_checks() {
        let tree = TempCustodyTree::new("extra");
        let (mut entries, _) = build_baseline_entries(&tree, 60);

        let auth_path = tree.root.join("authority.ed25519.seed");
        fs::write(&auth_path, sample_seed(210)).unwrap();
        fs::set_permissions(&auth_path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&tree.root, fs::Permissions::from_mode(0o700)).unwrap();
        let authority =
            CustodyAuthoritySigner::from_custody_file_strict("custody-auth-file", &auth_path)
                .unwrap();

        let reg = CustodyKeyRegistry::build_signed(
            "reg-extra",
            1,
            2_000_000,
            entries.clone(),
            &authority,
            Some(&tree.layout),
        )
        .unwrap();

        // load_active_domain_signer succeeds for all 6 domains
        for dom in all_domains() {
            let loaded = reg
                .load_active_domain_signer(dom, 1, 2_000_000, &tree.layout)
                .unwrap();
            assert_eq!(loaded.trust_domain, dom);
            assert_eq!(loaded.off_host_sealed, dom == TrustDomain::RecoveryVerifier);
        }

        // Authority key isolation: workload key sharing authority pubkey fails
        let mut bad_auth_entries = entries.clone();
        bad_auth_entries[0].public_key_hex = authority.public_key_hex();
        assert_eq!(
            CustodyKeyRegistry::build_signed(
                "reg-extra",
                1,
                2_000_000,
                bad_auth_entries,
                &authority,
                Some(&tree.layout),
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );

        // Overlapping ACTIVE windows in same domain fail
        let overlap_path = tree.write_seed(
            TrustDomain::BrokerGateway,
            "broker_overlap.ed25519.seed",
            sample_seed(150),
        );
        let overlap_signer = load_domain_signer_strict(
            "key-broker-overlap",
            TrustDomain::BrokerGateway,
            &overlap_path,
            &tree.layout,
            CustodyAssuranceTier::LocalPosixUidIsolated,
            false,
            false,
        )
        .unwrap();
        let mut overlap_entry = entries[2].clone();
        overlap_entry.key_id = "key-broker-overlap".to_string();
        overlap_entry.custody_path = overlap_path.to_string_lossy().to_string();
        overlap_entry.public_key_hex = overlap_signer.public_key_hex();
        entries.push(overlap_entry);
        assert_eq!(
            CustodyKeyRegistry::build_signed(
                "reg-extra",
                1,
                2_000_000,
                entries.clone(),
                &authority,
                Some(&tree.layout),
            )
            .err()
            .unwrap()
            .kind,
            CustodyErrorKind::SchemaOrRegistryState
        );

        // Equal-seq equivocation rejected by CustodyRegistryVerifier
        let (clean_entries, _) = build_baseline_entries(&tree, 80);
        let reg_a = CustodyKeyRegistry::build_signed(
            "reg-eq",
            1,
            2_000_000,
            clean_entries.clone(),
            &authority,
            Some(&tree.layout),
        )
        .unwrap();
        let reg_b = CustodyKeyRegistry::build_signed(
            "reg-eq",
            1,
            2_000_001,
            clean_entries,
            &authority,
            Some(&tree.layout),
        )
        .unwrap();
        let mut verifier = CustodyRegistryVerifier::new(
            Some("custody-auth-file".to_string()),
            authority.verifying_key(),
            None,
        )
        .unwrap();
        verifier
            .verify_registry_object_and_advance(reg_a, Some(&tree.layout))
            .unwrap();
        let eq_err = verifier
            .verify_registry_object_and_advance(reg_b, Some(&tree.layout))
            .err()
            .unwrap();
        assert_eq!(eq_err.kind, CustodyErrorKind::SchemaOrRegistryState);
        assert!(eq_err.reason.contains("REGISTRY_EQUIVOCATION"));
    }
}
