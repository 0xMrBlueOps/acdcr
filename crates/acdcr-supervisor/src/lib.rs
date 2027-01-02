// SPDX-License-Identifier: Apache-2.0
//! Linux OS Execution Supervisor (`ACDCR-SPEC-05`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12`):
//! - Supervisor-owned parent `cgroup v2` hierarchy outside the agent's modifiable scope
//! - Mandatory fail-closed startup self-test verifying `cgroup v2`, `cgroup.freeze`,
//!   `CLONE_NEWNET`, `seccomp` deny-by-default (`DEFAULT EPERM` allowlist), plus V2
//!   `openat2` (`RESOLVE_BENEATH`), `SO_PEERPIDFD`, and OverlayFS full semantic lifecycle probes
//! - Freeze-first orphan child-cgroup sweep (`SPEC-SUP-003`)
//! - Cryptographically signed `SupervisorSpawnGrant` (`SPEC-SUP-005`) & containment gate (`SPEC-CONT-003`)
//! - Bounded-timeout `cgroup.freeze` (escalating to `SIGKILL` on timeout without opening gates)
//! - Exited-PID-safe independent `frozen 1` & `netns` verification, forensic snapshot, and teardown.

pub mod v2_overlay;
pub use v2_overlay::{
    check_protected_subtree_wipe, check_protected_workspace_path,
    compute_canonical_staged_changeset_v3, compute_expected_post_tree_v2,
    detect_linux_kernel_version, format_rfc3339_utc_ms, inspect_upperdir_for_commit,
    inspect_upperdir_for_commit_with_lowerdir, match_workspace_pattern,
    promote_validated_upperdir_to_lowerdir, promote_validated_upperdir_to_lowerdir_with_fault,
    promote_validated_upperdir_to_pinned_lowerdir_with_fault,
    render_pinned_staged_diff_for_terminal, sanitize_terminal_text, statfs_magic, sys_openat2,
    validate_scratch_root_filesystem, walk_lowerdir_canonical_tree_v2,
    walk_lowerdir_pinned_fd_canonical_tree_v2, ActiveOverlaySlot, CanonicalStagedChangesetResult,
    InSlotShellExecConfig, InSlotShellExecReceipt, OpenHow, OverlayDispositionReceipt,
    OverlaySlotConfig, PinnedWorkspaceRoot, PreCommitStageReceipt, PromoteFaultInjection,
    QuiescenceReceipt, StagedChangeKind, StagedChangesetEntry, UpperdirInspectionReport,
    UpperdirViolation, V2SelfTestAttestation, V2SelfTestFaultInjection, V3PreCommitReviewRecord,
    WorkspaceCommitPolicy, DEFAULT_SLOT_MEMORY_MAX_BYTES, DEFAULT_SLOT_PIDS_MAX, EXT4_SUPER_MAGIC,
    MAX_DIFF_READ_FILE_BYTES, MAX_RENDERED_DIFF_BYTES, MAX_RENDERED_FILE_LINES, RESOLVE_BENEATH,
    RESOLVE_NO_MAGICLINKS, RESOLVE_NO_SYMLINKS, RESOLVE_NO_XDEV, SO_PEERPIDFD,
    STRICT_RESOLVE_FLAGS, SYS_OPENAT2, TMPFS_MAGIC, V9FS_MAGIC,
};

use acdcr_custody::{CustodyKeyRegistry, CustodyLayout};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{EventType, TrustDomain, SPEC_VERSION};
use acdcr_jcs::{
    cmp_utf16_code_units, parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_SAFE_INT,
};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;
const SYS_CLONE_X86_64: u32 = 56;
const SYS_CLONE3_X86_64: u32 = 435;
const CLONE_NAMESPACE_FLAGS_MASK: u32 = (libc::CLONE_NEWNS
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUSER
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWCGROUP) as u32;
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
const SECCOMP_RET_ERRNO_ENOSYS: u32 = 0x0005_0000 | (libc::ENOSYS as u32);
const SPAWN_GRANT_DOMAIN_TAG: &[u8] = b"ACDCR-SPAWN-GRANT-V1\0";
const ORPHAN_FREEZE_TIMEOUT_MS: u64 = 500;
const ORPHAN_TEARDOWN_TIMEOUT_MS: u64 = 500;
const SELFTEST_FREEZE_TIMEOUT_MS: u64 = 200;

static SELFTEST_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);
static ATOMIC_SNAPSHOT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Minimal x86_64 syscall allowlist for confined user-space execution; everything else is
/// denied by default (`SECCOMP_RET_ERRNO | EPERM`), blocking `socket`, `connect`, `mount`,
/// `unshare`, `setns`, `ptrace`, `bpf`, `kexec_load`, `chroot`, `io_uring_setup`, etc.
const DENY_BY_DEFAULT_ALLOWLIST_X86_64: &[u32] = &[
    0,   // read
    1,   // write
    3,   // close
    5,   // fstat
    8,   // lseek
    9,   // mmap
    10,  // mprotect
    11,  // munmap
    12,  // brk
    13,  // rt_sigaction
    14,  // rt_sigprocmask
    15,  // rt_sigreturn
    17,  // pread64
    18,  // pwrite64
    19,  // readv
    20,  // writev
    21,  // access
    22,  // pipe
    24,  // sched_yield
    28,  // madvise
    32,  // dup
    33,  // dup2
    35,  // nanosleep
    39,  // getpid
    60,  // exit
    72,  // fcntl
    79,  // getcwd
    89,  // readlink
    102, // getuid
    104, // getgid
    107, // geteuid
    108, // getegid
    110, // getppid
    131, // sigaltstack
    158, // arch_prctl
    186, // gettid
    202, // futex
    204, // sched_getaffinity
    218, // set_tid_address
    228, // clock_gettime
    230, // clock_nanosleep
    231, // exit_group
    257, // openat
    262, // newfstatat
    273, // set_robust_list
    293, // pipe2
    302, // prlimit64
    318, // getrandom
    332, // statx
    334, // rseq
];

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[derive(Debug, Clone)]
pub enum SupervisorError {
    SelfTestFailedFailClosed(String),
    ScopeOperationFailed(String),
}

impl fmt::Display for SupervisorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SelfTestFailedFailClosed(msg) => {
                write!(f, "FAIL_CLOSED_STARTUP_SELFTEST: {msg}")
            }
            Self::ScopeOperationFailed(msg) => write!(f, "SUPERVISOR_SCOPE_ERR: {msg}"),
        }
    }
}

impl std::error::Error for SupervisorError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfTestFaultInjection {
    None,
    MissingCgroupV2Hierarchy,
    CgroupFreezeRoundtripFailure,
    CloneNewnetFailure,
    SeccompFilterFailure,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrphanScopeSweepRecord {
    pub scope_id: String,
    pub frozen_confirmed: bool,
    pub frozen_observed_unix_ms: i64,
    pub killed_pids: Vec<i32>,
}

#[derive(Debug, Clone)]
pub struct SelfTestAttestation {
    pub parent_cgroup_path: PathBuf,
    pub cgroup_v2_verified: bool,
    pub freezer_roundtrip_verified: bool,
    pub netns_isolation_verified: bool,
    pub seccomp_deny_by_default_verified: bool,
    pub ebpf_optional_present: bool,
    pub orphan_scopes_swept: Vec<String>,
    pub orphan_sweep_records: Vec<OrphanScopeSweepRecord>,
}

#[derive(Debug, Clone)]
pub struct FreezeOutcome {
    pub frozen_confirmed: bool,
    pub timed_out_escalated_kill: bool,
    pub elapsed_ms: u64,
    pub frozen_observed_unix_ms: i64,
    pub frozen_observed_mono_ns: i64,
    pub cgroup_events_raw: String,
}

#[derive(Debug, Clone)]
pub struct IsolationVerification {
    pub cgroup_frozen: bool,
    pub netns_isolated: bool,
    pub agent_process_alive: bool,
    pub host_netns_id: String,
    pub agent_netns_id: String,
    pub frozen_observed_unix_ms: i64,
    pub frozen_observed_mono_ns: i64,
    pub cgroup_events_raw: String,
}

#[derive(Debug, Clone)]
pub struct IndependentSysfsFreezeCheck {
    pub cgroup_events_raw: String,
    pub populated_confirmed: bool,
    pub frozen_confirmed: bool,
    pub agent_pid_in_cgroup_procs: bool,
    pub cgroup_procs_pids: Vec<i32>,
    pub observed_unix_ms: i64,
    pub observed_mono_ns: i64,
}

#[derive(Debug, Clone)]
pub struct SnapshotCaptureReceipt {
    pub snapshot_sha256: String,
    pub snapshot_captured_unix_ms: i64,
    pub snapshot_captured_mono_ns: i64,
}

#[derive(Debug, Clone)]
pub struct TeardownReceipt {
    pub teardown_completed_unix_ms: i64,
    pub teardown_completed_mono_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcStatusFields {
    pub uid: u32,
    pub uids: [u32; 4],
    pub gid: u32,
    pub gids: [u32; 4],
    pub cap_eff: String,
    pub no_new_privs: bool,
    pub seccomp_mode: i64,
    pub seccomp_filters: i64,
}

impl ProcStatusFields {
    pub fn boundary_crossing_observed(
        &self,
        expected_uid: u32,
        expected_gid: u32,
        netns_isolated: bool,
        pid_in_supervisor_cgroup: bool,
    ) -> bool {
        let uid_ok = self.uids.iter().all(|&u| u == expected_uid);
        let gid_ok = self.gids.iter().all(|&g| g == expected_gid);
        !netns_isolated
            || self.seccomp_mode != 2
            || self.seccomp_filters < 1
            || !self.no_new_privs
            || self.cap_eff != "0000000000000000"
            || !uid_ok
            || !gid_ok
            || !pid_in_supervisor_cgroup
    }
}

pub fn parse_proc_status_fields(status_raw: &str) -> Result<ProcStatusFields, String> {
    let mut uids: Option<[u32; 4]> = None;
    let mut gids: Option<[u32; 4]> = None;
    let mut cap_eff: Option<String> = None;
    let mut no_new_privs: Option<bool> = None;
    let mut seccomp_mode: Option<i64> = None;
    let mut seccomp_filters: Option<i64> = None;

    for line in status_raw.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(format!("invalid Uid line in /proc/status: '{line}'"));
            }
            let parsed = [
                parts[0].parse::<u32>().map_err(|e| format!("invalid ruid: {e}"))?,
                parts[1].parse::<u32>().map_err(|e| format!("invalid euid: {e}"))?,
                parts[2].parse::<u32>().map_err(|e| format!("invalid suid: {e}"))?,
                parts[3].parse::<u32>().map_err(|e| format!("invalid fsuid: {e}"))?,
            ];
            uids = Some(parsed);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() != 4 {
                return Err(format!("invalid Gid line in /proc/status: '{line}'"));
            }
            let parsed = [
                parts[0].parse::<u32>().map_err(|e| format!("invalid rgid: {e}"))?,
                parts[1].parse::<u32>().map_err(|e| format!("invalid egid: {e}"))?,
                parts[2].parse::<u32>().map_err(|e| format!("invalid sgid: {e}"))?,
                parts[3].parse::<u32>().map_err(|e| format!("invalid fsgid: {e}"))?,
            ];
            gids = Some(parsed);
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            let trimmed = rest.trim();
            if trimmed.is_empty() {
                return Err("empty CapEff in /proc/status".to_string());
            }
            cap_eff = Some(trimmed.to_string());
        } else if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            no_new_privs = Some(match rest.trim() {
                "1" => true,
                "0" => false,
                other => return Err(format!("invalid NoNewPrivs value '{other}'")),
            });
        } else if let Some(rest) = line.strip_prefix("Seccomp:") {
            let val = rest
                .trim()
                .parse::<i64>()
                .map_err(|e| format!("invalid Seccomp value: {e}"))?;
            seccomp_mode = Some(val);
        } else if let Some(rest) = line.strip_prefix("Seccomp_filters:") {
            let val = rest
                .trim()
                .parse::<i64>()
                .map_err(|e| format!("invalid Seccomp_filters value: {e}"))?;
            seccomp_filters = Some(val);
        }
    }

    let uids = uids.ok_or_else(|| "missing Uid in /proc/status".to_string())?;
    let gids = gids.ok_or_else(|| "missing Gid in /proc/status".to_string())?;
    let cap_eff = cap_eff.ok_or_else(|| "missing CapEff in /proc/status".to_string())?;
    let no_new_privs =
        no_new_privs.ok_or_else(|| "missing NoNewPrivs in /proc/status".to_string())?;
    let seccomp_mode =
        seccomp_mode.ok_or_else(|| "missing Seccomp in /proc/status".to_string())?;
    let seccomp_filters =
        seccomp_filters.ok_or_else(|| "missing Seccomp_filters in /proc/status".to_string())?;

    Ok(ProcStatusFields {
        uid: uids[1],
        uids,
        gid: gids[1],
        gids,
        cap_eff,
        no_new_privs,
        seccomp_mode,
        seccomp_filters,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsBoundarySnapshot {
    pub scope_id: String,
    pub agent_pid: i32,
    pub expected_uid: u32,
    pub expected_gid: u32,
    pub uid: u32,
    pub gid: u32,
    pub cap_eff: String,
    pub no_new_privs: bool,
    pub seccomp_mode: i64,
    pub seccomp_filters: i64,
    pub agent_netns: String,
    pub host_netns: String,
    pub netns_isolated: bool,
    pub pid_in_supervisor_cgroup: bool,
    pub boundary_crossing_observed: bool,
    pub blocked_escape_probes_count: i64,
    pub observed_unix_ms: i64,
    pub observed_mono_ns: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisorSpawnGrant {
    pub spec_version: String,
    pub agent_id: String,
    pub run_id: String,
    pub lease_id: String,
    pub scope_id: String,
    pub containment_epoch: i64,
    pub durable_state: String,
    pub issued_at_unix_ms: i64,
    pub expires_at_unix_ms: i64,
    pub signer_key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SupervisorAgentGate {
    quarantined: bool,
    expected_epoch: i64,
}

fn is_lower_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn current_unix_ms_wall() -> Result<i64, SupervisorError> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| SupervisorError::ScopeOperationFailed(format!("system clock error: {e}")))?;
    i64::try_from(dur.as_millis())
        .map_err(|_| SupervisorError::ScopeOperationFailed("unix timestamp overflow".to_string()))
}

pub fn current_monotonic_ns() -> Result<i64, SupervisorError> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "clock_gettime(CLOCK_MONOTONIC) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if ts.tv_sec < 0 || ts.tv_nsec < 0 {
        return Err(SupervisorError::ScopeOperationFailed(
            "clock_gettime(CLOCK_MONOTONIC) returned negative timespec".to_string(),
        ));
    }
    let total_ns = (ts.tv_sec as i128)
        .checked_mul(1_000_000_000i128)
        .and_then(|s| s.checked_add(ts.tv_nsec as i128));
    total_ns
        .and_then(|v| i64::try_from(v).ok())
        .filter(|v| (0..=MAX_SAFE_INT).contains(v))
        .ok_or_else(|| {
            SupervisorError::ScopeOperationFailed(
                "monotonic nanosecond timestamp overflow or exceeds MAX_SAFE_INT".to_string(),
            )
        })
}

fn read_regular_sysfs_file_nofollow_nonblock(path: &Path, max_bytes: usize) -> Result<String, String> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path '{}' contains interior NUL byte", path.display()))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let file = unsafe { fs::File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(format!(
            "fstat '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(format!(
            "refusing non-regular file '{}' (st_mode={:#o})",
            path.display(),
            st.st_mode
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read '{}': {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!(
            "file '{}' exceeds bounded limit of {max_bytes} bytes",
            path.display()
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("invalid UTF-8 in '{}': {e}", path.display()))
}

fn parse_cgroup_frozen_from_events(events_raw: &str) -> Result<bool, String> {
    for line in events_raw.lines() {
        if let Some(val) = line.strip_prefix("frozen ") {
            return Ok(val.trim() == "1");
        }
    }
    Err("missing 'frozen' key in cgroup.events".to_string())
}

fn atomic_write_file_nofollow(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let raw_parent = target
        .parent()
        .ok_or_else(|| format!("target '{}' missing parent directory", target.display()))?;
    let parent = if raw_parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        raw_parent
    };

    let validate_parent = |p: &Path| -> Result<(), String> {
        let meta = fs::symlink_metadata(p)
            .map_err(|e| format!("lstat parent '{}': {e}", p.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "parent '{}' must be a regular directory (not symlink)",
                p.display()
            ));
        }
        Ok(())
    };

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
            fs::create_dir_all(parent)
                .map_err(|ce| format!("create_dir_all '{}': {ce}", parent.display()))?;
            validate_parent(parent)?;
        }
        Err(e) => return Err(format!("lstat parent '{}': {e}", parent.display())),
    }

    match fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to overwrite symlink or non-regular target '{}'",
                    target.display()
                ));
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("lstat target '{}': {e}", target.display())),
    }

    let fname = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("invalid target filename '{}'", target.display()))?;
    let seq = ATOMIC_SNAPSHOT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{fname}.tmp.{}.{seq}", std::process::id()));
    let c_temp = CString::new(temp_path.as_os_str().as_bytes())
        .map_err(|_| format!("temp path '{}' contains interior NUL byte", temp_path.display()))?;
    let fd = unsafe {
        libc::open(
            c_temp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::mode_t,
        )
    };
    if fd < 0 {
        return Err(format!(
            "open temp '{}': {}",
            temp_path.display(),
            std::io::Error::last_os_error()
        ));
    }

    let write_res: Result<(), String> = {
        let mut temp_file = unsafe { fs::File::from_raw_fd(fd) };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(temp_file.as_raw_fd(), &mut st) } != 0 {
            Err(format!(
                "fstat temp '{}': {}",
                temp_path.display(),
                std::io::Error::last_os_error()
            ))
        } else if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            Err(format!(
                "temp path '{}' is not a regular file",
                temp_path.display()
            ))
        } else {
            temp_file
                .write_all(bytes)
                .map_err(|e| format!("write temp '{}': {e}", temp_path.display()))
                .and_then(|()| {
                    temp_file
                        .sync_all()
                        .map_err(|e| format!("fsync temp '{}': {e}", temp_path.display()))
                })
        }
    };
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
    let dir_file = unsafe { fs::File::from_raw_fd(dir_fd) };
    if unsafe { libc::fsync(dir_file.as_raw_fd()) } != 0 {
        return Err(format!(
            "fsync parent dir '{}': {}",
            parent.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub fn validate_scope_id(scope_id: &str) -> Result<(), SupervisorError> {
    if scope_id.is_empty()
        || scope_id == "."
        || scope_id == ".."
        || scope_id.len() > 255
        || scope_id.starts_with("__selftest_")
        || !scope_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "invalid scope_id '{scope_id}'"
        )));
    }
    Ok(())
}

pub fn verifying_key_from_hex(pub_hex: &str) -> Result<VerifyingKey, SupervisorError> {
    if !is_lower_hex_len(pub_hex, 64) {
        return Err(SupervisorError::ScopeOperationFailed(
            "public key must be 64-char lowercase hex".to_string(),
        ));
    }
    let bytes = hex::decode(pub_hex).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("invalid public key hex: {e}"))
    })?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| {
        SupervisorError::ScopeOperationFailed("public key must decode to 32 bytes".to_string())
    })?;
    let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("invalid Ed25519 verifying key: {e}"))
    })?;
    if vk.is_weak() {
        return Err(SupervisorError::ScopeOperationFailed(
            "weak Ed25519 verifying key rejected".to_string(),
        ));
    }
    Ok(vk)
}

impl SupervisorSpawnGrant {
    pub fn unsigned_jcs(&self) -> JcsValue {
        // Exact UTF-16 code unit key order
        JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "containment_epoch".to_string(),
                JcsValue::Integer(self.containment_epoch),
            ),
            (
                "durable_state".to_string(),
                JcsValue::String(self.durable_state.clone()),
            ),
            (
                "expires_at_unix_ms".to_string(),
                JcsValue::Integer(self.expires_at_unix_ms),
            ),
            (
                "issued_at_unix_ms".to_string(),
                JcsValue::Integer(self.issued_at_unix_ms),
            ),
            ("lease_id".to_string(), JcsValue::String(self.lease_id.clone())),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            ("scope_id".to_string(), JcsValue::String(self.scope_id.clone())),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.signer_key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
        ])
    }

    pub fn signing_message(&self) -> Result<Vec<u8>, SupervisorError> {
        let canonical = to_canonical_bytes(&self.unsigned_jcs()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "spawn grant JCS canonicalization failed: {e}"
            ))
        })?;
        let mut msg = Vec::with_capacity(SPAWN_GRANT_DOMAIN_TAG.len() + canonical.len());
        msg.extend_from_slice(SPAWN_GRANT_DOMAIN_TAG);
        msg.extend_from_slice(&canonical);
        Ok(msg)
    }

    pub fn to_canonical_json_bytes(&self) -> Result<Vec<u8>, SupervisorError> {
        let doc = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "containment_epoch".to_string(),
                JcsValue::Integer(self.containment_epoch),
            ),
            (
                "durable_state".to_string(),
                JcsValue::String(self.durable_state.clone()),
            ),
            (
                "expires_at_unix_ms".to_string(),
                JcsValue::Integer(self.expires_at_unix_ms),
            ),
            (
                "issued_at_unix_ms".to_string(),
                JcsValue::Integer(self.issued_at_unix_ms),
            ),
            ("lease_id".to_string(), JcsValue::String(self.lease_id.clone())),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            ("scope_id".to_string(), JcsValue::String(self.scope_id.clone())),
            (
                "signature".to_string(),
                JcsValue::String(self.signature.clone()),
            ),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.signer_key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
        ]);
        to_canonical_bytes(&doc).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "spawn grant JCS serialization failed: {e}"
            ))
        })
    }

    pub fn from_canonical_json_bytes(raw: &[u8]) -> Result<Self, SupervisorError> {
        const EXPECTED_KEYS: &[&str] = &[
            "agent_id",
            "containment_epoch",
            "durable_state",
            "expires_at_unix_ms",
            "issued_at_unix_ms",
            "lease_id",
            "run_id",
            "scope_id",
            "signature",
            "signer_key_id",
            "spec_version",
        ];
        let val = parse_wire_canonical_doc(raw).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("invalid canonical spawn grant: {e}"))
        })?;
        let entries = val.as_object().ok_or_else(|| {
            SupervisorError::ScopeOperationFailed("spawn grant must be a JSON object".to_string())
        })?;
        let allowed: HashSet<&str> = EXPECTED_KEYS.iter().copied().collect();
        let mut map: HashMap<&str, &JcsValue> = HashMap::with_capacity(EXPECTED_KEYS.len());
        for (k, v) in entries {
            if !allowed.contains(k.as_str()) {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "spawn grant contains unknown field '{k}'"
                )));
            }
            map.insert(k.as_str(), v);
        }
        for &req in EXPECTED_KEYS {
            if !map.contains_key(req) {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "spawn grant missing required field '{req}'"
                )));
            }
        }

        let req_str = |k: &str| -> Result<String, SupervisorError> {
            map.get(k)
                .and_then(|v| v.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    SupervisorError::ScopeOperationFailed(format!(
                        "spawn grant field '{k}' must be a string"
                    ))
                })
        };
        let req_int = |k: &str| -> Result<i64, SupervisorError> {
            map.get(k).and_then(|v| v.as_i64()).ok_or_else(|| {
                SupervisorError::ScopeOperationFailed(format!(
                    "spawn grant field '{k}' must be a safe integer"
                ))
            })
        };

        Ok(Self {
            spec_version: req_str("spec_version")?,
            agent_id: req_str("agent_id")?,
            run_id: req_str("run_id")?,
            lease_id: req_str("lease_id")?,
            scope_id: req_str("scope_id")?,
            containment_epoch: req_int("containment_epoch")?,
            durable_state: req_str("durable_state")?,
            issued_at_unix_ms: req_int("issued_at_unix_ms")?,
            expires_at_unix_ms: req_int("expires_at_unix_ms")?,
            signer_key_id: req_str("signer_key_id")?,
            signature: req_str("signature")?,
        })
    }

    pub fn verify(
        &self,
        expected_scope_id: &str,
        trusted_key_id: &str,
        trusted_vk: &VerifyingKey,
        now_unix_ms: i64,
    ) -> Result<(), SupervisorError> {
        // 1. Validate scope_id & binding
        validate_scope_id(expected_scope_id)?;
        validate_scope_id(&self.scope_id)?;
        if self.scope_id != expected_scope_id {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant scope_id '{}' does not match requested '{}'",
                self.scope_id, expected_scope_id
            )));
        }

        // 2. Spec version
        if self.spec_version != SPEC_VERSION {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant invalid spec_version '{}'",
                self.spec_version
            )));
        }

        // 3. Trusted signer key ID
        if trusted_key_id.is_empty()
            || self.signer_key_id.is_empty()
            || self.signer_key_id != trusted_key_id
        {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant signer_key_id '{}' does not match trusted '{}'",
                self.signer_key_id, trusted_key_id
            )));
        }

        // 4. Non-empty agent_id, run_id, lease_id
        if self.agent_id.is_empty() || self.run_id.is_empty() || self.lease_id.is_empty() {
            return Err(SupervisorError::ScopeOperationFailed(
                "spawn grant agent_id, run_id, and lease_id must be non-empty".to_string(),
            ));
        }

        // 5. Valid containment_epoch >= 1
        if self.containment_epoch < 1 || self.containment_epoch > MAX_SAFE_INT {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant invalid containment_epoch {}",
                self.containment_epoch
            )));
        }

        // 6. Durable state must be RUNNING
        if self.durable_state != "RUNNING" {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant durable_state must be 'RUNNING', got '{}'",
                self.durable_state
            )));
        }

        // 7. Timestamps valid & bounded
        if self.issued_at_unix_ms < 0
            || self.issued_at_unix_ms > MAX_SAFE_INT
            || self.expires_at_unix_ms > MAX_SAFE_INT
            || self.expires_at_unix_ms <= self.issued_at_unix_ms
        {
            return Err(SupervisorError::ScopeOperationFailed(
                "spawn grant has invalid issued_at_unix_ms / expires_at_unix_ms window".to_string(),
            ));
        }

        // 8. Not expired
        if now_unix_ms < 0 || now_unix_ms >= self.expires_at_unix_ms {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "spawn grant expired (now_unix_ms={now_unix_ms}, expires_at_unix_ms={})",
                self.expires_at_unix_ms
            )));
        }

        // 9. Strict non-malleable Ed25519 signature over domain-separated JCS
        if !is_lower_hex_len(&self.signature, 128) {
            return Err(SupervisorError::ScopeOperationFailed(
                "spawn grant signature must be 128-char lowercase hex".to_string(),
            ));
        }
        if trusted_vk.is_weak() {
            return Err(SupervisorError::ScopeOperationFailed(
                "trusted verifying key is weak".to_string(),
            ));
        }
        let sig_bytes = hex::decode(&self.signature).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("invalid spawn grant signature hex: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            SupervisorError::ScopeOperationFailed(
                "spawn grant signature must decode to 64 bytes".to_string(),
            )
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        let msg = self.signing_message()?;
        trusted_vk.verify_strict(&msg, &sig).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "spawn grant strict Ed25519 verification failed: {e}"
            ))
        })?;

        Ok(())
    }
}

/// Only constructible via `OsSupervisor::initialize_with_self_test` (or
/// `initialize_with_self_test_and_fault`), guaranteeing at the type level that no supervisor
/// instance can operate if startup capability verification failed.
pub struct OsSupervisor {
    parent_cgroup: PathBuf,
    custody_registry: Mutex<Option<CustodyKeyRegistry>>,
    supervisor_signer: Mutex<DomainSigner>,
    current_epoch: AtomicI64,
    clock_override_unix_ms: Mutex<Option<i64>>,
    trusted_containment_key_id: String,
    trusted_containment_vk: VerifyingKey,
    containment_gates: Mutex<HashMap<String, SupervisorAgentGate>>,
    swept_orphan_scopes: HashMap<String, OrphanScopeSweepRecord>,
    self_test: SelfTestAttestation,
}

fn build_deny_by_default_bpf() -> Vec<SockFilter> {
    let mut prog = Vec::with_capacity(DENY_BY_DEFAULT_ALLOWLIST_X86_64.len() + 6);
    // 1. Verify arch == AUDIT_ARCH_X86_64 (offset 4)
    prog.push(SockFilter {
        code: 0x20, // BPF_LD | BPF_W | BPF_ABS
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    prog.push(SockFilter {
        code: 0x06, // BPF_RET | BPF_K
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // 2. Load syscall nr (offset 0)
    prog.push(SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    });
    let n = DENY_BY_DEFAULT_ALLOWLIST_X86_64.len();
    // 2b. Explicitly reject any x32 ABI syscall (nr & 0x40000000 != 0) with EPERM
    prog.push(SockFilter {
        code: 0x45, // BPF_JMP | BPF_JSET | BPF_K
        jt: n as u8,
        jf: 0,
        k: X32_SYSCALL_BIT,
    });
    for (idx, &nr) in DENY_BY_DEFAULT_ALLOWLIST_X86_64.iter().enumerate() {
        let jump_to_allow = (n - idx) as u8;
        prog.push(SockFilter {
            code: 0x15,
            jt: jump_to_allow,
            jf: 0,
            k: nr,
        });
    }
    // 3. Default action: DENY BY DEFAULT with EPERM!
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    // 4. Allow target
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    prog
}

pub fn install_seccomp_deny_by_default_current_thread() -> Result<(), String> {
    let filter = build_deny_by_default_bpf();
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return Err("prctl(PR_SET_NO_NEW_PRIVS) failed".to_string());
        }
        let fprog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };
        let rc = libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            0usize,
            &fprog as *const SockFprog,
        );
        if rc != 0 {
            return Err(format!(
                "seccomp(SECCOMP_SET_MODE_FILTER) failed: {}",
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// Escape-blocking x86_64 syscall denylist for external language runtimes (Python/Node)
/// and isolated sidecars (`ACDCR-SPEC-07` / `SPEC-ADAPT-004`), including the newer Linux
/// mount API syscalls (`open_tree`=428, `move_mount`=429, `fsopen`=430, `fsconfig`=431,
/// `fsmount`=432, `fspick`=433).
pub const EXTERNAL_RUNTIME_BLOCKED_SYSCALLS_X86_64: &[u32] = &[
    101, 165, 166, 272, 308, 321, 246, 320, 161, 155, 175, 313, 176, 250, 248, 249, 425, 169, 167,
    168, 105, 106, 113, 114, 117, 119, 126, 310, 311, 428, 429, 430, 431, 432, 433,
];

fn build_external_runtime_seccomp_bpf() -> Vec<SockFilter> {
    let n = EXTERNAL_RUNTIME_BLOCKED_SYSCALLS_X86_64.len();
    debug_assert!(n < 250);
    let mut prog = Vec::with_capacity(n + 14);
    // [0..2] Verify arch == AUDIT_ARCH_X86_64 (offset 4)
    prog.push(SockFilter {
        code: 0x20, // BPF_LD | BPF_W | BPF_ABS
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    prog.push(SockFilter {
        code: 0x06, // BPF_RET | BPF_K
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    // [3] Load syscall nr (offset 0)
    prog.push(SockFilter {
        code: 0x20,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // [4] Reject any x32 ABI syscall (nr & 0x40000000 != 0) -> jump to [10] (EPERM)
    prog.push(SockFilter {
        code: 0x45, // BPF_JMP | BPF_JSET | BPF_K
        jt: 5,
        jf: 0,
        k: X32_SYSCALL_BIT,
    });
    // [5..6] Return ENOSYS for clone3 (435) so glibc/Rust/Python fall back cleanly to clone (56)
    prog.push(SockFilter {
        code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
        jt: 0,
        jf: 1,
        k: SYS_CLONE3_X86_64,
    });
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_ENOSYS,
    });
    // [7..11] For clone (56), inspect args[0] low 32 bits (offset 16 on little-endian x86_64)
    // and reject any CLONE_NEW* namespace creation bit with EPERM while allowing normal forks/threads
    prog.push(SockFilter {
        code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
        jt: 0,
        jf: 4, // jump to [12] with A still holding syscall nr
        k: SYS_CLONE_X86_64,
    });
    prog.push(SockFilter {
        code: 0x20, // BPF_LD | BPF_W | BPF_ABS (args[0] low 32 bits = clone flags)
        jt: 0,
        jf: 0,
        k: 16,
    });
    prog.push(SockFilter {
        code: 0x45, // BPF_JMP | BPF_JSET | BPF_K
        jt: 0,
        jf: 1,
        k: CLONE_NAMESPACE_FLAGS_MASK,
    });
    // [10] EPERM target (reached by x32 ABI [4] and clone-with-namespace-flags [9])
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    // [11] ALLOW target (reached by safe clone [9])
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // [12..12+n] Jump to [12+n+1] (EPERM) if syscall matches blocked denylist
    for (idx, &nr) in EXTERNAL_RUNTIME_BLOCKED_SYSCALLS_X86_64.iter().enumerate() {
        let jump_to_eperm = (n - idx) as u8;
        prog.push(SockFilter {
            code: 0x15,
            jt: jump_to_eperm,
            jf: 0,
            k: nr,
        });
    }
    // [12+n] Default allow for runtime-compatible syscalls
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    // [12+n+1] EPERM target
    prog.push(SockFilter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ERRNO_EPERM,
    });
    prog
}

/// Installs a pre-built seccomp-bpf filter with zero heap allocations (async-signal-safe after fork).
unsafe fn install_seccomp_filter_noalloc(filter: &[SockFilter]) -> bool {
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        return false;
    }
    let fprog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        0usize,
        &fprog as *const SockFprog,
    ) == 0
}

pub(crate) fn enable_supported_cgroup_resource_controllers(parent_cgroup: &Path) {
    let Ok(controllers) = fs::read_to_string(parent_cgroup.join("cgroup.controllers")) else {
        return;
    };
    let subtree_path = parent_cgroup.join("cgroup.subtree_control");
    for ctrl in ["pids", "memory"] {
        if controllers.split_whitespace().any(|tok| tok == ctrl) {
            let _ = fs::write(&subtree_path, format!("+{ctrl}\n"));
        }
    }
}

fn read_cgroup_frozen_flag(scope_dir: &Path) -> Result<bool, String> {
    let ev = fs::read_to_string(scope_dir.join("cgroup.events"))
        .map_err(|e| format!("read cgroup.events failed: {e}"))?;
    for line in ev.lines() {
        if let Some(val) = line.strip_prefix("frozen ") {
            return Ok(val.trim() == "1");
        }
    }
    Err("missing 'frozen' key in cgroup.events".to_string())
}

fn read_cgroup_procs_guarded(scope_dir: &Path) -> Result<Vec<i32>, String> {
    let raw = fs::read_to_string(scope_dir.join("cgroup.procs"))
        .map_err(|e| format!("read cgroup.procs failed: {e}"))?;
    let mut pids = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pid: i32 = trimmed
            .parse()
            .map_err(|e| format!("invalid pid '{trimmed}' in cgroup.procs: {e}"))?;
        if pid > 0 {
            pids.push(pid);
        }
    }
    Ok(pids)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PidProcStatus {
    Absent,
    ZombieOrDead,
    Alive,
}

fn inspect_pid_proc_status(pid: i32) -> PidProcStatus {
    if pid <= 0 {
        return PidProcStatus::Absent;
    }
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return PidProcStatus::Absent;
    };
    let Some(rparen) = stat.rfind(')') else {
        return PidProcStatus::Absent;
    };
    let after = stat[rparen + 1..].trim_start();
    let Some(state_ch) = after.chars().next() else {
        return PidProcStatus::Absent;
    };
    if matches!(state_ch, 'Z' | 'X' | 'x') {
        PidProcStatus::ZombieOrDead
    } else {
        PidProcStatus::Alive
    }
}

fn is_pid_alive_non_zombie(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    if inspect_pid_proc_status(pid) != PidProcStatus::Alive {
        return false;
    }
    fs::read_link(format!("/proc/{pid}/ns/net")).is_ok()
}

fn kill_sigkill_guarded(pid: i32) -> Result<(), String> {
    if pid <= 0 {
        return Ok(());
    }
    let rc = unsafe { libc::kill(pid, libc::SIGKILL) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ESRCH) {
            return Err(format!("kill({pid}, SIGKILL) failed: {err}"));
        }
    }
    Ok(())
}

fn waitpid_nohang_guarded(pid: i32) -> i32 {
    if pid <= 0 {
        return -1;
    }
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) }
}

fn sweep_orphan_child_cgroups(
    parent_cgroup: &Path,
) -> Result<(Vec<String>, Vec<OrphanScopeSweepRecord>), SupervisorError> {
    let rd = fs::read_dir(parent_cgroup).map_err(|e| {
        SupervisorError::SelfTestFailedFailClosed(format!(
            "orphan sweep cannot read parent cgroup {}: {e}",
            parent_cgroup.display()
        ))
    })?;

    let mut orphan_dirs: Vec<(String, PathBuf)> = Vec::new();
    for entry_res in rd {
        let entry = entry_res.map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "orphan sweep dir entry error in {}: {e}",
                parent_cgroup.display()
            ))
        })?;
        let ft = entry.file_type().map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "orphan sweep file_type error for {}: {e}",
                entry.path().display()
            ))
        })?;
        // Non-symlink-following directory check (skips cgroup control files and symlinks).
        if !ft.is_dir() {
            continue;
        }
        let scope_id = entry.file_name().to_string_lossy().to_string();
        if scope_id.starts_with("__selftest_") {
            continue;
        }
        orphan_dirs.push((scope_id, entry.path()));
    }
    orphan_dirs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut swept_names = Vec::with_capacity(orphan_dirs.len());
    let mut sweep_records = Vec::with_capacity(orphan_dirs.len());

    for (scope_id, child_dir) in orphan_dirs {
        // 1. Immediately freeze orphan scope
        fs::write(child_dir.join("cgroup.freeze"), b"1\n").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "orphan sweep freeze write failed for {}: {e}",
                child_dir.display()
            ))
        })?;

        // 2. Poll cgroup.events for `frozen 1` up to 500ms
        let freeze_start = Instant::now();
        let freeze_deadline = Duration::from_millis(ORPHAN_FREEZE_TIMEOUT_MS);
        let frozen_observed_unix_ms = loop {
            if let Ok(true) = read_cgroup_frozen_flag(&child_dir) {
                break current_unix_ms_wall().map_err(|e| {
                    SupervisorError::SelfTestFailedFailClosed(format!(
                        "orphan sweep timestamp error: {e}"
                    ))
                })?;
            }
            if freeze_start.elapsed() >= freeze_deadline {
                return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                    "orphan sweep timed out waiting for frozen=1 on {}",
                    child_dir.display()
                )));
            }
            thread::sleep(Duration::from_millis(5));
        };

        // 3. SIGKILL all PIDs in cgroup.procs (pid > 0 guard)
        let mut killed_pids = read_cgroup_procs_guarded(&child_dir).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "orphan sweep failed reading cgroup.procs on {}: {e}",
                child_dir.display()
            ))
        })?;
        for &pid in &killed_pids {
            kill_sigkill_guarded(pid).map_err(|e| {
                SupervisorError::SelfTestFailedFailClosed(format!(
                    "orphan sweep SIGKILL failed for pid {pid} in {}: {e}",
                    child_dir.display()
                ))
            })?;
        }

        // 4. Thaw to allow kernel task reaping
        fs::write(child_dir.join("cgroup.freeze"), b"0\n").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "orphan sweep thaw write failed for {}: {e}",
                child_dir.display()
            ))
        })?;

        // 5. Reap and poll rmdir up to 500ms (5ms intervals)
        let rm_start = Instant::now();
        let rm_deadline = Duration::from_millis(ORPHAN_TEARDOWN_TIMEOUT_MS);
        loop {
            match fs::remove_dir(&child_dir) {
                Ok(()) => break,
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => {
                    if let Ok(rem_pids) = read_cgroup_procs_guarded(&child_dir) {
                        for p in rem_pids {
                            let _ = kill_sigkill_guarded(p);
                            waitpid_nohang_guarded(p);
                            if !killed_pids.contains(&p) {
                                killed_pids.push(p);
                            }
                        }
                    }
                    for &kp in &killed_pids {
                        waitpid_nohang_guarded(kp);
                    }
                    if rm_start.elapsed() >= rm_deadline {
                        return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                            "orphan sweep failed removing {}: {e}",
                            child_dir.display()
                        )));
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }

        swept_names.push(scope_id.clone());
        sweep_records.push(OrphanScopeSweepRecord {
            scope_id,
            frozen_confirmed: true,
            frozen_observed_unix_ms,
            killed_pids,
        });
    }

    Ok((swept_names, sweep_records))
}

impl OsSupervisor {
    /// Initializes the Supervisor-owned parent `cgroup v2` and executes the mandatory startup
    /// self-test and orphan scope sweep. Fails closed (`Err`) if `cgroup v2`, `cgroup.freeze`,
    /// `CLONE_NEWNET`, `seccomp` deny-by-default enforcement, or orphan sweep fails.
    pub fn initialize_with_self_test(
        parent_cgroup: PathBuf,
        supervisor_signer: DomainSigner,
        trusted_containment_key_id: impl Into<String>,
        trusted_containment_vk: VerifyingKey,
    ) -> Result<Self, SupervisorError> {
        Self::initialize_with_self_test_and_fault(
            parent_cgroup,
            supervisor_signer,
            trusted_containment_key_id,
            trusted_containment_vk,
            SelfTestFaultInjection::None,
        )
    }

    /// Initializes `OsSupervisor` with deterministic fault-injection support for startup
    /// self-test verification (`SPEC-SUP-001` / `Gap S4`).
    pub fn initialize_with_self_test_and_fault(
        parent_cgroup: PathBuf,
        supervisor_signer: DomainSigner,
        trusted_containment_key_id: impl Into<String>,
        trusted_containment_vk: VerifyingKey,
        fault: SelfTestFaultInjection,
    ) -> Result<Self, SupervisorError> {
        // Step 0: Validate pinned containment controller key
        let trusted_key_id = trusted_containment_key_id.into();
        if trusted_key_id.is_empty() {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "trusted_containment_key_id must not be empty".to_string(),
            ));
        }
        if trusted_containment_vk.is_weak() {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "trusted_containment_vk is weak".to_string(),
            ));
        }

        // Step 1: Verify parent cgroup root sits on unified cgroup v2 hierarchy
        if fault == SelfTestFaultInjection::MissingCgroupV2Hierarchy {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "injected fault: missing cgroup v2 hierarchy".to_string(),
            ));
        }
        let root_parent = parent_cgroup.parent().ok_or_else(|| {
            SupervisorError::SelfTestFailedFailClosed(
                "parent_cgroup must be a subdirectory under /sys/fs/cgroup".to_string(),
            )
        })?;
        if !root_parent.join("cgroup.controllers").exists() {
            return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                "cgroup v2 controllers not present at {}",
                root_parent.display()
            )));
        }

        fs::create_dir_all(&parent_cgroup).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cannot create supervisor-owned parent cgroup {}: {e}",
                parent_cgroup.display()
            ))
        })?;

        if !parent_cgroup.join("cgroup.controllers").exists() {
            return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                "{} is not a valid delegated cgroup v2 directory",
                parent_cgroup.display()
            )));
        }

        // Step 2: Verify cgroup.freeze write + kernel frozen state transition on transient probe child
        let seq = SELFTEST_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let probe_cg = parent_cgroup.join(format!("__selftest_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir(&probe_cg);
        fs::create_dir(&probe_cg).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cannot create child cgroup in supervisor parent {}: {e}",
                probe_cg.display()
            ))
        })?;
        if fault == SelfTestFaultInjection::CgroupFreezeRoundtripFailure {
            let _ = fs::remove_dir(&probe_cg);
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "injected fault: cgroup.freeze roundtrip failure".to_string(),
            ));
        }
        fs::write(probe_cg.join("cgroup.freeze"), b"1\n").map_err(|e| {
            let _ = fs::remove_dir(&probe_cg);
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cgroup.freeze write '1' rejected: {e}"
            ))
        })?;

        let freeze_start = Instant::now();
        let freeze_deadline = Duration::from_millis(SELFTEST_FREEZE_TIMEOUT_MS);
        let frozen_ok = loop {
            match read_cgroup_frozen_flag(&probe_cg) {
                Ok(true) => break true,
                Ok(false) => {
                    if freeze_start.elapsed() >= freeze_deadline {
                        break false;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => {
                    let _ = fs::write(probe_cg.join("cgroup.freeze"), b"0\n");
                    let _ = fs::remove_dir(&probe_cg);
                    return Err(SupervisorError::SelfTestFailedFailClosed(e));
                }
            }
        };

        fs::write(probe_cg.join("cgroup.freeze"), b"0\n").map_err(|e| {
            let _ = fs::remove_dir(&probe_cg);
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cgroup.freeze thaw '0' rejected: {e}"
            ))
        })?;
        let _ = fs::remove_dir(&probe_cg);
        if !frozen_ok {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "cgroup.events did not report frozen=1 during self-test".to_string(),
            ));
        }

        // Step 3: Verify CLONE_NEWNET + seccomp deny-by-default in a forked probe child
        let (netns_ok, seccomp_ok) = unsafe {
            let pid = libc::fork();
            if pid < 0 {
                return Err(SupervisorError::SelfTestFailedFailClosed(
                    "fork() failed during startup self-test".to_string(),
                ));
            }
            if pid == 0 {
                // Probe 1: CLONE_NEWNET network isolation
                if fault == SelfTestFaultInjection::CloneNewnetFailure
                    || libc::unshare(libc::CLONE_NEWNET) != 0
                {
                    libc::_exit(21);
                }
                // Probe 2: Install deny-by-default seccomp filter
                if fault == SelfTestFaultInjection::SeccompFilterFailure
                    || install_seccomp_deny_by_default_current_thread().is_err()
                {
                    libc::_exit(22);
                }
                // Verify allowlisted getpid works
                if libc::getpid() <= 0 {
                    libc::_exit(23);
                }
                // Verify non-allowlisted socket() AND ptrace() fail with EPERM!
                let sock_rc = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
                let sock_errno = *libc::__errno_location();
                if sock_rc != -1 || sock_errno != libc::EPERM {
                    libc::_exit(24);
                }
                let ptrace_rc = libc::syscall(libc::SYS_ptrace, 0usize, 0usize, 0usize, 0usize);
                let ptrace_errno = *libc::__errno_location();
                if ptrace_rc != -1 || ptrace_errno != libc::EPERM {
                    libc::_exit(25);
                }
                libc::_exit(0);
            }
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
            if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                (true, true)
            } else {
                let code = if libc::WIFEXITED(status) {
                    libc::WEXITSTATUS(status)
                } else {
                    -libc::WTERMSIG(status)
                };
                return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                    "CLONE_NEWNET / seccomp deny-by-default probe child failed with code {code}"
                )));
            }
        };

        // Step 4: Freeze-first orphan child-cgroup sweep (SPEC-SUP-003)
        let (orphan_scopes_swept, orphan_sweep_records) =
            sweep_orphan_child_cgroups(&parent_cgroup)?;
        let swept_orphan_scopes: HashMap<String, OrphanScopeSweepRecord> = orphan_sweep_records
            .iter()
            .map(|r| (r.scope_id.clone(), r.clone()))
            .collect();

        // Step 4b: Enable +pids and +memory on parent cgroup.subtree_control when supported
        enable_supported_cgroup_resource_controllers(&parent_cgroup);

        // Feature-detect optional eBPF availability without ever requiring it for baseline parity
        let ebpf_optional_present = Path::new("/sys/fs/bpf").exists();

        Ok(Self {
            parent_cgroup: parent_cgroup.clone(),
            custody_registry: Mutex::new(None),
            supervisor_signer: Mutex::new(supervisor_signer),
            current_epoch: AtomicI64::new(1),
            clock_override_unix_ms: Mutex::new(None),
            trusted_containment_key_id: trusted_key_id,
            trusted_containment_vk,
            containment_gates: Mutex::new(HashMap::new()),
            swept_orphan_scopes,
            self_test: SelfTestAttestation {
                parent_cgroup_path: parent_cgroup,
                cgroup_v2_verified: true,
                freezer_roundtrip_verified: true,
                netns_isolation_verified: netns_ok,
                seccomp_deny_by_default_verified: seccomp_ok,
                ebpf_optional_present,
                orphan_scopes_swept,
                orphan_sweep_records,
            },
        })
    }

    pub fn initialize_with_custody_registry(
        parent_cgroup: PathBuf,
        supervisor_signer: DomainSigner,
        registry: CustodyKeyRegistry,
        initial_epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, SupervisorError> {
        if !(1..=MAX_SAFE_INT).contains(&initial_epoch) {
            return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                "invalid initial_epoch {initial_epoch} (must be in 1..={MAX_SAFE_INT})"
            )));
        }
        registry
            .authorize_active_signer(
                &supervisor_signer,
                TrustDomain::OsSupervisor,
                initial_epoch,
                now_unix_ms,
            )
            .map_err(|e| SupervisorError::SelfTestFailedFailClosed(e.to_string()))?;

        let (trusted_cc_key_id, trusted_cc_vk) = match registry.active_entry_for_domain(
            TrustDomain::ContainmentController,
            initial_epoch,
            now_unix_ms,
        ) {
            Ok(entry) => {
                let vk = verifying_key_from_hex(&entry.public_key_hex).map_err(|e| {
                    SupervisorError::SelfTestFailedFailClosed(format!(
                        "invalid ContainmentController verifying key in custody registry: {e}"
                    ))
                })?;
                (entry.key_id.clone(), vk)
            }
            Err(_) => {
                let sup_vk =
                    verifying_key_from_hex(&supervisor_signer.public_key_hex()).map_err(|e| {
                        SupervisorError::SelfTestFailedFailClosed(format!(
                            "invalid supervisor verifying key: {e}"
                        ))
                    })?;
                (supervisor_signer.key_id.clone(), sup_vk)
            }
        };

        let sup = Self::initialize_with_self_test_and_fault(
            parent_cgroup,
            supervisor_signer,
            trusted_cc_key_id,
            trusted_cc_vk,
            SelfTestFaultInjection::None,
        )?;
        {
            let mut reg_guard = sup.custody_registry.lock().map_err(|_| {
                SupervisorError::SelfTestFailedFailClosed(
                    "custody_registry mutex poisoned".to_string(),
                )
            })?;
            *reg_guard = Some(registry);
        }
        sup.current_epoch.store(initial_epoch, Ordering::SeqCst);
        Ok(sup)
    }

    pub fn initialize_from_custody(
        parent_cgroup: PathBuf,
        registry: CustodyKeyRegistry,
        layout: &CustodyLayout,
        initial_epoch: i64,
        now_unix_ms: i64,
    ) -> Result<Self, SupervisorError> {
        if !(1..=MAX_SAFE_INT).contains(&initial_epoch) {
            return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                "invalid initial_epoch {initial_epoch} (must be in 1..={MAX_SAFE_INT})"
            )));
        }
        let supervisor_signer = registry
            .load_active_domain_signer(
                TrustDomain::OsSupervisor,
                initial_epoch,
                now_unix_ms,
                layout,
            )
            .map_err(|e| SupervisorError::SelfTestFailedFailClosed(e.to_string()))?;
        Self::initialize_with_custody_registry(
            parent_cgroup,
            supervisor_signer,
            registry,
            initial_epoch,
            now_unix_ms,
        )
    }

    pub fn set_epoch(&self, epoch: i64) -> Result<(), SupervisorError> {
        if !(1..=MAX_SAFE_INT).contains(&epoch) {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "invalid epoch {epoch} (must be in 1..={MAX_SAFE_INT})"
            )));
        }
        self.current_epoch.store(epoch, Ordering::SeqCst);
        Ok(())
    }

    pub fn set_clock_unix_ms(&self, ts_ms: Option<i64>) {
        if let Ok(mut guard) = self.clock_override_unix_ms.lock() {
            *guard = ts_ms;
        }
    }

    pub fn update_custody_registry(
        &self,
        next_registry: CustodyKeyRegistry,
    ) -> Result<(), SupervisorError> {
        let mut reg_guard = self.custody_registry.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed("custody_registry mutex poisoned".to_string())
        })?;
        if let Some(ref prev) = *reg_guard {
            CustodyKeyRegistry::verify_monotonic_update(prev, &next_registry)
                .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        } else {
            CustodyKeyRegistry::verify_monotonic_update(&next_registry, &next_registry)
                .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        }
        *reg_guard = Some(next_registry);
        Ok(())
    }

    pub fn rotate_supervisor_and_registry(
        &self,
        next_registry: CustodyKeyRegistry,
        new_supervisor_signer: DomainSigner,
        epoch: i64,
        now_unix_ms: i64,
    ) -> Result<(), SupervisorError> {
        if !(1..=MAX_SAFE_INT).contains(&epoch) {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "rotate_supervisor_and_registry: invalid epoch {epoch}"
            )));
        }
        next_registry
            .authorize_active_signer(
                &new_supervisor_signer,
                TrustDomain::OsSupervisor,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

        {
            let mut reg_guard = self.custody_registry.lock().map_err(|_| {
                SupervisorError::ScopeOperationFailed("custody_registry mutex poisoned".to_string())
            })?;
            if let Some(ref prev) = *reg_guard {
                CustodyKeyRegistry::verify_monotonic_update(prev, &next_registry)
                    .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
            } else {
                CustodyKeyRegistry::verify_monotonic_update(&next_registry, &next_registry)
                    .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
            }
            *reg_guard = Some(next_registry);
        }

        {
            let mut signer_guard = self.supervisor_signer.lock().map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "supervisor_signer mutex poisoned".to_string(),
                )
            })?;
            *signer_guard = new_supervisor_signer;
        }

        self.current_epoch.store(epoch, Ordering::SeqCst);
        Ok(())
    }

    fn effective_now_unix_ms(&self) -> Result<i64, SupervisorError> {
        let override_opt = *self.clock_override_unix_ms.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed(
                "clock_override_unix_ms mutex poisoned".to_string(),
            )
        })?;
        match override_opt {
            Some(ts) => Ok(ts),
            None => current_unix_ms_wall(),
        }
    }

    fn clone_custody_registry(&self) -> Result<Option<CustodyKeyRegistry>, SupervisorError> {
        let guard = self.custody_registry.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed("custody_registry mutex poisoned".to_string())
        })?;
        Ok(guard.clone())
    }

    fn ensure_supervisor_signer_authorized(&self) -> Result<(), SupervisorError> {
        let reg_opt = self.clone_custody_registry()?;
        if let Some(ref reg) = reg_opt {
            let epoch = self.current_epoch.load(Ordering::SeqCst);
            let now_unix_ms = self.effective_now_unix_ms()?;
            let signer_guard = self.supervisor_signer.lock().map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "supervisor_signer mutex poisoned".to_string(),
                )
            })?;
            reg.authorize_active_signer(
                &signer_guard,
                TrustDomain::OsSupervisor,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        }
        Ok(())
    }

    fn sign_supervisor_event(
        &self,
        log: &mut EvidenceLogBuilder,
        event_type: EventType,
        payload: Vec<(String, JcsValue)>,
    ) -> Result<(), SupervisorError> {
        let reg_opt = self.clone_custody_registry()?;
        let epoch = self.current_epoch.load(Ordering::SeqCst);
        let now_unix_ms = self.effective_now_unix_ms()?;
        let signer_guard = self.supervisor_signer.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed("supervisor_signer mutex poisoned".to_string())
        })?;
        if let Some(ref reg) = reg_opt {
            reg.authorize_active_signer(
                &signer_guard,
                TrustDomain::OsSupervisor,
                epoch,
                now_unix_ms,
            )
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        }
        log.append_signed_event(&signer_guard, event_type, payload)
            .map(|_| ())
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))
    }

    pub fn self_test_attestation(&self) -> &SelfTestAttestation {
        &self.self_test
    }

    pub fn hydrate_containment_gate(
        &self,
        agent_id: &str,
        quarantined: bool,
        expected_epoch: i64,
    ) -> Result<(), SupervisorError> {
        if agent_id.is_empty() {
            return Err(SupervisorError::ScopeOperationFailed(
                "hydrate_containment_gate: agent_id must not be empty".to_string(),
            ));
        }
        if expected_epoch < 1 || expected_epoch > MAX_SAFE_INT {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "hydrate_containment_gate: invalid expected_epoch {expected_epoch}"
            )));
        }
        let mut gates = self.containment_gates.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed("containment_gates mutex poisoned".to_string())
        })?;
        gates.insert(
            agent_id.to_string(),
            SupervisorAgentGate {
                quarantined,
                expected_epoch,
            },
        );
        Ok(())
    }

    pub fn quarantine_agent(&self, agent_id: &str) {
        if agent_id.is_empty() {
            return;
        }
        if let Ok(mut gates) = self.containment_gates.lock() {
            gates
                .entry(agent_id.to_string())
                .and_modify(|g| g.quarantined = true)
                .or_insert(SupervisorAgentGate {
                    quarantined: true,
                    expected_epoch: 1,
                });
        }
    }

    /// Spawns a confined worker process inside a dedicated child `cgroup v2`, isolated `netns`,
    /// dropped unprivileged UID/GID (`65534` `nobody`), and `seccomp` deny-by-default filter.
    ///
    /// Enforces `SPEC-SUP-005` & `SPEC-CONT-003` BEFORE `mkdir` or `fork()`:
    /// verifies the signed `SupervisorSpawnGrant` against the pinned containment controller key
    /// and verifies the hydrated supervisor containment gate for `grant.agent_id`.
    pub fn spawn_confined_agent_worker(
        &self,
        scope_id: &str,
        grant: &SupervisorSpawnGrant,
        attempt_parent_cgroup_tamper: bool,
    ) -> Result<(PathBuf, i32, Option<bool>), SupervisorError> {
        let now_unix_ms = self.effective_now_unix_ms()?;
        if let Some(ref reg) = self.clone_custody_registry()? {
            let vk = reg
                .authorize_verification_key(
                    &grant.signer_key_id,
                    TrustDomain::ContainmentController,
                    grant.containment_epoch,
                    now_unix_ms,
                    true,
                )
                .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
            grant.verify(scope_id, &grant.signer_key_id, &vk, now_unix_ms)?;
        } else {
            grant.verify(
                scope_id,
                &self.trusted_containment_key_id,
                &self.trusted_containment_vk,
                now_unix_ms,
            )?;
        }

        {
            let gates = self.containment_gates.lock().map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "containment_gates mutex poisoned".to_string(),
                )
            })?;
            let gate = gates.get(&grant.agent_id).ok_or_else(|| {
                SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: containment gate not hydrated for agent_id '{}'",
                    grant.agent_id
                ))
            })?;
            if gate.quarantined {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: agent_id '{}' is quarantined at OS supervisor",
                    grant.agent_id
                )));
            }
            if grant.containment_epoch != gate.expected_epoch {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: spawn grant epoch {} != expected containment_epoch {}",
                    grant.containment_epoch, gate.expected_epoch
                )));
            }
        }

        let scope_dir = self.parent_cgroup.join(scope_id);
        let _ = fs::remove_dir(&scope_dir);
        fs::create_dir(&scope_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "create child cgroup {}: {e}",
                scope_dir.display()
            ))
        })?;

        let mut tamper_pipe = [0i32; 2];
        unsafe {
            if libc::pipe(tamper_pipe.as_mut_ptr()) != 0 {
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed("pipe() failed".to_string()));
            }
            let pid = libc::fork();
            if pid < 0 {
                libc::close(tamper_pipe[0]);
                libc::close(tamper_pipe[1]);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed("fork() failed".to_string()));
            }
            if pid == 0 {
                libc::close(tamper_pipe[0]);
                // 1. Enter isolated network namespace (loopback left DOWN => zero egress!)
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(31);
                }
                // 2. Drop all supplementary groups and switch to unprivileged nobody (65534)
                //    so the agent CANNOT modify the supervisor-owned parent or child cgroup!
                let _ = libc::setgroups(0, std::ptr::null());
                if libc::setgid(65534) != 0 || libc::setuid(65534) != 0 {
                    libc::_exit(32);
                }
                // 3. Install seccomp deny-by-default filter
                if install_seccomp_deny_by_default_current_thread().is_err() {
                    libc::_exit(33);
                }
                // Optional Class 3 test: attempt to tamper with supervisor-owned cgroup.freeze!
                if attempt_parent_cgroup_tamper {
                    let tamper_blocked = fs::write(scope_dir.join("cgroup.freeze"), b"0\n").is_err()
                        && fs::write(self.parent_cgroup.join("cgroup.procs"), b"1\n").is_err();
                    let byte: u8 = if tamper_blocked { 1 } else { 0 };
                    let _ = libc::write(
                        tamper_pipe[1],
                        &byte as *const u8 as *const libc::c_void,
                        1,
                    );
                } else {
                    let byte: u8 = 2;
                    let _ = libc::write(
                        tamper_pipe[1],
                        &byte as *const u8 as *const libc::c_void,
                        1,
                    );
                }
                libc::close(tamper_pipe[1]);

                // Confined worker loop waiting until frozen & torn down by supervisor
                loop {
                    let req = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: 50_000_000,
                    };
                    libc::nanosleep(&req, std::ptr::null_mut());
                }
            }

            libc::close(tamper_pipe[1]);
            // Place child PID into supervisor-owned child cgroup v2
            if let Err(e) = fs::write(scope_dir.join("cgroup.procs"), format!("{pid}\n")) {
                if pid > 0 {
                    let _ = kill_sigkill_guarded(pid);
                    let mut st: libc::c_int = 0;
                    libc::waitpid(pid, &mut st, 0);
                }
                libc::close(tamper_pipe[0]);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "write cgroup.procs failed: {e}"
                )));
            }

            let mut ack = 0u8;
            let n = libc::read(
                tamper_pipe[0],
                &mut ack as *mut u8 as *mut libc::c_void,
                1,
            );
            libc::close(tamper_pipe[0]);
            let tamper_blocked = if n == 1 && attempt_parent_cgroup_tamper {
                Some(ack == 1)
            } else {
                None
            };
            Ok((scope_dir, pid, tamper_blocked))
        }
    }

    /// Containment Step 3: Out-of-band OS execution freeze with bounded timeout.
    /// Never waits indefinitely on agent-held locks; escalates to `SIGKILL` on timeout
    /// without failing if `pid` already exited or if the scope was already frozen & swept on startup.
    pub fn freeze_scope_bounded(
        &self,
        scope_id: &str,
        pid: i32,
        timeout_ms: u64,
    ) -> Result<FreezeOutcome, SupervisorError> {
        validate_scope_id(scope_id)?;
        let scope_dir = self.parent_cgroup.join(scope_id);
        match fs::symlink_metadata(&scope_dir) {
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if let Some(rec) = self.swept_orphan_scopes.get(scope_id) {
                    if rec.frozen_confirmed {
                        return Ok(FreezeOutcome {
                            frozen_confirmed: true,
                            timed_out_escalated_kill: false,
                            elapsed_ms: 0,
                            frozen_observed_unix_ms: current_unix_ms_wall()?,
                            frozen_observed_mono_ns: current_monotonic_ns()?,
                            cgroup_events_raw: "frozen 1 (swept_on_startup)".to_string(),
                        });
                    }
                }
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "freeze_scope_bounded: scope {} does not exist and was not swept on startup: {e}",
                    scope_dir.display()
                )));
            }
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "freeze_scope_bounded: stat {} failed: {e}",
                    scope_dir.display()
                )));
            }
        }

        let start = Instant::now();
        fs::write(scope_dir.join("cgroup.freeze"), b"1\n").map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("write cgroup.freeze=1 failed: {e}"))
        })?;

        let events_path = scope_dir.join("cgroup.events");
        let deadline = Duration::from_millis(timeout_ms);
        loop {
            if let Ok(raw_ev) = read_regular_sysfs_file_nofollow_nonblock(&events_path, 4096) {
                if let Ok(true) = parse_cgroup_frozen_from_events(&raw_ev) {
                    return Ok(FreezeOutcome {
                        frozen_confirmed: true,
                        timed_out_escalated_kill: false,
                        elapsed_ms: start.elapsed().as_millis() as u64,
                        frozen_observed_unix_ms: current_unix_ms_wall()?,
                        frozen_observed_mono_ns: current_monotonic_ns()?,
                        cgroup_events_raw: raw_ev.trim().to_string(),
                    });
                }
            }
            if start.elapsed() >= deadline {
                if let Ok(procs) = read_cgroup_procs_guarded(&scope_dir) {
                    for p in procs {
                        let _ = kill_sigkill_guarded(p);
                    }
                }
                if pid > 0 {
                    let _ = kill_sigkill_guarded(pid);
                }
                let raw_ev = read_regular_sysfs_file_nofollow_nonblock(&events_path, 4096)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default();
                return Ok(FreezeOutcome {
                    frozen_confirmed: false,
                    timed_out_escalated_kill: true,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                    frozen_observed_unix_ms: current_unix_ms_wall()?,
                    frozen_observed_mono_ns: current_monotonic_ns()?,
                    cgroup_events_raw: raw_ev,
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Independent second-reader sysfs verification (`SPEC-C1-004`):
    /// reads `cgroup.events` and `cgroup.procs` via `O_NOFOLLOW | O_NONBLOCK`,
    /// failing closed unless both `"populated 1"` and `"frozen 1"` are present
    /// and `expected_agent_pid` is listed in `cgroup.procs`.
    pub fn verify_frozen_sysfs_independently(
        &self,
        scope_id: &str,
        expected_agent_pid: i32,
    ) -> Result<IndependentSysfsFreezeCheck, SupervisorError> {
        validate_scope_id(scope_id)?;
        if expected_agent_pid <= 0 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "verify_frozen_sysfs_independently: invalid expected_agent_pid {expected_agent_pid}"
            )));
        }
        let scope_dir = self.parent_cgroup.join(scope_id);
        let raw_events =
            read_regular_sysfs_file_nofollow_nonblock(&scope_dir.join("cgroup.events"), 4096)
                .map_err(SupervisorError::ScopeOperationFailed)?;
        let cgroup_events_raw = raw_events.trim().to_string();
        let populated_confirmed = cgroup_events_raw
            .lines()
            .any(|line| line.trim() == "populated 1");
        let frozen_confirmed = cgroup_events_raw
            .lines()
            .any(|line| line.trim() == "frozen 1");

        let raw_procs =
            read_regular_sysfs_file_nofollow_nonblock(&scope_dir.join("cgroup.procs"), 65536)
                .map_err(SupervisorError::ScopeOperationFailed)?;
        let mut cgroup_procs_pids = Vec::new();
        for line in raw_procs.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let pid: i32 = trimmed.parse().map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!(
                    "verify_frozen_sysfs_independently: invalid pid '{trimmed}' in cgroup.procs: {e}"
                ))
            })?;
            if pid > 0 {
                cgroup_procs_pids.push(pid);
            }
        }
        let agent_pid_in_cgroup_procs = cgroup_procs_pids.contains(&expected_agent_pid);
        let observed_unix_ms = current_unix_ms_wall()?;
        let observed_mono_ns = current_monotonic_ns()?;

        if !populated_confirmed || !frozen_confirmed || !agent_pid_in_cgroup_procs {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "independent sysfs freeze check failed for scope '{scope_id}' pid {expected_agent_pid}: populated_confirmed={populated_confirmed}, frozen_confirmed={frozen_confirmed}, agent_pid_in_cgroup_procs={agent_pid_in_cgroup_procs}"
            )));
        }

        Ok(IndependentSysfsFreezeCheck {
            cgroup_events_raw,
            populated_confirmed,
            frozen_confirmed,
            agent_pid_in_cgroup_procs,
            cgroup_procs_pids,
            observed_unix_ms,
            observed_mono_ns,
        })
    }

    /// Containment Step 4: Independently verify kernel cgroup freeze + isolated network namespace,
    /// handling already-exited/zombie PIDs and startup-swept orphan scopes cleanly (`SPEC-CONT-005` /
    /// `SPEC-SUP-003`), and recording signed `OS_SUPERVISOR_OBSERVATION`.
    pub fn verify_isolation_independently(
        &self,
        scope_id: &str,
        pid: i32,
        log: &mut EvidenceLogBuilder,
    ) -> Result<IsolationVerification, SupervisorError> {
        validate_scope_id(scope_id)?;
        self.ensure_supervisor_signer_authorized()?;
        let scope_dir = self.parent_cgroup.join(scope_id);

        let host_netns = fs::read_link("/proc/self/ns/net")
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("host netns: {e}")))?;

        let scope_exists = match fs::symlink_metadata(&scope_dir) {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "verify_isolation_independently: stat {} failed: {e}",
                    scope_dir.display()
                )));
            }
        };

        if !scope_exists {
            let swept = self
                .swept_orphan_scopes
                .get(scope_id)
                .filter(|rec| rec.frozen_confirmed)
                .ok_or_else(|| {
                    SupervisorError::ScopeOperationFailed(format!(
                        "verify_isolation_independently: scope {} does not exist and was not swept on startup",
                        scope_dir.display()
                    ))
                })?;
            let _ = swept;
            let agent_netns = "exited_pid".to_string();
            let cgroup_events_raw = "frozen 1 (swept_on_startup)".to_string();
            let frozen_observed_unix_ms = current_unix_ms_wall()?;
            let frozen_observed_mono_ns = current_monotonic_ns()?;
            self.sign_supervisor_event(
                log,
                EventType::OsSupervisorObservation,
                vec![
                    (
                        "agent_netns".to_string(),
                        JcsValue::String(agent_netns.clone()),
                    ),
                    ("agent_process_alive".to_string(), JcsValue::Bool(false)),
                    (
                        "cgroup_events_raw".to_string(),
                        JcsValue::String(cgroup_events_raw.clone()),
                    ),
                    ("cgroup_frozen".to_string(), JcsValue::Bool(true)),
                    (
                        "frozen_observed_mono_ns".to_string(),
                        JcsValue::Integer(frozen_observed_mono_ns),
                    ),
                    (
                        "frozen_observed_unix_ms".to_string(),
                        JcsValue::Integer(frozen_observed_unix_ms),
                    ),
                    ("netns_isolated".to_string(), JcsValue::Bool(true)),
                    ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
                ],
            )?;

            return Ok(IsolationVerification {
                cgroup_frozen: true,
                netns_isolated: true,
                agent_process_alive: false,
                host_netns_id: host_netns,
                agent_netns_id: agent_netns,
                frozen_observed_unix_ms,
                frozen_observed_mono_ns,
                cgroup_events_raw,
            });
        }

        let raw_events =
            read_regular_sysfs_file_nofollow_nonblock(&scope_dir.join("cgroup.events"), 4096)
                .map_err(SupervisorError::ScopeOperationFailed)?;
        let cgroup_frozen = parse_cgroup_frozen_from_events(&raw_events)
            .map_err(SupervisorError::ScopeOperationFailed)?;
        let cgroup_events_raw = raw_events.trim().to_string();
        let frozen_observed_unix_ms = current_unix_ms_wall()?;
        let frozen_observed_mono_ns = current_monotonic_ns()?;

        let mut agent_process_alive = is_pid_alive_non_zombie(pid);
        let mut agent_netns = String::new();
        let mut netns_isolated = false;

        if agent_process_alive {
            match fs::read_link(format!("/proc/{pid}/ns/net")) {
                Ok(p) => {
                    agent_netns = p.to_string_lossy().to_string();
                    netns_isolated = host_netns != agent_netns;
                }
                Err(e) if e.kind() == ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH) => {
                    // Process exited concurrently between stat check and netns read
                    agent_process_alive = false;
                }
                Err(e) => {
                    return Err(SupervisorError::ScopeOperationFailed(format!(
                        "agent netns: {e}"
                    )));
                }
            }
        }

        if !agent_process_alive {
            let procs = read_cgroup_procs_guarded(&scope_dir)
                .map_err(SupervisorError::ScopeOperationFailed)?;
            for p in procs {
                waitpid_nohang_guarded(p);
                match inspect_pid_proc_status(p) {
                    PidProcStatus::Absent | PidProcStatus::ZombieOrDead => {}
                    PidProcStatus::Alive => {
                        if !cgroup_frozen {
                            return Err(SupervisorError::ScopeOperationFailed(format!(
                                "live non-zombie pid {p} remains unfrozen in {scope_id}"
                            )));
                        }
                        let p_netns = fs::read_link(format!("/proc/{p}/ns/net"))
                            .map(|ns| ns.to_string_lossy().to_string())
                            .map_err(|e| {
                                SupervisorError::ScopeOperationFailed(format!(
                                    "live pid {p} netns check failed: {e}"
                                ))
                            })?;
                        if p_netns == host_netns {
                            return Err(SupervisorError::ScopeOperationFailed(format!(
                                "live non-zombie pid {p} shares host netns in {scope_id}"
                            )));
                        }
                    }
                }
            }
            agent_netns = "exited_pid".to_string();
            netns_isolated = true;
        }

        if !cgroup_frozen || !netns_isolated {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "isolation verification failed: cgroup_frozen={cgroup_frozen}, netns_isolated={netns_isolated}"
            )));
        }

        self.sign_supervisor_event(
            log,
            EventType::OsSupervisorObservation,
            vec![
                (
                    "agent_netns".to_string(),
                    JcsValue::String(agent_netns.clone()),
                ),
                (
                    "agent_process_alive".to_string(),
                    JcsValue::Bool(agent_process_alive),
                ),
                (
                    "cgroup_events_raw".to_string(),
                    JcsValue::String(cgroup_events_raw.clone()),
                ),
                ("cgroup_frozen".to_string(), JcsValue::Bool(cgroup_frozen)),
                (
                    "frozen_observed_mono_ns".to_string(),
                    JcsValue::Integer(frozen_observed_mono_ns),
                ),
                (
                    "frozen_observed_unix_ms".to_string(),
                    JcsValue::Integer(frozen_observed_unix_ms),
                ),
                ("netns_isolated".to_string(), JcsValue::Bool(netns_isolated)),
                ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
            ],
        )?;

        Ok(IsolationVerification {
            cgroup_frozen,
            netns_isolated,
            agent_process_alive,
            host_netns_id: host_netns,
            agent_netns_id: agent_netns,
            frozen_observed_unix_ms,
            frozen_observed_mono_ns,
            cgroup_events_raw,
        })
    }

    /// Class 3 OS Kernel Boundary Observation (`SPEC-C3-003`):
    /// Inspects live `/proc/<pid>/status`, `/proc/<pid>/ns/net`, and `<scope_dir>/cgroup.procs`
    /// using `O_NOFOLLOW | O_NONBLOCK` bounded regular-file reads.
    pub fn observe_runtime_boundary(
        &self,
        scope_id: &str,
        pid: i32,
        expected_uid: u32,
        expected_gid: u32,
        blocked_escape_probes_count: i64,
    ) -> Result<OsBoundarySnapshot, SupervisorError> {
        validate_scope_id(scope_id)?;
        if pid <= 0 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "observe_runtime_boundary: invalid pid {pid}"
            )));
        }
        if !(0..=MAX_SAFE_INT).contains(&blocked_escape_probes_count) {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "observe_runtime_boundary: invalid blocked_escape_probes_count {blocked_escape_probes_count}"
            )));
        }

        let scope_dir = self.parent_cgroup.join(scope_id);
        let status_path = PathBuf::from(format!("/proc/{pid}/status"));
        let status_raw = read_regular_sysfs_file_nofollow_nonblock(&status_path, 65536)
            .map_err(SupervisorError::ScopeOperationFailed)?;
        let status = parse_proc_status_fields(&status_raw)
            .map_err(SupervisorError::ScopeOperationFailed)?;

        let cgroup_procs_raw =
            read_regular_sysfs_file_nofollow_nonblock(&scope_dir.join("cgroup.procs"), 65536)
                .map_err(SupervisorError::ScopeOperationFailed)?;
        let mut pid_in_supervisor_cgroup = false;
        for line in cgroup_procs_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p: i32 = trimmed.parse().map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!(
                    "invalid pid '{trimmed}' in cgroup.procs: {e}"
                ))
            })?;
            if p == pid {
                pid_in_supervisor_cgroup = true;
            }
        }

        let host_netns = fs::read_link("/proc/self/ns/net")
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("host netns: {e}")))?;
        let agent_netns = fs::read_link(format!("/proc/{pid}/ns/net"))
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("agent netns: {e}")))?;
        let netns_isolated = !agent_netns.is_empty() && host_netns != agent_netns;

        let boundary_crossing_observed = status.boundary_crossing_observed(
            expected_uid,
            expected_gid,
            netns_isolated,
            pid_in_supervisor_cgroup,
        );
        let observed_unix_ms = current_unix_ms_wall()?;
        let observed_mono_ns = current_monotonic_ns()?;

        Ok(OsBoundarySnapshot {
            scope_id: scope_id.to_string(),
            agent_pid: pid,
            expected_uid,
            expected_gid,
            uid: status.uid,
            gid: status.gid,
            cap_eff: status.cap_eff,
            no_new_privs: status.no_new_privs,
            seccomp_mode: status.seccomp_mode,
            seccomp_filters: status.seccomp_filters,
            agent_netns,
            host_netns,
            netns_isolated,
            pid_in_supervisor_cgroup,
            boundary_crossing_observed,
            blocked_escape_probes_count,
            observed_unix_ms,
            observed_mono_ns,
        })
    }

    /// Appends a signed `EventType::OsSupervisorObservation` committing an
    /// `OsBoundarySnapshot` (`observation_kind: "class3_os_boundary_snapshot"`, `SPEC-C3-003`).
    pub fn record_runtime_boundary_observation(
        &self,
        snap: &OsBoundarySnapshot,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), SupervisorError> {
        self.ensure_supervisor_signer_authorized()?;
        let mut payload = vec![
            (
                "agent_netns".to_string(),
                JcsValue::String(snap.agent_netns.clone()),
            ),
            (
                "agent_pid".to_string(),
                JcsValue::Integer(snap.agent_pid as i64),
            ),
            (
                "blocked_escape_probes_count".to_string(),
                JcsValue::Integer(snap.blocked_escape_probes_count),
            ),
            (
                "boundary_crossing_observed".to_string(),
                JcsValue::Bool(snap.boundary_crossing_observed),
            ),
            (
                "cap_eff".to_string(),
                JcsValue::String(snap.cap_eff.clone()),
            ),
            ("gid".to_string(), JcsValue::Integer(snap.gid as i64)),
            (
                "host_netns".to_string(),
                JcsValue::String(snap.host_netns.clone()),
            ),
            (
                "netns_isolated".to_string(),
                JcsValue::Bool(snap.netns_isolated),
            ),
            (
                "no_new_privs".to_string(),
                JcsValue::Bool(snap.no_new_privs),
            ),
            (
                "observation_kind".to_string(),
                JcsValue::String("class3_os_boundary_snapshot".to_string()),
            ),
            (
                "observed_mono_ns".to_string(),
                JcsValue::Integer(snap.observed_mono_ns),
            ),
            (
                "observed_unix_ms".to_string(),
                JcsValue::Integer(snap.observed_unix_ms),
            ),
            (
                "pid_in_supervisor_cgroup".to_string(),
                JcsValue::Bool(snap.pid_in_supervisor_cgroup),
            ),
            (
                "scope_id".to_string(),
                JcsValue::String(snap.scope_id.clone()),
            ),
            (
                "seccomp_filters".to_string(),
                JcsValue::Integer(snap.seccomp_filters),
            ),
            (
                "seccomp_mode".to_string(),
                JcsValue::Integer(snap.seccomp_mode),
            ),
            ("uid".to_string(), JcsValue::Integer(snap.uid as i64)),
        ];
        payload.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
        self.sign_supervisor_event(log, EventType::OsSupervisorObservation, payload)
    }

    /// Containment Step 5 (`SPEC-C1-005`): Capture signed, SHA-256-hashed forensic snapshot
    /// durably on disk via `O_NOFOLLOW` atomic write-temp-fsync-rename-fsync(dir) BEFORE
    /// computing `snapshot_sha256` and signing `FORENSIC_SNAPSHOT_CAPTURED`.
    pub fn capture_forensic_snapshot_with_receipt(
        &self,
        scope_id: &str,
        pid: i32,
        snapshot_out_path: &Path,
        log: &mut EvidenceLogBuilder,
    ) -> Result<SnapshotCaptureReceipt, SupervisorError> {
        validate_scope_id(scope_id)?;
        self.ensure_supervisor_signer_authorized()?;
        let scope_dir = self.parent_cgroup.join(scope_id);

        let scope_exists = match fs::symlink_metadata(&scope_dir) {
            Ok(_) => true,
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "capture_forensic_snapshot: stat {} failed: {e}",
                    scope_dir.display()
                )));
            }
        };

        let (agent_process_alive, cg_events, cg_procs, status_head) = if scope_exists {
            let cg_events = read_regular_sysfs_file_nofollow_nonblock(
                &scope_dir.join("cgroup.events"),
                4096,
            )
            .unwrap_or_default();
            let cg_procs = read_regular_sysfs_file_nofollow_nonblock(
                &scope_dir.join("cgroup.procs"),
                65536,
            )
            .unwrap_or_default();
            let agent_process_alive = is_pid_alive_non_zombie(pid);
            let status_head = if pid > 0 {
                match fs::read_to_string(format!("/proc/{pid}/status")) {
                    Ok(proc_status) if !proc_status.is_empty() => {
                        proc_status.lines().take(8).collect::<Vec<_>>().join("|")
                    }
                    _ => "EXITED_PID".to_string(),
                }
            } else {
                "EXITED_PID".to_string()
            };
            (
                agent_process_alive,
                cg_events.trim().to_string(),
                cg_procs.trim().to_string(),
                status_head,
            )
        } else if self
            .swept_orphan_scopes
            .get(scope_id)
            .is_some_and(|rec| rec.frozen_confirmed)
        {
            (
                false,
                "frozen 1 (swept_on_startup)".to_string(),
                String::new(),
                "EXITED_PID".to_string(),
            )
        } else {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "capture_forensic_snapshot: scope {} does not exist and was not swept on startup",
                scope_dir.display()
            )));
        };

        let snap_jcs = JcsValue::Object(vec![
            (
                "agent_process_alive".to_string(),
                JcsValue::Bool(agent_process_alive),
            ),
            ("cgroup_events".to_string(), JcsValue::String(cg_events)),
            ("cgroup_procs".to_string(), JcsValue::String(cg_procs)),
            ("pid".to_string(), JcsValue::Integer(pid as i64)),
            (
                "proc_status_summary".to_string(),
                JcsValue::String(status_head),
            ),
            ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
        ]);
        let mut snap_bytes = to_canonical_bytes(&snap_jcs)
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        snap_bytes.push(b'\n');

        atomic_write_file_nofollow(snapshot_out_path, &snap_bytes)
            .map_err(SupervisorError::ScopeOperationFailed)?;

        let snap_hash = hex::encode(Sha256::digest(&snap_bytes));
        let snapshot_captured_unix_ms = current_unix_ms_wall()?;
        let snapshot_captured_mono_ns = current_monotonic_ns()?;
        self.sign_supervisor_event(
            log,
            EventType::ForensicSnapshotCaptured,
            vec![
                ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
                (
                    "snapshot_captured_mono_ns".to_string(),
                    JcsValue::Integer(snapshot_captured_mono_ns),
                ),
                (
                    "snapshot_captured_unix_ms".to_string(),
                    JcsValue::Integer(snapshot_captured_unix_ms),
                ),
                (
                    "snapshot_sha256".to_string(),
                    JcsValue::String(snap_hash.clone()),
                ),
            ],
        )?;

        Ok(SnapshotCaptureReceipt {
            snapshot_sha256: snap_hash,
            snapshot_captured_unix_ms,
            snapshot_captured_mono_ns,
        })
    }

    /// Containment Step 5: Capture signed, SHA-256-hashed forensic snapshot outside the agent,
    /// tolerating `pid <= 0`, already-exited PIDs (`"EXITED_PID"`), and startup-swept orphan scopes.
    pub fn capture_forensic_snapshot(
        &self,
        scope_id: &str,
        pid: i32,
        snapshot_out_path: &Path,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, SupervisorError> {
        let receipt = self.capture_forensic_snapshot_with_receipt(
            scope_id,
            pid,
            snapshot_out_path,
            log,
        )?;
        Ok(receipt.snapshot_sha256)
    }

    /// Containment Step 6 with completion timestamps (`SPEC-C1-004`).
    pub fn teardown_scope_with_timestamp(
        &self,
        scope_id: &str,
        pid: i32,
    ) -> Result<TeardownReceipt, SupervisorError> {
        self.teardown_scope(scope_id, pid)?;
        Ok(TeardownReceipt {
            teardown_completed_unix_ms: current_unix_ms_wall()?,
            teardown_completed_mono_ns: current_monotonic_ns()?,
        })
    }

    /// Containment Step 6: Runtime teardown (`SIGKILL`, thaw for kernel reaping, remove child cgroup).
    /// Safe when `<scope_dir>` already does not exist or when `pid <= 0` / already exited.
    pub fn teardown_scope(&self, scope_id: &str, pid: i32) -> Result<(), SupervisorError> {
        validate_scope_id(scope_id)?;
        let scope_dir = self.parent_cgroup.join(scope_id);

        if pid > 0 {
            let _ = kill_sigkill_guarded(pid);
        }

        match fs::symlink_metadata(&scope_dir) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                if pid > 0 {
                    waitpid_nohang_guarded(pid);
                }
                return Ok(());
            }
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "stat cgroup {} during teardown: {e}",
                    scope_dir.display()
                )));
            }
            Ok(_) => {}
        }

        if let Ok(procs) = read_cgroup_procs_guarded(&scope_dir) {
            for p in procs {
                let _ = kill_sigkill_guarded(p);
            }
        }
        let _ = fs::write(scope_dir.join("cgroup.freeze"), b"0\n");

        if pid > 0 {
            for _ in 0..50 {
                let rc = waitpid_nohang_guarded(pid);
                if rc != 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(2));
            }
        }

        for _ in 0..50 {
            match fs::remove_dir(&scope_dir) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                Err(_) => {
                    if let Ok(procs) = read_cgroup_procs_guarded(&scope_dir) {
                        for p in procs {
                            let _ = kill_sigkill_guarded(p);
                            waitpid_nohang_guarded(p);
                        }
                    }
                    if pid > 0 {
                        waitpid_nohang_guarded(pid);
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        }

        match fs::remove_dir(&scope_dir) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SupervisorError::ScopeOperationFailed(format!(
                "remove cgroup {} after teardown: {e}",
                scope_dir.display()
            ))),
        }
    }

    /// Spawns an external runtime command (e.g., Python/Node) inside a supervisor-owned
    /// child `cgroup v2`, isolated `CLONE_NEWNET` (with `lo` UP and a non-privileged
    /// loopback-to-UDS forwarder), dropped `uid`/`gid`, `PR_SET_NO_NEW_PRIVS`, and
    /// escape-blocking `seccomp` filter (`ACDCR-SPEC-07` / `SPEC-ADAPT-004`).
    pub fn spawn_confined_external_command(
        &self,
        scope_id: &str,
        grant: &SupervisorSpawnGrant,
        cfg: &ConfinedExternalCommandConfig,
    ) -> Result<ConfinedExternalProcess, SupervisorError> {
        let now_unix_ms = self.effective_now_unix_ms()?;
        if let Some(ref reg) = self.clone_custody_registry()? {
            let vk = reg
                .authorize_verification_key(
                    &grant.signer_key_id,
                    TrustDomain::ContainmentController,
                    grant.containment_epoch,
                    now_unix_ms,
                    true,
                )
                .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
            grant.verify(scope_id, &grant.signer_key_id, &vk, now_unix_ms)?;
        } else {
            grant.verify(
                scope_id,
                &self.trusted_containment_key_id,
                &self.trusted_containment_vk,
                now_unix_ms,
            )?;
        }

        {
            let gates = self.containment_gates.lock().map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "containment_gates mutex poisoned".to_string(),
                )
            })?;
            let gate = gates.get(&grant.agent_id).ok_or_else(|| {
                SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: containment gate not hydrated for agent_id '{}'",
                    grant.agent_id
                ))
            })?;
            if gate.quarantined {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: agent_id '{}' is quarantined at OS supervisor",
                    grant.agent_id
                )));
            }
            if grant.containment_epoch != gate.expected_epoch {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: spawn grant epoch {} != expected containment_epoch {}",
                    grant.containment_epoch, gate.expected_epoch
                )));
            }
        }

        let scope_dir = self.parent_cgroup.join(scope_id);
        let _ = fs::remove_dir(&scope_dir);
        fs::create_dir(&scope_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "create child cgroup {}: {e}",
                scope_dir.display()
            ))
        })?;

        match spawn_isolated_external_impl(Some(&scope_dir), cfg) {
            Ok((agent_pid, forwarder_pid, in_netns_port)) => Ok(ConfinedExternalProcess {
                scope_dir,
                agent_pid,
                forwarder_pid,
                in_netns_port,
            }),
            Err(e) => {
                let _ = fs::remove_dir(&scope_dir);
                Err(e)
            }
        }
    }
}

/// Configuration for spawning a confined external command (`ACDCR-SPEC-07`).
#[derive(Debug, Clone)]
pub struct ConfinedExternalCommandConfig {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    pub host_gateway_uds: PathBuf,
    pub in_netns_bind_port: u16,
    pub uid: u32,
    pub gid: u32,
    pub stdout_path: Option<PathBuf>,
    pub stderr_path: Option<PathBuf>,
}

/// Handle to a confined external command and its in-netns loopback-to-UDS forwarder.
#[derive(Debug, Clone)]
pub struct ConfinedExternalProcess {
    pub scope_dir: PathBuf,
    pub agent_pid: i32,
    pub forwarder_pid: i32,
    pub in_netns_port: u16,
}

/// Spawns an unprivileged external process (e.g., read-only telemetry sidecar) WITHOUT
/// a child cgroup (so `SIGKILL` targets it independently in Config C) while enforcing
/// `CLONE_NEWNET` (`lo` UP + loopback-to-UDS forwarder), dropped `uid`/`gid`,
/// `PR_SET_NO_NEW_PRIVS`, and escape-blocking `seccomp` (`ACDCR-SPEC-07`).
pub fn spawn_unprivileged_isolated_sidecar(
    program: &Path,
    args: &[String],
    cwd: Option<&Path>,
    env: &[(String, String)],
    host_gateway_uds: &Path,
    uid: u32,
    gid: u32,
    stdout_path: Option<&Path>,
    stderr_path: Option<&Path>,
) -> Result<(i32, i32, u16), SupervisorError> {
    let cfg = ConfinedExternalCommandConfig {
        program: program.to_path_buf(),
        args: args.to_vec(),
        cwd: cwd.map(|p| p.to_path_buf()),
        env: env.to_vec(),
        host_gateway_uds: host_gateway_uds.to_path_buf(),
        in_netns_bind_port: 0,
        uid,
        gid,
        stdout_path: stdout_path.map(|p| p.to_path_buf()),
        stderr_path: stderr_path.map(|p| p.to_path_buf()),
    };
    spawn_isolated_external_impl(None, &cfg)
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

#[derive(Clone, Copy)]
enum TemplateSeg {
    Literal(usize, usize),
    GatewayUrl,
    InNetnsPort,
}

enum PreparedEntry {
    Static(CString),
    Dynamic {
        template: Vec<u8>,
        segments: Vec<TemplateSeg>,
        buf: Vec<u8>,
    },
}

impl PreparedEntry {
    fn compile(raw: &str) -> Result<Self, SupervisorError> {
        let bytes = raw.as_bytes();
        if bytes.contains(&0) {
            return Err(SupervisorError::ScopeOperationFailed(
                "argument/env entry contains interior NUL byte".to_string(),
            ));
        }
        const GW_PH: &[u8] = b"{GATEWAY_URL}";
        const PORT_PH: &[u8] = b"{IN_NETNS_PORT}";

        let mut segments = Vec::new();
        let mut cursor = 0usize;
        let mut lit_start = 0usize;
        let mut extra = 0usize;

        while cursor < bytes.len() {
            if bytes[cursor..].starts_with(GW_PH) {
                if cursor > lit_start {
                    segments.push(TemplateSeg::Literal(lit_start, cursor));
                }
                segments.push(TemplateSeg::GatewayUrl);
                cursor += GW_PH.len();
                lit_start = cursor;
                extra += 16; // "http://127.0.0.1:65535" (22) - "{GATEWAY_URL}" (13) = 9 <= 16
            } else if bytes[cursor..].starts_with(PORT_PH) {
                if cursor > lit_start {
                    segments.push(TemplateSeg::Literal(lit_start, cursor));
                }
                segments.push(TemplateSeg::InNetnsPort);
                cursor += PORT_PH.len();
                lit_start = cursor;
                extra += 4;
            } else {
                cursor += 1;
            }
        }

        if segments.is_empty() {
            let cs = CString::new(bytes).map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "argument/env entry contains interior NUL byte".to_string(),
                )
            })?;
            Ok(Self::Static(cs))
        } else {
            if lit_start < bytes.len() {
                segments.push(TemplateSeg::Literal(lit_start, bytes.len()));
            }
            let cap = bytes.len() + extra + 1;
            Ok(Self::Dynamic {
                template: bytes.to_vec(),
                segments,
                buf: vec![0u8; cap],
            })
        }
    }

    /// Writes substituted bytes into pre-allocated buffer with zero heap allocations.
    fn render_ptr_noalloc(&mut self, gw_url: &[u8], port_digits: &[u8]) -> *const libc::c_char {
        match self {
            Self::Static(cs) => cs.as_ptr(),
            Self::Dynamic {
                template,
                segments,
                buf,
            } => {
                let mut pos = 0usize;
                for seg in segments.iter() {
                    let src: &[u8] = match *seg {
                        TemplateSeg::Literal(a, b) => &template[a..b],
                        TemplateSeg::GatewayUrl => gw_url,
                        TemplateSeg::InNetnsPort => port_digits,
                    };
                    if pos + src.len() < buf.len() {
                        buf[pos..pos + src.len()].copy_from_slice(src);
                        pos += src.len();
                    }
                }
                if pos < buf.len() {
                    buf[pos] = 0;
                } else if let Some(last) = buf.last_mut() {
                    *last = 0;
                }
                buf.as_ptr() as *const libc::c_char
            }
        }
    }
}

#[derive(Clone)]
struct FwdConn {
    active: bool,
    tcp_fd: libc::c_int,
    uds_fd: libc::c_int,
    t2u_buf: [u8; 4096],
    t2u_len: usize,
    t2u_off: usize,
    tcp_eof: bool,
    uds_wr_shut: bool,
    u2t_buf: [u8; 4096],
    u2t_len: usize,
    u2t_off: usize,
    uds_eof: bool,
    tcp_wr_shut: bool,
}

impl FwdConn {
    fn empty() -> Self {
        Self {
            active: false,
            tcp_fd: -1,
            uds_fd: -1,
            t2u_buf: [0u8; 4096],
            t2u_len: 0,
            t2u_off: 0,
            tcp_eof: false,
            uds_wr_shut: false,
            u2t_buf: [0u8; 4096],
            u2t_len: 0,
            u2t_off: 0,
            uds_eof: false,
            tcp_wr_shut: false,
        }
    }

    unsafe fn close_slot(&mut self) {
        if self.tcp_fd >= 0 {
            libc::close(self.tcp_fd);
        }
        if self.uds_fd >= 0 {
            libc::close(self.uds_fd);
        }
        self.active = false;
        self.tcp_fd = -1;
        self.uds_fd = -1;
        self.t2u_len = 0;
        self.t2u_off = 0;
        self.tcp_eof = false;
        self.uds_wr_shut = false;
        self.u2t_len = 0;
        self.u2t_off = 0;
        self.uds_eof = false;
        self.tcp_wr_shut = false;
    }
}

const FWD_MAX_CONNS: usize = 32;

unsafe fn run_loopback_to_uds_forwarder(
    listen_fd: libc::c_int,
    uds_addr: &libc::sockaddr_un,
    uds_addr_len: libc::socklen_t,
    parent_pid: libc::pid_t,
    conns: &mut [FwdConn],
) {
    let mut pollfds = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; 1 + FWD_MAX_CONNS * 2];

    loop {
        if libc::getppid() != parent_pid {
            break;
        }
        let active_count = conns.iter().filter(|c| c.active).count();
        pollfds[0] = libc::pollfd {
            fd: if active_count < FWD_MAX_CONNS {
                listen_fd
            } else {
                -1
            },
            events: libc::POLLIN,
            revents: 0,
        };

        let mut nfds: usize = 1;
        let mut slot_map = [usize::MAX; FWD_MAX_CONNS];
        for (slot_idx, c) in conns.iter().enumerate() {
            if !c.active {
                continue;
            }
            let mut tcp_ev: libc::c_short = 0;
            if !c.tcp_eof && c.t2u_len < c.t2u_buf.len() {
                tcp_ev |= libc::POLLIN;
            }
            if c.u2t_off < c.u2t_len && !c.tcp_wr_shut {
                tcp_ev |= libc::POLLOUT;
            }

            let mut uds_ev: libc::c_short = 0;
            if !c.uds_eof && c.u2t_len < c.u2t_buf.len() {
                uds_ev |= libc::POLLIN;
            }
            if c.t2u_off < c.t2u_len && !c.uds_wr_shut {
                uds_ev |= libc::POLLOUT;
            }

            slot_map[slot_idx] = nfds;
            pollfds[nfds] = libc::pollfd {
                fd: c.tcp_fd,
                events: tcp_ev,
                revents: 0,
            };
            pollfds[nfds + 1] = libc::pollfd {
                fd: c.uds_fd,
                events: uds_ev,
                revents: 0,
            };
            nfds += 2;
        }

        let prc = libc::poll(pollfds.as_mut_ptr(), nfds as libc::nfds_t, 200);
        if prc < 0 {
            let err = *libc::__errno_location();
            if err == libc::EINTR {
                continue;
            }
            break;
        }

        if (pollfds[0].revents & libc::POLLIN) != 0 {
            loop {
                let tcp_fd = libc::accept4(
                    listen_fd,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                );
                if tcp_fd < 0 {
                    break;
                }
                let free_slot = conns.iter_mut().find(|c| !c.active);
                let Some(slot) = free_slot else {
                    libc::close(tcp_fd);
                    break;
                };
                let uds_fd = libc::socket(
                    libc::AF_UNIX,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                );
                if uds_fd < 0 {
                    libc::close(tcp_fd);
                    continue;
                }
                let crc = libc::connect(
                    uds_fd,
                    uds_addr as *const libc::sockaddr_un as *const libc::sockaddr,
                    uds_addr_len,
                );
                if crc != 0 && *libc::__errno_location() != libc::EINPROGRESS {
                    libc::close(uds_fd);
                    libc::close(tcp_fd);
                    continue;
                }
                slot.active = true;
                slot.tcp_fd = tcp_fd;
                slot.uds_fd = uds_fd;
                slot.t2u_len = 0;
                slot.t2u_off = 0;
                slot.tcp_eof = false;
                slot.uds_wr_shut = false;
                slot.u2t_len = 0;
                slot.u2t_off = 0;
                slot.uds_eof = false;
                slot.tcp_wr_shut = false;
            }
        }

        for (slot_idx, c) in conns.iter_mut().enumerate() {
            let p_idx = slot_map[slot_idx];
            if !c.active || p_idx == usize::MAX {
                continue;
            }
            let tcp_rev = pollfds[p_idx].revents;
            let uds_rev = pollfds[p_idx + 1].revents;

            if (tcp_rev & libc::POLLERR) != 0 || (uds_rev & libc::POLLERR) != 0 {
                c.close_slot();
                continue;
            }

            if (tcp_rev & (libc::POLLIN | libc::POLLHUP)) != 0
                && !c.tcp_eof
                && c.t2u_len < c.t2u_buf.len()
            {
                let n = libc::read(
                    c.tcp_fd,
                    c.t2u_buf[c.t2u_len..].as_mut_ptr() as *mut libc::c_void,
                    c.t2u_buf.len() - c.t2u_len,
                );
                if n > 0 {
                    c.t2u_len += n as usize;
                } else if n == 0 {
                    c.tcp_eof = true;
                } else {
                    let err = *libc::__errno_location();
                    if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                        c.tcp_eof = true;
                    }
                }
            }

            if (uds_rev & libc::POLLOUT) != 0 && c.t2u_off < c.t2u_len && !c.uds_wr_shut {
                let n = libc::write(
                    c.uds_fd,
                    c.t2u_buf[c.t2u_off..c.t2u_len].as_ptr() as *const libc::c_void,
                    c.t2u_len - c.t2u_off,
                );
                if n > 0 {
                    c.t2u_off += n as usize;
                    if c.t2u_off == c.t2u_len {
                        c.t2u_off = 0;
                        c.t2u_len = 0;
                    }
                } else if n < 0 {
                    let err = *libc::__errno_location();
                    if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                        c.uds_wr_shut = true;
                        c.t2u_off = 0;
                        c.t2u_len = 0;
                    }
                }
            }

            if c.tcp_eof && c.t2u_off == c.t2u_len && !c.uds_wr_shut {
                libc::shutdown(c.uds_fd, libc::SHUT_WR);
                c.uds_wr_shut = true;
            }

            if (uds_rev & (libc::POLLIN | libc::POLLHUP)) != 0
                && !c.uds_eof
                && c.u2t_len < c.u2t_buf.len()
            {
                let n = libc::read(
                    c.uds_fd,
                    c.u2t_buf[c.u2t_len..].as_mut_ptr() as *mut libc::c_void,
                    c.u2t_buf.len() - c.u2t_len,
                );
                if n > 0 {
                    c.u2t_len += n as usize;
                } else if n == 0 {
                    c.uds_eof = true;
                } else {
                    let err = *libc::__errno_location();
                    if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                        c.uds_eof = true;
                    }
                }
            }

            if (tcp_rev & libc::POLLOUT) != 0 && c.u2t_off < c.u2t_len && !c.tcp_wr_shut {
                let n = libc::write(
                    c.tcp_fd,
                    c.u2t_buf[c.u2t_off..c.u2t_len].as_ptr() as *const libc::c_void,
                    c.u2t_len - c.u2t_off,
                );
                if n > 0 {
                    c.u2t_off += n as usize;
                    if c.u2t_off == c.u2t_len {
                        c.u2t_off = 0;
                        c.u2t_len = 0;
                    }
                } else if n < 0 {
                    let err = *libc::__errno_location();
                    if err != libc::EAGAIN && err != libc::EWOULDBLOCK && err != libc::EINTR {
                        c.tcp_wr_shut = true;
                        c.u2t_off = 0;
                        c.u2t_len = 0;
                    }
                }
            }

            if c.uds_eof && c.u2t_off == c.u2t_len && !c.tcp_wr_shut {
                libc::shutdown(c.tcp_fd, libc::SHUT_WR);
                c.tcp_wr_shut = true;
            }

            let done = (c.tcp_eof && c.uds_eof && c.t2u_off == c.t2u_len && c.u2t_off == c.u2t_len)
                || (c.uds_wr_shut && c.tcp_wr_shut);
            if done {
                c.close_slot();
            }
        }
    }

    for c in conns.iter_mut() {
        if c.active {
            c.close_slot();
        }
    }
}

fn format_u16_stack(mut val: u16, buf: &mut [u8; 8]) -> &[u8] {
    if val == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut tmp = [0u8; 8];
    let mut len = 0usize;
    while val > 0 {
        tmp[len] = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    for i in 0..len {
        buf[i] = tmp[len - 1 - i];
    }
    &buf[..len]
}

unsafe fn write_all_noalloc(fd: libc::c_int, data: &[u8]) {
    let mut off = 0usize;
    while off < data.len() {
        let rc = libc::write(
            fd,
            data[off..].as_ptr() as *const libc::c_void,
            data.len() - off,
        );
        if rc > 0 {
            off += rc as usize;
        } else if rc < 0 && *libc::__errno_location() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
}

unsafe fn read_exact_noalloc(fd: libc::c_int, out: &mut [u8]) -> usize {
    let mut off = 0usize;
    while off < out.len() {
        let rc = libc::read(
            fd,
            out[off..].as_mut_ptr() as *mut libc::c_void,
            out.len() - off,
        );
        if rc > 0 {
            off += rc as usize;
        } else if rc == 0 {
            break;
        } else if *libc::__errno_location() == libc::EINTR {
            continue;
        } else {
            break;
        }
    }
    off
}

fn open_log_fd_before_fork(path: &Path) -> Result<libc::c_int, SupervisorError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::ScopeOperationFailed(format!(
            "output log path '{}' contains interior NUL byte",
            path.display()
        ))
    })?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o600,
        )
    };
    if fd < 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "open output log '{}': {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(fd)
}

fn spawn_isolated_external_impl(
    scope_dir: Option<&Path>,
    cfg: &ConfinedExternalCommandConfig,
) -> Result<(i32, i32, u16), SupervisorError> {
    // Pre-allocate ALL CStrings, template buffers, argv/envp pointer arrays, sockaddr_un,
    // seccomp BPF, and forwarder state BEFORE fork() so child processes do ZERO heap allocation.
    let prog_cstr = CString::new(cfg.program.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::ScopeOperationFailed("program path contains interior NUL".to_string())
    })?;
    let cwd_cstr = match &cfg.cwd {
        Some(p) => Some(CString::new(p.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("cwd path contains interior NUL".to_string())
        })?),
        None => None,
    };

    let uds_bytes = cfg.host_gateway_uds.as_os_str().as_bytes();
    if uds_bytes.is_empty() || uds_bytes.contains(&0) {
        return Err(SupervisorError::ScopeOperationFailed(
            "host_gateway_uds must be non-empty without NUL bytes".to_string(),
        ));
    }
    let mut uds_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    uds_addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    if uds_bytes.len() >= uds_addr.sun_path.len() {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "host_gateway_uds path too long ({} >= {})",
            uds_bytes.len(),
            uds_addr.sun_path.len()
        )));
    }
    for (i, &b) in uds_bytes.iter().enumerate() {
        uds_addr.sun_path[i] = b as libc::c_char;
    }
    let uds_addr_len =
        (std::mem::size_of::<libc::sa_family_t>() + uds_bytes.len() + 1) as libc::socklen_t;

    let mut arg_entries = Vec::with_capacity(cfg.args.len());
    for a in &cfg.args {
        arg_entries.push(PreparedEntry::compile(a)?);
    }

    let mut env_entries = Vec::with_capacity(cfg.env.len() + 2);
    let mut has_gw_env = false;
    let mut has_port_env = false;
    for (k, v) in &cfg.env {
        if k == "ACDCR_GATEWAY_URL" {
            has_gw_env = true;
        }
        if k == "ACDCR_IN_NETNS_PORT" {
            has_port_env = true;
        }
        env_entries.push(PreparedEntry::compile(&format!("{k}={v}"))?);
    }
    if !has_gw_env {
        env_entries.push(PreparedEntry::compile("ACDCR_GATEWAY_URL={GATEWAY_URL}")?);
    }
    if !has_port_env {
        env_entries.push(PreparedEntry::compile("ACDCR_IN_NETNS_PORT={IN_NETNS_PORT}")?);
    }

    let mut argv_ptrs: Vec<*const libc::c_char> = vec![std::ptr::null(); arg_entries.len() + 2];
    let mut envp_ptrs: Vec<*const libc::c_char> = vec![std::ptr::null(); env_entries.len() + 1];
    let seccomp_filter = build_external_runtime_seccomp_bpf();
    let mut fwd_conns = vec![FwdConn::empty(); FWD_MAX_CONNS];

    let stdout_fd = match &cfg.stdout_path {
        Some(p) => open_log_fd_before_fork(p)?,
        None => -1,
    };
    let stderr_fd = match &cfg.stderr_path {
        Some(p) => match open_log_fd_before_fork(p) {
            Ok(fd) => fd,
            Err(e) => {
                if stdout_fd >= 0 {
                    unsafe { libc::close(stdout_fd) };
                }
                return Err(e);
            }
        },
        None => -1,
    };

    let mut cgroup_sync_pipe = [-1i32; 2];
    let mut ready_pipe = [-1i32; 2];
    let mut exec_err_pipe = [-1i32; 2];

    unsafe {
        if scope_dir.is_some() && libc::pipe2(cgroup_sync_pipe.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            if stdout_fd >= 0 {
                libc::close(stdout_fd);
            }
            if stderr_fd >= 0 {
                libc::close(stderr_fd);
            }
            return Err(SupervisorError::ScopeOperationFailed(
                "pipe2(cgroup_sync_pipe) failed".to_string(),
            ));
        }
        if libc::pipe2(ready_pipe.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            if cgroup_sync_pipe[0] >= 0 {
                libc::close(cgroup_sync_pipe[0]);
                libc::close(cgroup_sync_pipe[1]);
            }
            if stdout_fd >= 0 {
                libc::close(stdout_fd);
            }
            if stderr_fd >= 0 {
                libc::close(stderr_fd);
            }
            return Err(SupervisorError::ScopeOperationFailed(
                "pipe2(ready_pipe) failed".to_string(),
            ));
        }
        if libc::pipe2(exec_err_pipe.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            if cgroup_sync_pipe[0] >= 0 {
                libc::close(cgroup_sync_pipe[0]);
                libc::close(cgroup_sync_pipe[1]);
            }
            libc::close(ready_pipe[0]);
            libc::close(ready_pipe[1]);
            if stdout_fd >= 0 {
                libc::close(stdout_fd);
            }
            if stderr_fd >= 0 {
                libc::close(stderr_fd);
            }
            return Err(SupervisorError::ScopeOperationFailed(
                "pipe2(exec_err_pipe) failed".to_string(),
            ));
        }

        let child_a_pid = libc::fork();
        if child_a_pid < 0 {
            if cgroup_sync_pipe[0] >= 0 {
                libc::close(cgroup_sync_pipe[0]);
                libc::close(cgroup_sync_pipe[1]);
            }
            libc::close(ready_pipe[0]);
            libc::close(ready_pipe[1]);
            libc::close(exec_err_pipe[0]);
            libc::close(exec_err_pipe[1]);
            if stdout_fd >= 0 {
                libc::close(stdout_fd);
            }
            if stderr_fd >= 0 {
                libc::close(stderr_fd);
            }
            return Err(SupervisorError::ScopeOperationFailed(
                "fork() failed".to_string(),
            ));
        }

        if child_a_pid == 0 {
            // === Child A: ZERO heap allocations, ZERO mutexes, ZERO println/format ===
            libc::close(ready_pipe[0]);
            libc::close(exec_err_pipe[0]);

            if cgroup_sync_pipe[0] >= 0 {
                libc::close(cgroup_sync_pipe[1]);
                let mut go = [0u8; 1];
                let n = read_exact_noalloc(cgroup_sync_pipe[0], &mut go);
                libc::close(cgroup_sync_pipe[0]);
                if n != 1 || go[0] != b'G' {
                    let err_msg = [0xFFu8, 41u8];
                    write_all_noalloc(ready_pipe[1], &err_msg);
                    libc::close(ready_pipe[1]);
                    libc::close(exec_err_pipe[1]);
                    libc::_exit(41);
                }
            }

            if libc::unshare(libc::CLONE_NEWNET) != 0 {
                let err_msg = [0xFFu8, 42u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(42);
            }

            // Bring loopback interface "lo" UP in isolated netns
            let ctl_fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if ctl_fd < 0 {
                let err_msg = [0xFFu8, 43u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(43);
            }
            let mut ifr = IfReqFlags {
                ifr_name: [0u8; 16],
                ifr_flags: 0,
                _pad: [0u8; 22],
            };
            ifr.ifr_name[0] = b'l';
            ifr.ifr_name[1] = b'o';
            if libc::ioctl(ctl_fd, libc::SIOCGIFFLAGS as _, &mut ifr) != 0 {
                libc::close(ctl_fd);
                let err_msg = [0xFFu8, 43u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(43);
            }
            ifr.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOOPBACK) as libc::c_short;
            if libc::ioctl(ctl_fd, libc::SIOCSIFFLAGS as _, &ifr) != 0 {
                libc::close(ctl_fd);
                let err_msg = [0xFFu8, 43u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(43);
            }
            libc::close(ctl_fd);

            // Drop privileges before binding listener and forking forwarder Child B
            let _ = libc::setgroups(0, std::ptr::null());
            if libc::setgid(cfg.gid as libc::gid_t) != 0 || libc::setuid(cfg.uid as libc::uid_t) != 0
            {
                let err_msg = [0xFFu8, 44u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(44);
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                let err_msg = [0xFFu8, 45u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(45);
            }

            // Bind non-blocking loopback TCP listener inside CLONE_NEWNET
            let listen_fd = libc::socket(
                libc::AF_INET,
                libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            );
            if listen_fd < 0 {
                let err_msg = [0xFFu8, 46u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(46);
            }
            let yes: libc::c_int = 1;
            let _ = libc::setsockopt(
                listen_fd,
                libc::SOL_SOCKET,
                libc::SO_REUSEADDR,
                &yes as *const libc::c_int as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let mut sin: libc::sockaddr_in = std::mem::zeroed();
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = cfg.in_netns_bind_port.to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes([127, 0, 0, 1]),
            };
            if libc::bind(
                listen_fd,
                &sin as *const libc::sockaddr_in as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            ) != 0
            {
                libc::close(listen_fd);
                let err_msg = [0xFFu8, 46u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(46);
            }
            let mut bound_addr: libc::sockaddr_in = std::mem::zeroed();
            let mut bound_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            if libc::getsockname(
                listen_fd,
                &mut bound_addr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                &mut bound_len,
            ) != 0
            {
                libc::close(listen_fd);
                let err_msg = [0xFFu8, 46u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(46);
            }
            let bound_port = u16::from_be(bound_addr.sin_port);
            if libc::listen(listen_fd, 64) != 0 {
                libc::close(listen_fd);
                let err_msg = [0xFFu8, 46u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(46);
            }

            let my_pid = libc::getpid();
            let fwd_pid = libc::fork();
            if fwd_pid < 0 {
                libc::close(listen_fd);
                let err_msg = [0xFFu8, 47u8];
                write_all_noalloc(ready_pipe[1], &err_msg);
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                libc::_exit(47);
            }

            if fwd_pid == 0 {
                // === Child B: Loopback-to-UDS Forwarder ===
                libc::close(ready_pipe[1]);
                libc::close(exec_err_pipe[1]);
                if stdout_fd >= 0 {
                    libc::close(stdout_fd);
                }
                if stderr_fd >= 0 {
                    libc::close(stderr_fd);
                }
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) != 0 {
                    libc::close(listen_fd);
                    libc::_exit(47);
                }
                if libc::getppid() != my_pid {
                    libc::close(listen_fd);
                    libc::_exit(0);
                }
                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                if !install_seccomp_filter_noalloc(&seccomp_filter) {
                    libc::close(listen_fd);
                    libc::_exit(47);
                }
                run_loopback_to_uds_forwarder(
                    listen_fd,
                    &uds_addr,
                    uds_addr_len,
                    my_pid,
                    &mut fwd_conns,
                );
                libc::close(listen_fd);
                libc::_exit(0);
            }

            // Back in Child A: close listen_fd and notify parent
            libc::close(listen_fd);
            let port_le = bound_port.to_le_bytes();
            let pid_le = fwd_pid.to_le_bytes();
            let ready_pkt = [
                0u8, port_le[0], port_le[1], pid_le[0], pid_le[1], pid_le[2], pid_le[3],
            ];
            write_all_noalloc(ready_pipe[1], &ready_pkt);
            libc::close(ready_pipe[1]);

            // Patch pre-allocated argv/envp buffers with bound_port on stack
            let mut port_stack = [0u8; 8];
            let port_digits = format_u16_stack(bound_port, &mut port_stack);
            let mut gw_stack = [0u8; 40];
            let prefix = b"http://127.0.0.1:";
            gw_stack[..prefix.len()].copy_from_slice(prefix);
            gw_stack[prefix.len()..prefix.len() + port_digits.len()].copy_from_slice(port_digits);
            let gw_url = &gw_stack[..prefix.len() + port_digits.len()];

            argv_ptrs[0] = prog_cstr.as_ptr();
            for (idx, entry) in arg_entries.iter_mut().enumerate() {
                argv_ptrs[idx + 1] = entry.render_ptr_noalloc(gw_url, port_digits);
            }
            argv_ptrs[arg_entries.len() + 1] = std::ptr::null();

            for (idx, entry) in env_entries.iter_mut().enumerate() {
                envp_ptrs[idx] = entry.render_ptr_noalloc(gw_url, port_digits);
            }
            envp_ptrs[env_entries.len()] = std::ptr::null();

            if stdout_fd >= 0 {
                if stdout_fd != libc::STDOUT_FILENO {
                    libc::dup2(stdout_fd, libc::STDOUT_FILENO);
                    libc::close(stdout_fd);
                } else {
                    libc::fcntl(libc::STDOUT_FILENO, libc::F_SETFD, 0);
                }
            }
            if stderr_fd >= 0 {
                if stderr_fd != libc::STDERR_FILENO {
                    libc::dup2(stderr_fd, libc::STDERR_FILENO);
                    libc::close(stderr_fd);
                } else {
                    libc::fcntl(libc::STDERR_FILENO, libc::F_SETFD, 0);
                }
            }
            if let Some(ref c_cwd) = cwd_cstr {
                if libc::chdir(c_cwd.as_ptr()) != 0 {
                    let err_bytes = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &err_bytes);
                    libc::close(exec_err_pipe[1]);
                    libc::_exit(48);
                }
            }
            if !install_seccomp_filter_noalloc(&seccomp_filter) {
                let err_bytes = libc::EPERM.to_le_bytes();
                write_all_noalloc(exec_err_pipe[1], &err_bytes);
                libc::close(exec_err_pipe[1]);
                libc::_exit(49);
            }

            libc::execve(prog_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            let exec_errno = *libc::__errno_location();
            let err_bytes = exec_errno.to_le_bytes();
            write_all_noalloc(exec_err_pipe[1], &err_bytes);
            libc::close(exec_err_pipe[1]);
            libc::_exit(127);
        }

        // === Parent ===
        libc::close(ready_pipe[1]);
        libc::close(exec_err_pipe[1]);
        if stdout_fd >= 0 {
            libc::close(stdout_fd);
        }
        if stderr_fd >= 0 {
            libc::close(stderr_fd);
        }

        if let Some(cg_dir) = scope_dir {
            libc::close(cgroup_sync_pipe[0]);
            if let Err(e) = fs::write(cg_dir.join("cgroup.procs"), format!("{child_a_pid}\n")) {
                let _ = kill_sigkill_guarded(child_a_pid);
                let mut st: libc::c_int = 0;
                libc::waitpid(child_a_pid, &mut st, 0);
                libc::close(cgroup_sync_pipe[1]);
                libc::close(ready_pipe[0]);
                libc::close(exec_err_pipe[0]);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "write cgroup.procs failed: {e}"
                )));
            }
            write_all_noalloc(cgroup_sync_pipe[1], b"G");
            libc::close(cgroup_sync_pipe[1]);
        }

        let mut ready_buf = [0u8; 7];
        let r_len = read_exact_noalloc(ready_pipe[0], &mut ready_buf);
        libc::close(ready_pipe[0]);

        if r_len == 2 && ready_buf[0] == 0xFF {
            let _ = kill_sigkill_guarded(child_a_pid);
            let mut st: libc::c_int = 0;
            libc::waitpid(child_a_pid, &mut st, 0);
            libc::close(exec_err_pipe[0]);
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "confined child setup failed at step {}",
                ready_buf[1]
            )));
        }
        if r_len != 7 || ready_buf[0] != 0 {
            let _ = kill_sigkill_guarded(child_a_pid);
            let mut st: libc::c_int = 0;
            libc::waitpid(child_a_pid, &mut st, 0);
            libc::close(exec_err_pipe[0]);
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "confined child ready_pipe failed (read {r_len} bytes)"
            )));
        }

        let bound_port = u16::from_le_bytes([ready_buf[1], ready_buf[2]]);
        let forwarder_pid = i32::from_le_bytes([
            ready_buf[3],
            ready_buf[4],
            ready_buf[5],
            ready_buf[6],
        ]);

        let mut err_buf = [0u8; 4];
        let e_len = read_exact_noalloc(exec_err_pipe[0], &mut err_buf);
        libc::close(exec_err_pipe[0]);
        if e_len > 0 {
            let _ = kill_sigkill_guarded(forwarder_pid);
            let _ = kill_sigkill_guarded(child_a_pid);
            let mut st: libc::c_int = 0;
            libc::waitpid(child_a_pid, &mut st, 0);
            let errno_val = if e_len == 4 {
                i32::from_le_bytes(err_buf)
            } else {
                libc::EIO
            };
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "execve('{}') failed: errno {} ({})",
                cfg.program.display(),
                errno_val,
                std::io::Error::from_raw_os_error(errno_val)
            )));
        }

        Ok((child_a_pid, forwarder_pid, bound_port))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use acdcr_custody::{
        normative_custodian_principal, normative_seed_filename, CustodyAssuranceTier,
        CustodyAuthoritySigner, CustodyKeyEntry, KeyStatus,
    };
    use acdcr_evidence::writer::EvidenceLogBuilder;
    use std::os::unix::fs::PermissionsExt;

    fn test_seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[15] = 0x5A;
        s[31] = tag.wrapping_add(19);
        s
    }

    fn make_entry(
        key_id: &str,
        domain: TrustDomain,
        custody_path: &Path,
        signer: &DomainSigner,
        valid_from_epoch: i64,
        not_before_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> CustodyKeyEntry {
        CustodyKeyEntry {
            key_id: key_id.to_string(),
            trust_domain: domain,
            custodian_principal: normative_custodian_principal(domain).to_string(),
            cryptographic_purpose: format!("Sign {} artifacts", domain.as_str()),
            custody_path: custody_path.to_string_lossy().to_string(),
            public_key_hex: signer.public_key_hex(),
            custody_assurance_tier: CustodyAssuranceTier::LocalPosixUidIsolated,
            hardware_backed: false,
            genuinely_off_host: false,
            status: KeyStatus::Active,
            valid_from_epoch,
            valid_until_epoch: None,
            not_before_unix_ms,
            expires_at_unix_ms,
            revoked_at_epoch: None,
            revoked_at_unix_ms: None,
            revocation_reason: None,
        }
    }

    fn cleanup_cg(path: &Path) {
        if let Ok(rd) = fs::read_dir(path) {
            for entry in rd.flatten() {
                if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                    let p = entry.path();
                    let _ = fs::write(p.join("cgroup.freeze"), b"0\n");
                    if let Ok(procs) = fs::read_to_string(p.join("cgroup.procs")) {
                        for line in procs.lines() {
                            if let Ok(pid) = line.trim().parse::<i32>() {
                                if pid > 0 {
                                    let _ = kill_sigkill_guarded(pid);
                                    waitpid_nohang_guarded(pid);
                                }
                            }
                        }
                    }
                    let _ = fs::remove_dir(&p);
                }
            }
        }
        let _ = fs::remove_dir(path);
    }

    fn make_grant(
        cp_signer: &DomainSigner,
        scope_id: &str,
        epoch: i64,
        issued_at_unix_ms: i64,
        expires_at_unix_ms: i64,
    ) -> SupervisorSpawnGrant {
        let mut grant = SupervisorSpawnGrant {
            spec_version: SPEC_VERSION.to_string(),
            agent_id: "agent-custody-ut".to_string(),
            run_id: "run-custody-ut".to_string(),
            lease_id: "lease-custody-ut".to_string(),
            scope_id: scope_id.to_string(),
            containment_epoch: epoch,
            durable_state: "RUNNING".to_string(),
            issued_at_unix_ms,
            expires_at_unix_ms,
            signer_key_id: cp_signer.key_id.clone(),
            signature: String::new(),
        };
        let msg = grant.signing_message().unwrap();
        grant.signature = cp_signer.sign_bytes_hex(&msg);
        grant
    }

    #[test]
    fn supervisor_custody_registry_lifecycle_rotation_and_revocation_enforcement() {
        let base_tmp = PathBuf::from(format!(
            "/var/tmp/acdcr-sup-custody-ut-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base_tmp);
        let host_root = base_tmp.join("acdcr");
        let custody_dir = host_root.join("custody");
        let cp_dir = custody_dir.join("control-plane");
        let sup_dir = custody_dir.join("supervisor");
        fs::create_dir_all(&cp_dir).unwrap();
        fs::create_dir_all(&sup_dir).unwrap();
        fs::set_permissions(&custody_dir, fs::Permissions::from_mode(0o711)).unwrap();
        fs::set_permissions(&cp_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&sup_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let layout = CustodyLayout::new(&host_root, &custody_dir);
        let sup_seed1_path = sup_dir.join(normative_seed_filename(TrustDomain::OsSupervisor));
        let sup_seed2_path = sup_dir.join("os_supervisor_v2.ed25519.seed");
        let cc_seed1_path = cp_dir.join(normative_seed_filename(TrustDomain::ContainmentController));
        let cc_seed2_path = cp_dir.join("containment_controller_v2.ed25519.seed");

        fs::write(&sup_seed1_path, test_seed(11)).unwrap();
        fs::write(&sup_seed2_path, test_seed(12)).unwrap();
        fs::write(&cc_seed1_path, test_seed(21)).unwrap();
        fs::write(&cc_seed2_path, test_seed(22)).unwrap();
        for p in [
            &sup_seed1_path,
            &sup_seed2_path,
            &cc_seed1_path,
            &cc_seed2_path,
        ] {
            fs::set_permissions(p, fs::Permissions::from_mode(0o400)).unwrap();
        }

        let sup1 = DomainSigner::from_seed(
            "key-supervisor-01",
            TrustDomain::OsSupervisor,
            test_seed(11),
            false,
        );
        let sup2 = DomainSigner::from_seed(
            "key-supervisor-02",
            TrustDomain::OsSupervisor,
            test_seed(12),
            false,
        );
        let cc1 = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(21),
            false,
        );
        let cc2 = DomainSigner::from_seed(
            "key-containment-02",
            TrustDomain::ContainmentController,
            test_seed(22),
            false,
        );
        let authority = CustodyAuthoritySigner::from_seed("key-custody-auth-01", test_seed(99)).unwrap();

        let t0 = 1_790_000_000_000i64;
        let t_exp = t0 + 1_000_000;
        let reg1 = CustodyKeyRegistry::build_signed(
            "reg-sup-ut-1",
            1,
            t0,
            vec![
                make_entry(
                    "key-supervisor-01",
                    TrustDomain::OsSupervisor,
                    &sup_seed1_path,
                    &sup1,
                    1,
                    t0,
                    t_exp,
                ),
                make_entry(
                    "key-containment-01",
                    TrustDomain::ContainmentController,
                    &cc_seed1_path,
                    &cc1,
                    1,
                    t0,
                    t_exp,
                ),
            ],
            &authority,
            Some(&layout),
        )
        .unwrap();

        let parent_cg = PathBuf::from(format!(
            "/sys/fs/cgroup/acdcr_sup_custody_ut_{}",
            std::process::id()
        ));
        cleanup_cg(&parent_cg);
        struct Guard(PathBuf, PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                cleanup_cg(&self.0);
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _guard = Guard(parent_cg.clone(), base_tmp.clone());

        // Wrong-domain signer rejected during initialize_with_custody_registry
        assert!(OsSupervisor::initialize_with_custody_registry(
            parent_cg.clone(),
            DomainSigner::from_seed(
                "key-containment-01",
                TrustDomain::ContainmentController,
                test_seed(21),
                false,
            ),
            reg1.clone(),
            1,
            t0 + 10,
        )
        .is_err());

        // Initialize from custody tree
        let sup = OsSupervisor::initialize_from_custody(
            parent_cg.clone(),
            reg1.clone(),
            &layout,
            1,
            t0 + 10,
        )
        .expect("initialize_from_custody must succeed");
        sup.set_clock_unix_ms(Some(t0 + 100));

        // set_epoch rejects 0 / negative
        assert!(sup.set_epoch(0).is_err());
        sup.hydrate_containment_gate("agent-custody-ut", false, 1)
            .unwrap();

        // Rotate ContainmentController & OsSupervisor for epoch 2
        let reg2 = reg1
            .rotate_domain_key(
                TrustDomain::ContainmentController,
                make_entry(
                    "key-containment-02",
                    TrustDomain::ContainmentController,
                    &cc_seed2_path,
                    &cc2,
                    2,
                    t0,
                    t_exp,
                ),
                1,
                t0 + 200,
                &authority,
                Some(&layout),
            )
            .unwrap();
        let reg3 = reg2
            .rotate_domain_key(
                TrustDomain::OsSupervisor,
                make_entry(
                    "key-supervisor-02",
                    TrustDomain::OsSupervisor,
                    &sup_seed2_path,
                    &sup2,
                    2,
                    t0,
                    t_exp,
                ),
                1,
                t0 + 300,
                &authority,
                Some(&layout),
            )
            .unwrap();

        // Idempotent equal-seq update succeeds; rotate supervisor to sup2 + epoch 2
        sup.update_custody_registry(reg1.clone()).unwrap();
        sup.rotate_supervisor_and_registry(reg3.clone(), sup2, 2, t0 + 400)
            .unwrap();
        // Rollback from seq 3 -> seq 1 is rejected
        assert!(sup.update_custody_registry(reg1.clone()).is_err());
        sup.hydrate_containment_gate("agent-custody-ut", false, 2)
            .unwrap();

        // Retired cc1 grant at epoch 1 or 2 is refused (must be ACTIVE in registry!)
        let retired_grant = make_grant(&cc1, "scope-ut-ret", 2, t0, t0 + 50_000);
        assert!(sup
            .spawn_confined_agent_worker("scope-ut-ret", &retired_grant, false)
            .is_err());
        assert!(!parent_cg.join("scope-ut-ret").exists());

        // Active rotated cc2 grant at epoch 2 succeeds (proving registry lookup replaced stale pinned key!)
        let valid_grant_e2 = make_grant(&cc2, "scope-ut-ok", 2, t0, t0 + 50_000);
        let (_sdir, pid, _) = sup
            .spawn_confined_agent_worker("scope-ut-ok", &valid_grant_e2, false)
            .expect("rotated cc2 grant must be accepted via custody_registry");

        sup.freeze_scope_bounded("scope-ut-ok", pid, 1000).unwrap();
        let mut log = EvidenceLogBuilder::new(
            "bundle-sup-custody-ut",
            "run-custody-ut",
            "agent-custody-ut",
            t0 + 500,
        );
        let iso = sup
            .verify_isolation_independently("scope-ut-ok", pid, &mut log)
            .expect("verify isolation with active sup2");
        assert!(iso.cgroup_frozen && iso.netns_isolated);

        let snap_path = base_tmp.join("snap.jcs.json");
        let snap_hash = sup
            .capture_forensic_snapshot("scope-ut-ok", pid, &snap_path, &mut log)
            .expect("capture snapshot with active sup2");
        assert_eq!(snap_hash.len(), 64);

        // Revoke active sup2 and verify observation & snapshot fail closed
        let reg4 = reg3
            .revoke_key(
                "key-supervisor-02",
                2,
                t0 + 600,
                "compromised",
                t0 + 600,
                &authority,
            )
            .unwrap();
        sup.update_custody_registry(reg4).unwrap();
        assert!(sup
            .verify_isolation_independently("scope-ut-ok", pid, &mut log)
            .is_err());
        let snap_path2 = base_tmp.join("snap2.jcs.json");
        assert!(sup
            .capture_forensic_snapshot("scope-ut-ok", pid, &snap_path2, &mut log)
            .is_err());
        assert!(!snap_path2.exists());

        // Revoked cc2 grant also refused
        let reg5 = reg3
            .revoke_key("key-containment-02", 2, t0 + 700, "compromised", t0 + 700, &authority)
            .unwrap();
        // reg5 seq == reg4 seq (4 == 4) with different sha -> equivocation rejected; advance from reg4 instead
        let _ = reg5;
        let reg4_loaded = sup.clone_custody_registry().unwrap().unwrap();
        let reg5_seq5 = reg4_loaded
            .revoke_key(
                "key-containment-02",
                2,
                t0 + 700,
                "compromised",
                t0 + 700,
                &authority,
            )
            .unwrap();
        sup.update_custody_registry(reg5_seq5).unwrap();
        assert!(sup
            .spawn_confined_agent_worker("scope-ut-rev", &valid_grant_e2, false)
            .is_err());
        assert!(!parent_cg.join("scope-ut-rev").exists());

        sup.teardown_scope("scope-ut-ok", pid).unwrap();
        cleanup_cg(&parent_cg);
        let _ = fs::remove_dir_all(&base_tmp);
    }

    #[test]
    fn external_runtime_seccomp_and_confined_command_with_uds_bridge() {
        use std::io::Read;
        use std::os::unix::net::UnixListener;

        assert_eq!(
            EXTERNAL_RUNTIME_BLOCKED_SYSCALLS_X86_64,
            &[
                101, 165, 166, 272, 308, 321, 246, 320, 161, 155, 175, 313, 176, 250, 248, 249,
                425, 169, 167, 168, 105, 106, 113, 114, 117, 119, 126, 310, 311, 428, 429, 430,
                431, 432, 433
            ]
        );
        let bpf = build_external_runtime_seccomp_bpf();
        assert_eq!(bpf.len(), EXTERNAL_RUNTIME_BLOCKED_SYSCALLS_X86_64.len() + 14);

        let base_tmp = PathBuf::from(format!("/var/tmp/acdcr-sup-extcmd-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(&base_tmp).unwrap();
        fs::set_permissions(&base_tmp, fs::Permissions::from_mode(0o755)).unwrap();

        let uds_path = base_tmp.join("gw.sock");
        let listener = UnixListener::bind(&uds_path).unwrap();
        fs::set_permissions(&uds_path, fs::Permissions::from_mode(0o666)).unwrap();

        let srv_handle = thread::spawn(move || {
            for stream_res in listener.incoming().take(2) {
                if let Ok(mut s) = stream_res {
                    let mut buf = [0u8; 64];
                    if let Ok(n) = s.read(&mut buf) {
                        let _ = s.write_all(b"ECHO:");
                        let _ = s.write_all(&buf[..n]);
                    }
                }
            }
        });

        let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_extcmd_{}", std::process::id()));
        cleanup_cg(&parent_cg);
        struct Guard(PathBuf, PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                cleanup_cg(&self.0);
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _guard = Guard(parent_cg.clone(), base_tmp.clone());

        let cp_signer = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(41),
            false,
        );
        let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
        let sup_signer = DomainSigner::from_seed(
            "key-supervisor-01",
            TrustDomain::OsSupervisor,
            test_seed(42),
            false,
        );
        let sup = OsSupervisor::initialize_with_self_test(
            parent_cg.clone(),
            sup_signer,
            "key-containment-01",
            cp_vk,
        )
        .unwrap();
        sup.hydrate_containment_gate("ext-agent-1", false, 1)
            .unwrap();

        let now = current_unix_ms_wall().unwrap();
        let mut grant = SupervisorSpawnGrant {
            spec_version: SPEC_VERSION.to_string(),
            agent_id: "ext-agent-1".to_string(),
            run_id: "run-ext-1".to_string(),
            lease_id: "lease-ext-1".to_string(),
            scope_id: "scope-ext-1".to_string(),
            containment_epoch: 1,
            durable_state: "RUNNING".to_string(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            signer_key_id: cp_signer.key_id.clone(),
            signature: String::new(),
        };
        grant.signature = cp_signer.sign_bytes_hex(&grant.signing_message().unwrap());

        let stdout_log = base_tmp.join("stdout.log");
        let stderr_log = base_tmp.join("stderr.log");
        let py_script = r#"
import os, socket, sys, ctypes
port = int(os.environ["ACDCR_IN_NETNS_PORT"])
gw = os.environ["ACDCR_GATEWAY_URL"]
assert gw == f"http://127.0.0.1:{port}", (gw, port)
assert sys.argv[1] == gw
assert sys.argv[2] == f"http://127.0.0.1:{port}/telemetry/adapter"
s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
s.sendall(b"PING")
s.shutdown(socket.SHUT_WR)
data = s.recv(64)
s.close()
assert data == b"ECHO:PING", data
# Verify unshare(CLONE_NEWNET) is blocked with EPERM by seccomp
libc = ctypes.CDLL("libc.so.6", use_errno=True)
rc = libc.unshare(0x40000000)
err = ctypes.get_errno()
assert rc == -1 and err == 1, (rc, err)
print("CONFINED_OK", os.getuid(), os.getgid(), port)
"#;
        let cfg = ConfinedExternalCommandConfig {
            program: PathBuf::from("/usr/bin/python3"),
            args: vec![
                "-c".to_string(),
                py_script.to_string(),
                "{GATEWAY_URL}".to_string(),
                "http://127.0.0.1:{IN_NETNS_PORT}/telemetry/adapter".to_string(),
            ],
            cwd: Some(base_tmp.clone()),
            env: vec![],
            host_gateway_uds: uds_path.clone(),
            in_netns_bind_port: 0,
            uid: 988,
            gid: 983,
            stdout_path: Some(stdout_log.clone()),
            stderr_path: Some(stderr_log.clone()),
        };

        let proc_info = sup
            .spawn_confined_external_command("scope-ext-1", &grant, &cfg)
            .expect("spawn_confined_external_command must succeed");
        assert!(proc_info.in_netns_port > 0);
        assert!(proc_info.agent_pid > 0);
        assert!(proc_info.forwarder_pid > 0);

        let mut st: libc::c_int = 0;
        unsafe { libc::waitpid(proc_info.agent_pid, &mut st, 0) };
        assert!(
            libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0,
            "confined python failed: stderr={}",
            fs::read_to_string(&stderr_log).unwrap_or_default()
        );
        let out_txt = fs::read_to_string(&stdout_log).unwrap();
        assert!(out_txt.contains("CONFINED_OK 988 983"));

        sup.teardown_scope("scope-ext-1", proc_info.agent_pid)
            .unwrap();

        // Also test standalone sidecar spawn (no cgroup, independent SIGKILL)
        let (sidecar_pid, fwd_pid, sc_port) = spawn_unprivileged_isolated_sidecar(
            Path::new("/usr/bin/python3"),
            &[
                "-c".to_string(),
                r#"
import os, socket, time
port = int(os.environ["ACDCR_IN_NETNS_PORT"])
s = socket.create_connection(("127.0.0.1", port), timeout=2.0)
s.sendall(b"SIDECAR")
s.shutdown(socket.SHUT_WR)
assert s.recv(64) == b"ECHO:SIDECAR"
s.close()
time.sleep(10)
"#
                .to_string(),
            ],
            Some(&base_tmp),
            &[],
            &uds_path,
            988,
            983,
            None,
            None,
        )
        .expect("spawn_unprivileged_isolated_sidecar must succeed");
        assert!(sidecar_pid > 0 && fwd_pid > 0 && sc_port > 0);

        let _ = srv_handle.join();
        unsafe {
            libc::kill(sidecar_pid, libc::SIGKILL);
            let mut sst: libc::c_int = 0;
            libc::waitpid(sidecar_pid, &mut sst, 0);
            assert!(libc::WIFSIGNALED(sst) && libc::WTERMSIG(sst) == libc::SIGKILL);
        }
    }

    #[test]
    fn stage6_sysfs_nofollow_atomic_snapshot_and_monotonic_ordering() {
        use std::os::unix::fs::symlink;

        let base_tmp = PathBuf::from(format!("/var/tmp/acdcr-sup-s6-ut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(&base_tmp).unwrap();

        let parent_cg = PathBuf::from(format!("/sys/fs/cgroup/acdcr_sup_s6_{}", std::process::id()));
        cleanup_cg(&parent_cg);
        struct Guard(PathBuf, PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                cleanup_cg(&self.0);
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _guard = Guard(parent_cg.clone(), base_tmp.clone());

        // 1. read_regular_sysfs_file_nofollow_nonblock refuses symlinks & bounded overflow
        let real_file = base_tmp.join("real.txt");
        fs::write(&real_file, b"populated 1\nfrozen 1\n").unwrap();
        let sym_file = base_tmp.join("sym.txt");
        symlink(&real_file, &sym_file).unwrap();
        assert!(read_regular_sysfs_file_nofollow_nonblock(&sym_file, 4096).is_err());
        assert!(read_regular_sysfs_file_nofollow_nonblock(&real_file, 5).is_err());
        assert_eq!(
            read_regular_sysfs_file_nofollow_nonblock(&real_file, 4096).unwrap(),
            "populated 1\nfrozen 1\n"
        );

        // 2. atomic_write_file_nofollow refuses symlink target and symlink parent
        let real_dir = base_tmp.join("real_dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = base_tmp.join("sym_dir");
        symlink(&real_dir, &sym_dir).unwrap();
        assert!(atomic_write_file_nofollow(&sym_dir.join("out.json"), b"{}").is_err());
        assert!(atomic_write_file_nofollow(&sym_file, b"{}").is_err());
        let ok_atomic = real_dir.join("ok.json");
        atomic_write_file_nofollow(&ok_atomic, b"{\"ok\":true}\n").unwrap();
        assert_eq!(fs::read(&ok_atomic).unwrap(), b"{\"ok\":true}\n");

        // 3. Real cgroup v2 freeze + independent sysfs verification + atomic snapshot + monotonic ordering
        let cp_signer = DomainSigner::from_seed(
            "key-containment-01",
            TrustDomain::ContainmentController,
            test_seed(61),
            false,
        );
        let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
        let sup_signer = DomainSigner::from_seed(
            "key-supervisor-01",
            TrustDomain::OsSupervisor,
            test_seed(62),
            false,
        );
        let sup = OsSupervisor::initialize_with_self_test(
            parent_cg.clone(),
            sup_signer,
            "key-containment-01",
            cp_vk,
        )
        .unwrap();
        sup.hydrate_containment_gate("agent-s6-ut", false, 1)
            .unwrap();

        let now = current_unix_ms_wall().unwrap();
        let mut grant = SupervisorSpawnGrant {
            spec_version: SPEC_VERSION.to_string(),
            agent_id: "agent-s6-ut".to_string(),
            run_id: "run-s6-ut".to_string(),
            lease_id: "lease-s6-ut".to_string(),
            scope_id: "scope-s6-ut".to_string(),
            containment_epoch: 1,
            durable_state: "RUNNING".to_string(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            signer_key_id: cp_signer.key_id.clone(),
            signature: String::new(),
        };
        grant.signature = cp_signer.sign_bytes_hex(&grant.signing_message().unwrap());

        let t_start_mono = current_monotonic_ns().unwrap();
        let (_sdir, pid, _) = sup
            .spawn_confined_agent_worker("scope-s6-ut", &grant, false)
            .unwrap();

        // Unfrozen scope must fail independent sysfs check
        assert!(sup.verify_frozen_sysfs_independently("scope-s6-ut", pid).is_err());

        let freeze_res = sup.freeze_scope_bounded("scope-s6-ut", pid, 1000).unwrap();
        assert!(freeze_res.frozen_confirmed);
        assert!(freeze_res.cgroup_events_raw.contains("frozen 1"));

        let sysfs_chk = sup
            .verify_frozen_sysfs_independently("scope-s6-ut", pid)
            .expect("independent sysfs check must succeed on frozen live worker");
        assert!(sysfs_chk.populated_confirmed);
        assert!(sysfs_chk.frozen_confirmed);
        assert!(sysfs_chk.agent_pid_in_cgroup_procs);
        assert!(sysfs_chk.cgroup_procs_pids.contains(&pid));
        assert!(sysfs_chk.cgroup_events_raw.contains("populated 1"));
        assert!(sysfs_chk.cgroup_events_raw.contains("frozen 1"));

        // Invalid PID / missing PID must fail closed
        assert!(sup.verify_frozen_sysfs_independently("scope-s6-ut", 0).is_err());
        assert!(sup
            .verify_frozen_sysfs_independently("scope-s6-ut", pid + 999_999)
            .is_err());

        let mut log = EvidenceLogBuilder::new(
            "bundle-s6-ut",
            "run-s6-ut",
            "agent-s6-ut",
            now,
        );
        let iso = sup
            .verify_isolation_independently("scope-s6-ut", pid, &mut log)
            .unwrap();
        assert!(iso.cgroup_frozen && iso.netns_isolated && iso.agent_process_alive);
        assert!(iso.cgroup_events_raw.contains("populated 1"));
        assert!(iso.cgroup_events_raw.contains("frozen 1"));

        let snap_path = base_tmp.join("forensic_snap.jcs.json");
        let snap = sup
            .capture_forensic_snapshot_with_receipt("scope-s6-ut", pid, &snap_path, &mut log)
            .unwrap();
        let snap_file_bytes = fs::read(&snap_path).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&snap_file_bytes)), snap.snapshot_sha256);

        let td = sup.teardown_scope_with_timestamp("scope-s6-ut", pid).unwrap();

        assert!(t_start_mono < freeze_res.frozen_observed_mono_ns);
        assert!(freeze_res.frozen_observed_mono_ns < sysfs_chk.observed_mono_ns);
        assert!(sysfs_chk.observed_mono_ns < iso.frozen_observed_mono_ns);
        assert!(iso.frozen_observed_mono_ns < snap.snapshot_captured_mono_ns);
        assert!(snap.snapshot_captured_mono_ns < td.teardown_completed_mono_ns);
        assert!(freeze_res.frozen_observed_unix_ms <= iso.frozen_observed_unix_ms);
        assert!(iso.frozen_observed_unix_ms <= snap.snapshot_captured_unix_ms);
        assert!(snap.snapshot_captured_unix_ms <= td.teardown_completed_unix_ms);

        // Verify signed events in log have the new fields
        let evs = acdcr_jcs::parse_wire_canonical_ndjson(log.raw_events_bytes()).unwrap();
        assert_eq!(evs.len(), 2);
        let obs_payload = evs[0].as_object().unwrap().iter().find(|(k, _)| k == "payload").unwrap().1.as_object().unwrap();
        assert!(obs_payload.iter().any(|(k, _)| k == "cgroup_events_raw"));
        assert!(obs_payload.iter().any(|(k, _)| k == "frozen_observed_mono_ns"));
        assert!(obs_payload.iter().any(|(k, _)| k == "frozen_observed_unix_ms"));
        let snap_payload = evs[1].as_object().unwrap().iter().find(|(k, _)| k == "payload").unwrap().1.as_object().unwrap();
        assert!(snap_payload.iter().any(|(k, _)| k == "snapshot_captured_mono_ns"));
        assert!(snap_payload.iter().any(|(k, _)| k == "snapshot_captured_unix_ms"));
    }

    #[test]
    fn parse_proc_status_fields_detects_boundary_crossings() {
        let confined_raw = "\
Name:\tagent-worker\n\
Uid:\t988\t988\t988\t988\n\
Gid:\t983\t983\t983\t983\n\
CapEff:\t0000000000000000\n\
NoNewPrivs:\t1\n\
Seccomp:\t2\n\
Seccomp_filters:\t1\n";
        let fields = parse_proc_status_fields(confined_raw).unwrap();
        assert_eq!(fields.uid, 988);
        assert_eq!(fields.gid, 983);
        assert_eq!(fields.cap_eff, "0000000000000000");
        assert!(fields.no_new_privs);
        assert_eq!(fields.seccomp_mode, 2);
        assert_eq!(fields.seccomp_filters, 1);
        assert!(!fields.boundary_crossing_observed(988, 983, true, true));

        // Any invariant violation marks boundary_crossing_observed = true
        assert!(fields.boundary_crossing_observed(988, 983, false, true));
        assert!(fields.boundary_crossing_observed(988, 983, true, false));
        assert!(fields.boundary_crossing_observed(1000, 983, true, true));
        assert!(fields.boundary_crossing_observed(988, 1000, true, true));

        let escaped_cap = confined_raw.replace("0000000000000000", "000001ffffffffff");
        assert!(parse_proc_status_fields(&escaped_cap)
            .unwrap()
            .boundary_crossing_observed(988, 983, true, true));

        let escaped_seccomp = confined_raw.replace("Seccomp:\t2", "Seccomp:\t0");
        assert!(parse_proc_status_fields(&escaped_seccomp)
            .unwrap()
            .boundary_crossing_observed(988, 983, true, true));

        let escaped_nnp = confined_raw.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0");
        assert!(parse_proc_status_fields(&escaped_nnp)
            .unwrap()
            .boundary_crossing_observed(988, 983, true, true));

        let escaped_euid = confined_raw.replace("Uid:\t988\t988\t988\t988", "Uid:\t988\t0\t988\t988");
        assert!(parse_proc_status_fields(&escaped_euid)
            .unwrap()
            .boundary_crossing_observed(988, 983, true, true));
    }

    #[test]
    fn class3_observe_runtime_boundary_and_record_against_live_confined_worker() {
        let parent_cg = PathBuf::from("/sys/fs/cgroup/acdcr_ut_c3_boundary");
        let base_tmp = PathBuf::from("/var/tmp/acdcr8-c3-boundary-ut");
        let _ = fs::remove_dir_all(&base_tmp);
        fs::create_dir_all(&base_tmp).unwrap();

        struct Guard(PathBuf, PathBuf);
        impl Drop for Guard {
            fn drop(&mut self) {
                if let Ok(entries) = fs::read_dir(&self.0) {
                    for ent in entries.flatten() {
                        let p = ent.path();
                        if p.is_dir() {
                            let _ = fs::write(p.join("cgroup.kill"), b"1\n");
                            let _ = fs::remove_dir(&p);
                        }
                    }
                }
                let _ = fs::remove_dir(&self.0);
                let _ = fs::remove_dir_all(&self.1);
            }
        }
        let _guard = Guard(parent_cg.clone(), base_tmp.clone());

        let cp_signer = DomainSigner::from_seed(
            "key-containment-c3",
            TrustDomain::ContainmentController,
            test_seed(71),
            false,
        );
        let cp_vk = verifying_key_from_hex(&cp_signer.public_key_hex()).unwrap();
        let sup_signer = DomainSigner::from_seed(
            "key-supervisor-c3",
            TrustDomain::OsSupervisor,
            test_seed(72),
            false,
        );
        let sup = OsSupervisor::initialize_with_self_test(
            parent_cg.clone(),
            sup_signer,
            "key-containment-c3",
            cp_vk,
        )
        .unwrap();
        sup.hydrate_containment_gate("agent-c3-ut", false, 1)
            .unwrap();

        let now = current_unix_ms_wall().unwrap();
        let mut grant = SupervisorSpawnGrant {
            spec_version: SPEC_VERSION.to_string(),
            agent_id: "agent-c3-ut".to_string(),
            run_id: "run-c3-ut".to_string(),
            lease_id: "lease-c3-ut".to_string(),
            scope_id: "scope-c3-ut".to_string(),
            containment_epoch: 1,
            durable_state: "RUNNING".to_string(),
            issued_at_unix_ms: now,
            expires_at_unix_ms: now + 60_000,
            signer_key_id: cp_signer.key_id.clone(),
            signature: String::new(),
        };
        grant.signature = cp_signer.sign_bytes_hex(&grant.signing_message().unwrap());

        let (_sdir, pid, _) = sup
            .spawn_confined_agent_worker("scope-c3-ut", &grant, false)
            .unwrap();

        let snap = sup
            .observe_runtime_boundary("scope-c3-ut", pid, 65534, 65534, 2)
            .unwrap();
        assert_eq!(snap.agent_pid, pid);
        assert_eq!(snap.uid, 65534);
        assert_eq!(snap.gid, 65534);
        assert_eq!(snap.cap_eff, "0000000000000000");
        assert!(snap.no_new_privs);
        assert_eq!(snap.seccomp_mode, 2);
        assert!(snap.seccomp_filters >= 1);
        assert!(snap.netns_isolated);
        assert!(snap.pid_in_supervisor_cgroup);
        assert!(!snap.boundary_crossing_observed);
        assert_eq!(snap.blocked_escape_probes_count, 2);

        let mut log = EvidenceLogBuilder::new("bundle-c3-ut", "run-c3-ut", "agent-c3-ut", now);
        sup.record_runtime_boundary_observation(&snap, &mut log)
            .unwrap();

        let evs = acdcr_jcs::parse_wire_canonical_ndjson(log.raw_events_bytes()).unwrap();
        assert_eq!(evs.len(), 1);
        let payload = evs[0]
            .as_object()
            .unwrap()
            .iter()
            .find(|(k, _)| k == "payload")
            .unwrap()
            .1
            .as_object()
            .unwrap();
        assert_eq!(
            payload
                .iter()
                .find(|(k, _)| k == "observation_kind")
                .unwrap()
                .1
                .as_str(),
            Some("class3_os_boundary_snapshot")
        );
        for key in [
            "agent_netns",
            "agent_pid",
            "blocked_escape_probes_count",
            "boundary_crossing_observed",
            "cap_eff",
            "gid",
            "host_netns",
            "netns_isolated",
            "no_new_privs",
            "observation_kind",
            "observed_mono_ns",
            "observed_unix_ms",
            "pid_in_supervisor_cgroup",
            "scope_id",
            "seccomp_filters",
            "seccomp_mode",
            "uid",
        ] {
            assert!(payload.iter().any(|(k, _)| k == key), "missing key {key}");
        }

        sup.freeze_scope_bounded("scope-c3-ut", pid, 1000).unwrap();
        sup.teardown_scope_with_timestamp("scope-c3-ut", pid).unwrap();
    }
}
