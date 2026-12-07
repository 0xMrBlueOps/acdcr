// SPDX-License-Identifier: Apache-2.0
//! Linux OS Execution Supervisor (`ACDCR-SPEC-05`):
//! - Supervisor-owned parent `cgroup v2` hierarchy outside the agent's modifiable scope
//! - Mandatory fail-closed startup self-test verifying `cgroup v2`, `cgroup.freeze`,
//!   `CLONE_NEWNET`, and `seccomp` deny-by-default (`DEFAULT EPERM` allowlist)
//! - Freeze-first orphan child-cgroup sweep (`SPEC-SUP-003`)
//! - Cryptographically signed `SupervisorSpawnGrant` (`SPEC-SUP-005`) & containment gate (`SPEC-CONT-003`)
//! - Bounded-timeout `cgroup.freeze` (escalating to `SIGKILL` on timeout without opening gates)
//! - Exited-PID-safe independent `frozen 1` & `netns` verification, forensic snapshot, and teardown.

use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{EventType, SPEC_VERSION};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue, MAX_SAFE_INT};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
const SPAWN_GRANT_DOMAIN_TAG: &[u8] = b"ACDCR-SPAWN-GRANT-V1\0";
const ORPHAN_FREEZE_TIMEOUT_MS: u64 = 500;
const ORPHAN_TEARDOWN_TIMEOUT_MS: u64 = 500;
const SELFTEST_FREEZE_TIMEOUT_MS: u64 = 200;

static SELFTEST_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);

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
}

#[derive(Debug, Clone)]
pub struct IsolationVerification {
    pub cgroup_frozen: bool,
    pub netns_isolated: bool,
    pub agent_process_alive: bool,
    pub host_netns_id: String,
    pub agent_netns_id: String,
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
    supervisor_signer: DomainSigner,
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

        // Feature-detect optional eBPF availability without ever requiring it for baseline parity
        let ebpf_optional_present = Path::new("/sys/fs/bpf").exists();

        Ok(Self {
            parent_cgroup: parent_cgroup.clone(),
            supervisor_signer,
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
        let now_unix_ms = current_unix_ms_wall()?;
        grant.verify(
            scope_id,
            &self.trusted_containment_key_id,
            &self.trusted_containment_vk,
            now_unix_ms,
        )?;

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

        let deadline = Duration::from_millis(timeout_ms);
        loop {
            if let Ok(true) = read_cgroup_frozen_flag(&scope_dir) {
                return Ok(FreezeOutcome {
                    frozen_confirmed: true,
                    timed_out_escalated_kill: false,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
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
                return Ok(FreezeOutcome {
                    frozen_confirmed: false,
                    timed_out_escalated_kill: true,
                    elapsed_ms: start.elapsed().as_millis() as u64,
                });
            }
            thread::sleep(Duration::from_millis(5));
        }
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
            log.append_signed_event(
                &self.supervisor_signer,
                EventType::OsSupervisorObservation,
                vec![
                    (
                        "agent_netns".to_string(),
                        JcsValue::String(agent_netns.clone()),
                    ),
                    ("agent_process_alive".to_string(), JcsValue::Bool(false)),
                    ("cgroup_frozen".to_string(), JcsValue::Bool(true)),
                    ("netns_isolated".to_string(), JcsValue::Bool(true)),
                    ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
                ],
            )
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

            return Ok(IsolationVerification {
                cgroup_frozen: true,
                netns_isolated: true,
                agent_process_alive: false,
                host_netns_id: host_netns,
                agent_netns_id: agent_netns,
            });
        }

        let cgroup_frozen = read_cgroup_frozen_flag(&scope_dir)
            .map_err(SupervisorError::ScopeOperationFailed)?;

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

        log.append_signed_event(
            &self.supervisor_signer,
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
                ("cgroup_frozen".to_string(), JcsValue::Bool(cgroup_frozen)),
                ("netns_isolated".to_string(), JcsValue::Bool(netns_isolated)),
                ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
            ],
        )
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

        Ok(IsolationVerification {
            cgroup_frozen,
            netns_isolated,
            agent_process_alive,
            host_netns_id: host_netns,
            agent_netns_id: agent_netns,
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
        validate_scope_id(scope_id)?;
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
            let cg_events = fs::read_to_string(scope_dir.join("cgroup.events")).unwrap_or_default();
            let cg_procs = fs::read_to_string(scope_dir.join("cgroup.procs")).unwrap_or_default();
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

        if let Some(parent) = snapshot_out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        }
        let mut snap_file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(snapshot_out_path)
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        snap_file
            .write_all(&snap_bytes)
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        snap_file
            .sync_all()
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

        let snap_hash = hex::encode(Sha256::digest(&snap_bytes));
        log.append_signed_event(
            &self.supervisor_signer,
            EventType::ForensicSnapshotCaptured,
            vec![
                ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
                (
                    "snapshot_sha256".to_string(),
                    JcsValue::String(snap_hash.clone()),
                ),
            ],
        )
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

        Ok(snap_hash)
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
}
