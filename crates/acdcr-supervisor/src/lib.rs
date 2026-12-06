// SPDX-License-Identifier: Apache-2.0
//! Linux OS Execution Supervisor (`ACDCR-SPEC-00`):
//! - Supervisor-owned parent `cgroup v2` hierarchy outside the agent's modifiable scope
//! - Mandatory startup self-test verifying `cgroup v2` delegation, `cgroup.freeze`, `CLONE_NEWNET`,
//!   and `seccomp` deny-by-default (`DEFAULT EPERM` allowlist) — fails closed if any check fails!
//! - Bounded-timeout `cgroup.freeze` (escalating to `SIGKILL` on timeout without opening gates)
//! - Independent `frozen 1` & `netns` verification, out-of-band forensic snapshot, and teardown.

use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::EventType;
use acdcr_jcs::{to_canonical_bytes, JcsValue};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);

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

#[derive(Debug, Clone)]
pub struct SelfTestAttestation {
    pub parent_cgroup_path: PathBuf,
    pub cgroup_v2_verified: bool,
    pub freezer_roundtrip_verified: bool,
    pub netns_isolation_verified: bool,
    pub seccomp_deny_by_default_verified: bool,
    pub ebpf_optional_present: bool,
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
    pub host_netns_id: String,
    pub agent_netns_id: String,
}

/// Only constructible via `OsSupervisor::initialize_with_self_test`, guaranteeing at the type
/// level that no supervisor instance can operate if startup capability verification failed.
pub struct OsSupervisor {
    parent_cgroup: PathBuf,
    supervisor_signer: DomainSigner,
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

impl OsSupervisor {
    /// Initializes the Supervisor-owned parent `cgroup v2` and executes the mandatory startup
    /// self-test. Fails closed (`Err`) if `cgroup v2`, `cgroup.freeze`, `CLONE_NEWNET`, or
    /// `seccomp` deny-by-default enforcement cannot be verified.
    pub fn initialize_with_self_test(
        parent_cgroup: PathBuf,
        supervisor_signer: DomainSigner,
    ) -> Result<Self, SupervisorError> {
        // 1. Verify parent cgroup root sits on unified cgroup v2 hierarchy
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

        // 2. Verify cgroup.freeze write + kernel frozen state transition on transient probe child
        let probe_cg = parent_cgroup.join(format!("__selftest_{}", std::process::id()));
        let _ = fs::remove_dir(&probe_cg);
        fs::create_dir(&probe_cg).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cannot create child cgroup in supervisor parent {}: {e}",
                probe_cg.display()
            ))
        })?;
        fs::write(probe_cg.join("cgroup.freeze"), b"1\n").map_err(|e| {
            let _ = fs::remove_dir(&probe_cg);
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cgroup.freeze write '1' rejected: {e}"
            ))
        })?;
        let frozen_ok = read_cgroup_frozen_flag(&probe_cg).map_err(|e| {
            let _ = fs::remove_dir(&probe_cg);
            SupervisorError::SelfTestFailedFailClosed(e)
        })?;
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

        // 3. Verify CLONE_NEWNET + seccomp deny-by-default in a forked probe child
        let (netns_ok, seccomp_ok) = unsafe {
            let pid = libc::fork();
            if pid < 0 {
                return Err(SupervisorError::SelfTestFailedFailClosed(
                    "fork() failed during startup self-test".to_string(),
                ));
            }
            if pid == 0 {
                // Probe 1: CLONE_NEWNET network isolation
                if libc::unshare(libc::CLONE_NEWNET) != 0 {
                    libc::_exit(21);
                }
                // Probe 2: Install deny-by-default seccomp filter
                if install_seccomp_deny_by_default_current_thread().is_err() {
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

        // Feature-detect optional eBPF availability without ever requiring it for baseline parity
        let ebpf_optional_present = Path::new("/sys/fs/bpf").exists();

        Ok(Self {
            parent_cgroup: parent_cgroup.clone(),
            supervisor_signer,
            self_test: SelfTestAttestation {
                parent_cgroup_path: parent_cgroup,
                cgroup_v2_verified: true,
                freezer_roundtrip_verified: true,
                netns_isolation_verified: netns_ok,
                seccomp_deny_by_default_verified: seccomp_ok,
                ebpf_optional_present,
            },
        })
    }

    pub fn self_test_attestation(&self) -> &SelfTestAttestation {
        &self.self_test
    }

    /// Spawns a confined worker process inside a dedicated child `cgroup v2`, isolated `netns`,
    /// dropped unprivileged UID/GID (`65534` `nobody`), and `seccomp` deny-by-default filter.
    /// Returns `(scope_id, child_pid, status_pipe_read_fd)`.
    pub fn spawn_confined_agent_worker(
        &self,
        scope_id: &str,
        attempt_parent_cgroup_tamper: bool,
    ) -> Result<(PathBuf, i32, Option<bool>), SupervisorError> {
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
                return Err(SupervisorError::ScopeOperationFailed("pipe() failed".to_string()));
            }
            let pid = libc::fork();
            if pid < 0 {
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
            fs::write(scope_dir.join("cgroup.procs"), format!("{pid}\n")).map_err(|e| {
                libc::kill(pid, libc::SIGKILL);
                SupervisorError::ScopeOperationFailed(format!("write cgroup.procs failed: {e}"))
            })?;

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
    /// Never waits indefinitely on agent-held locks; escalates to `SIGKILL` on timeout.
    pub fn freeze_scope_bounded(
        &self,
        scope_id: &str,
        pid: i32,
        timeout_ms: u64,
    ) -> Result<FreezeOutcome, SupervisorError> {
        let scope_dir = self.parent_cgroup.join(scope_id);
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
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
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
    /// recording signed `OS_SUPERVISOR_OBSERVATION`.
    pub fn verify_isolation_independently(
        &self,
        scope_id: &str,
        pid: i32,
        log: &mut EvidenceLogBuilder,
    ) -> Result<IsolationVerification, SupervisorError> {
        let scope_dir = self.parent_cgroup.join(scope_id);
        let cgroup_frozen = read_cgroup_frozen_flag(&scope_dir)
            .map_err(SupervisorError::ScopeOperationFailed)?;

        let host_netns = fs::read_link("/proc/self/ns/net")
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("host netns: {e}")))?;
        let agent_netns = fs::read_link(format!("/proc/{pid}/ns/net"))
            .map(|p| p.to_string_lossy().to_string())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("agent netns: {e}")))?;

        let netns_isolated = host_netns != agent_netns;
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
                ("cgroup_frozen".to_string(), JcsValue::Bool(cgroup_frozen)),
                ("netns_isolated".to_string(), JcsValue::Bool(netns_isolated)),
                ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
            ],
        )
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

        Ok(IsolationVerification {
            cgroup_frozen,
            netns_isolated,
            host_netns_id: host_netns,
            agent_netns_id: agent_netns,
        })
    }

    /// Containment Step 5: Capture signed, SHA-256-hashed forensic snapshot outside the agent.
    pub fn capture_forensic_snapshot(
        &self,
        scope_id: &str,
        pid: i32,
        snapshot_out_path: &Path,
        log: &mut EvidenceLogBuilder,
    ) -> Result<String, SupervisorError> {
        let scope_dir = self.parent_cgroup.join(scope_id);
        let cg_events = fs::read_to_string(scope_dir.join("cgroup.events")).unwrap_or_default();
        let proc_status =
            fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        let status_head: String = proc_status.lines().take(8).collect::<Vec<_>>().join("|");

        let snap_jcs = JcsValue::Object(vec![
            (
                "cgroup_events".to_string(),
                JcsValue::String(cg_events.trim().to_string()),
            ),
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
        fs::write(snapshot_out_path, &snap_bytes)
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
    pub fn teardown_scope(&self, scope_id: &str, pid: i32) -> Result<(), SupervisorError> {
        let scope_dir = self.parent_cgroup.join(scope_id);
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let _ = fs::write(scope_dir.join("cgroup.freeze"), b"0\n");
        unsafe {
            let mut status: libc::c_int = 0;
            libc::waitpid(pid, &mut status, 0);
        }
        for _ in 0..20 {
            if fs::remove_dir(&scope_dir).is_ok() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(5));
        }
        fs::remove_dir(&scope_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "remove cgroup {} after teardown: {e}",
                scope_dir.display()
            ))
        })
    }
}
