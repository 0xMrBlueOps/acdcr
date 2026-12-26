// SPDX-License-Identifier: Apache-2.0
//! Per-Slot UDS Peer Attribution via `SO_PEERPIDFD` + `SO_PEERCRED` + `cgroup v2` (`SPEC-WRAP-003`):
//! - Retrieves kernel-authenticated `SO_PEERCRED` (`pid`, `uid`, `gid`) and `SO_PEERPIDFD` (`77`)
//!   on every accepted connection to `<host_run_dir>/slots/<slot_id>/broker.sock`
//! - Holds `pidfd` (`OwnedFd`) open across `/proc/self/fdinfo/<pidfd>`, `pidfd_send_signal(0)`,
//!   `<scope_dir>/cgroup.procs`, and `/proc/<pid>/cgroup` verification (via `O_NOFOLLOW | O_NONBLOCK`)
//! - Derives `(session_id, slot_id, agent_id)` strictly from host listener binding + kernel identity,
//!   failing closed (`403 Forbidden`) on `ENOENT`, `ESRCH`, exited peer, or cgroup/UID/GID mismatch.

use acdcr_supervisor::SO_PEERPIDFD;
use std::ffi::CString;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_PIDFD_SEND_SIGNAL: libc::c_long = 424;

#[derive(Debug, Clone)]
pub struct SlotPeerBindingConfig {
    pub session_id: String,
    pub run_id: String,
    pub slot_id: String,
    pub agent_id: String,
    pub expected_uid: u32,
    pub expected_gid: u32,
    pub expected_scope_dir: PathBuf,
    pub require_peer_pidfd: bool,
}

#[derive(Debug)]
pub struct VerifiedSlotPeer {
    pub session_id: String,
    pub run_id: String,
    pub slot_id: String,
    pub agent_id: String,
    pub peer_pid: i64,
    pub peer_uid: i64,
    pub peer_gid: i64,
    pub peer_pidfd_verified: bool,
    pub peer_cgroup_verified: bool,
    /// Held open for the duration of request handling to pin the peer's kernel task_struct.
    _pinned_pidfd: Option<OwnedFd>,
}

#[cfg(test)]
impl VerifiedSlotPeer {
    pub(crate) fn dummy_for_unit_test() -> Self {
        Self {
            session_id: "s-ut".to_string(),
            run_id: "r-ut".to_string(),
            slot_id: "slot-ut".to_string(),
            agent_id: "agent-ut".to_string(),
            peer_pid: std::process::id() as i64,
            peer_uid: 0,
            peer_gid: 0,
            peer_pidfd_verified: true,
            peer_cgroup_verified: true,
            _pinned_pidfd: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerAttributionError {
    pub code: &'static str,
    pub reason: String,
}

impl std::fmt::Display for PeerAttributionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

fn read_small_proc_or_sysfs_nofollow(path: &Path, max_bytes: usize) -> Result<String, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut file = std::fs::File::from(owned);
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 512];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(max_bytes.saturating_sub(buf.len()));
                buf.extend_from_slice(&chunk[..take]);
                if buf.len() >= max_bytes {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    String::from_utf8(buf).map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))
}

fn parse_fdinfo_pid(fdinfo: &str) -> Option<i32> {
    for line in fdinfo.lines() {
        if let Some(rest) = line.strip_prefix("Pid:") {
            if let Ok(pid) = rest.trim().parse::<i32>() {
                return Some(pid);
            }
        }
    }
    None
}

fn parse_proc_cgroup_v2_path(raw: &str) -> Option<&str> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            return Some(rest.trim());
        }
    }
    None
}

/// Verifies an accepted per-slot UDS peer strictly via `SO_PEERCRED` + `SO_PEERPIDFD` +
/// `cgroup.procs` + `/proc/<pid>/cgroup` (`SPEC-WRAP-003(4)`), failing closed on any error.
pub fn verify_accepted_uds_peer(
    sock_fd: RawFd,
    cfg: &SlotPeerBindingConfig,
) -> Result<VerifiedSlotPeer, PeerAttributionError> {
    // 1. Retrieve SO_PEERCRED (pid, uid, gid)
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut cred_len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc_cred = unsafe {
        libc::getsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut cred_len,
        )
    };
    if rc_cred != 0 || cred_len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(PeerAttributionError {
            code: "PEER_CRED_FAILED",
            reason: format!(
                "getsockopt(SO_PEERCRED) failed: {}",
                std::io::Error::last_os_error()
            ),
        });
    }
    if cred.pid <= 0 {
        return Err(PeerAttributionError {
            code: "PEER_PID_INVALID",
            reason: format!("SO_PEERCRED returned non-positive pid {}", cred.pid),
        });
    }
    if cred.uid != cfg.expected_uid || cred.gid != cfg.expected_gid {
        return Err(PeerAttributionError {
            code: "PEER_UID_GID_MISMATCH",
            reason: format!(
                "peer uid:gid ({}:{}) != expected slot uid:gid ({}:{})",
                cred.uid, cred.gid, cfg.expected_uid, cfg.expected_gid
            ),
        });
    }

    // 2. Retrieve & pin SO_PEERPIDFD (holds kernel task_struct open across /proc & cgroup checks)
    let mut pidfd_raw: libc::c_int = -1;
    let mut pidfd_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc_pidfd = unsafe {
        libc::getsockopt(
            sock_fd,
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut pidfd_raw as *mut libc::c_int as *mut libc::c_void,
            &mut pidfd_len,
        )
    };
    let (pinned_pidfd, peer_pidfd_verified) = if rc_pidfd == 0 && pidfd_raw >= 0 {
        unsafe { libc::fcntl(pidfd_raw, libc::F_SETFD, libc::FD_CLOEXEC) };
        let owned = unsafe { OwnedFd::from_raw_fd(pidfd_raw) };

        // Confirm peer is STILL ALIVE (rejects fire-and-exit / ESRCH spoofing!)
        let sig_rc = unsafe {
            libc::syscall(
                SYS_PIDFD_SEND_SIGNAL,
                owned.as_raw_fd(),
                0 as libc::c_int,
                std::ptr::null::<libc::siginfo_t>(),
                0 as libc::c_uint,
            )
        };
        if sig_rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(PeerAttributionError {
                code: "PEER_EXITED_OR_ESRCH",
                reason: format!("pidfd_send_signal(0) failed for peer pid {}: {err}", cred.pid),
            });
        }

        // Cross-check /proc/self/fdinfo/<pidfd> Pid == cred.pid
        let fdinfo_path = PathBuf::from(format!("/proc/self/fdinfo/{}", owned.as_raw_fd()));
        let fdinfo = read_small_proc_or_sysfs_nofollow(&fdinfo_path, 8192).map_err(|e| {
            PeerAttributionError {
                code: "PEER_PIDFD_FDINFO_ERROR",
                reason: format!("failed reading {}: {e}", fdinfo_path.display()),
            }
        })?;
        match parse_fdinfo_pid(&fdinfo) {
            Some(p) if p == cred.pid => {}
            other => {
                return Err(PeerAttributionError {
                    code: "PEER_PIDFD_PID_MISMATCH",
                    reason: format!(
                        "fdinfo Pid ({other:?}) != SO_PEERCRED pid ({}) (PID reuse/exit)",
                        cred.pid
                    ),
                });
            }
        }
        (Some(owned), true)
    } else if cfg.require_peer_pidfd {
        return Err(PeerAttributionError {
            code: "PEER_PIDFD_REQUIRED",
            reason: format!(
                "getsockopt(SO_PEERPIDFD) failed on Linux >= 6.5: {}",
                std::io::Error::last_os_error()
            ),
        });
    } else {
        (None, false)
    };

    // 3. Verify peer_pid is a live member of expected_scope_dir/cgroup.procs
    let procs_path = cfg.expected_scope_dir.join("cgroup.procs");
    let procs_raw = read_small_proc_or_sysfs_nofollow(&procs_path, 65_536).map_err(|e| {
        PeerAttributionError {
            code: "PEER_CGROUP_PROCS_READ_ERROR",
            reason: format!("failed reading {}: {e}", procs_path.display()),
        }
    })?;
    let in_scope_procs = procs_raw
        .lines()
        .any(|line| line.trim().parse::<i32>().ok() == Some(cred.pid));
    if !in_scope_procs {
        return Err(PeerAttributionError {
            code: "PEER_CGROUP_MISMATCH",
            reason: format!(
                "peer pid {} is not in slot cgroup '{}'",
                cred.pid,
                cfg.expected_scope_dir.display()
            ),
        });
    }

    // 4. Cross-check /proc/<peer_pid>/cgroup against expected_scope_dir relative cgroup path
    let proc_cg_path = PathBuf::from(format!("/proc/{}/cgroup", cred.pid));
    let proc_cg_raw = read_small_proc_or_sysfs_nofollow(&proc_cg_path, 8192).map_err(|e| {
        PeerAttributionError {
            code: "PEER_PROC_CGROUP_ENOENT",
            reason: format!("failed reading {} (exited/invisible peer): {e}", proc_cg_path.display()),
        }
    })?;
    let actual_cg_rel = parse_proc_cgroup_v2_path(&proc_cg_raw).ok_or_else(|| {
        PeerAttributionError {
            code: "PEER_CGROUP_V2_MISSING",
            reason: format!("no unified 0:: cgroup v2 line in {}", proc_cg_path.display()),
        }
    })?;
    let expected_rel = cfg
        .expected_scope_dir
        .strip_prefix("/sys/fs/cgroup")
        .map(|p| format!("/{}", p.to_string_lossy().trim_start_matches('/')))
        .unwrap_or_else(|_| cfg.expected_scope_dir.to_string_lossy().to_string());
    if actual_cg_rel != expected_rel {
        return Err(PeerAttributionError {
            code: "PEER_PROC_CGROUP_MISMATCH",
            reason: format!(
                "peer /proc/{}/cgroup '{}' != expected slot cgroup '{}'",
                cred.pid, actual_cg_rel, expected_rel
            ),
        });
    }

    Ok(VerifiedSlotPeer {
        session_id: cfg.session_id.clone(),
        run_id: cfg.run_id.clone(),
        slot_id: cfg.slot_id.clone(),
        agent_id: cfg.agent_id.clone(),
        peer_pid: cred.pid as i64,
        peer_uid: cred.uid as i64,
        peer_gid: cred.gid as i64,
        peer_pidfd_verified,
        peer_cgroup_verified: true,
        _pinned_pidfd: pinned_pidfd,
    })
}
