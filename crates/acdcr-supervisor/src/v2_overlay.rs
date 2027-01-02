// SPDX-License-Identifier: Apache-2.0
//! V2.0 OS Supervisor OverlayFS Copy-on-Write Isolation, `openat2` (`RESOLVE_BENEATH`)
//! Path Confinement, Extended Startup Self-Test (`SPEC-WRAP-002`), In-Slot Direct `execve`
//! (`SPEC-STREAM-004`), Live `ACDCR-TREE-V2\x00` Directory Walker (`SPEC-C2-001`),
//! `upperdir` Commit-Time Hardening (`SPEC-C2-002`, `SPEC-C2-006`), and Atomic Promotion.

use crate::{
    build_external_runtime_seccomp_bpf, current_monotonic_ns, current_unix_ms_wall,
    install_seccomp_filter_noalloc, kill_sigkill_guarded, read_cgroup_procs_guarded,
    run_loopback_to_uds_forwarder, validate_scope_id, waitpid_nohang_guarded, write_all_noalloc,
    read_exact_noalloc, FwdConn, IfReqFlags, OsSupervisor, PreparedEntry, SelfTestAttestation,
    SelfTestFaultInjection, SupervisorError, SupervisorSpawnGrant, FWD_MAX_CONNS,
};
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::{compute_canonical_tree_v2, CanonicalTreeEntry, EventType};
use acdcr_jcs::{is_strict_nfc, JcsValue};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(target_arch = "x86_64")]
pub const SYS_OPENAT2: libc::c_long = 437;
#[cfg(target_arch = "aarch64")]
pub const SYS_OPENAT2: libc::c_long = 437;

#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT2: libc::c_long = 316;
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT2: libc::c_long = 276;

pub const SO_PEERPIDFD: libc::c_int = 77;

pub const RESOLVE_NO_XDEV: u64 = 0x01;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04;
pub const RESOLVE_BENEATH: u64 = 0x08;
pub const STRICT_RESOLVE_FLAGS: u64 =
    RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;

// Native Linux POSIX filesystem magics permitted for OverlayFS upperdir/workdir
pub const EXT4_SUPER_MAGIC: i64 = 0xEF53;
pub const TMPFS_MAGIC: i64 = 0x0102_1994;
pub const XFS_SUPER_MAGIC: i64 = 0x5846_5342;
pub const BTRFS_SUPER_MAGIC: i64 = 0x9123_683E;
pub const RAMFS_MAGIC: i64 = 0x8584_58F6;

// Explicitly rejected non-POSIX / remote / nested filesystem magics
pub const V9FS_MAGIC: i64 = 0x0102_1997; // WSL2 9p / drvfs
pub const OVERLAYFS_SUPER_MAGIC: i64 = 0x794C_7630;
pub const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
pub const NFS_SUPER_MAGIC: i64 = 0x6969;

static V2_PROBE_COUNTER: AtomicU64 = AtomicU64::new(0);
static COMMIT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct OpenHow {
    pub flags: u64,
    pub mode: u64,
    pub resolve: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2SelfTestFaultInjection {
    None,
    V1Fault(SelfTestFaultInjection),
    Openat2ProbeFailure,
    ScratchUnsupportedFilesystem,
    OverlayFsProbeFailure,
    PeerPidfdProbeFailure,
}

#[derive(Debug, Clone)]
pub struct V2SelfTestAttestation {
    pub v1: SelfTestAttestation,
    pub scratch_root: PathBuf,
    pub scratch_fs_magic: i64,
    pub openat2_resolve_beneath_verified: bool,
    pub overlayfs_full_lifecycle_verified: bool,
    pub peer_pidfd_supported: bool,
    pub kernel_version: (u32, u32),
}

// ---------------------------------------------------------------------------
// Kernel Version, statfs & Raw Linux Syscall Helpers
// ---------------------------------------------------------------------------

pub fn detect_linux_kernel_version() -> Result<(u32, u32), SupervisorError> {
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "uname() failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let rel = unsafe { CStr::from_ptr(uts.release.as_ptr()) }
        .to_string_lossy()
        .to_string();
    let mut parts = rel.split('.');
    let major: u32 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "cannot parse kernel major version from '{rel}'"
            ))
        })?;
    let minor_str = parts.next().unwrap_or("0");
    let minor_digits: String = minor_str.chars().take_while(|c| c.is_ascii_digit()).collect();
    let minor: u32 = minor_digits.parse().map_err(|_| {
        SupervisorError::SelfTestFailedFailClosed(format!(
            "cannot parse kernel minor version from '{rel}'"
        ))
    })?;
    Ok((major, minor))
}

pub fn statfs_magic(path: &Path) -> Result<i64, SupervisorError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::SelfTestFailedFailClosed(format!(
            "path contains NUL byte: {}",
            path.display()
        ))
    })?;
    let mut stfs: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stfs) } != 0 {
        return Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "statfs({}) failed: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(stfs.f_type as i64)
}

pub fn validate_scratch_root_filesystem(scratch_root: &Path) -> Result<i64, SupervisorError> {
    let lmeta = fs::symlink_metadata(scratch_root).map_err(|e| {
        SupervisorError::SelfTestFailedFailClosed(format!(
            "scratch_root '{}' lstat failed: {e}",
            scratch_root.display()
        ))
    })?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_dir() {
        return Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "scratch_root '{}' must be a real non-symlink directory",
            scratch_root.display()
        )));
    }
    let magic = statfs_magic(scratch_root)?;
    match magic {
        EXT4_SUPER_MAGIC | TMPFS_MAGIC | XFS_SUPER_MAGIC | BTRFS_SUPER_MAGIC | RAMFS_MAGIC => {
            Ok(magic)
        }
        V9FS_MAGIC => Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "SPEC-WRAP-002 FAIL_CLOSED: scratch_root '{}' resides on 9p/drvfs (magic 0x{magic:x}), which does not support OverlayFS whiteouts; upperdir/workdir MUST reside on native Linux ext4/xfs/tmpfs",
            scratch_root.display()
        ))),
        OVERLAYFS_SUPER_MAGIC => Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "SPEC-WRAP-002 FAIL_CLOSED: scratch_root '{}' resides on overlayfs (magic 0x{magic:x}), prohibited for upperdir/workdir",
            scratch_root.display()
        ))),
        other => Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "SPEC-WRAP-002 FAIL_CLOSED: scratch_root '{}' resides on unsupported filesystem magic 0x{other:x} for OverlayFS upperdir/workdir",
            scratch_root.display()
        ))),
    }
}

pub fn sys_openat2(dirfd: RawFd, path: &CStr, how: &OpenHow) -> Result<OwnedFd, std::io::Error> {
    let rc = unsafe {
        libc::syscall(
            SYS_OPENAT2,
            dirfd,
            path.as_ptr(),
            how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(rc as RawFd) })
    }
}

fn sys_renameat2(
    olddirfd: RawFd,
    oldpath: &CStr,
    newdirfd: RawFd,
    newpath: &CStr,
    flags: u32,
) -> Result<(), std::io::Error> {
    let rc = unsafe {
        libc::syscall(
            SYS_RENAMEAT2,
            olddirfd,
            oldpath.as_ptr(),
            newdirfd,
            newpath.as_ptr(),
            flags,
        )
    };
    if rc < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, std::io::Error> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(st)
    }
}

fn fsync_fd(fd: RawFd) -> Result<(), std::io::Error> {
    if unsafe { libc::fsync(fd) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn fchmod_fd(fd: RawFd, mode: u32) -> Result<(), std::io::Error> {
    if unsafe { libc::fchmod(fd, (mode & 0o777) as libc::mode_t) } != 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn list_xattrs_fd(fd: RawFd) -> Result<Vec<String>, SupervisorError> {
    let sz = unsafe { libc::flistxattr(fd, std::ptr::null_mut(), 0) };
    if sz < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::EOPNOTSUPP)) {
            return Ok(Vec::new());
        }
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "flistxattr failed: {err}"
        )));
    }
    if sz == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0u8; sz as usize];
    let n = unsafe {
        libc::flistxattr(fd, buf.as_mut_ptr() as *mut libc::c_char, buf.len())
    };
    if n < 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "flistxattr read failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    buf.truncate(n as usize);
    let mut names = Vec::new();
    for slice in buf.split(|&b| b == 0) {
        if !slice.is_empty() {
            names.push(String::from_utf8_lossy(slice).to_string());
        }
    }
    Ok(names)
}

fn get_xattr_fd(fd: RawFd, name: &str) -> Result<Option<Vec<u8>>, SupervisorError> {
    let c_name = CString::new(name.as_bytes()).map_err(|_| {
        SupervisorError::ScopeOperationFailed("xattr name contains NUL".to_string())
    })?;
    let sz = unsafe { libc::fgetxattr(fd, c_name.as_ptr(), std::ptr::null_mut(), 0) };
    if sz < 0 {
        let err = std::io::Error::last_os_error();
        if matches!(err.raw_os_error(), Some(libc::ENODATA) | Some(libc::EOPNOTSUPP)) {
            return Ok(None);
        }
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "fgetxattr('{name}') failed: {err}"
        )));
    }
    let mut buf = vec![0u8; sz as usize];
    let n = unsafe {
        libc::fgetxattr(
            fd,
            c_name.as_ptr(),
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n < 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "fgetxattr('{name}') read failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    buf.truncate(n as usize);
    Ok(Some(buf))
}

fn read_dir_entries_from_fd(dirfd: RawFd) -> Result<Vec<CString>, SupervisorError> {
    let dup_fd = unsafe { libc::fcntl(dirfd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "fcntl(F_DUPFD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "fdopendir failed: {err}"
        )));
    }
    // Always rewind to offset 0 because F_DUPFD_CLOEXEC shares the open file description offset.
    unsafe { libc::rewinddir(dirp) };
    let mut entries = Vec::new();
    loop {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            let err_no = unsafe { *libc::__errno_location() };
            unsafe { libc::closedir(dirp) };
            if err_no != 0 {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "readdir failed: {}",
                    std::io::Error::from_raw_os_error(err_no)
                )));
            }
            break;
        }
        let name_cstr = unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) };
        let b = name_cstr.to_bytes();
        if b == b"." || b == b".." {
            continue;
        }
        entries.push(name_cstr.to_owned());
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// Pinned-dirfd `openat2` Root Confinement (`SPEC-C2-002`)
// ---------------------------------------------------------------------------

/// Root-pinned workspace handle enforcing `__NR_openat2` (`RESOLVE_BENEATH |
/// RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`) for every relative path
/// lookup, read, write, and unlink. Never uses `Path::join` on untrusted relative paths.
pub struct PinnedWorkspaceRoot {
    root_fd: OwnedFd,
}

impl PinnedWorkspaceRoot {
    pub fn open(root_path: &Path) -> Result<Self, SupervisorError> {
        let lmeta = fs::symlink_metadata(root_path).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "lstat workspace root '{}': {e}",
                root_path.display()
            ))
        })?;
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_dir() {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "workspace root '{}' must be a real non-symlink directory",
                root_path.display()
            )));
        }
        let c_root = CString::new(root_path.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("workspace root contains NUL byte".to_string())
        })?;
        let fd = unsafe {
            libc::open(
                c_root.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "open workspace root '{}': {}",
                root_path.display(),
                std::io::Error::last_os_error()
            )));
        }
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        let st = fstat_fd(owned.as_raw_fd()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("fstat workspace root: {e}"))
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(SupervisorError::ScopeOperationFailed(
                "workspace root fd is not a directory".to_string(),
            ));
        }
        Ok(Self { root_fd: owned })
    }

    /// Opens a readable `PinnedWorkspaceRoot` anchored strictly to an existing pinned
    /// `O_PATH | O_DIRECTORY` (or `O_RDONLY | O_DIRECTORY`) file descriptor without
    /// re-traversing any filesystem path string.
    pub fn from_pinned_dir_fd(pinned_fd: RawFd) -> Result<Self, SupervisorError> {
        let dot = CString::new(".").unwrap();
        let how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: STRICT_RESOLVE_FLAGS,
        };
        let owned = sys_openat2(pinned_fd, &dot, &how).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "openat2 '.' from pinned lowerdir fd {pinned_fd} failed: {e}"
            ))
        })?;
        let st = fstat_fd(owned.as_raw_fd()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("fstat pinned dir fd: {e}"))
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(SupervisorError::ScopeOperationFailed(
                "pinned workspace fd is not a directory".to_string(),
            ));
        }
        Ok(Self { root_fd: owned })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.root_fd.as_raw_fd()
    }

    /// Raw kernel `__NR_openat2` invocation under `STRICT_RESOLVE_FLAGS` without user-space
    /// pre-filtering so kernel `EXDEV` / `ELOOP` rejections can be exercised directly.
    pub fn openat2_strict_raw(
        &self,
        relpath: &str,
        flags: u64,
        mode: u64,
    ) -> Result<OwnedFd, std::io::Error> {
        let c_rel = CString::new(relpath.as_bytes())
            .map_err(|_| std::io::Error::from_raw_os_error(libc::EINVAL))?;
        let how = OpenHow {
            flags: flags | (libc::O_CLOEXEC as u64),
            mode,
            resolve: STRICT_RESOLVE_FLAGS,
        };
        sys_openat2(self.root_fd.as_raw_fd(), &c_rel, &how)
    }

    fn open_dir_beneath_raw(&self, relpath: &str) -> Result<OwnedFd, std::io::Error> {
        if relpath.is_empty() {
            // Open a fresh independent open-file-description for "." so directory read offsets
            // never alias across multiple walks on the same PinnedWorkspaceRoot.
            let dot = CString::new(".").unwrap();
            let how = OpenHow {
                flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: STRICT_RESOLVE_FLAGS,
            };
            return sys_openat2(self.root_fd.as_raw_fd(), &dot, &how);
        }
        let fd = self.openat2_strict_raw(
            relpath,
            (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NONBLOCK) as u64,
            0,
        )?;
        let st = fstat_fd(fd.as_raw_fd())?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        Ok(fd)
    }

    pub fn open_dir_beneath(&self, relpath: &str) -> Result<OwnedFd, SupervisorError> {
        self.open_dir_beneath_raw(relpath).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("openat2 dir '{relpath}' failed: {e}"))
        })
    }

    pub fn open_reg_read_beneath(&self, relpath: &str) -> Result<(OwnedFd, libc::stat), SupervisorError> {
        let fd = self
            .openat2_strict_raw(relpath, (libc::O_RDONLY | libc::O_NONBLOCK) as u64, 0)
            .map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!(
                    "openat2 regular file '{relpath}' failed: {e}"
                ))
            })?;
        let st = fstat_fd(fd.as_raw_fd())
            .map_err(|e| SupervisorError::ScopeOperationFailed(format!("fstat reg: {e}")))?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "'{relpath}' is not a regular file"
            )));
        }
        Ok((fd, st))
    }

    /// Ensures parent directory chain exists beneath `root_fd` using pinned `mkdirat` + `openat2`.
    pub fn ensure_dir_beneath(&self, rel_dir: &str, mode: u32) -> Result<OwnedFd, SupervisorError> {
        let mut cur_fd = self.open_dir_beneath("")?;
        if rel_dir.is_empty() {
            return Ok(cur_fd);
        }
        validate_canonical_relpath(rel_dir)?;
        for seg in rel_dir.split('/') {
            let c_seg = CString::new(seg.as_bytes()).map_err(|_| {
                SupervisorError::ScopeOperationFailed("invalid NUL in segment".to_string())
            })?;
            let how = OpenHow {
                flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: STRICT_RESOLVE_FLAGS,
            };
            match sys_openat2(cur_fd.as_raw_fd(), &c_seg, &how) {
                Ok(next) => {
                    cur_fd = next;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => {
                    let rc = unsafe {
                        libc::mkdirat(cur_fd.as_raw_fd(), c_seg.as_ptr(), (mode & 0o777) as libc::mode_t)
                    };
                    if rc != 0 {
                        let merr = std::io::Error::last_os_error();
                        if merr.raw_os_error() != Some(libc::EEXIST) {
                            return Err(SupervisorError::ScopeOperationFailed(format!(
                                "mkdirat('{seg}') in '{rel_dir}' failed: {merr}"
                            )));
                        }
                    }
                    let next = sys_openat2(cur_fd.as_raw_fd(), &c_seg, &how).map_err(|oe| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 after mkdirat('{seg}') failed: {oe}"
                        ))
                    })?;
                    fchmod_fd(next.as_raw_fd(), mode & 0o777).map_err(|ce| {
                        SupervisorError::ScopeOperationFailed(format!("fchmod dir '{seg}': {ce}"))
                    })?;
                    let _ = fsync_fd(cur_fd.as_raw_fd());
                    cur_fd = next;
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOTDIR) => {
                    // Existing regular file at directory path -> remove file then create directory
                    let urc = unsafe { libc::unlinkat(cur_fd.as_raw_fd(), c_seg.as_ptr(), 0) };
                    if urc != 0 {
                        return Err(SupervisorError::ScopeOperationFailed(format!(
                            "unlinkat conflicting file '{seg}': {}",
                            std::io::Error::last_os_error()
                        )));
                    }
                    let rc = unsafe {
                        libc::mkdirat(cur_fd.as_raw_fd(), c_seg.as_ptr(), (mode & 0o777) as libc::mode_t)
                    };
                    if rc != 0 {
                        return Err(SupervisorError::ScopeOperationFailed(format!(
                            "mkdirat('{seg}') after unlink failed: {}",
                            std::io::Error::last_os_error()
                        )));
                    }
                    let next = sys_openat2(cur_fd.as_raw_fd(), &c_seg, &how).map_err(|oe| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 after replacing file with dir '{seg}' failed: {oe}"
                        ))
                    })?;
                    fchmod_fd(next.as_raw_fd(), mode & 0o777).map_err(|ce| {
                        SupervisorError::ScopeOperationFailed(format!("fchmod dir '{seg}': {ce}"))
                    })?;
                    let _ = fsync_fd(cur_fd.as_raw_fd());
                    cur_fd = next;
                }
                Err(e) => {
                    return Err(SupervisorError::ScopeOperationFailed(format!(
                        "openat2 segment '{seg}' in '{rel_dir}' failed: {e}"
                    )));
                }
            }
        }
        Ok(cur_fd)
    }

    /// Recursively removes a path beneath `root_fd` using pinned `openat2` + `unlinkat`.
    pub fn remove_path_beneath(&self, relpath: &str) -> Result<(), SupervisorError> {
        validate_canonical_relpath(relpath)?;
        let (parent_rel, leaf) = split_parent_leaf(relpath);
        let parent_fd = match self.open_dir_beneath_raw(parent_rel) {
            Ok(fd) => fd,
            Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "openat2 parent dir '{parent_rel}' for remove '{relpath}' failed: {e}"
                )));
            }
        };
        remove_entry_in_pinned_dir(parent_fd.as_raw_fd(), leaf)?;
        let _ = fsync_fd(parent_fd.as_raw_fd());
        Ok(())
    }

    /// Clears all children of an existing directory beneath `root_fd` (used for OverlayFS opaque dirs).
    pub fn clear_dir_children_beneath(&self, rel_dir: &str) -> Result<(), SupervisorError> {
        validate_canonical_relpath(rel_dir)?;
        let dir_fd = match self.open_dir_beneath_raw(rel_dir) {
            Ok(fd) => fd,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOENT) | Some(libc::ENOTDIR)
                ) =>
            {
                return Ok(())
            }
            Err(e) => {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "openat2 opaque dir '{rel_dir}' for clear failed: {e}"
                )));
            }
        };
        let _ = fchmod_fd(dir_fd.as_raw_fd(), 0o700);
        let entries = read_dir_entries_from_fd(dir_fd.as_raw_fd())?;
        for c_name in entries {
            let name_str = c_name.to_string_lossy().to_string();
            remove_entry_in_pinned_dir(dir_fd.as_raw_fd(), &name_str)?;
        }
        let _ = fsync_fd(dir_fd.as_raw_fd());
        Ok(())
    }

    /// Atomically writes bytes into `relpath` beneath `root_fd` via pinned sibling temp file ->
    /// `fchmod(mode & 0o777)` -> `fsync(tmp)` -> `SYS_renameat2` -> `fsync(parent_dir)`.
    pub fn atomic_write_file_beneath(
        &self,
        relpath: &str,
        src_fd: RawFd,
        mode: u32,
    ) -> Result<(), SupervisorError> {
        validate_canonical_relpath(relpath)?;
        let (parent_rel, leaf) = split_parent_leaf(relpath);
        let parent_fd = self.ensure_dir_beneath(parent_rel, 0o755)?;

        // If target currently exists as a directory, remove it recursively first so renameat2 succeeds.
        let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("leaf contains NUL".to_string())
        })?;
        let probe_how = OpenHow {
            flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
        };
        if let Ok(existing_fd) = sys_openat2(parent_fd.as_raw_fd(), &c_leaf, &probe_how) {
            let st = fstat_fd(existing_fd.as_raw_fd()).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("fstat existing target: {e}"))
            })?;
            drop(existing_fd);
            if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
                remove_entry_in_pinned_dir(parent_fd.as_raw_fd(), leaf)?;
            }
        }

        let seq = COMMIT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".acdcr_commit_tmp_{}_{}", std::process::id(), seq);
        let c_tmp = CString::new(tmp_name.as_bytes()).unwrap();
        let create_how = OpenHow {
            flags: (libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC) as u64,
            mode: 0o600,
            resolve: STRICT_RESOLVE_FLAGS,
        };
        let tmp_fd = sys_openat2(parent_fd.as_raw_fd(), &c_tmp, &create_how).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "openat2 temp file '{tmp_name}' failed: {e}"
            ))
        })?;

        // Stream copy from pinned src_fd in 64 KiB chunks
        let mut buf = [0u8; 65536];
        let copy_res: Result<(), SupervisorError> = (|| {
            loop {
                let n = unsafe {
                    libc::read(src_fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    return Err(SupervisorError::ScopeOperationFailed(format!(
                        "read upperdir file '{relpath}' failed: {err}"
                    )));
                }
                if n == 0 {
                    break;
                }
                let mut written = 0usize;
                let total = n as usize;
                while written < total {
                    let w = unsafe {
                        libc::write(
                            tmp_fd.as_raw_fd(),
                            buf[written..total].as_ptr() as *const libc::c_void,
                            total - written,
                        )
                    };
                    if w < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(SupervisorError::ScopeOperationFailed(format!(
                            "write temp file for '{relpath}' failed: {err}"
                        )));
                    }
                    written += w as usize;
                }
            }
            // Strip setuid/setgid/sticky bits and bypass umask via explicit fchmod
            fchmod_fd(tmp_fd.as_raw_fd(), mode & 0o777).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("fchmod temp '{relpath}': {e}"))
            })?;
            fsync_fd(tmp_fd.as_raw_fd()).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("fsync temp '{relpath}': {e}"))
            })?;
            Ok(())
        })();

        if let Err(e) = copy_res {
            drop(tmp_fd);
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
            return Err(e);
        }
        drop(tmp_fd);

        if let Err(e) = sys_renameat2(parent_fd.as_raw_fd(), &c_tmp, parent_fd.as_raw_fd(), &c_leaf, 0) {
            unsafe { libc::unlinkat(parent_fd.as_raw_fd(), c_tmp.as_ptr(), 0) };
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "renameat2 '{relpath}' failed: {e}"
            )));
        }
        fsync_fd(parent_fd.as_raw_fd()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("fsync parent dir '{parent_rel}': {e}"))
        })?;
        Ok(())
    }
}

fn remove_entry_in_pinned_dir(parent_fd: RawFd, leaf: &str) -> Result<(), SupervisorError> {
    let c_leaf = CString::new(leaf.as_bytes()).map_err(|_| {
        SupervisorError::ScopeOperationFailed("entry name contains NUL".to_string())
    })?;
    let probe_how = OpenHow {
        flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
    };
    let entry_fd = match sys_openat2(parent_fd, &c_leaf, &probe_how) {
        Ok(fd) => fd,
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => return Ok(()),
        Err(e) => {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "openat2 probe '{leaf}' for unlink failed: {e}"
            )));
        }
    };
    let st = fstat_fd(entry_fd.as_raw_fd()).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("fstat '{leaf}' for unlink: {e}"))
    })?;
    drop(entry_fd);

    if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
        let dir_how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: STRICT_RESOLVE_FLAGS,
        };
        let sub_fd = sys_openat2(parent_fd, &c_leaf, &dir_how).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "openat2 subdir '{leaf}' for recursive unlink: {e}"
            ))
        })?;
        // Ensure read-only (e.g., 0o555) lowerdir subdirectories can have children unlinked
        let _ = fchmod_fd(sub_fd.as_raw_fd(), 0o700);
        let children = read_dir_entries_from_fd(sub_fd.as_raw_fd())?;
        for child_c in children {
            let child_str = child_c.to_string_lossy().to_string();
            remove_entry_in_pinned_dir(sub_fd.as_raw_fd(), &child_str)?;
        }
        drop(sub_fd);
        if unsafe { libc::unlinkat(parent_fd, c_leaf.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "unlinkat(AT_REMOVEDIR, '{leaf}') failed: {err}"
                )));
            }
        }
    } else if unsafe { libc::unlinkat(parent_fd, c_leaf.as_ptr(), 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::ENOENT) {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "unlinkat('{leaf}') failed: {err}"
            )));
        }
    }
    Ok(())
}

fn validate_canonical_relpath(path: &str) -> Result<(), SupervisorError> {
    if path.is_empty() || path.starts_with('/') || path.ends_with('/') || path.contains('\0') {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "invalid relative workspace path '{path}'"
        )));
    }
    if !is_strict_nfc(path) {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "non-NFC workspace path rejected: '{path}'"
        )));
    }
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "invalid path segment '{seg}' in '{path}'"
            )));
        }
    }
    Ok(())
}

fn split_parent_leaf(relpath: &str) -> (&str, &str) {
    match relpath.rsplit_once('/') {
        Some((p, l)) => (p, l),
        None => ("", relpath),
    }
}

// ---------------------------------------------------------------------------
// Extended Startup Self-Test Probes (`SPEC-WRAP-002`)
// ---------------------------------------------------------------------------

fn probe_openat2_resolve_beneath(
    scratch_root: &Path,
    fault: V2SelfTestFaultInjection,
) -> Result<(), SupervisorError> {
    if fault == V2SelfTestFaultInjection::Openat2ProbeFailure {
        return Err(SupervisorError::SelfTestFailedFailClosed(
            "injected fault: openat2 RESOLVE_BENEATH probe failure".to_string(),
        ));
    }
    let seq = V2_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let probe_root = scratch_root.join(format!("__acdcr_openat2_probe_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&probe_root);
    let sub = probe_root.join("inner");
    fs::create_dir_all(&sub).map_err(|e| {
        SupervisorError::SelfTestFailedFailClosed(format!("create openat2 probe dir: {e}"))
    })?;
    let res = (|| -> Result<(), SupervisorError> {
        fs::write(probe_root.join("outside.txt"), b"outside").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("write outside.txt: {e}"))
        })?;
        fs::write(sub.join("ok.txt"), b"inside").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("write ok.txt: {e}"))
        })?;
        std::os::unix::fs::symlink(probe_root.join("outside.txt"), sub.join("sym.txt")).map_err(
            |e| SupervisorError::SelfTestFailedFailClosed(format!("symlink sym.txt: {e}")),
        )?;

        let pinned = PinnedWorkspaceRoot::open(&sub).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("pin openat2 probe dir: {e}"))
        })?;
        // 1. Valid regular relative open MUST succeed
        let (ok_fd, _) = pinned.open_reg_read_beneath("ok.txt").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "openat2 failed on valid relative file: {e}"
            ))
        })?;
        drop(ok_fd);

        // 2. Traversal "../outside.txt" MUST fail with EXDEV
        match pinned.openat2_strict_raw("../outside.txt", libc::O_RDONLY as u64, 0) {
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
            other => {
                return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                    "openat2 '../outside.txt' expected EXDEV, got {other:?}"
                )));
            }
        }

        // 3. Symlink "sym.txt" MUST fail with ELOOP
        match pinned.openat2_strict_raw("sym.txt", libc::O_RDONLY as u64, 0) {
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {}
            other => {
                return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                    "openat2 'sym.txt' expected ELOOP, got {other:?}"
                )));
            }
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&probe_root);
    res
}

fn probe_peer_pidfd(
    kernel_version: (u32, u32),
    fault: V2SelfTestFaultInjection,
) -> Result<bool, SupervisorError> {
    if fault == V2SelfTestFaultInjection::PeerPidfdProbeFailure {
        return Err(SupervisorError::SelfTestFailedFailClosed(
            "injected fault: SO_PEERPIDFD probe failure".to_string(),
        ));
    }
    let mut sv = [-1i32; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "socketpair for SO_PEERPIDFD probe failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let mut pidfd: libc::c_int = -1;
    let mut optlen: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sv[0],
            libc::SOL_SOCKET,
            SO_PEERPIDFD,
            &mut pidfd as *mut libc::c_int as *mut libc::c_void,
            &mut optlen,
        )
    };
    let err = std::io::Error::last_os_error();
    unsafe {
        libc::close(sv[0]);
        libc::close(sv[1]);
    }
    let kernel_requires_pidfd = kernel_version.0 > 6 || (kernel_version.0 == 6 && kernel_version.1 >= 5);
    if rc == 0 && pidfd >= 0 {
        let fdinfo = fs::read_to_string(format!("/proc/self/fdinfo/{pidfd}"));
        unsafe { libc::close(pidfd) };
        let content = fdinfo.map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "read /proc/self/fdinfo for SO_PEERPIDFD failed: {e}"
            ))
        })?;
        let my_pid = std::process::id().to_string();
        let pid_matches = content
            .lines()
            .any(|l| l.strip_prefix("Pid:").map(|v| v.trim() == my_pid).unwrap_or(false));
        if !pid_matches {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "SO_PEERPIDFD fdinfo Pid mismatch".to_string(),
            ));
        }
        Ok(true)
    } else if kernel_requires_pidfd {
        Err(SupervisorError::SelfTestFailedFailClosed(format!(
            "SPEC-WRAP-002 FAIL_CLOSED: SO_PEERPIDFD required on Linux {}.{}, getsockopt failed: {err}",
            kernel_version.0, kernel_version.1
        )))
    } else {
        Ok(false)
    }
}

fn probe_overlayfs_full_lifecycle(
    scratch_root: &Path,
    fault: V2SelfTestFaultInjection,
) -> Result<(), SupervisorError> {
    if fault == V2SelfTestFaultInjection::OverlayFsProbeFailure {
        return Err(SupervisorError::SelfTestFailedFailClosed(
            "injected fault: OverlayFS semantic probe failure".to_string(),
        ));
    }
    let seq = V2_PROBE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = scratch_root.join(format!("__acdcr_ovl_probe_{}_{}", std::process::id(), seq));
    let _ = fs::remove_dir_all(&base);
    let lower = base.join("lower");
    let upper = base.join("upper");
    let work = base.join("work");
    let merged = base.join("merged");
    let res = (|| -> Result<(), SupervisorError> {
        for d in [&lower, &upper, &work, &merged] {
            fs::create_dir_all(d).map_err(|e| {
                SupervisorError::SelfTestFailedFailClosed(format!(
                    "create overlay probe dir '{}': {e}",
                    d.display()
                ))
            })?;
        }
        let orig_bytes = b"lowerdir-immutable-baseline\n";
        fs::write(lower.join("copyup.txt"), orig_bytes).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("write copyup.txt: {e}"))
        })?;
        fs::write(lower.join("victim.txt"), b"to-be-deleted\n").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("write victim.txt: {e}"))
        })?;
        fs::create_dir_all(lower.join("repdir")).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("mkdir repdir: {e}"))
        })?;
        fs::write(lower.join("repdir/old.txt"), b"old\n").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("write repdir/old.txt: {e}"))
        })?;

        fs::create_dir_all("/run/acdcr").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("create /run/acdcr: {e}"))
        })?;

        let c_root = CString::new("/").unwrap();
        let c_ovl = CString::new("overlay").unwrap();
        let c_tmpfs = CString::new("tmpfs").unwrap();
        let c_tmpfs_mask_opts = CString::new("size=4k,mode=0000").unwrap();
        let c_tmpfs_ipc_opts = CString::new("size=256k,mode=0755").unwrap();
        let c_tmpfs_tmp_opts = CString::new("mode=1777,size=16777216").unwrap();
        let c_tmpfs_shm_opts = CString::new("mode=1777,size=16777216").unwrap();
        let c_run_acdcr = CString::new("/run/acdcr").unwrap();
        let c_ovl_stage = CString::new("/run/acdcr/.ovl_stage").unwrap();
        let c_tmp = CString::new("/tmp").unwrap();
        let c_var_tmp = CString::new("/var/tmp").unwrap();
        let c_dev_shm = CString::new("/dev/shm").unwrap();
        let c_lower = CString::new(lower.as_os_str().as_bytes()).unwrap();
        let c_l_copyup = CString::new(lower.join("copyup.txt").as_os_str().as_bytes()).unwrap();
        let c_mountinfo = CString::new("/proc/self/mountinfo").unwrap();
        let lower_path_bytes = lower.as_os_str().as_bytes();
        let merged_path_bytes = merged.as_os_str().as_bytes();
        let c_merged = CString::new(merged.as_os_str().as_bytes()).unwrap();
        let lower_var_tmp_dirs = collect_var_tmp_dir_chain(&lower, true)?;
        let merged_var_tmp_dirs = collect_var_tmp_dir_chain(&merged, true)?;
        let ovl_opts = format!(
            "lowerdir={},upperdir={},workdir={},metacopy=off,redirect_dir=off,index=off",
            lower.display(),
            upper.display(),
            work.display()
        );
        let c_opts = CString::new(ovl_opts.as_bytes()).unwrap();
        let c_m_copyup = CString::new(merged.join("copyup.txt").as_os_str().as_bytes()).unwrap();
        let c_m_victim = CString::new(merged.join("victim.txt").as_os_str().as_bytes()).unwrap();
        let c_m_repdir_old =
            CString::new(merged.join("repdir/old.txt").as_os_str().as_bytes()).unwrap();
        let c_m_repdir = CString::new(merged.join("repdir").as_os_str().as_bytes()).unwrap();
        let c_m_repdir_new =
            CString::new(merged.join("repdir/new.txt").as_os_str().as_bytes()).unwrap();

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "fork() failed for OverlayFS probe".to_string(),
            ));
        }
        if pid == 0 {
            unsafe {
                // 1. Private mount namespace with MS_REC | MS_PRIVATE
                if libc::unshare(libc::CLONE_NEWNS) != 0 {
                    libc::_exit(31);
                }
                if libc::mount(
                    std::ptr::null(),
                    c_root.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(32);
                }
                // 2. Stage OverlayFS on private /run/acdcr tmpfs before replacing /var/tmp
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_run_acdcr.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_ipc_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(33);
                }
                if libc::mkdir(c_ovl_stage.as_ptr(), 0o755) != 0 {
                    libc::_exit(33);
                }
                if libc::mount(
                    c_ovl.as_ptr(),
                    c_ovl_stage.as_ptr(),
                    c_ovl.as_ptr(),
                    libc::MS_NODEV | libc::MS_NOSUID,
                    c_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(33);
                }
                // 2b. Mount private /tmp, /var/tmp (both nosuid,nodev) and /dev/shm (nosuid,nodev,noexec)
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_tmp.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c_tmpfs_tmp_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(38);
                }
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_var_tmp.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c_tmpfs_tmp_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(38);
                }
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_dev_shm.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_shm_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(38);
                }
                for d in &merged_var_tmp_dirs {
                    if libc::mkdir(d.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                        libc::_exit(38);
                    }
                }
                for d in &lower_var_tmp_dirs {
                    if libc::mkdir(d.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                        libc::_exit(38);
                    }
                }
                if libc::mount(
                    c_ovl_stage.as_ptr(),
                    c_merged.as_ptr(),
                    std::ptr::null(),
                    libc::MS_MOVE,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(33);
                }
                let _ = libc::rmdir(c_ovl_stage.as_ptr());
                let _ = libc::umount2(c_run_acdcr.as_ptr(), 0);
                // 2c. Mask lowerdir with mode=0000 tmpfs and verify via structured /proc/self/mountinfo parsing
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_lower.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_mask_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(38);
                }
                let mfd = libc::open(c_mountinfo.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if mfd < 0 {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(39);
                }
                let mut mbuf = [0u8; 65536];
                let mut mlen = 0usize;
                while mlen < mbuf.len() {
                    let nr = libc::read(
                        mfd,
                        mbuf[mlen..].as_mut_ptr() as *mut libc::c_void,
                        mbuf.len() - mlen,
                    );
                    if nr <= 0 {
                        break;
                    }
                    mlen += nr as usize;
                }
                libc::close(mfd);
                let mut saw_lower_tmpfs = false;
                let mut saw_merged_overlay = false;
                let mut saw_tmp_private_exec = false;
                let mut saw_var_tmp_private_exec = false;
                let mut saw_shm_private_noexec = false;
                for line in mbuf[..mlen].split(|&b| b == b'\n') {
                    let Some(mi) = parse_mountinfo_line_fields(line) else {
                        continue;
                    };
                    if mi.mount_point == lower_path_bytes {
                        saw_lower_tmpfs = mi.fs_type == b"tmpfs"
                            && has_csv_mount_opt(mi.mount_opts, b"nosuid")
                            && has_csv_mount_opt(mi.mount_opts, b"nodev")
                            && has_csv_mount_opt(mi.mount_opts, b"noexec");
                    } else if mi.mount_point == merged_path_bytes {
                        saw_merged_overlay = mi.fs_type == b"overlay"
                            && has_csv_mount_opt(mi.mount_opts, b"nosuid")
                            && has_csv_mount_opt(mi.mount_opts, b"nodev");
                    } else if mi.mount_point == b"/tmp" {
                        saw_tmp_private_exec = mi.fs_type == b"tmpfs"
                            && has_csv_mount_opt(mi.mount_opts, b"nosuid")
                            && has_csv_mount_opt(mi.mount_opts, b"nodev")
                            && !has_csv_mount_opt(mi.mount_opts, b"noexec");
                    } else if mi.mount_point == b"/var/tmp" {
                        saw_var_tmp_private_exec = mi.fs_type == b"tmpfs"
                            && has_csv_mount_opt(mi.mount_opts, b"nosuid")
                            && has_csv_mount_opt(mi.mount_opts, b"nodev")
                            && !has_csv_mount_opt(mi.mount_opts, b"noexec");
                    } else if mi.mount_point == b"/dev/shm" {
                        saw_shm_private_noexec = mi.fs_type == b"tmpfs"
                            && has_csv_mount_opt(mi.mount_opts, b"nosuid")
                            && has_csv_mount_opt(mi.mount_opts, b"nodev")
                            && has_csv_mount_opt(mi.mount_opts, b"noexec");
                    }
                }
                let direct_lower_fd = libc::open(c_l_copyup.as_ptr(), libc::O_RDONLY);
                if direct_lower_fd >= 0 {
                    libc::close(direct_lower_fd);
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(39);
                }
                if !saw_lower_tmpfs
                    || !saw_merged_overlay
                    || !saw_tmp_private_exec
                    || !saw_var_tmp_private_exec
                    || !saw_shm_private_noexec
                {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(39);
                }
                // 3. Copy-up write
                let fd = libc::open(c_m_copyup.as_ptr(), libc::O_WRONLY | libc::O_TRUNC);
                if fd < 0 {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(34);
                }
                let payload = b"modified-in-upperdir\n";
                if libc::write(fd, payload.as_ptr() as *const libc::c_void, payload.len())
                    != payload.len() as isize
                {
                    libc::close(fd);
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(34);
                }
                libc::close(fd);
                // 4. Whiteout unlink of lowerdir file
                if libc::unlink(c_m_victim.as_ptr()) != 0 {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(35);
                }
                // 5. Directory replace (opaque directory)
                if libc::unlink(c_m_repdir_old.as_ptr()) != 0
                    || libc::rmdir(c_m_repdir.as_ptr()) != 0
                    || libc::mkdir(c_m_repdir.as_ptr(), 0o755) != 0
                {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(36);
                }
                let nfd = libc::open(
                    c_m_repdir_new.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC,
                    0o644,
                );
                if nfd < 0 {
                    let _ = libc::umount2(c_lower.as_ptr(), 0);
                    let _ = libc::umount2(c_merged.as_ptr(), 0);
                    libc::_exit(36);
                }
                libc::close(nfd);
                // 6. Clean unmount (lowerdir mask + merged overlay)
                if libc::umount2(c_lower.as_ptr(), 0) != 0
                    || libc::umount2(c_merged.as_ptr(), 0) != 0
                {
                    libc::_exit(37);
                }
                libc::_exit(0);
            }
        }
        let mut status: libc::c_int = 0;
        unsafe { libc::waitpid(pid, &mut status, 0) };
        if !libc::WIFEXITED(status) || libc::WEXITSTATUS(status) != 0 {
            let code = if libc::WIFEXITED(status) {
                libc::WEXITSTATUS(status)
            } else {
                -libc::WTERMSIG(status)
            };
            return Err(SupervisorError::SelfTestFailedFailClosed(format!(
                "OverlayFS semantic probe child failed with code {code}"
            )));
        }

        // Verify lowerdir was untouched (0 bytes modified)
        let after_lower = fs::read(lower.join("copyup.txt")).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("read lowerdir copyup.txt: {e}"))
        })?;
        if after_lower != orig_bytes {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "OverlayFS copy-up unexpectedly mutated lowerdir".to_string(),
            ));
        }

        // Verify upperdir contains genuine (0,0) whiteout char dev and opaque xattr on repdir
        let pinned_upper = PinnedWorkspaceRoot::open(&upper).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("pin upperdir probe: {e}"))
        })?;
        let c_victim = CString::new("victim.txt").unwrap();
        let wh_how = OpenHow {
            flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
            mode: 0,
            resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
        };
        let wh_fd = sys_openat2(pinned_upper.raw_fd(), &c_victim, &wh_how).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!(
                "upperdir whiteout 'victim.txt' missing: {e}"
            ))
        })?;
        let wh_st = fstat_fd(wh_fd.as_raw_fd()).map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("fstat whiteout: {e}"))
        })?;
        if (wh_st.st_mode & libc::S_IFMT) != libc::S_IFCHR
            || libc::major(wh_st.st_rdev) != 0
            || libc::minor(wh_st.st_rdev) != 0
        {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "upperdir 'victim.txt' is not a genuine (0,0) OverlayFS whiteout".to_string(),
            ));
        }

        let rep_fd = pinned_upper.open_dir_beneath("repdir").map_err(|e| {
            SupervisorError::SelfTestFailedFailClosed(format!("open upperdir/repdir: {e}"))
        })?;
        let is_opaque = matches!(
            get_xattr_fd(rep_fd.as_raw_fd(), "trusted.overlay.opaque")?,
            Some(ref v) if v == b"y"
        );
        if !is_opaque {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "upperdir/repdir missing kernel trusted.overlay.opaque xattr".to_string(),
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&base);
    res
}

// ---------------------------------------------------------------------------
// Live `ACDCR-TREE-V2\x00` Directory Walker (`SPEC-C2-001`)
// ---------------------------------------------------------------------------

fn hash_fd_sha256_and_zero_check_streaming(
    fd: RawFd,
) -> Result<(u64, String, bool), SupervisorError> {
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut all_zero = true;
    let mut buf = [0u8; 65536];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "streaming sha256 read failed: {err}"
            )));
        }
        if n == 0 {
            break;
        }
        let slice = &buf[..n as usize];
        if all_zero && slice.iter().any(|&b| b != 0) {
            all_zero = false;
        }
        hasher.update(slice);
        total += n as u64;
    }
    Ok((total, hex::encode(hasher.finalize()), total > 0 && all_zero))
}

fn hash_fd_sha256_streaming(fd: RawFd) -> Result<(u64, String), SupervisorError> {
    let (total, sha, _) = hash_fd_sha256_and_zero_check_streaming(fd)?;
    Ok((total, sha))
}

/// Walks a `lowerdir` or `post_tree` directory strictly via pinned `openat2` descriptors,
/// rejecting any symlinks, whiteouts, FIFOs, devices, sockets, or non-NFC names, and returns
/// `(entries, canonical_jcs_bytes, tree_sha256)` under `ACDCR-TREE-V2\x00`.
pub fn walk_lowerdir_canonical_tree_v2(
    root: &Path,
) -> Result<(Vec<CanonicalTreeEntry>, Vec<u8>, String), SupervisorError> {
    let pinned = PinnedWorkspaceRoot::open(root)?;
    walk_pinned_workspace_canonical_tree_v2(&pinned)
}

/// Walks a `lowerdir` directory strictly through an already-pinned `O_PATH | O_DIRECTORY` (or
/// `O_RDONLY | O_DIRECTORY`) file descriptor without re-traversing any filesystem path string.
pub fn walk_lowerdir_pinned_fd_canonical_tree_v2(
    pinned_dir_fd: RawFd,
) -> Result<(Vec<CanonicalTreeEntry>, Vec<u8>, String), SupervisorError> {
    let pinned = PinnedWorkspaceRoot::from_pinned_dir_fd(pinned_dir_fd)?;
    walk_pinned_workspace_canonical_tree_v2(&pinned)
}

fn walk_pinned_workspace_canonical_tree_v2(
    pinned: &PinnedWorkspaceRoot,
) -> Result<(Vec<CanonicalTreeEntry>, Vec<u8>, String), SupervisorError> {
    let mut entries = Vec::new();
    let root_dup = pinned.open_dir_beneath("")?;
    let mut stack: Vec<(String, OwnedFd)> = vec![(String::new(), root_dup)];

    while let Some((prefix, dir_fd)) = stack.pop() {
        let child_names = read_dir_entries_from_fd(dir_fd.as_raw_fd())?;
        for c_name in child_names {
            let name_str = std::str::from_utf8(c_name.to_bytes()).map_err(|_| {
                SupervisorError::ScopeOperationFailed(
                    "non-UTF-8 filename encountered in workspace tree".to_string(),
                )
            })?;
            if !is_strict_nfc(name_str) {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "non-NFC filename encountered in workspace tree: '{name_str}'"
                )));
            }
            let rel = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };

            let probe_how = OpenHow {
                flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
            };
            let probe_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &probe_how).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!(
                    "openat2 probe '{rel}' in lowerdir failed: {e}"
                ))
            })?;
            let st = fstat_fd(probe_fd.as_raw_fd()).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("fstat '{rel}': {e}"))
            })?;
            drop(probe_fd);

            match st.st_mode & libc::S_IFMT {
                libc::S_IFREG => {
                    let reg_how = OpenHow {
                        flags: (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: STRICT_RESOLVE_FLAGS,
                    };
                    let reg_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &reg_how).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 file '{rel}' failed: {e}"
                        ))
                    })?;
                    let fst = fstat_fd(reg_fd.as_raw_fd()).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!("fstat reg '{rel}': {e}"))
                    })?;
                    if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
                        return Err(SupervisorError::ScopeOperationFailed(format!(
                            "TOCTOU non-regular file at '{rel}'"
                        )));
                    }
                    let (size_bytes, content_sha256) = hash_fd_sha256_streaming(reg_fd.as_raw_fd())?;
                    entries.push(CanonicalTreeEntry::File {
                        path: rel,
                        mode: (fst.st_mode as u32) & 0o777,
                        size_bytes,
                        content_sha256,
                    });
                }
                libc::S_IFDIR => {
                    let sub_how = OpenHow {
                        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: STRICT_RESOLVE_FLAGS,
                    };
                    let sub_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &sub_how).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 dir '{rel}' failed: {e}"
                        ))
                    })?;
                    let dst = fstat_fd(sub_fd.as_raw_fd()).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!("fstat dir '{rel}': {e}"))
                    })?;
                    entries.push(CanonicalTreeEntry::Dir {
                        path: rel.clone(),
                        mode: (dst.st_mode as u32) & 0o777,
                        opaque: false,
                    });
                    stack.push((rel, sub_fd));
                }
                other_fmt => {
                    return Err(SupervisorError::ScopeOperationFailed(format!(
                        "unsupported entry mode 0o{other_fmt:o} in lowerdir at '{rel}'"
                    )));
                }
            }
        }
    }

    let (jcs, sha) = compute_canonical_tree_v2(&entries)
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
    Ok((entries, jcs, sha))
}

// ---------------------------------------------------------------------------
// Default-Deny Protected Repo-Metadata Policy & `upperdir` Sanitizer (`SPEC-C2-002`, `SPEC-C2-006`)
// ---------------------------------------------------------------------------

pub const DEFAULT_MAX_WHITEOUTS: usize = 32;
pub const DEFAULT_MAX_MODIFIED_FILES: usize = 256;
pub const DEFAULT_MAX_MODIFIED_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_NET_FILE_DELETION_RATIO_BPS: u32 = 7_500;
pub const DEFAULT_MAX_NET_BYTE_SHRINK_RATIO_BPS: u32 = 7_500;
pub const DEFAULT_MAX_INPLACE_SHRUNK_BYTES_RATIO_BPS: u32 = 5_000;
pub const DEFAULT_MAX_BASELINE_OVERWRITE_FILES_RATIO_BPS: u32 = 7_500;
pub const DEFAULT_MAX_BASELINE_OVERWRITE_BYTES_RATIO_BPS: u32 = 7_500;
pub const MIN_BASELINE_BYTES_FOR_RATIO_CAPS: u64 = 64;
pub const MIN_BASELINE_FILES_FOR_OVERWRITE_CAPS: usize = 3;

#[derive(Debug, Clone)]
pub struct WorkspaceCommitPolicy {
    pub protected_workspace_paths: Vec<String>,
    pub allow_protected_paths: Vec<String>,
    /// Maximum gross deletions (raw `(0, 0)` whiteout entries in `upperdir` AND gross baseline
    /// files removed via whiteouts, opaque directories, or file-over-dir replacements).
    pub max_whiteouts: usize,
    /// Maximum regular files created/modified plus opaque directories in `upperdir`.
    pub max_modified_files: usize,
    /// Maximum total regular-file bytes written into `upperdir`.
    pub max_modified_bytes: u64,
    /// Maximum net regular-file count drop relative to `lowerdir` (basis points `0..=10_000`).
    /// When `< 10_000`, wiping a non-empty workspace down to 0 regular files is always rejected.
    pub max_net_file_deletion_ratio_bps: u32,
    /// Maximum net workspace regular-file byte drop relative to `lowerdir` (basis points `0..=10_000`).
    /// When `< 10_000`, wiping a non-empty workspace down to 0 total bytes is always rejected.
    pub max_net_byte_shrink_ratio_bps: u32,
    /// Maximum fraction of pre-existing `lowerdir` bytes lost via in-place shrinking overwrites,
    /// `truncate -s 0`, rename/whiteout deletion, or same-size zero-fill (basis points `0..=10_000`).
    pub max_inplace_shrunk_bytes_ratio_bps: u32,
    /// Maximum fraction of pre-existing `lowerdir` files overwritten with different content at
    /// the same path across multi-file workspaces (basis points `0..=10_000`).
    pub max_baseline_overwrite_files_ratio_bps: u32,
    /// Maximum fraction of pre-existing `lowerdir` bytes overwritten with different content at
    /// the same path across multi-file workspaces (basis points `0..=10_000`).
    pub max_baseline_overwrite_bytes_ratio_bps: u32,
}

impl Default for WorkspaceCommitPolicy {
    fn default() -> Self {
        Self {
            protected_workspace_paths: Vec::new(),
            allow_protected_paths: Vec::new(),
            max_whiteouts: DEFAULT_MAX_WHITEOUTS,
            max_modified_files: DEFAULT_MAX_MODIFIED_FILES,
            max_modified_bytes: DEFAULT_MAX_MODIFIED_BYTES,
            max_net_file_deletion_ratio_bps: DEFAULT_MAX_NET_FILE_DELETION_RATIO_BPS,
            max_net_byte_shrink_ratio_bps: DEFAULT_MAX_NET_BYTE_SHRINK_RATIO_BPS,
            max_inplace_shrunk_bytes_ratio_bps: DEFAULT_MAX_INPLACE_SHRUNK_BYTES_RATIO_BPS,
            max_baseline_overwrite_files_ratio_bps: DEFAULT_MAX_BASELINE_OVERWRITE_FILES_RATIO_BPS,
            max_baseline_overwrite_bytes_ratio_bps: DEFAULT_MAX_BASELINE_OVERWRITE_BYTES_RATIO_BPS,
        }
    }
}

impl WorkspaceCommitPolicy {
    /// Serializes all `WorkspaceCommitPolicy` fields to wire-canonical Restricted-JCS bytes so
    /// separate-process `acdcr-recovery-verifier --attest-workspace-commit` enforces the exact
    /// active profile policy rather than hardcoded defaults.
    pub fn to_canonical_jcs_bytes(&self) -> Result<Vec<u8>, String> {
        let doc = JcsValue::Object(vec![
            (
                "allow_protected_paths".to_string(),
                JcsValue::Array(
                    self.allow_protected_paths
                        .iter()
                        .map(|s| JcsValue::String(s.clone()))
                        .collect(),
                ),
            ),
            (
                "max_baseline_overwrite_bytes_ratio_bps".to_string(),
                JcsValue::Integer(self.max_baseline_overwrite_bytes_ratio_bps as i64),
            ),
            (
                "max_baseline_overwrite_files_ratio_bps".to_string(),
                JcsValue::Integer(self.max_baseline_overwrite_files_ratio_bps as i64),
            ),
            (
                "max_inplace_shrunk_bytes_ratio_bps".to_string(),
                JcsValue::Integer(self.max_inplace_shrunk_bytes_ratio_bps as i64),
            ),
            (
                "max_modified_bytes".to_string(),
                JcsValue::Integer(self.max_modified_bytes.min(acdcr_jcs::MAX_SAFE_INT as u64) as i64),
            ),
            (
                "max_modified_files".to_string(),
                JcsValue::Integer(self.max_modified_files as i64),
            ),
            (
                "max_net_byte_shrink_ratio_bps".to_string(),
                JcsValue::Integer(self.max_net_byte_shrink_ratio_bps as i64),
            ),
            (
                "max_net_file_deletion_ratio_bps".to_string(),
                JcsValue::Integer(self.max_net_file_deletion_ratio_bps as i64),
            ),
            (
                "max_whiteouts".to_string(),
                JcsValue::Integer(self.max_whiteouts as i64),
            ),
            (
                "protected_workspace_paths".to_string(),
                JcsValue::Array(
                    self.protected_workspace_paths
                        .iter()
                        .map(|s| JcsValue::String(s.clone()))
                        .collect(),
                ),
            ),
        ]);
        acdcr_jcs::to_canonical_bytes(&doc).map_err(|e| e.to_string())
    }

    /// Parses a wire-canonical Restricted-JCS `WorkspaceCommitPolicy` document fail-closed.
    pub fn from_canonical_jcs_bytes(raw: &[u8]) -> Result<Self, String> {
        let doc = acdcr_jcs::parse_wire_canonical_doc(raw).map_err(|e| e.to_string())?;
        let obj = doc
            .as_object()
            .ok_or_else(|| "commit policy JCS must be a JSON object".to_string())?;
        let find = |k: &str| obj.iter().find(|(ek, _)| ek == k).map(|(_, v)| v);
        let parse_str_arr = |k: &str| -> Result<Vec<String>, String> {
            let Some(v) = find(k) else {
                return Ok(Vec::new());
            };
            let arr = v
                .as_array()
                .ok_or_else(|| format!("commit_policy.{k} must be array"))?;
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("commit_policy.{k} entry must be string"))?;
                out.push(s.to_string());
            }
            Ok(out)
        };
        let parse_u64 = |k: &str, default_v: u64| -> Result<u64, String> {
            let Some(v) = find(k) else {
                return Ok(default_v);
            };
            let n = v
                .as_i64()
                .ok_or_else(|| format!("commit_policy.{k} must be integer"))?;
            if n < 0 {
                return Err(format!("commit_policy.{k} must be >= 0"));
            }
            Ok(n as u64)
        };
        let parse_bps = |k: &str, default_v: u32| -> Result<u32, String> {
            let v = parse_u64(k, default_v as u64)?;
            if v > 10_000 {
                return Err(format!("commit_policy.{k} must be in 0..=10000 bps"));
            }
            Ok(v as u32)
        };
        let def = Self::default();
        Ok(Self {
            protected_workspace_paths: parse_str_arr("protected_workspace_paths")?,
            allow_protected_paths: parse_str_arr("allow_protected_paths")?,
            max_whiteouts: parse_u64("max_whiteouts", def.max_whiteouts as u64)? as usize,
            max_modified_files: parse_u64("max_modified_files", def.max_modified_files as u64)?
                as usize,
            max_modified_bytes: parse_u64("max_modified_bytes", def.max_modified_bytes)?,
            max_net_file_deletion_ratio_bps: parse_bps(
                "max_net_file_deletion_ratio_bps",
                def.max_net_file_deletion_ratio_bps,
            )?,
            max_net_byte_shrink_ratio_bps: parse_bps(
                "max_net_byte_shrink_ratio_bps",
                def.max_net_byte_shrink_ratio_bps,
            )?,
            max_inplace_shrunk_bytes_ratio_bps: parse_bps(
                "max_inplace_shrunk_bytes_ratio_bps",
                def.max_inplace_shrunk_bytes_ratio_bps,
            )?,
            max_baseline_overwrite_files_ratio_bps: parse_bps(
                "max_baseline_overwrite_files_ratio_bps",
                def.max_baseline_overwrite_files_ratio_bps,
            )?,
            max_baseline_overwrite_bytes_ratio_bps: parse_bps(
                "max_baseline_overwrite_bytes_ratio_bps",
                def.max_baseline_overwrite_bytes_ratio_bps,
            )?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpperdirViolation {
    ForbiddenSymlink { path: String },
    ForbiddenHardlink { path: String, nlink: u64 },
    ForbiddenFifo { path: String },
    ForbiddenSocket { path: String },
    ForbiddenBlockDevice { path: String },
    ForbiddenCharDevice { path: String, major: u32, minor: u32 },
    ForbiddenSecurityXattr { path: String, xattr: String },
    ForbiddenOverlayXattr { path: String, xattr: String },
    InvalidFilename { path: String, reason: String },
    ProtectedPathViolation { path: String, matched_rule: String },
    BlastRadiusExceeded {
        metric: String,
        observed: u64,
        limit: u64,
        detail: String,
    },
}

#[derive(Debug, Clone)]
pub struct UpperdirInspectionReport {
    pub upperdir_entries: Vec<CanonicalTreeEntry>,
    pub upperdir_diff_jcs: Vec<u8>,
    pub upperdir_diff_sha256: String,
    pub modified_files_count: i64,
    pub modified_bytes: u64,
    pub whiteouts_count: i64,
    pub special_mode_bits_stripped_paths: Vec<String>,
    pub zero_filled_upper_paths: HashSet<String>,
    pub violations: Vec<UpperdirViolation>,
    pub protected_paths_violated: bool,
    pub hard_entry_type_violated: bool,
    pub blast_radius_exceeded: bool,
}

impl UpperdirInspectionReport {
    pub fn commit_allowed(&self) -> bool {
        self.violations.is_empty()
            && !self.protected_paths_violated
            && !self.hard_entry_type_violated
            && !self.blast_radius_exceeded
    }
}

fn segment_wildcard_match(seg: &str, pat: &str) -> bool {
    let p = pat.as_bytes();
    let s = seg.as_bytes();
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star_idx, mut match_idx) = (None, 0usize);
    while si < s.len() {
        if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = si;
            pi += 1;
        } else if let Some(star) = star_idx {
            pi = star + 1;
            match_idx += 1;
            si = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn match_workspace_pattern(path: &str, pattern: &str) -> bool {
    if let Some(subpat) = pattern.strip_prefix("**/") {
        if match_workspace_pattern(path, subpat) {
            return true;
        }
        for (idx, ch) in path.char_indices() {
            if ch == '/' && match_workspace_pattern(&path[idx + 1..], subpat) {
                return true;
            }
        }
        return false;
    }
    if let Some(prefix) = pattern.strip_suffix("/**") {
        path == prefix || path.starts_with(&format!("{prefix}/"))
    } else if let Some(prefix) = pattern.strip_suffix("/*") {
        if let Some(rest) = path.strip_prefix(&format!("{prefix}/")) {
            !rest.contains('/')
        } else {
            false
        }
    } else if let Some(suffix) = pattern.strip_prefix('*') {
        if !suffix.contains('*') && !suffix.contains('/') {
            path.ends_with(suffix)
        } else {
            !path.contains('/') && segment_wildcard_match(path, pattern)
        }
    } else if pattern.contains('*') {
        let p_segs: Vec<&str> = pattern.split('/').collect();
        let s_segs: Vec<&str> = path.split('/').collect();
        if p_segs.len() != s_segs.len() {
            return false;
        }
        p_segs
            .iter()
            .zip(s_segs.iter())
            .all(|(ps, ss)| segment_wildcard_match(ss, ps))
    } else {
        path == pattern
    }
}

const DEFAULT_PROTECTED_PATTERNS: &[&str] = &[
    // Repository metadata & automation (`SPEC-C2-006(2)`)
    ".git",
    ".git/**",
    "**/.git",
    "**/.git/**",
    ".gitattributes",
    "**/.gitattributes",
    ".gitignore",
    "**/.gitignore",
    ".gitmodules",
    "**/.gitmodules",
    ".github",
    ".github/**",
    "**/.github",
    "**/.github/**",
    ".github/workflows",
    ".github/workflows/**",
    "**/.github/workflows",
    "**/.github/workflows/**",
    ".vscode",
    ".vscode/**",
    "**/.vscode",
    "**/.vscode/**",
    ".idea",
    ".idea/**",
    "**/.idea",
    "**/.idea/**",
    ".envrc",
    "**/.envrc",
    ".direnv",
    ".direnv/**",
    "**/.direnv",
    "**/.direnv/**",
    ".cargo/config.toml",
    ".cargo/config",
    "**/.cargo/config.toml",
    "**/.cargo/config",
    ".gdbinit",
    "**/.gdbinit",
    ".lldbinit",
    "**/.lldbinit",
    // Secret & credential material defaults (`SPEC-PROT-001`)
    ".env",
    "**/.env",
    ".env.*",
    "**/.env.*",
    ".npmrc",
    "**/.npmrc",
    ".pypirc",
    "**/.pypirc",
    // Root & nested shell startup / RC files (`SPEC-PROT-001`)
    ".bashrc",
    "**/.bashrc",
    ".bash_profile",
    "**/.bash_profile",
    ".zshrc",
    "**/.zshrc",
    ".zshenv",
    "**/.zshenv",
    ".zprofile",
    "**/.zprofile",
    ".profile",
    "**/.profile",
];

pub fn check_protected_workspace_path(
    path: &str,
    policy: &WorkspaceCommitPolicy,
    audited_allowed_protected_paths: &HashSet<String>,
) -> Option<String> {
    let mut matched_rule: Option<String> = None;
    for &pat in DEFAULT_PROTECTED_PATTERNS {
        if match_workspace_pattern(path, pat) {
            matched_rule = Some(pat.to_string());
            break;
        }
    }
    if matched_rule.is_none() {
        for pat in &policy.protected_workspace_paths {
            if match_workspace_pattern(path, pat) {
                matched_rule = Some(pat.clone());
                break;
            }
        }
    }
    let rule = matched_rule?;

    // Must be BOTH explicitly allowed by host policy `allow_protected_paths` AND audited!
    let policy_allowed = policy
        .allow_protected_paths
        .iter()
        .any(|pat| match_workspace_pattern(path, pat));
    if policy_allowed && audited_allowed_protected_paths.contains(path) {
        None
    } else {
        Some(rule)
    }
}

fn pattern_covers_descendant_of(rel: &str, pat: &str, include_enclosing_glob: bool) -> bool {
    if let Some(subpat) = pat.strip_prefix("**/") {
        if pattern_covers_descendant_of(rel, subpat, include_enclosing_glob) {
            return true;
        }
        for (idx, ch) in rel.char_indices() {
            if ch == '/'
                && pattern_covers_descendant_of(&rel[idx + 1..], subpat, include_enclosing_glob)
            {
                return true;
            }
        }
        return false;
    }
    let rel_prefix = format!("{rel}/");
    if let Some(prefix) = pat.strip_suffix("/**") {
        prefix == rel
            || prefix.starts_with(&rel_prefix)
            || (include_enclosing_glob && rel.starts_with(&format!("{prefix}/")))
    } else if let Some(prefix) = pat.strip_suffix("/*") {
        prefix == rel || prefix.starts_with(&rel_prefix)
    } else if pat.starts_with('*') {
        false
    } else {
        pat.starts_with(&rel_prefix)
    }
}

/// Checks whether a subtree-destructive `upperdir` operation at `rel` (`Whiteout`, `opaque: true`
/// directory, or regular file replacing a directory) threatens any protected descendant rule under
/// `rel/` (`DEFAULT_PROTECTED_PATTERNS` or `policy.protected_workspace_paths`).
///
/// Even if `rel` itself (or one sibling file inside `rel`) is allowlisted, wiping the entire
/// subtree `rel/` is refused fail-closed unless the threatened descendant scope (`"{rel}/**"` or
/// the covered rule itself) is explicitly allowlisted AND audited.
pub fn check_protected_subtree_wipe(
    rel: &str,
    policy: &WorkspaceCommitPolicy,
    audited_allowed_protected_paths: &HashSet<String>,
) -> Option<String> {
    check_protected_subtree_wipe_inner(rel, policy, audited_allowed_protected_paths, true)
}

fn check_protected_subtree_wipe_inner(
    rel: &str,
    policy: &WorkspaceCommitPolicy,
    audited_allowed_protected_paths: &HashSet<String>,
    include_enclosing_glob: bool,
) -> Option<String> {
    let rel_glob = format!("{rel}/**");
    let all_rules = DEFAULT_PROTECTED_PATTERNS
        .iter()
        .copied()
        .chain(policy.protected_workspace_paths.iter().map(|s| s.as_str()));

    for pat in all_rules {
        if !pattern_covers_descendant_of(rel, pat, include_enclosing_glob) {
            continue;
        }
        let is_wildcard = pat.contains('*');
        let policy_allows_subtree = policy.allow_protected_paths.iter().any(|ap| {
            ap == &rel_glob
                || ap == pat
                || (!is_wildcard && match_workspace_pattern(pat, ap))
                || ap
                    .strip_suffix("/**")
                    .map_or(false, |ap_pref| rel == ap_pref || rel.starts_with(&format!("{ap_pref}/")))
        });
        let audited_allows_subtree = audited_allowed_protected_paths.contains(&rel_glob)
            || (!is_wildcard
                && audited_allowed_protected_paths.contains(rel)
                && audited_allowed_protected_paths.contains(pat));
        if !(policy_allows_subtree && audited_allows_subtree) {
            return Some(pat.to_string());
        }
    }
    None
}

/// Inspects a quiesced `upperdir` strictly via pinned `openat2` descriptors, validating entry
/// types, link counts, xattrs, protected repo-metadata rules (including ancestor whiteout /
/// opaque-dir subtree-wipe protection), and computing `upperdir_diff_sha256`.
pub fn inspect_upperdir_for_commit(
    upper_root: &Path,
    policy: &WorkspaceCommitPolicy,
    audited_allowed_protected_paths: &HashSet<String>,
) -> Result<UpperdirInspectionReport, SupervisorError> {
    let pinned = PinnedWorkspaceRoot::open(upper_root)?;
    let mut entries = Vec::new();
    let mut violations = Vec::new();
    let mut special_mode_bits_stripped_paths = Vec::new();
    let mut zero_filled_upper_paths = HashSet::new();
    let mut modified_files_count: i64 = 0;
    let mut modified_bytes: u64 = 0;
    let mut whiteouts_count: i64 = 0;
    let mut protected_paths_violated = false;
    let mut hard_entry_type_violated = false;
    let mut blast_radius_exceeded = false;

    let root_dup = pinned.open_dir_beneath("")?;
    let mut stack: Vec<(String, OwnedFd)> = vec![(String::new(), root_dup)];

    while let Some((prefix, dir_fd)) = stack.pop() {
        let child_names = read_dir_entries_from_fd(dir_fd.as_raw_fd())?;
        for c_name in child_names {
            let name_str = match std::str::from_utf8(c_name.to_bytes()) {
                Ok(s) => s,
                Err(_) => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::InvalidFilename {
                        path: format!("{prefix}/<non-utf8>"),
                        reason: "non-UTF-8 filename".to_string(),
                    });
                    continue;
                }
            };
            let rel = if prefix.is_empty() {
                name_str.to_string()
            } else {
                format!("{prefix}/{name_str}")
            };
            if !is_strict_nfc(name_str) {
                hard_entry_type_violated = true;
                violations.push(UpperdirViolation::InvalidFilename {
                    path: rel,
                    reason: "non-NFC filename".to_string(),
                });
                continue;
            }

            let mut rel_protected_flagged = false;
            if let Some(rule) =
                check_protected_workspace_path(&rel, policy, audited_allowed_protected_paths)
            {
                protected_paths_violated = true;
                rel_protected_flagged = true;
                violations.push(UpperdirViolation::ProtectedPathViolation {
                    path: rel.clone(),
                    matched_rule: rule,
                });
            }

            let probe_how = OpenHow {
                flags: (libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC) as u64,
                mode: 0,
                resolve: RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV,
            };
            let probe_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &probe_how).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!(
                    "openat2 probe '{rel}' in upperdir failed: {e}"
                ))
            })?;
            let st = fstat_fd(probe_fd.as_raw_fd()).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("fstat upperdir '{rel}': {e}"))
            })?;
            drop(probe_fd);

            match st.st_mode & libc::S_IFMT {
                libc::S_IFLNK => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::ForbiddenSymlink { path: rel });
                }
                libc::S_IFIFO => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::ForbiddenFifo { path: rel });
                }
                libc::S_IFSOCK => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::ForbiddenSocket { path: rel });
                }
                libc::S_IFBLK => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::ForbiddenBlockDevice { path: rel });
                }
                libc::S_IFCHR => {
                    let maj = libc::major(st.st_rdev);
                    let min = libc::minor(st.st_rdev);
                    if maj == 0 && min == 0 {
                        if !rel_protected_flagged {
                            if let Some(rule) = check_protected_subtree_wipe(
                                &rel,
                                policy,
                                audited_allowed_protected_paths,
                            ) {
                                protected_paths_violated = true;
                                violations.push(UpperdirViolation::ProtectedPathViolation {
                                    path: rel.clone(),
                                    matched_rule: rule,
                                });
                            }
                        }
                        whiteouts_count += 1;
                        entries.push(CanonicalTreeEntry::Whiteout { path: rel });
                    } else {
                        hard_entry_type_violated = true;
                        violations.push(UpperdirViolation::ForbiddenCharDevice {
                            path: rel,
                            major: maj,
                            minor: min,
                        });
                    }
                }
                libc::S_IFREG => {
                    if !rel_protected_flagged {
                        if let Some(rule) = check_protected_subtree_wipe_inner(
                            &rel,
                            policy,
                            audited_allowed_protected_paths,
                            false,
                        ) {
                            protected_paths_violated = true;
                            violations.push(UpperdirViolation::ProtectedPathViolation {
                                path: rel.clone(),
                                matched_rule: rule,
                            });
                        }
                    }
                    if st.st_nlink > 1 {
                        hard_entry_type_violated = true;
                        violations.push(UpperdirViolation::ForbiddenHardlink {
                            path: rel.clone(),
                            nlink: st.st_nlink as u64,
                        });
                    }
                    let reg_how = OpenHow {
                        flags: (libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: STRICT_RESOLVE_FLAGS,
                    };
                    let reg_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &reg_how).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 upperdir file '{rel}': {e}"
                        ))
                    })?;
                    let fst = fstat_fd(reg_fd.as_raw_fd()).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!("fstat upperdir '{rel}': {e}"))
                    })?;
                    if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
                        hard_entry_type_violated = true;
                        violations.push(UpperdirViolation::InvalidFilename {
                            path: rel,
                            reason: "TOCTOU entry type changed during open".to_string(),
                        });
                        continue;
                    }
                    if fst.st_nlink > 1 && st.st_nlink <= 1 {
                        hard_entry_type_violated = true;
                        violations.push(UpperdirViolation::ForbiddenHardlink {
                            path: rel.clone(),
                            nlink: fst.st_nlink as u64,
                        });
                    }
                    for xattr in list_xattrs_fd(reg_fd.as_raw_fd())? {
                        if xattr.starts_with("security.") {
                            hard_entry_type_violated = true;
                            violations.push(UpperdirViolation::ForbiddenSecurityXattr {
                                path: rel.clone(),
                                xattr,
                            });
                        } else if xattr.starts_with("user.overlay.") {
                            hard_entry_type_violated = true;
                            violations.push(UpperdirViolation::ForbiddenOverlayXattr {
                                path: rel.clone(),
                                xattr,
                            });
                        }
                    }
                    if ((fst.st_mode as u32) & 0o7000) != 0 {
                        special_mode_bits_stripped_paths.push(rel.clone());
                    }
                    let (size_bytes, content_sha256, all_zero_bytes) =
                        hash_fd_sha256_and_zero_check_streaming(reg_fd.as_raw_fd())?;
                    if all_zero_bytes {
                        zero_filled_upper_paths.insert(rel.clone());
                    }
                    modified_files_count += 1;
                    modified_bytes = modified_bytes.saturating_add(size_bytes);
                    entries.push(CanonicalTreeEntry::File {
                        path: rel,
                        mode: (fst.st_mode as u32) & 0o777,
                        size_bytes,
                        content_sha256,
                    });
                }
                libc::S_IFDIR => {
                    let sub_how = OpenHow {
                        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: STRICT_RESOLVE_FLAGS,
                    };
                    let sub_fd = sys_openat2(dir_fd.as_raw_fd(), &c_name, &sub_how).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "openat2 upperdir dir '{rel}': {e}"
                        ))
                    })?;
                    let dst = fstat_fd(sub_fd.as_raw_fd()).map_err(|e| {
                        SupervisorError::ScopeOperationFailed(format!(
                            "fstat upperdir dir '{rel}': {e}"
                        ))
                    })?;
                    let mut opaque = false;
                    for xattr in list_xattrs_fd(sub_fd.as_raw_fd())? {
                        if xattr.starts_with("security.") {
                            hard_entry_type_violated = true;
                            violations.push(UpperdirViolation::ForbiddenSecurityXattr {
                                path: rel.clone(),
                                xattr,
                            });
                        } else if xattr.starts_with("user.overlay.") {
                            // Never honor guest-settable user.overlay.* xattrs; flag as violation.
                            hard_entry_type_violated = true;
                            violations.push(UpperdirViolation::ForbiddenOverlayXattr {
                                path: rel.clone(),
                                xattr,
                            });
                        } else if xattr == "trusted.overlay.opaque" {
                            if let Some(val) = get_xattr_fd(sub_fd.as_raw_fd(), &xattr)? {
                                if val == b"y" {
                                    opaque = true;
                                }
                            }
                        }
                    }
                    if opaque {
                        modified_files_count += 1;
                        if !rel_protected_flagged {
                            if let Some(rule) = check_protected_subtree_wipe(
                                &rel,
                                policy,
                                audited_allowed_protected_paths,
                            ) {
                                protected_paths_violated = true;
                                violations.push(UpperdirViolation::ProtectedPathViolation {
                                    path: rel.clone(),
                                    matched_rule: rule,
                                });
                            }
                        }
                    }
                    if ((dst.st_mode as u32) & 0o7000) != 0 {
                        special_mode_bits_stripped_paths.push(rel.clone());
                    }
                    entries.push(CanonicalTreeEntry::Dir {
                        path: rel.clone(),
                        mode: (dst.st_mode as u32) & 0o777,
                        opaque,
                    });
                    stack.push((rel, sub_fd));
                }
                other => {
                    hard_entry_type_violated = true;
                    violations.push(UpperdirViolation::InvalidFilename {
                        path: rel,
                        reason: format!("unsupported inode type 0o{other:o}"),
                    });
                }
            }
        }
    }

    if (whiteouts_count as usize) > policy.max_whiteouts {
        blast_radius_exceeded = true;
        violations.push(UpperdirViolation::BlastRadiusExceeded {
            metric: "max_whiteouts".to_string(),
            observed: whiteouts_count as u64,
            limit: policy.max_whiteouts as u64,
            detail: format!(
                "upperdir whiteouts ({whiteouts_count}) exceeded max_whiteouts ({})",
                policy.max_whiteouts
            ),
        });
    }
    if (modified_files_count as usize) > policy.max_modified_files {
        blast_radius_exceeded = true;
        violations.push(UpperdirViolation::BlastRadiusExceeded {
            metric: "max_modified_files".to_string(),
            observed: modified_files_count as u64,
            limit: policy.max_modified_files as u64,
            detail: format!(
                "upperdir modified files ({modified_files_count}) exceeded max_modified_files ({})",
                policy.max_modified_files
            ),
        });
    }
    if modified_bytes > policy.max_modified_bytes {
        blast_radius_exceeded = true;
        violations.push(UpperdirViolation::BlastRadiusExceeded {
            metric: "max_modified_bytes".to_string(),
            observed: modified_bytes,
            limit: policy.max_modified_bytes,
            detail: format!(
                "upperdir modified bytes ({modified_bytes}) exceeded max_modified_bytes ({})",
                policy.max_modified_bytes
            ),
        });
    }

    let (upperdir_diff_jcs, upperdir_diff_sha256) = compute_canonical_tree_v2(&entries)
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

    Ok(UpperdirInspectionReport {
        upperdir_entries: entries,
        upperdir_diff_jcs,
        upperdir_diff_sha256,
        modified_files_count,
        modified_bytes,
        whiteouts_count,
        special_mode_bits_stripped_paths,
        zero_filled_upper_paths,
        violations,
        protected_paths_violated,
        hard_entry_type_violated,
        blast_radius_exceeded,
    })
}

/// Inspects `upperdir` and additionally validates every existing `lowerdir` path that would be
/// deleted or replaced by a directory whiteout, `opaque: true` directory, or file-over-dir
/// replacement against `check_protected_workspace_path` (defeating suffix-glob like `*.key` or
/// partial-directory allowlist bypasses), plus enforces `lowerdir`-relative blast-radius gross
/// deletion, rename-then-truncate byte loss, and same-size zero/bulk overwrite caps.
pub fn inspect_upperdir_for_commit_with_lowerdir(
    upper_root: &Path,
    lowerdir_entries: &[CanonicalTreeEntry],
    policy: &WorkspaceCommitPolicy,
    audited_allowed_protected_paths: &HashSet<String>,
) -> Result<UpperdirInspectionReport, SupervisorError> {
    let mut report = inspect_upperdir_for_commit(upper_root, policy, audited_allowed_protected_paths)?;
    let mut flagged_paths: HashSet<String> = report
        .violations
        .iter()
        .filter_map(|v| match v {
            UpperdirViolation::ProtectedPathViolation { path, .. } => Some(path.clone()),
            _ => None,
        })
        .collect();

    let mut gross_deleted_baseline_files: usize = 0;

    for le in lowerdir_entries {
        let lp = le.path();
        let wiped_by_upper = report.upperdir_entries.iter().any(|ue| match ue {
            CanonicalTreeEntry::Whiteout { path: w } => {
                lp == w || lp.starts_with(&format!("{w}/"))
            }
            CanonicalTreeEntry::Dir {
                path: d,
                opaque: true,
                ..
            } => lp == d || lp.starts_with(&format!("{d}/")),
            CanonicalTreeEntry::File { path: f, .. } => {
                lp == f || lp.starts_with(&format!("{f}/"))
            }
            CanonicalTreeEntry::Dir {
                path: d,
                opaque: false,
                ..
            } => matches!(le, CanonicalTreeEntry::File { .. }) && lp == d,
        });
        if wiped_by_upper && !flagged_paths.contains(lp) {
            if let Some(rule) =
                check_protected_workspace_path(lp, policy, audited_allowed_protected_paths)
            {
                report.protected_paths_violated = true;
                flagged_paths.insert(lp.to_string());
                report.violations.push(UpperdirViolation::ProtectedPathViolation {
                    path: lp.to_string(),
                    matched_rule: rule,
                });
            }
        }
        // Count gross deleted baseline regular files from whiteouts, opaque dirs, or file-over-dir / dir-over-file replacements
        if matches!(le, CanonicalTreeEntry::File { .. }) {
            let deleted_by_upper = report.upperdir_entries.iter().any(|ue| match ue {
                CanonicalTreeEntry::Whiteout { path: w } => {
                    lp == w || lp.starts_with(&format!("{w}/"))
                }
                CanonicalTreeEntry::Dir {
                    path: d,
                    opaque: true,
                    ..
                } => lp == d || lp.starts_with(&format!("{d}/")),
                CanonicalTreeEntry::File { path: f, .. } => lp.starts_with(&format!("{f}/")),
                CanonicalTreeEntry::Dir {
                    path: d,
                    opaque: false,
                    ..
                } => lp == d,
            });
            if deleted_by_upper {
                gross_deleted_baseline_files += 1;
            }
        }
    }

    if gross_deleted_baseline_files > policy.max_whiteouts {
        report.blast_radius_exceeded = true;
        report.violations.push(UpperdirViolation::BlastRadiusExceeded {
            metric: "max_whiteouts".to_string(),
            observed: gross_deleted_baseline_files as u64,
            limit: policy.max_whiteouts as u64,
            detail: format!(
                "gross deleted baseline files ({gross_deleted_baseline_files}) via whiteouts/opaque-dirs/file-over-dir exceeded max_whiteouts ({})",
                policy.max_whiteouts
            ),
        });
    }

    // Blast-radius deletion, rename-then-truncate byte loss, and same-size zero/content overwrite checks
    let (post_entries, _, _) =
        compute_expected_post_tree_v2(lowerdir_entries, &report.upperdir_entries)?;
    let mut post_files_map: BTreeMap<&str, (u64, &str)> = BTreeMap::new();
    let mut post_files: usize = 0;
    let mut post_total_bytes: u64 = 0;
    for pe in &post_entries {
        if let CanonicalTreeEntry::File {
            path,
            size_bytes,
            content_sha256,
            ..
        } = pe
        {
            post_files += 1;
            post_total_bytes = post_total_bytes.saturating_add(*size_bytes);
            post_files_map.insert(path.as_str(), (*size_bytes, content_sha256.as_str()));
        }
    }

    let mut baseline_files: usize = 0;
    let mut baseline_total_bytes: u64 = 0;
    let mut baseline_byte_loss: u64 = 0;
    let mut wiped_or_zeroed_files: usize = 0;
    let mut overwritten_baseline_files: usize = 0;
    let mut overwritten_baseline_bytes: u64 = 0;
    let mut zero_filled_baseline_files: usize = 0;
    let mut zero_filled_baseline_bytes: u64 = 0;

    for le in lowerdir_entries {
        if let CanonicalTreeEntry::File {
            path,
            size_bytes,
            content_sha256,
            ..
        } = le
        {
            baseline_files += 1;
            baseline_total_bytes = baseline_total_bytes.saturating_add(*size_bytes);
            match post_files_map.get(path.as_str()) {
                None => {
                    // Baseline file deleted via whiteout (including `mv big x && truncate -s 0 x`),
                    // opaque dir, or directory replacement -> count original byte size as byte loss.
                    baseline_byte_loss = baseline_byte_loss.saturating_add(*size_bytes);
                    if *size_bytes > 0 {
                        wiped_or_zeroed_files += 1;
                    }
                }
                Some(&(post_sz, post_sha)) => {
                    if post_sz < *size_bytes {
                        baseline_byte_loss =
                            baseline_byte_loss.saturating_add(*size_bytes - post_sz);
                        if *size_bytes > 0 && post_sz == 0 {
                            wiped_or_zeroed_files += 1;
                        }
                    }
                    if post_sha != content_sha256.as_str() {
                        overwritten_baseline_files += 1;
                        overwritten_baseline_bytes =
                            overwritten_baseline_bytes.saturating_add(*size_bytes);
                        if report.zero_filled_upper_paths.contains(path.as_str()) {
                            zero_filled_baseline_files += 1;
                            zero_filled_baseline_bytes =
                                zero_filled_baseline_bytes.saturating_add(*size_bytes);
                            let uncounted_zeroed = post_sz.min(*size_bytes);
                            baseline_byte_loss =
                                baseline_byte_loss.saturating_add(uncounted_zeroed);
                            if *size_bytes > 0 {
                                wiped_or_zeroed_files += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    if baseline_files > 0 {
        if post_files < baseline_files {
            let deleted_net = (baseline_files - post_files) as u64;
            let ratio_bps = ((deleted_net as u128 * 10_000) / (baseline_files as u128)) as u32;
            let exceeded = (baseline_files >= 2
                && ratio_bps > policy.max_net_file_deletion_ratio_bps)
                || (post_files == 0 && policy.max_net_file_deletion_ratio_bps < 10_000);
            if exceeded {
                report.blast_radius_exceeded = true;
                report.violations.push(UpperdirViolation::BlastRadiusExceeded {
                    metric: "net_file_deletion_ratio_bps".to_string(),
                    observed: ratio_bps as u64,
                    limit: policy.max_net_file_deletion_ratio_bps as u64,
                    detail: format!(
                        "net file count dropped from {baseline_files} to {post_files} ({ratio_bps} bps > limit {} bps)",
                        policy.max_net_file_deletion_ratio_bps
                    ),
                });
            }
        }

        if baseline_total_bytes > 0 && baseline_byte_loss > 0 {
            let shrunk_bps =
                ((baseline_byte_loss as u128 * 10_000) / (baseline_total_bytes as u128)) as u32;
            let exceeded = (baseline_total_bytes >= MIN_BASELINE_BYTES_FOR_RATIO_CAPS
                && shrunk_bps > policy.max_inplace_shrunk_bytes_ratio_bps)
                || (wiped_or_zeroed_files > 0
                    && post_total_bytes == 0
                    && policy.max_inplace_shrunk_bytes_ratio_bps < 10_000)
                || (zero_filled_baseline_files > 0
                    && zero_filled_baseline_bytes == baseline_total_bytes
                    && policy.max_inplace_shrunk_bytes_ratio_bps < 10_000);
            if exceeded {
                report.blast_radius_exceeded = true;
                report.violations.push(UpperdirViolation::BlastRadiusExceeded {
                    metric: "inplace_shrunk_bytes_ratio_bps".to_string(),
                    observed: shrunk_bps as u64,
                    limit: policy.max_inplace_shrunk_bytes_ratio_bps as u64,
                    detail: format!(
                        "baseline byte loss (truncation/delete/zero-fill) lost {baseline_byte_loss}/{baseline_total_bytes} bytes across {wiped_or_zeroed_files} wiped/zeroed file(s) ({shrunk_bps} bps > limit {} bps)",
                        policy.max_inplace_shrunk_bytes_ratio_bps
                    ),
                });
            }
        }

        if baseline_total_bytes > 0 && post_total_bytes < baseline_total_bytes {
            let lost_net = baseline_total_bytes - post_total_bytes;
            let net_bps =
                ((lost_net as u128 * 10_000) / (baseline_total_bytes as u128)) as u32;
            let exceeded = (baseline_total_bytes >= MIN_BASELINE_BYTES_FOR_RATIO_CAPS
                && net_bps > policy.max_net_byte_shrink_ratio_bps)
                || (post_total_bytes == 0 && policy.max_net_byte_shrink_ratio_bps < 10_000);
            if exceeded {
                report.blast_radius_exceeded = true;
                report.violations.push(UpperdirViolation::BlastRadiusExceeded {
                    metric: "net_byte_shrink_ratio_bps".to_string(),
                    observed: net_bps as u64,
                    limit: policy.max_net_byte_shrink_ratio_bps as u64,
                    detail: format!(
                        "net workspace bytes dropped from {baseline_total_bytes} to {post_total_bytes} ({net_bps} bps > limit {} bps)",
                        policy.max_net_byte_shrink_ratio_bps
                    ),
                });
            }
        }

        if baseline_files >= MIN_BASELINE_FILES_FOR_OVERWRITE_CAPS
            && baseline_total_bytes >= MIN_BASELINE_BYTES_FOR_RATIO_CAPS
        {
            if overwritten_baseline_files > 0 {
                let ov_files_bps = ((overwritten_baseline_files as u128 * 10_000)
                    / (baseline_files as u128)) as u32;
                if ov_files_bps > policy.max_baseline_overwrite_files_ratio_bps {
                    report.blast_radius_exceeded = true;
                    report.violations.push(UpperdirViolation::BlastRadiusExceeded {
                        metric: "baseline_overwrite_files_ratio_bps".to_string(),
                        observed: ov_files_bps as u64,
                        limit: policy.max_baseline_overwrite_files_ratio_bps as u64,
                        detail: format!(
                            "baseline files overwritten with changed content ({overwritten_baseline_files}/{baseline_files}, {ov_files_bps} bps > limit {} bps)",
                            policy.max_baseline_overwrite_files_ratio_bps
                        ),
                    });
                }
            }
            if overwritten_baseline_bytes > 0 {
                let ov_bytes_bps = ((overwritten_baseline_bytes as u128 * 10_000)
                    / (baseline_total_bytes as u128)) as u32;
                if ov_bytes_bps > policy.max_baseline_overwrite_bytes_ratio_bps {
                    report.blast_radius_exceeded = true;
                    report.violations.push(UpperdirViolation::BlastRadiusExceeded {
                        metric: "baseline_overwrite_bytes_ratio_bps".to_string(),
                        observed: ov_bytes_bps as u64,
                        limit: policy.max_baseline_overwrite_bytes_ratio_bps as u64,
                        detail: format!(
                            "baseline bytes overwritten with changed content ({overwritten_baseline_bytes}/{baseline_total_bytes}, {ov_bytes_bps} bps > limit {} bps)",
                            policy.max_baseline_overwrite_bytes_ratio_bps
                        ),
                    });
                }
            }
        }
    }
    Ok(report)
}

/// Purely computes the expected post-commit `ACDCR-TREE-V2\x00` digest in memory *before*
/// touching `lowerdir` (`SPEC-C2-006` `seq = K`).
pub fn compute_expected_post_tree_v2(
    lowerdir_entries: &[CanonicalTreeEntry],
    upperdir_entries: &[CanonicalTreeEntry],
) -> Result<(Vec<CanonicalTreeEntry>, Vec<u8>, String), SupervisorError> {
    let mut map: BTreeMap<String, CanonicalTreeEntry> = BTreeMap::new();
    for e in lowerdir_entries {
        map.insert(e.path().to_string(), e.clone());
    }

    // Apply directories first (sorted shallowest-first so opaque clears happen before child inserts)
    let mut dirs: Vec<&CanonicalTreeEntry> = upperdir_entries
        .iter()
        .filter(|e| matches!(e, CanonicalTreeEntry::Dir { .. }))
        .collect();
    dirs.sort_by_key(|e| (e.path().matches('/').count(), e.path().to_string()));
    for d in dirs {
        if let CanonicalTreeEntry::Dir { path, mode, opaque } = d {
            if *opaque {
                let prefix = format!("{path}/");
                map.retain(|k, _| k != path && !k.starts_with(&prefix));
            } else if let Some(CanonicalTreeEntry::File { .. }) = map.get(path) {
                map.remove(path);
            }
            map.insert(
                path.clone(),
                CanonicalTreeEntry::Dir {
                    path: path.clone(),
                    mode: mode & 0o777,
                    opaque: false,
                },
            );
        }
    }

    // Apply whiteouts (removing target path and any subtree beneath it)
    for e in upperdir_entries {
        if let CanonicalTreeEntry::Whiteout { path } = e {
            let prefix = format!("{path}/");
            map.retain(|k, _| k != path && !k.starts_with(&prefix));
        }
    }

    // Apply regular files (removing any pre-existing directory subtree if replacing a dir with a file)
    for e in upperdir_entries {
        if let CanonicalTreeEntry::File {
            path,
            mode,
            size_bytes,
            content_sha256,
        } = e
        {
            if let Some(CanonicalTreeEntry::Dir { .. }) = map.get(path) {
                let prefix = format!("{path}/");
                map.retain(|k, _| k != path && !k.starts_with(&prefix));
            }
            map.insert(
                path.clone(),
                CanonicalTreeEntry::File {
                    path: path.clone(),
                    mode: mode & 0o777,
                    size_bytes: *size_bytes,
                    content_sha256: content_sha256.clone(),
                },
            );
        }
    }

    let merged: Vec<CanonicalTreeEntry> = map.into_values().collect();
    let (jcs, sha) = compute_canonical_tree_v2(&merged)
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
    Ok((merged, jcs, sha))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromoteFaultInjection {
    None,
    FailAfterWhiteoutsBeforeFiles,
    FailAfterFirstFileWrite,
}

fn is_path_touched_by_upperdir(
    lp: &str,
    le_is_file: bool,
    upperdir_entries: &[CanonicalTreeEntry],
) -> bool {
    upperdir_entries.iter().any(|ue| match ue {
        CanonicalTreeEntry::Whiteout { path: w } => lp == w || lp.starts_with(&format!("{w}/")),
        CanonicalTreeEntry::Dir {
            path: d,
            opaque: true,
            ..
        } => lp == d || lp.starts_with(&format!("{d}/")),
        CanonicalTreeEntry::Dir {
            path: d,
            opaque: false,
            ..
        } => {
            lp == d
                || (le_is_file && d.starts_with(&format!("{lp}/")))
        }
        CanonicalTreeEntry::File { path: f, .. } => {
            lp == f
                || lp.starts_with(&format!("{f}/"))
                || (le_is_file && f.starts_with(&format!("{lp}/")))
        }
    })
}

fn verify_pinned_lowerdir_matches_path(
    pinned: &PinnedWorkspaceRoot,
    lowerdir_path: &Path,
) -> Result<(), SupervisorError> {
    let pinned_st = fstat_fd(pinned.raw_fd()).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("fstat pinned lowerdir fd: {e}"))
    })?;
    let c_path = CString::new(lowerdir_path.as_os_str().as_bytes()).map_err(|_| {
        SupervisorError::ScopeOperationFailed("lowerdir path contains NUL".to_string())
    })?;
    let path_raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if path_raw < 0 {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "LOWERDIR_PATH_OPEN_FAILED '{}': {}",
            lowerdir_path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let path_fd = unsafe { OwnedFd::from_raw_fd(path_raw) };
    let path_st = fstat_fd(path_fd.as_raw_fd()).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("fstat lowerdir path: {e}"))
    })?;
    if pinned_st.st_dev != path_st.st_dev || pinned_st.st_ino != path_st.st_ino {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "LOWERDIR_INODE_MISMATCH: pinned=(dev={},ino={}) != path '{}' (dev={},ino={})",
            pinned_st.st_dev,
            pinned_st.st_ino,
            lowerdir_path.display(),
            path_st.st_dev,
            path_st.st_ino
        )));
    }
    Ok(())
}

fn create_exclusive_0700_backup_dir(backup_parent: &Path) -> Result<(PathBuf, PinnedWorkspaceRoot), SupervisorError> {
    let parent_lmeta = fs::symlink_metadata(backup_parent).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!(
            "lstat backup parent '{}': {e}",
            backup_parent.display()
        ))
    })?;
    if parent_lmeta.file_type().is_symlink() || !parent_lmeta.file_type().is_dir() {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "backup parent '{}' must be a real non-symlink directory",
            backup_parent.display()
        )));
    }

    let pid = std::process::id();
    let expected_uid = unsafe { libc::geteuid() };
    for _ in 0..64 {
        let seq = COMMIT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let backup_dir = backup_parent.join(format!(".acdcr_promote_backup_{pid}_{seq}"));
        let c_dir = CString::new(backup_dir.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("backup_dir path contains NUL".to_string())
        })?;
        // POSIX mkdir() fails atomically with EEXIST if name already exists (O_EXCL semantics).
        let rc = unsafe { libc::mkdir(c_dir.as_ptr(), 0o700) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                continue;
            }
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "mkdir exclusive 0700 backup dir '{}': {err}",
                backup_dir.display()
            )));
        }
        let pinned = PinnedWorkspaceRoot::open(&backup_dir).map_err(|e| {
            let _ = fs::remove_dir(&backup_dir);
            e
        })?;
        if let Err(e) = fchmod_fd(pinned.raw_fd(), 0o700) {
            drop(pinned);
            let _ = fs::remove_dir(&backup_dir);
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "fchmod 0700 backup dir '{}': {e}",
                backup_dir.display()
            )));
        }
        let st = fstat_fd(pinned.raw_fd()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "fstat backup dir '{}': {e}",
                backup_dir.display()
            ))
        })?;
        if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || st.st_uid != expected_uid
            || (st.st_mode & 0o777) != 0o700
        {
            drop(pinned);
            let _ = fs::remove_dir(&backup_dir);
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "backup dir '{}' failed 0700/owner verification (uid={}, mode=0o{:o})",
                backup_dir.display(),
                st.st_uid,
                st.st_mode & 0o777
            )));
        }
        return Ok((backup_dir, pinned));
    }
    Err(SupervisorError::ScopeOperationFailed(
        "exhausted retries creating exclusive 0700 promotion backup dir".to_string(),
    ))
}

/// Atomically promotes a validated `upperdir` into `lowerdir` strictly via `PinnedWorkspaceRoot`
/// (`openat2` + temp file + `fchmod(mode & 0o777)` + `fsync` + `renameat2` + `fsync(dir)` +
/// pinned `unlinkat` for whiteouts/opaque dirs) with a targeted `0700` backup directory,
/// re-verifying `upperdir_diff_sha256` immediately before promotion and rolling back all touched
/// paths on any failure (`SPEC-C2-006`).
pub fn promote_validated_upperdir_to_lowerdir(
    lowerdir: &Path,
    upperdir: &Path,
    inspection: &UpperdirInspectionReport,
    expected_post_tree_sha256: &str,
) -> Result<String, SupervisorError> {
    promote_validated_upperdir_to_lowerdir_with_fault(
        lowerdir,
        upperdir,
        inspection,
        expected_post_tree_sha256,
        PromoteFaultInjection::None,
    )
}

pub fn promote_validated_upperdir_to_lowerdir_with_fault(
    lowerdir: &Path,
    upperdir: &Path,
    inspection: &UpperdirInspectionReport,
    expected_post_tree_sha256: &str,
    fault: PromoteFaultInjection,
) -> Result<String, SupervisorError> {
    let pinned_lower = PinnedWorkspaceRoot::open(lowerdir)?;
    let backup_parent = lowerdir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("/var/tmp"));
    promote_validated_upperdir_to_pinned_lowerdir_with_fault(
        &pinned_lower,
        Some(lowerdir),
        upperdir,
        backup_parent,
        inspection,
        expected_post_tree_sha256,
        fault,
    )
}

/// Pinned-fd promotion into `pinned_lower` with `st_dev`/`st_ino` verification against
/// `lowerdir_check_path` and exclusive `0700` rollback backup directory created strictly inside
/// supervisor-owned `backup_parent_dir` (e.g., `host_run_dir`). Preserves `backup_dir` and
/// returns its path if rollback fails (`restored_pre_match == false`).
pub fn promote_validated_upperdir_to_pinned_lowerdir_with_fault(
    pinned_lower: &PinnedWorkspaceRoot,
    lowerdir_check_path: Option<&Path>,
    upperdir: &Path,
    backup_parent_dir: &Path,
    inspection: &UpperdirInspectionReport,
    expected_post_tree_sha256: &str,
    fault: PromoteFaultInjection,
) -> Result<String, SupervisorError> {
    if !inspection.commit_allowed() {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "FAIL_CLOSED: refusing to promote upperdir with {} violations",
            inspection.violations.len()
        )));
    }
    if let Some(check_path) = lowerdir_check_path {
        verify_pinned_lowerdir_matches_path(pinned_lower, check_path)?;
    }

    // Re-verify upperdir_diff_sha256 & hard entry types immediately before promotion
    let recheck = inspect_upperdir_for_commit(
        upperdir,
        &WorkspaceCommitPolicy::default(),
        &HashSet::new(),
    )?;
    if recheck.hard_entry_type_violated
        || recheck.upperdir_diff_sha256 != inspection.upperdir_diff_sha256
    {
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "UPPERDIR_TOCTOU_DRIFT_BEFORE_PROMOTE: staged={} != current={} (hard_viol={})",
            inspection.upperdir_diff_sha256,
            recheck.upperdir_diff_sha256,
            recheck.hard_entry_type_violated
        )));
    }

    let pinned_upper = PinnedWorkspaceRoot::open(upperdir)?;

    // Snapshot pre-commit lowerdir entries strictly through pinned_lower and create an exclusive
    // 0700 backup directory inside supervisor-owned backup_parent_dir.
    let (pre_entries, _, pre_sha256) = walk_pinned_workspace_canonical_tree_v2(pinned_lower)?;
    let pre_paths: HashSet<&str> = pre_entries.iter().map(|e| e.path()).collect();

    let (backup_dir, pinned_backup) = create_exclusive_0700_backup_dir(backup_parent_dir)?;

    let mut backed_up_dirs: Vec<(String, u32)> = Vec::new();
    let mut backed_up_files: Vec<(String, u32)> = Vec::new();
    let mut touched_opaque_or_modified_dirs: HashSet<String> = HashSet::new();

    for ue in &inspection.upperdir_entries {
        if let CanonicalTreeEntry::Dir {
            path,
            opaque: true,
            ..
        } = ue
        {
            touched_opaque_or_modified_dirs.insert(path.clone());
        }
    }

    let backup_setup_res: Result<(), SupervisorError> = (|| {
        // Backup touched dirs first (shallowest first) with writable 0o700 in backup dir
        let mut touched_pre_dirs: Vec<(&str, u32)> = pre_entries
            .iter()
            .filter_map(|e| match e {
                CanonicalTreeEntry::Dir { path, mode, .. }
                    if is_path_touched_by_upperdir(path, false, &inspection.upperdir_entries) =>
                {
                    Some((path.as_str(), *mode & 0o777))
                }
                _ => None,
            })
            .collect();
        touched_pre_dirs.sort_by_key(|(p, _)| (p.matches('/').count(), *p));
        for (path, mode) in touched_pre_dirs {
            let _ = pinned_backup.ensure_dir_beneath(path, 0o700)?;
            backed_up_dirs.push((path.to_string(), mode));
        }

        // Backup touched regular files via pinned openat2
        for e in &pre_entries {
            if let CanonicalTreeEntry::File { path, mode, .. } = e {
                if is_path_touched_by_upperdir(path, true, &inspection.upperdir_entries) {
                    let (src_fd, _) = pinned_lower.open_reg_read_beneath(path)?;
                    pinned_backup.atomic_write_file_beneath(path, src_fd.as_raw_fd(), 0o600)?;
                    backed_up_files.push((path.clone(), *mode & 0o777));
                }
            }
        }
        Ok(())
    })();

    if let Err(e) = backup_setup_res {
        drop(pinned_backup);
        let _ = fs::remove_dir_all(&backup_dir);
        return Err(SupervisorError::ScopeOperationFailed(format!(
            "PROMOTE_BACKUP_FAILED (lowerdir untouched): {e}"
        )));
    }

    // Track every path (including newly created parent dirs) introduced by upperdir that did not
    // exist in pre_entries so rollback removes them cleanly.
    let mut newly_created_paths: Vec<String> = Vec::new();
    let mut seen_new: HashSet<String> = HashSet::new();
    for ue in &inspection.upperdir_entries {
        if matches!(ue, CanonicalTreeEntry::Whiteout { .. }) {
            continue;
        }
        let mut cur = String::new();
        for seg in ue.path().split('/') {
            if !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            if !pre_paths.contains(cur.as_str()) && seen_new.insert(cur.clone()) {
                newly_created_paths.push(cur.clone());
            }
        }
    }
    // Remove deepest-first on rollback
    newly_created_paths.sort_by(|a, b| {
        b.matches('/')
            .count()
            .cmp(&a.matches('/').count())
            .then_with(|| b.cmp(a))
    });

    let apply_res: Result<String, SupervisorError> = (|| {
        // 1. Apply directories shallowest-first (handling opaque clears and mode masking)
        let mut dirs: Vec<&CanonicalTreeEntry> = inspection
            .upperdir_entries
            .iter()
            .filter(|e| matches!(e, CanonicalTreeEntry::Dir { .. }))
            .collect();
        dirs.sort_by_key(|e| (e.path().matches('/').count(), e.path().to_string()));
        for d in dirs {
            if let CanonicalTreeEntry::Dir { path, mode, opaque } = d {
                if *opaque {
                    pinned_lower.clear_dir_children_beneath(path)?;
                }
                let dir_fd = pinned_lower.ensure_dir_beneath(path, mode & 0o777)?;
                fchmod_fd(dir_fd.as_raw_fd(), mode & 0o777).map_err(|e| {
                    SupervisorError::ScopeOperationFailed(format!(
                        "fchmod promoted dir '{path}': {e}"
                    ))
                })?;
                let _ = fsync_fd(dir_fd.as_raw_fd());
            }
        }

        // 2. Apply whiteouts via pinned unlinkat
        for e in &inspection.upperdir_entries {
            if let CanonicalTreeEntry::Whiteout { path } = e {
                pinned_lower.remove_path_beneath(path)?;
            }
        }
        if fault == PromoteFaultInjection::FailAfterWhiteoutsBeforeFiles {
            return Err(SupervisorError::ScopeOperationFailed(
                "INJECTED_PROMOTE_FAULT: failed after whiteouts before file writes".to_string(),
            ));
        }

        // 3. Apply regular files via pinned openat2 + temp file + fchmod + fsync + renameat2 + fsync(dir)
        let mut files_written = 0usize;
        for e in &inspection.upperdir_entries {
            if let CanonicalTreeEntry::File { path, mode, .. } = e {
                let (src_fd, _) = pinned_upper.open_reg_read_beneath(path)?;
                pinned_lower.atomic_write_file_beneath(path, src_fd.as_raw_fd(), mode & 0o777)?;
                files_written += 1;
                if fault == PromoteFaultInjection::FailAfterFirstFileWrite && files_written == 1 {
                    return Err(SupervisorError::ScopeOperationFailed(
                        "INJECTED_PROMOTE_FAULT: failed after first file write".to_string(),
                    ));
                }
            }
        }

        // 4. Re-walk on-disk pinned lowerdir and assert actual == expected
        let (_, _, actual_post_sha256) = walk_pinned_workspace_canonical_tree_v2(pinned_lower)?;
        if actual_post_sha256 != expected_post_tree_sha256 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "POST_COMMIT_TREE_HASH_MISMATCH: actual={actual_post_sha256} != expected={expected_post_tree_sha256}"
            )));
        }
        Ok(actual_post_sha256)
    })();

    match apply_res {
        Ok(actual_post_sha256) => {
            drop(pinned_backup);
            let _ = fs::remove_dir_all(&backup_dir);
            Ok(actual_post_sha256)
        }
        Err(promote_err) => {
            // Rollback: restore all touched lowerdir paths from the 0700 backup dir strictly via
            // pinned_lower, tracking EVERY restore error. Only delete backup_dir when restore
            // fully succeeds (`restored_pre_match == true`); otherwise preserve backup_dir!
            let mut restore_errors: Vec<String> = Vec::new();
            for rel in &newly_created_paths {
                if let Err(e) = pinned_lower.remove_path_beneath(rel) {
                    restore_errors.push(format!("remove new '{rel}': {e}"));
                }
            }
            for odir in &touched_opaque_or_modified_dirs {
                if let Err(e) = pinned_lower.clear_dir_children_beneath(odir) {
                    restore_errors.push(format!("clear opaque '{odir}': {e}"));
                }
            }
            // Recreate backed-up dirs shallowest-first with 0o700 so children can be restored
            for (dpath, _) in &backed_up_dirs {
                match pinned_lower.ensure_dir_beneath(dpath, 0o700) {
                    Ok(dfd) => {
                        if let Err(e) = fchmod_fd(dfd.as_raw_fd(), 0o700) {
                            restore_errors.push(format!("chmod 0700 dir '{dpath}': {e}"));
                        }
                    }
                    Err(e) => restore_errors.push(format!("ensure dir '{dpath}': {e}")),
                }
            }
            // Restore backed-up regular files with their exact original modes
            for (fpath, orig_mode) in &backed_up_files {
                match pinned_backup.open_reg_read_beneath(fpath) {
                    Ok((bsrc, _)) => {
                        if let Err(e) = pinned_lower.atomic_write_file_beneath(
                            fpath,
                            bsrc.as_raw_fd(),
                            *orig_mode & 0o777,
                        ) {
                            restore_errors.push(format!("restore file '{fpath}': {e}"));
                        }
                    }
                    Err(e) => restore_errors.push(format!("open backup file '{fpath}': {e}")),
                }
            }
            // Re-apply original modes on backed-up dirs deepest-first (supports 0o555 subdirs)
            for (dpath, orig_mode) in backed_up_dirs.iter().rev() {
                match pinned_lower.open_dir_beneath(dpath) {
                    Ok(dfd) => {
                        if let Err(e) = fchmod_fd(dfd.as_raw_fd(), *orig_mode & 0o777) {
                            restore_errors.push(format!("restore mode dir '{dpath}': {e}"));
                        }
                        let _ = fsync_fd(dfd.as_raw_fd());
                    }
                    Err(e) => restore_errors.push(format!("open restored dir '{dpath}': {e}")),
                }
            }
            drop(pinned_backup);
            let restored_pre_match = restore_errors.is_empty()
                && walk_pinned_workspace_canonical_tree_v2(pinned_lower)
                    .map(|(_, _, sha)| sha == pre_sha256)
                    .unwrap_or(false);
            if restored_pre_match {
                let _ = fs::remove_dir_all(&backup_dir);
                Err(SupervisorError::ScopeOperationFailed(format!(
                    "PROMOTE_FAILED_ROLLED_BACK (restored_pre_match=true): {promote_err}"
                )))
            } else {
                Err(SupervisorError::ScopeOperationFailed(format!(
                    "PROMOTE_FAILED_ROLLED_BACK (restored_pre_match=false, backup_preserved_at={}, restore_errors={restore_errors:?}): {promote_err}",
                    backup_dir.display()
                )))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Per-Slot `CLONE_NEWNS` (`MS_PRIVATE`) OverlayFS Slot & In-Slot Direct `execve`
// ---------------------------------------------------------------------------

pub const DEFAULT_SLOT_PIDS_MAX: u64 = 256;
pub const DEFAULT_SLOT_MEMORY_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB

fn collect_var_tmp_dir_chain(path: &Path, include_self: bool) -> Result<Vec<CString>, SupervisorError> {
    let var_tmp = Path::new("/var/tmp");
    let Ok(rel) = path.strip_prefix(var_tmp) else {
        return Ok(Vec::new());
    };
    let comps: Vec<&std::ffi::OsStr> = rel.iter().collect();
    let count = if include_self {
        comps.len()
    } else {
        comps.len().saturating_sub(1)
    };
    let mut out = Vec::with_capacity(count);
    let mut cur = PathBuf::from("/var/tmp");
    for comp in comps.into_iter().take(count) {
        cur.push(comp);
        let c = CString::new(cur.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("path under /var/tmp contains NUL".to_string())
        })?;
        out.push(c);
    }
    Ok(out)
}

struct StagedRoVarTmpFile {
    stage_cstr: CString,
    target_cstr: CString,
    parent_dirs: Vec<CString>,
}

#[derive(Debug, Clone)]
pub struct OverlaySlotConfig {
    pub slot_id: String,
    pub lowerdir: PathBuf,
    pub host_run_dir: PathBuf,
    pub merged_dir: PathBuf,
    pub host_slot_uds: Option<PathBuf>,
    pub mask_lowerdir_in_guest: bool,
    pub program: PathBuf,
    pub args: Vec<String>,
    pub scrubbed_env: Vec<(String, String)>,
    pub in_netns_bind_port: u16,
    pub uid: u32,
    pub gid: u32,
    pub stdout_path: Option<PathBuf>,
    pub stderr_path: Option<PathBuf>,
    pub pids_max: u64,
    pub memory_max_bytes: u64,
}

pub struct ActiveOverlaySlot {
    pub scope_id: String,
    pub scope_dir: PathBuf,
    pub slot_id: String,
    pub host_run_dir: PathBuf,
    pub lowerdir: PathBuf,
    pub lowerdir_opath_fd: OwnedFd,
    pub upperdir: PathBuf,
    pub workdir: PathBuf,
    pub merged_dir: PathBuf,
    pub agent_pid: i32,
    pub forwarder_pid: Option<i32>,
    pub in_netns_port: Option<u16>,
    pub uid: u32,
    pub gid: u32,
    pub lowerdir_pre_tree_sha256: String,
    pub lowerdir_pre_entries: Vec<CanonicalTreeEntry>,
    pub quiesced_frozen_confirmed: bool,
    pub mntns_fd: Option<OwnedFd>,
    pub netns_fd: Option<OwnedFd>,
}

#[derive(Debug, Clone)]
pub struct InSlotShellExecConfig {
    pub call_id: String,
    pub executable: PathBuf,
    pub args: Vec<String>,
    pub cwd_relpath: String,
    pub scrubbed_env: Vec<(String, String)>,
    pub allow_implicit_shell: bool,
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct InSlotShellExecReceipt {
    pub supervisor_exec_seq: i64,
    pub supervisor_exec_record_hash: String,
    pub exit_code: i64,
    pub stdout_bytes: Vec<u8>,
    pub stderr_bytes: Vec<u8>,
    pub stdout_sha256: String,
    pub stderr_sha256: String,
    pub duration_mono_ms: i64,
}

#[derive(Debug, Clone)]
pub struct QuiescenceReceipt {
    pub cgroup_frozen_confirmed: bool,
    pub cgroup_procs_empty: bool,
    pub overlay_merged_unmounted: bool,
    pub host_mountinfo_zero_leaks: bool,
}

#[derive(Debug, Clone)]
pub struct PreCommitStageReceipt {
    pub staged_obs_seq: i64,
    pub staged_obs_record_hash: String,
    pub lowerdir_pre_tree_sha256: String,
    pub upperdir_diff_sha256: String,
    pub expected_post_tree_sha256: String,
    pub modified_files_count: i64,
    pub whiteouts_count: i64,
    pub inspection: UpperdirInspectionReport,
}

#[derive(Debug, Clone)]
pub struct OverlayDispositionReceipt {
    pub disposition_seq: i64,
    pub disposition_record_hash: String,
    pub disposition: String,
    pub lowerdir_pre_tree_sha256: String,
    pub lowerdir_post_tree_sha256: String,
    pub upperdir_diff_sha256: String,
    pub lowerdir_zero_bytes_modified: bool,
}

struct MountInfoFields<'a> {
    mount_point: &'a [u8],
    mount_opts: &'a [u8],
    fs_type: &'a [u8],
    super_opts: &'a [u8],
}

/// Zero-allocation structured parser for a single `/proc/self/mountinfo` line.
/// Format: `id parent dev root mount_point mount_opts [opt_fields...] - fs_type source super_opts`
fn parse_mountinfo_line_fields(line: &[u8]) -> Option<MountInfoFields<'_>> {
    let mut fields = line.split(|&b| b == b' ').filter(|s| !s.is_empty());
    let _id = fields.next()?;
    let _parent = fields.next()?;
    let _dev = fields.next()?;
    let _root = fields.next()?;
    let mount_point = fields.next()?;
    let mount_opts = fields.next()?;
    loop {
        let tok = fields.next()?;
        if tok == b"-" {
            break;
        }
    }
    let fs_type = fields.next()?;
    let _source = fields.next()?;
    let super_opts = fields.next().unwrap_or(b"");
    Some(MountInfoFields {
        mount_point,
        mount_opts,
        fs_type,
        super_opts,
    })
}

fn has_csv_mount_opt(opts: &[u8], needle: &[u8]) -> bool {
    opts.split(|&b| b == b',').any(|tok| tok == needle)
}

fn unescape_mountinfo_path(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' && i + 3 < raw.len() {
            let d1 = raw[i + 1];
            let d2 = raw[i + 2];
            let d3 = raw[i + 3];
            if (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
                && (b'0'..=b'7').contains(&d3)
            {
                let val = ((d1 - b'0') << 6) | ((d2 - b'0') << 3) | (d3 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    out
}

fn check_host_mountinfo_clean(paths: &[&Path]) -> Result<bool, SupervisorError> {
    let raw = fs::read("/proc/self/mountinfo").map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("read /proc/self/mountinfo: {e}"))
    })?;
    for line in raw.split(|&b| b == b'\n') {
        let Some(mi) = parse_mountinfo_line_fields(line) else {
            continue;
        };
        let mp = unescape_mountinfo_path(mi.mount_point);
        for p in paths {
            let pb = p.as_os_str().as_bytes();
            if mp == pb {
                return Ok(false);
            }
            if mi.fs_type == b"overlay"
                && !pb.is_empty()
                && mi.super_opts.windows(pb.len()).any(|w| w == pb)
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn read_cgroup_populated_zero(scope_dir: &Path) -> Result<bool, SupervisorError> {
    if !scope_dir.exists() {
        return Ok(true);
    }
    let procs = read_cgroup_procs_guarded(scope_dir)
        .map_err(SupervisorError::ScopeOperationFailed)?;
    if !procs.is_empty() {
        return Ok(false);
    }
    let ev = fs::read_to_string(scope_dir.join("cgroup.events")).map_err(|e| {
        SupervisorError::ScopeOperationFailed(format!("read cgroup.events: {e}"))
    })?;
    for line in ev.lines() {
        if let Some(v) = line.strip_prefix("populated ") {
            return Ok(v.trim() == "0");
        }
    }
    Ok(false)
}

/// Async-signal-safe FD scrubber for Child B (which never calls `execve`):
/// redirects `0..=2` to `/dev/null` and immediately closes ALL other file descriptors
/// `>= 3` except `keep_fd` (the loopback listener socket) so `lowerdir_opath_fd` and any
/// inherited host/supervisor FDs cannot remain open in the untrusted forwarder process.
unsafe fn scrub_child_b_fds_keep_only_noalloc(keep_fd: RawFd) {
    let devnull = b"/dev/null\0";
    let nfd = libc::open(devnull.as_ptr() as *const libc::c_char, libc::O_RDWR);
    if nfd >= 0 {
        for std_fd in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
            if std_fd != keep_fd && nfd != std_fd {
                let _ = libc::dup2(nfd, std_fd);
            }
        }
        if nfd > 2 && nfd != keep_fd {
            libc::close(nfd);
        }
    }

    let clamped_max_fd = || -> i32 {
        let mut rlim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            let clamped = (rlim.rlim_cur as u64).min(65_536).max(1_024);
            clamped as i32
        } else {
            4096
        }
    };

    let cr_low = if keep_fd > 3 {
        libc::syscall(libc::SYS_close_range, 3u32, (keep_fd - 1) as u32, 0u32)
    } else {
        0
    };
    let cr_high = if keep_fd >= 3 {
        libc::syscall(
            libc::SYS_close_range,
            (keep_fd as u32).saturating_add(1),
            u32::MAX,
            0u32,
        )
    } else {
        libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32)
    };
    if cr_low != 0 || cr_high != 0 {
        let max_fd = clamped_max_fd();
        let mut fd = 3;
        while fd < max_fd {
            if fd != keep_fd {
                libc::close(fd);
            }
            fd += 1;
        }
    }
}

/// Async-signal-safe pre-`execve` FD scrubber: redirects `STDIN_FILENO` to `/dev/null`, moves
/// `exec_err_write_fd` onto `fd 3` with `O_CLOEXEC`, and immediately closes all file descriptors
/// `4..=u32::MAX` via `close_range(4, u32::MAX, 0)` (with a bounded `RLIMIT_NOFILE` fallback).
/// Upon `execve`, the kernel atomically closes `fd 3` (`FD_CLOEXEC`), leaving only fds `0..=2`.
unsafe fn scrub_child_fds_before_exec_noalloc(exec_err_write_fd: RawFd) -> RawFd {
    let devnull = b"/dev/null\0";
    let nfd = libc::open(devnull.as_ptr() as *const libc::c_char, libc::O_RDONLY);
    if nfd >= 0 {
        if nfd != libc::STDIN_FILENO {
            libc::dup2(nfd, libc::STDIN_FILENO);
            libc::close(nfd);
        }
    }

    let err_fd = if exec_err_write_fd == 3 {
        libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        3
    } else {
        let rc = libc::dup3(exec_err_write_fd, 3, libc::O_CLOEXEC);
        if rc >= 0 {
            if exec_err_write_fd > 2 {
                libc::close(exec_err_write_fd);
            }
            3
        } else {
            libc::fcntl(exec_err_write_fd, libc::F_SETFD, libc::FD_CLOEXEC);
            exec_err_write_fd
        }
    };

    let close_start: u32 = if err_fd == 3 { 4 } else { 3 };
    let clamped_max_fd = || -> i32 {
        let mut rlim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) == 0 {
            let clamped = (rlim.rlim_cur as u64).min(65_536).max(1_024);
            clamped as i32
        } else {
            4096
        }
    };
    if err_fd == 3 {
        let cr = libc::syscall(libc::SYS_close_range, close_start, u32::MAX, 0u32);
        if cr != 0 {
            let max_fd = clamped_max_fd();
            let mut fd = 4;
            while fd < max_fd {
                libc::close(fd);
                fd += 1;
            }
        }
    } else {
        let cr_low = if err_fd > 3 {
            libc::syscall(libc::SYS_close_range, 3u32, (err_fd - 1) as u32, 0u32)
        } else {
            0
        };
        let cr_high = if err_fd >= 0 {
            libc::syscall(
                libc::SYS_close_range,
                (err_fd as u32).saturating_add(1),
                u32::MAX,
                0u32,
            )
        } else {
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32)
        };
        if cr_low != 0 || cr_high != 0 {
            let max_fd = clamped_max_fd();
            let mut fd = 3;
            while fd < max_fd {
                if fd != err_fd {
                    libc::close(fd);
                }
                fd += 1;
            }
        }
    }
    err_fd
}

fn read_pipe_bounded_nonblocking(fd: RawFd, max_bytes: usize, out: &mut Vec<u8>) -> bool {
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if n > 0 {
            let take = (n as usize).min(max_bytes.saturating_sub(out.len()));
            if take > 0 {
                out.extend_from_slice(&buf[..take]);
            }
        } else if n == 0 {
            return true; // EOF
        } else {
            let err = unsafe { *libc::__errno_location() };
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK || err == libc::EINTR {
                return false;
            }
            return true;
        }
    }
}

impl OsSupervisor {
    /// Initializes `OsSupervisor` with the extended V2.0 fail-closed startup self-test
    /// (`SPEC-WRAP-002`): V1 checks + `statfs` native POSIX scratch check + `openat2`
    /// (`RESOLVE_BENEATH`) + `SO_PEERPIDFD` + full OverlayFS semantic lifecycle probe.
    pub fn initialize_v2_with_self_test(
        parent_cgroup: PathBuf,
        scratch_root: PathBuf,
        supervisor_signer: DomainSigner,
        trusted_containment_key_id: impl Into<String>,
        trusted_containment_vk: ed25519_dalek::VerifyingKey,
    ) -> Result<(Self, V2SelfTestAttestation), SupervisorError> {
        Self::initialize_v2_with_self_test_and_fault(
            parent_cgroup,
            scratch_root,
            supervisor_signer,
            trusted_containment_key_id,
            trusted_containment_vk,
            V2SelfTestFaultInjection::None,
        )
    }

    pub fn initialize_v2_with_self_test_and_fault(
        parent_cgroup: PathBuf,
        scratch_root: PathBuf,
        supervisor_signer: DomainSigner,
        trusted_containment_key_id: impl Into<String>,
        trusted_containment_vk: ed25519_dalek::VerifyingKey,
        fault: V2SelfTestFaultInjection,
    ) -> Result<(Self, V2SelfTestAttestation), SupervisorError> {
        let v1_fault = match fault {
            V2SelfTestFaultInjection::V1Fault(f) => f,
            _ => SelfTestFaultInjection::None,
        };
        let sup = Self::initialize_with_self_test_and_fault(
            parent_cgroup,
            supervisor_signer,
            trusted_containment_key_id,
            trusted_containment_vk,
            v1_fault,
        )?;

        if fault == V2SelfTestFaultInjection::ScratchUnsupportedFilesystem {
            return Err(SupervisorError::SelfTestFailedFailClosed(
                "injected fault: unsupported scratch_root filesystem for OverlayFS".to_string(),
            ));
        }
        let scratch_fs_magic = validate_scratch_root_filesystem(&scratch_root)?;
        let kernel_version = detect_linux_kernel_version()?;
        probe_openat2_resolve_beneath(&scratch_root, fault)?;
        let peer_pidfd_supported = probe_peer_pidfd(kernel_version, fault)?;
        probe_overlayfs_full_lifecycle(&scratch_root, fault)?;

        let att = V2SelfTestAttestation {
            v1: sup.self_test_attestation().clone(),
            scratch_root,
            scratch_fs_magic,
            openat2_resolve_beneath_verified: true,
            overlayfs_full_lifecycle_verified: true,
            peer_pidfd_supported,
            kernel_version,
        };
        Ok((sup, att))
    }

    /// Spawns a confined V2 slot inside its own child `cgroup v2`, private `CLONE_NEWNS`
    /// (`MS_REC | MS_PRIVATE`), private `CLONE_NEWNET` (`lo`-only), OverlayFS `merged` workspace,
    /// optional `/run/acdcr/broker.sock` UDS bind-mount, `mode=0000` `tmpfs` mask over
    /// `<host_run_dir>`, dropped `(uid, gid)`, `PR_SET_NO_NEW_PRIVS`, and `seccomp`.
    pub fn spawn_confined_overlay_slot(
        &self,
        scope_id: &str,
        grant: &SupervisorSpawnGrant,
        cfg: &OverlaySlotConfig,
    ) -> Result<ActiveOverlaySlot, SupervisorError> {
        validate_scope_id(scope_id)?;
        validate_scope_id(&cfg.slot_id)?;

        // 1. Verify signed SupervisorSpawnGrant and containment gate
        let now_unix_ms = self.effective_now_unix_ms()?;
        if let Some(ref reg) = self.clone_custody_registry()? {
            let vk = reg
                .authorize_verification_key(
                    &grant.signer_key_id,
                    acdcr_evidence::TrustDomain::ContainmentController,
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
                SupervisorError::ScopeOperationFailed("containment_gates mutex poisoned".to_string())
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
                    "FAIL_CLOSED: spawn grant epoch {} != expected {}",
                    grant.containment_epoch, gate.expected_epoch
                )));
            }
        }

        // 2. Validate scratch filesystem, create host overlay dirs & compute pre-run lowerdir hash
        fs::create_dir_all(&cfg.host_run_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("create host_run_dir: {e}"))
        })?;
        validate_scratch_root_filesystem(&cfg.host_run_dir)?;

        let slot_base = cfg.host_run_dir.join("slots").join(&cfg.slot_id);
        let upperdir = slot_base.join("overlay").join("upper");
        let workdir = slot_base.join("overlay").join("work");
        let _ = fs::remove_dir_all(&upperdir);
        let _ = fs::remove_dir_all(&workdir);
        fs::create_dir_all(&upperdir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("create upperdir: {e}"))
        })?;
        fs::create_dir_all(&workdir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("create workdir: {e}"))
        })?;
        fs::create_dir_all(&cfg.merged_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("create merged_dir: {e}"))
        })?;
        // Allow unprivileged slot uid/gid to write inside merged (overlay checks upperdir perms)
        let _ = unsafe {
            let c_up = CString::new(upperdir.as_os_str().as_bytes()).unwrap();
            libc::chown(c_up.as_ptr(), cfg.uid, cfg.gid);
            libc::chmod(c_up.as_ptr(), 0o755);
            let c_mg = CString::new(cfg.merged_dir.as_os_str().as_bytes()).unwrap();
            libc::chmod(c_mg.as_ptr(), 0o755);
        };
        fs::create_dir_all("/run/acdcr").map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("create /run/acdcr: {e}"))
        })?;

        if cfg.pids_max == 0 {
            return Err(SupervisorError::ScopeOperationFailed(
                "FAIL_CLOSED: OverlaySlotConfig.pids_max must be > 0".to_string(),
            ));
        }
        if cfg.memory_max_bytes == 0 {
            return Err(SupervisorError::ScopeOperationFailed(
                "FAIL_CLOSED: OverlaySlotConfig.memory_max_bytes must be > 0".to_string(),
            ));
        }

        // Pin an O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC dirfd to lowerdir at spawn
        let c_lower_pin = CString::new(cfg.lowerdir.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("lowerdir contains NUL".to_string())
        })?;
        let lower_raw_fd = unsafe {
            libc::open(
                c_lower_pin.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if lower_raw_fd < 0 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "pin lowerdir O_PATH fd {}: {}",
                cfg.lowerdir.display(),
                std::io::Error::last_os_error()
            )));
        }
        let lowerdir_opath_fd = unsafe { OwnedFd::from_raw_fd(lower_raw_fd) };
        let lst = fstat_fd(lowerdir_opath_fd.as_raw_fd()).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("fstat lowerdir O_PATH fd: {e}"))
        })?;
        if (lst.st_mode & libc::S_IFMT) != libc::S_IFDIR {
            return Err(SupervisorError::ScopeOperationFailed(
                "pinned lowerdir O_PATH fd is not a directory".to_string(),
            ));
        }

        let (lowerdir_pre_entries, _, lowerdir_pre_tree_sha256) =
            walk_lowerdir_pinned_fd_canonical_tree_v2(lowerdir_opath_fd.as_raw_fd())?;

        // 3. Enable supported parent cgroup controllers (+pids, +memory), create child cgroup v2,
        //    and enforce pids.max + memory.max BEFORE enrolling any task
        crate::enable_supported_cgroup_resource_controllers(&self.parent_cgroup);
        let scope_dir = self.parent_cgroup.join(scope_id);
        let _ = fs::remove_dir(&scope_dir);
        fs::create_dir(&scope_dir).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!(
                "create child cgroup {}: {e}",
                scope_dir.display()
            ))
        })?;
        let pids_max_path = scope_dir.join("pids.max");
        if pids_max_path.exists() {
            if let Err(e) = fs::write(&pids_max_path, format!("{}\n", cfg.pids_max)) {
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "write cgroup pids.max={} at {}: {e}",
                    cfg.pids_max,
                    pids_max_path.display()
                )));
            }
        }
        let mem_max_path = scope_dir.join("memory.max");
        if mem_max_path.exists() {
            if let Err(e) = fs::write(&mem_max_path, format!("{}\n", cfg.memory_max_bytes)) {
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "write cgroup memory.max={} at {}: {e}",
                    cfg.memory_max_bytes,
                    mem_max_path.display()
                )));
            }
        }

        // 4. Pre-allocate all CStrings & buffers BEFORE fork()
        let prog_cstr = CString::new(cfg.program.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("program contains NUL".to_string())
        })?;
        let c_root = CString::new("/").unwrap();
        let c_ovl = CString::new("overlay").unwrap();
        let c_tmpfs = CString::new("tmpfs").unwrap();
        let c_tmpfs_mask_opts = CString::new("size=4k,mode=0000").unwrap();
        let c_tmpfs_ipc_opts = CString::new("size=256k,mode=0755").unwrap();
        let c_tmpfs_tmp_opts = CString::new("mode=1777,size=268435456").unwrap();
        let c_tmpfs_shm_opts = CString::new("mode=1777,size=67108864").unwrap();
        let c_tmp = CString::new("/tmp").unwrap();
        let c_var_tmp = CString::new("/var/tmp").unwrap();
        let c_dev_shm = CString::new("/dev/shm").unwrap();
        let c_run_acdcr = CString::new("/run/acdcr").unwrap();
        let c_ovl_stage = CString::new("/run/acdcr/.ovl_stage").unwrap();
        let c_guest_uds = CString::new("/run/acdcr/broker.sock").unwrap();
        let c_merged = CString::new(cfg.merged_dir.as_os_str().as_bytes()).unwrap();
        let c_host_run_dir = CString::new(cfg.host_run_dir.as_os_str().as_bytes()).unwrap();
        let c_lowerdir = CString::new(cfg.lowerdir.as_os_str().as_bytes()).unwrap();
        let merged_var_tmp_dirs = collect_var_tmp_dir_chain(&cfg.merged_dir, true)?;
        let host_run_var_tmp_dirs = collect_var_tmp_dir_chain(&cfg.host_run_dir, true)?;
        let lower_var_tmp_dirs = if cfg.mask_lowerdir_in_guest {
            collect_var_tmp_dir_chain(&cfg.lowerdir, true)?
        } else {
            Vec::new()
        };
        let guest_home_var_tmp: Option<(Vec<CString>, CString)> = cfg
            .scrubbed_env
            .iter()
            .find(|(k, _)| k == "HOME")
            .and_then(|(_, v)| {
                let p = Path::new(v);
                if p.starts_with("/var/tmp")
                    && p != Path::new("/var/tmp")
                    && !p.starts_with(&cfg.merged_dir)
                    && !p.starts_with(&cfg.lowerdir)
                    && !p.starts_with(&cfg.host_run_dir)
                {
                    let parents = collect_var_tmp_dir_chain(p, false).ok()?;
                    let leaf = CString::new(p.as_os_str().as_bytes()).ok()?;
                    Some((parents, leaf))
                } else {
                    None
                }
            });
        // Preserve explicit read-only regular-file command/script inputs staged under /var/tmp
        // strictly outside lowerdir/host_run_dir/merged_dir (e.g., staged node binary or guest script)
        let mut staged_ro_files: Vec<StagedRoVarTmpFile> = Vec::new();
        let mut seen_ro_paths: HashSet<PathBuf> = HashSet::new();
        for cand in std::iter::once(cfg.program.as_path()).chain(cfg.args.iter().map(Path::new)) {
            if cand.starts_with("/var/tmp")
                && !cand.starts_with(&cfg.lowerdir)
                && !cand.starts_with(&cfg.host_run_dir)
                && !cand.starts_with(&cfg.merged_dir)
                && seen_ro_paths.insert(cand.to_path_buf())
            {
                if let Ok(meta) = fs::symlink_metadata(cand) {
                    if meta.file_type().is_file() {
                        let idx = staged_ro_files.len();
                        let stage_cstr =
                            CString::new(format!("/run/acdcr/.ro_stage_{idx}")).unwrap();
                        let target_cstr = CString::new(cand.as_os_str().as_bytes()).map_err(|_| {
                            SupervisorError::ScopeOperationFailed(
                                "staged /var/tmp command path contains NUL".to_string(),
                            )
                        })?;
                        let parent_dirs = collect_var_tmp_dir_chain(cand, false)?;
                        staged_ro_files.push(StagedRoVarTmpFile {
                            stage_cstr,
                            target_cstr,
                            parent_dirs,
                        });
                    }
                }
            }
        }
        let ovl_opts = format!(
            "lowerdir={},upperdir={},workdir={},metacopy=off,redirect_dir=off,index=off",
            cfg.lowerdir.display(),
            upperdir.display(),
            workdir.display()
        );
        let c_ovl_opts = CString::new(ovl_opts.as_bytes()).unwrap();
        let c_host_uds = cfg
            .host_slot_uds
            .as_ref()
            .map(|p| CString::new(p.as_os_str().as_bytes()).unwrap());

        let mut uds_addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        uds_addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
        let guest_uds_bytes = b"/run/acdcr/broker.sock";
        for (i, &b) in guest_uds_bytes.iter().enumerate() {
            uds_addr.sun_path[i] = b as libc::c_char;
        }
        let uds_addr_len =
            (std::mem::size_of::<libc::sa_family_t>() + guest_uds_bytes.len() + 1) as libc::socklen_t;

        let mut arg_entries = Vec::with_capacity(cfg.args.len());
        for a in &cfg.args {
            arg_entries.push(PreparedEntry::compile(a)?);
        }
        let mut env_entries = Vec::with_capacity(cfg.scrubbed_env.len());
        for (k, v) in &cfg.scrubbed_env {
            env_entries.push(PreparedEntry::compile(&format!("{k}={v}"))?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = vec![std::ptr::null(); arg_entries.len() + 2];
        let mut envp_ptrs: Vec<*const libc::c_char> = vec![std::ptr::null(); env_entries.len() + 1];
        let seccomp_filter = build_external_runtime_seccomp_bpf();
        let mut fwd_conns = vec![FwdConn::empty(); FWD_MAX_CONNS];

        let stdout_fd = match &cfg.stdout_path {
            Some(p) => crate::open_log_fd_before_fork(p)?,
            None => -1,
        };
        let stderr_fd = match &cfg.stderr_path {
            Some(p) => match crate::open_log_fd_before_fork(p) {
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

        let mut cg_pipe = [-1i32; 2];
        let mut ns_ready_pipe = [-1i32; 2];
        let mut ns_ack_pipe = [-1i32; 2];
        let mut ready_pipe = [-1i32; 2];
        let mut exec_err_pipe = [-1i32; 2];

        unsafe {
            for p in [
                &mut cg_pipe,
                &mut ns_ready_pipe,
                &mut ns_ack_pipe,
                &mut ready_pipe,
                &mut exec_err_pipe,
            ] {
                if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                    return Err(SupervisorError::ScopeOperationFailed(
                        "pipe2 failed in spawn_confined_overlay_slot".to_string(),
                    ));
                }
            }

            let lower_raw_fd_for_child_close = lowerdir_opath_fd.as_raw_fd();
            let child_a_pid = libc::fork();
            if child_a_pid < 0 {
                return Err(SupervisorError::ScopeOperationFailed("fork failed".to_string()));
            }
            if child_a_pid == 0 {
                // Immediately drop supervisor's pinned lowerdir O_PATH fd in child before any mount/fork
                libc::close(lower_raw_fd_for_child_close);
                libc::close(cg_pipe[1]);
                libc::close(ns_ready_pipe[0]);
                libc::close(ns_ack_pipe[1]);
                libc::close(ready_pipe[0]);
                libc::close(exec_err_pipe[0]);

                let mut go = [0u8; 1];
                if read_exact_noalloc(cg_pipe[0], &mut go) != 1 || go[0] != b'G' {
                    libc::_exit(41);
                }
                libc::close(cg_pipe[0]);

                // 1. Unshare mount + network namespaces & immediately set MS_REC | MS_PRIVATE
                if libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWNET) != 0 {
                    libc::_exit(42);
                }
                if libc::mount(
                    std::ptr::null(),
                    c_root.as_ptr(),
                    std::ptr::null(),
                    libc::MS_REC | libc::MS_PRIVATE,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(43);
                }

                // 2. Bring loopback UP in CLONE_NEWNET
                let ctl_fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
                if ctl_fd < 0 {
                    libc::_exit(44);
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
                    libc::_exit(44);
                }
                ifr.ifr_flags |=
                    (libc::IFF_UP | libc::IFF_RUNNING | libc::IFF_LOOPBACK) as libc::c_short;
                if libc::ioctl(ctl_fd, libc::SIOCSIFFLAGS as _, &mut ifr) != 0 {
                    libc::close(ctl_fd);
                    libc::_exit(44);
                }
                libc::close(ctl_fd);

                // 3. Mount private /run/acdcr staging tmpfs; bind-mount broker.sock, stage OverlayFS,
                //    and stage explicit read-only /var/tmp command files BEFORE isolating /var/tmp
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_run_acdcr.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_ipc_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(46);
                }
                if let Some(ref host_uds_c) = c_host_uds {
                    let sfd = libc::open(
                        c_guest_uds.as_ptr(),
                        libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
                        0o666,
                    );
                    if sfd < 0 {
                        libc::_exit(46);
                    }
                    libc::close(sfd);
                    if libc::mount(
                        host_uds_c.as_ptr(),
                        c_guest_uds.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                    {
                        libc::_exit(46);
                    }
                }
                if libc::mkdir(c_ovl_stage.as_ptr(), 0o755) != 0 {
                    libc::_exit(45);
                }
                if libc::mount(
                    c_ovl.as_ptr(),
                    c_ovl_stage.as_ptr(),
                    c_ovl.as_ptr(),
                    libc::MS_NODEV | libc::MS_NOSUID,
                    c_ovl_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(45);
                }
                for ro_f in &staged_ro_files {
                    let rfd = libc::open(
                        ro_f.stage_cstr.as_ptr(),
                        libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
                        0o600,
                    );
                    if rfd < 0 {
                        libc::_exit(59);
                    }
                    libc::close(rfd);
                    if libc::mount(
                        ro_f.target_cstr.as_ptr(),
                        ro_f.stage_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND,
                        std::ptr::null(),
                    ) != 0
                    {
                        libc::_exit(59);
                    }
                    let _ = libc::mount(
                        std::ptr::null(),
                        ro_f.stage_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                        std::ptr::null(),
                    );
                }

                // 4. Isolate /tmp, /var/tmp, and /dev/shm with private per-slot tmpfs mounts (fail closed)
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_tmp.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c_tmpfs_tmp_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(55);
                }
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_var_tmp.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV,
                    c_tmpfs_tmp_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(59);
                }
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_dev_shm.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_shm_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(56);
                }

                // 5. Recreate required mountpoint skeletons under private /var/tmp, move OverlayFS
                //    and read-only staged command files into place, and apply mode=0000 masks
                for d in &merged_var_tmp_dirs {
                    if libc::mkdir(d.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                        libc::_exit(45);
                    }
                }
                if libc::mount(
                    c_ovl_stage.as_ptr(),
                    c_merged.as_ptr(),
                    std::ptr::null(),
                    libc::MS_MOVE,
                    std::ptr::null(),
                ) != 0
                {
                    libc::_exit(45);
                }
                let _ = libc::rmdir(c_ovl_stage.as_ptr());

                for ro_f in &staged_ro_files {
                    for d in &ro_f.parent_dirs {
                        if libc::mkdir(d.as_ptr(), 0o755) != 0
                            && *libc::__errno_location() != libc::EEXIST
                        {
                            libc::_exit(59);
                        }
                    }
                    let tfd = libc::open(
                        ro_f.target_cstr.as_ptr(),
                        libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC,
                        0o444,
                    );
                    if tfd < 0 {
                        libc::_exit(59);
                    }
                    libc::close(tfd);
                    if libc::mount(
                        ro_f.stage_cstr.as_ptr(),
                        ro_f.target_cstr.as_ptr(),
                        std::ptr::null(),
                        libc::MS_MOVE,
                        std::ptr::null(),
                    ) != 0
                    {
                        libc::_exit(59);
                    }
                    let _ = libc::unlink(ro_f.stage_cstr.as_ptr());
                }
                if c_host_uds.is_none() {
                    let _ = libc::umount2(c_run_acdcr.as_ptr(), 0);
                }

                for d in &host_run_var_tmp_dirs {
                    if libc::mkdir(d.as_ptr(), 0o755) != 0 && *libc::__errno_location() != libc::EEXIST {
                        libc::_exit(47);
                    }
                }
                if libc::mount(
                    c_tmpfs.as_ptr(),
                    c_host_run_dir.as_ptr(),
                    c_tmpfs.as_ptr(),
                    libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                    c_tmpfs_mask_opts.as_ptr() as *const libc::c_void,
                ) != 0
                {
                    libc::_exit(47);
                }
                if cfg.mask_lowerdir_in_guest {
                    for d in &lower_var_tmp_dirs {
                        if libc::mkdir(d.as_ptr(), 0o755) != 0
                            && *libc::__errno_location() != libc::EEXIST
                        {
                            libc::_exit(53);
                        }
                    }
                    if libc::mount(
                        c_tmpfs.as_ptr(),
                        c_lowerdir.as_ptr(),
                        c_tmpfs.as_ptr(),
                        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
                        c_tmpfs_mask_opts.as_ptr() as *const libc::c_void,
                    ) != 0
                    {
                        libc::_exit(53);
                    }
                }
                if let Some((ref home_parents, ref home_leaf)) = guest_home_var_tmp {
                    for d in home_parents {
                        if libc::mkdir(d.as_ptr(), 0o755) != 0
                            && *libc::__errno_location() != libc::EEXIST
                        {
                            libc::_exit(59);
                        }
                    }
                    if libc::mkdir(home_leaf.as_ptr(), 0o700) != 0
                        && *libc::__errno_location() != libc::EEXIST
                    {
                        libc::_exit(59);
                    }
                    if libc::chmod(home_leaf.as_ptr(), 0o700) != 0
                        || libc::chown(home_leaf.as_ptr(), cfg.uid, cfg.gid) != 0
                    {
                        libc::_exit(59);
                    }
                }

                // 6. Handshake so host pins /proc/<pid>/ns/{mnt,net} BEFORE privilege drop/exec
                write_all_noalloc(ns_ready_pipe[1], b"N");
                libc::close(ns_ready_pipe[1]);
                let mut ack = [0u8; 1];
                if read_exact_noalloc(ns_ack_pipe[0], &mut ack) != 1 || ack[0] != b'M' {
                    libc::_exit(48);
                }
                libc::close(ns_ack_pipe[0]);

                // 7. Drop privileges & set PR_SET_NO_NEW_PRIVS (fail-closed on setgroups when root)
                if (libc::geteuid() == 0 && libc::setgroups(0, std::ptr::null()) != 0)
                    || libc::setgid(cfg.gid as libc::gid_t) != 0
                    || libc::setuid(cfg.uid as libc::uid_t) != 0
                {
                    libc::_exit(49);
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    libc::_exit(50);
                }

                // 8. Optional Child B forwarder (untrusted zone) -> /run/acdcr/broker.sock
                let mut bound_port: u16 = 0;
                let mut fwd_pid: i32 = 0;
                if c_host_uds.is_some() {
                    let listen_fd = libc::socket(
                        libc::AF_INET,
                        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                        0,
                    );
                    if listen_fd < 0 {
                        libc::_exit(51);
                    }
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
                        libc::_exit(51);
                    }
                    let mut baddr: libc::sockaddr_in = std::mem::zeroed();
                    let mut blen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
                    if libc::getsockname(
                        listen_fd,
                        &mut baddr as *mut libc::sockaddr_in as *mut libc::sockaddr,
                        &mut blen,
                    ) != 0
                    {
                        libc::close(listen_fd);
                        libc::_exit(51);
                    }
                    bound_port = u16::from_be(baddr.sin_port);
                    if libc::listen(listen_fd, 64) != 0 {
                        libc::close(listen_fd);
                        libc::_exit(51);
                    }
                    let my_pid = libc::getpid();
                    let fp = libc::fork();
                    if fp < 0 {
                        libc::close(listen_fd);
                        libc::_exit(52);
                    }
                    if fp == 0 {
                        // Child B never calls execve: immediately scrub ALL inherited supervisor/host
                        // FDs (including pipes, logs, and any non-CLOEXEC/O_CLOEXEC FDs) keeping ONLY listen_fd!
                        scrub_child_b_fds_keep_only_noalloc(listen_fd);
                        let _ = libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
                        if libc::getppid() != my_pid {
                            libc::close(listen_fd);
                            libc::_exit(0);
                        }
                        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
                        if !install_seccomp_filter_noalloc(&seccomp_filter) {
                            libc::close(listen_fd);
                            libc::_exit(52);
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
                    libc::close(listen_fd);
                    fwd_pid = fp;
                }

                let p_le = bound_port.to_le_bytes();
                let fp_le = fwd_pid.to_le_bytes();
                let pkt = [0u8, p_le[0], p_le[1], fp_le[0], fp_le[1], fp_le[2], fp_le[3]];
                write_all_noalloc(ready_pipe[1], &pkt);
                libc::close(ready_pipe[1]);

                let mut port_stack = [0u8; 8];
                let port_digits = crate::format_u16_stack(bound_port, &mut port_stack);
                let mut gw_stack = [0u8; 40];
                let prefix = b"http://127.0.0.1:";
                gw_stack[..prefix.len()].copy_from_slice(prefix);
                gw_stack[prefix.len()..prefix.len() + port_digits.len()]
                    .copy_from_slice(port_digits);
                let gw_url = &gw_stack[..prefix.len() + port_digits.len()];

                argv_ptrs[0] = prog_cstr.as_ptr();
                for (i, e) in arg_entries.iter_mut().enumerate() {
                    argv_ptrs[i + 1] = e.render_ptr_noalloc(gw_url, port_digits);
                }
                argv_ptrs[arg_entries.len() + 1] = std::ptr::null();
                for (i, e) in env_entries.iter_mut().enumerate() {
                    envp_ptrs[i] = e.render_ptr_noalloc(gw_url, port_digits);
                }
                envp_ptrs[env_entries.len()] = std::ptr::null();

                if stdout_fd >= 0 {
                    libc::dup2(stdout_fd, libc::STDOUT_FILENO);
                    if stdout_fd != libc::STDOUT_FILENO {
                        libc::close(stdout_fd);
                    }
                }
                if stderr_fd >= 0 {
                    libc::dup2(stderr_fd, libc::STDERR_FILENO);
                    if stderr_fd != libc::STDERR_FILENO {
                        libc::close(stderr_fd);
                    }
                }
                let err_fd = scrub_child_fds_before_exec_noalloc(exec_err_pipe[1]);
                if libc::chdir(c_merged.as_ptr()) != 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(err_fd, &eb);
                    libc::close(err_fd);
                    libc::_exit(57);
                }
                if !install_seccomp_filter_noalloc(&seccomp_filter) {
                    let eb = libc::EPERM.to_le_bytes();
                    write_all_noalloc(err_fd, &eb);
                    libc::close(err_fd);
                    libc::_exit(58);
                }
                libc::execve(prog_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                let eb = (*libc::__errno_location()).to_le_bytes();
                write_all_noalloc(err_fd, &eb);
                libc::close(err_fd);
                libc::_exit(127);
            }

            // Parent side
            libc::close(cg_pipe[0]);
            libc::close(ns_ready_pipe[1]);
            libc::close(ns_ack_pipe[0]);
            libc::close(ready_pipe[1]);
            libc::close(exec_err_pipe[1]);
            if stdout_fd >= 0 {
                libc::close(stdout_fd);
            }
            if stderr_fd >= 0 {
                libc::close(stderr_fd);
            }

            // Enroll Child A into child cgroup v2 BEFORE releasing it
            if let Err(e) = fs::write(scope_dir.join("cgroup.procs"), format!("{child_a_pid}\n")) {
                libc::close(cg_pipe[1]);
                let _ = kill_sigkill_guarded(child_a_pid);
                waitpid_nohang_guarded(child_a_pid);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "enroll child {child_a_pid} into cgroup: {e}"
                )));
            }
            write_all_noalloc(cg_pipe[1], b"G");
            libc::close(cg_pipe[1]);

            // Wait for Child A to finish unshare + MS_PRIVATE + OverlayFS mount, then pin ns fds
            let mut nbuf = [0u8; 1];
            let nr = read_exact_noalloc(ns_ready_pipe[0], &mut nbuf);
            libc::close(ns_ready_pipe[0]);
            if nr != 1 || nbuf[0] != b'N' {
                libc::close(ns_ack_pipe[1]);
                libc::close(ready_pipe[0]);
                libc::close(exec_err_pipe[0]);
                let mut st = 0;
                libc::waitpid(child_a_pid, &mut st, 0);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "overlay slot child failed before ns_ready (status={st})"
                )));
            }

            let mnt_c = CString::new(format!("/proc/{child_a_pid}/ns/mnt")).unwrap();
            let net_c = CString::new(format!("/proc/{child_a_pid}/ns/net")).unwrap();
            let mnt_raw = libc::open(mnt_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            let net_raw = libc::open(net_c.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if mnt_raw < 0 || net_raw < 0 {
                if mnt_raw >= 0 {
                    libc::close(mnt_raw);
                }
                if net_raw >= 0 {
                    libc::close(net_raw);
                }
                libc::close(ns_ack_pipe[1]);
                let _ = kill_sigkill_guarded(child_a_pid);
                let mut st = 0;
                libc::waitpid(child_a_pid, &mut st, 0);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(
                    "failed pinning slot /proc/<pid>/ns/{mnt,net}".to_string(),
                ));
            }
            let mntns_fd = OwnedFd::from_raw_fd(mnt_raw);
            let netns_fd = OwnedFd::from_raw_fd(net_raw);
            write_all_noalloc(ns_ack_pipe[1], b"M");
            libc::close(ns_ack_pipe[1]);

            let mut rpkt = [0u8; 7];
            let rr = read_exact_noalloc(ready_pipe[0], &mut rpkt);
            libc::close(ready_pipe[0]);
            if rr != 7 || rpkt[0] != 0 {
                libc::close(exec_err_pipe[0]);
                let _ = kill_sigkill_guarded(child_a_pid);
                let mut st = 0;
                libc::waitpid(child_a_pid, &mut st, 0);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "overlay slot child failed ready handshake (bytes={rr})"
                )));
            }
            let bound_port = u16::from_le_bytes([rpkt[1], rpkt[2]]);
            let fwd_pid = i32::from_le_bytes([rpkt[3], rpkt[4], rpkt[5], rpkt[6]]);

            let mut ebuf = [0u8; 4];
            let er = read_exact_noalloc(exec_err_pipe[0], &mut ebuf);
            libc::close(exec_err_pipe[0]);
            if er == 4 {
                let eno = i32::from_le_bytes(ebuf);
                let mut st = 0;
                libc::waitpid(child_a_pid, &mut st, 0);
                let _ = fs::remove_dir(&scope_dir);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "overlay slot execve failed with errno {eno}"
                )));
            }

            Ok(ActiveOverlaySlot {
                scope_id: scope_id.to_string(),
                scope_dir,
                slot_id: cfg.slot_id.clone(),
                host_run_dir: cfg.host_run_dir.clone(),
                lowerdir: cfg.lowerdir.clone(),
                lowerdir_opath_fd,
                upperdir,
                workdir,
                merged_dir: cfg.merged_dir.clone(),
                agent_pid: child_a_pid,
                forwarder_pid: if fwd_pid > 0 { Some(fwd_pid) } else { None },
                in_netns_port: if bound_port > 0 { Some(bound_port) } else { None },
                uid: cfg.uid,
                gid: cfg.gid,
                lowerdir_pre_tree_sha256,
                lowerdir_pre_entries,
                quiesced_frozen_confirmed: false,
                mntns_fd: Some(mntns_fd),
                netns_fd: Some(netns_fd),
            })
        }
    }

    /// Executes a broker-approved `shell_exec` strictly inside the target slot's existing
    /// child `cgroup v2`, `CLONE_NEWNET` (`lo`-only), `CLONE_NEWNS` (OverlayFS `merged` root +
    /// `openat2` `RESOLVE_BENEATH` `cwd`), dropped `(uid, gid)`, `PR_SET_NO_NEW_PRIVS`, and
    /// `seccomp`, via direct `execve` (no implicit `/bin/sh -c`) with scrubbed env (`SPEC-STREAM-004`).
    pub fn execute_in_slot_shell_exec(
        &self,
        slot: &ActiveOverlaySlot,
        cfg: &InSlotShellExecConfig,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<InSlotShellExecReceipt, SupervisorError> {
        if cfg.call_id.is_empty() {
            return Err(SupervisorError::ScopeOperationFailed(
                "in-slot shell_exec call_id must not be empty".to_string(),
            ));
        }
        let exe_base = cfg
            .executable
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                SupervisorError::ScopeOperationFailed("invalid executable path".to_string())
            })?;
        if !cfg.allow_implicit_shell && matches!(exe_base, "sh" | "bash" | "dash" | "zsh") {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "SPEC-STREAM-004 FAIL_CLOSED: implicit shell '{exe_base}' prohibited without explicit contract allowlist"
            )));
        }
        if !cfg.cwd_relpath.is_empty() && cfg.cwd_relpath.starts_with('/') {
            return Err(SupervisorError::ScopeOperationFailed(
                "cwd_relpath must be relative to OverlayFS merged root".to_string(),
            ));
        }
        let mntns_fd = slot.mntns_fd.as_ref().ok_or_else(|| {
            SupervisorError::ScopeOperationFailed("slot mntns_fd already closed".to_string())
        })?;
        let netns_fd = slot.netns_fd.as_ref().ok_or_else(|| {
            SupervisorError::ScopeOperationFailed("slot netns_fd already closed".to_string())
        })?;

        let prog_c = CString::new(cfg.executable.as_os_str().as_bytes()).map_err(|_| {
            SupervisorError::ScopeOperationFailed("executable contains NUL".to_string())
        })?;
        let merged_c = CString::new(slot.merged_dir.as_os_str().as_bytes()).unwrap();
        let cwd_rel_c = if cfg.cwd_relpath.is_empty() {
            None
        } else {
            Some(CString::new(cfg.cwd_relpath.as_bytes()).map_err(|_| {
                SupervisorError::ScopeOperationFailed("cwd_relpath contains NUL".to_string())
            })?)
        };

        let mut arg_cs = Vec::with_capacity(cfg.args.len() + 1);
        arg_cs.push(prog_c.clone());
        for a in &cfg.args {
            arg_cs.push(CString::new(a.as_bytes()).map_err(|_| {
                SupervisorError::ScopeOperationFailed("arg contains NUL".to_string())
            })?);
        }
        let mut argv_ptrs: Vec<*const libc::c_char> = arg_cs.iter().map(|c| c.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut env_cs = Vec::with_capacity(cfg.scrubbed_env.len());
        for (k, v) in &cfg.scrubbed_env {
            env_cs.push(CString::new(format!("{k}={v}").as_bytes()).map_err(|_| {
                SupervisorError::ScopeOperationFailed("env contains NUL".to_string())
            })?);
        }
        let mut envp_ptrs: Vec<*const libc::c_char> = env_cs.iter().map(|c| c.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        let seccomp_filter = build_external_runtime_seccomp_bpf();
        let start_mono = current_monotonic_ns()?;

        let mut cg_pipe = [-1i32; 2];
        let mut out_pipe = [-1i32; 2];
        let mut err_pipe = [-1i32; 2];
        let mut exec_err_pipe = [-1i32; 2];

        unsafe {
            for p in [&mut cg_pipe, &mut out_pipe, &mut err_pipe, &mut exec_err_pipe] {
                if libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
                    return Err(SupervisorError::ScopeOperationFailed(
                        "pipe2 failed in execute_in_slot_shell_exec".to_string(),
                    ));
                }
            }
            let pid = libc::fork();
            if pid < 0 {
                return Err(SupervisorError::ScopeOperationFailed("fork failed".to_string()));
            }
            if pid == 0 {
                libc::close(cg_pipe[1]);
                libc::close(out_pipe[0]);
                libc::close(err_pipe[0]);
                libc::close(exec_err_pipe[0]);

                let mut go = [0u8; 1];
                if read_exact_noalloc(cg_pipe[0], &mut go) != 1 || go[0] != b'G' {
                    libc::_exit(61);
                }
                libc::close(cg_pipe[0]);

                // Enter slot's existing netns and mntns (OverlayFS merged view + masked host_run_dir)
                if libc::setns(netns_fd.as_raw_fd(), libc::CLONE_NEWNET) != 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(62);
                }
                libc::close(netns_fd.as_raw_fd());
                if libc::setns(mntns_fd.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(63);
                }
                libc::close(mntns_fd.as_raw_fd());

                // Pin merged root and resolve cwd_relpath strictly via openat2 RESOLVE_BENEATH
                let mfd = libc::open(
                    merged_c.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                );
                if mfd < 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(64);
                }
                let target_cwd_fd = if let Some(ref rel_c) = cwd_rel_c {
                    let how = OpenHow {
                        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
                        mode: 0,
                        resolve: STRICT_RESOLVE_FLAGS,
                    };
                    let cfd = libc::syscall(
                        SYS_OPENAT2,
                        mfd,
                        rel_c.as_ptr(),
                        &how as *const OpenHow,
                        std::mem::size_of::<OpenHow>(),
                    );
                    libc::close(mfd);
                    if cfd < 0 {
                        let eb = (*libc::__errno_location()).to_le_bytes();
                        write_all_noalloc(exec_err_pipe[1], &eb);
                        libc::_exit(65);
                    }
                    cfd as libc::c_int
                } else {
                    mfd
                };
                if libc::fchdir(target_cwd_fd) != 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    libc::close(target_cwd_fd);
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(66);
                }
                libc::close(target_cwd_fd);

                if (libc::geteuid() == 0 && libc::setgroups(0, std::ptr::null()) != 0)
                    || libc::setgid(slot.gid as libc::gid_t) != 0
                    || libc::setuid(slot.uid as libc::uid_t) != 0
                {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(67);
                }
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    let eb = (*libc::__errno_location()).to_le_bytes();
                    write_all_noalloc(exec_err_pipe[1], &eb);
                    libc::_exit(68);
                }

                libc::dup2(out_pipe[1], libc::STDOUT_FILENO);
                libc::close(out_pipe[1]);
                libc::dup2(err_pipe[1], libc::STDERR_FILENO);
                libc::close(err_pipe[1]);

                // Scrub all inherited host fds >= 3 via close_range(4, u32::MAX, 0) + FD_CLOEXEC on fd 3
                let err_fd = scrub_child_fds_before_exec_noalloc(exec_err_pipe[1]);

                if !install_seccomp_filter_noalloc(&seccomp_filter) {
                    let eb = libc::EPERM.to_le_bytes();
                    write_all_noalloc(err_fd, &eb);
                    libc::close(err_fd);
                    libc::_exit(69);
                }
                libc::execve(prog_c.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                let eb = (*libc::__errno_location()).to_le_bytes();
                write_all_noalloc(err_fd, &eb);
                libc::close(err_fd);
                libc::_exit(127);
            }

            libc::close(cg_pipe[0]);
            libc::close(out_pipe[1]);
            libc::close(err_pipe[1]);
            libc::close(exec_err_pipe[1]);

            // Enroll child into slot's existing cgroup v2 BEFORE releasing
            if let Err(e) = fs::write(slot.scope_dir.join("cgroup.procs"), format!("{pid}\n")) {
                libc::close(cg_pipe[1]);
                libc::close(out_pipe[0]);
                libc::close(err_pipe[0]);
                libc::close(exec_err_pipe[0]);
                let _ = kill_sigkill_guarded(pid);
                let mut st = 0;
                libc::waitpid(pid, &mut st, 0);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "enroll in-slot shell_exec pid {pid} into cgroup: {e}"
                )));
            }
            write_all_noalloc(cg_pipe[1], b"G");
            libc::close(cg_pipe[1]);

            let mut ebuf = [0u8; 4];
            let er = read_exact_noalloc(exec_err_pipe[0], &mut ebuf);
            libc::close(exec_err_pipe[0]);
            if er == 4 {
                let eno = i32::from_le_bytes(ebuf);
                libc::close(out_pipe[0]);
                libc::close(err_pipe[0]);
                let mut st = 0;
                libc::waitpid(pid, &mut st, 0);
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "in-slot shell_exec setup/execve failed (errno={eno}: {})",
                    std::io::Error::from_raw_os_error(eno)
                )));
            }

            // Set stdout/stderr nonblocking and drain until exit or bounded timeout
            libc::fcntl(out_pipe[0], libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(err_pipe[0], libc::F_SETFL, libc::O_NONBLOCK);

            let mut stdout_bytes = Vec::new();
            let mut stderr_bytes = Vec::new();
            let mut out_eof = false;
            let mut err_eof = false;
            let deadline = Instant::now() + Duration::from_millis(cfg.timeout_ms.max(100));
            let mut exit_status: Option<libc::c_int> = None;

            loop {
                if !out_eof {
                    out_eof = read_pipe_bounded_nonblocking(
                        out_pipe[0],
                        cfg.max_output_bytes,
                        &mut stdout_bytes,
                    );
                }
                if !err_eof {
                    err_eof = read_pipe_bounded_nonblocking(
                        err_pipe[0],
                        cfg.max_output_bytes,
                        &mut stderr_bytes,
                    );
                }
                if exit_status.is_none() {
                    let mut st: libc::c_int = 0;
                    let w = libc::waitpid(pid, &mut st, libc::WNOHANG);
                    if w == pid {
                        exit_status = Some(st);
                    }
                }
                if exit_status.is_some() && out_eof && err_eof {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = kill_sigkill_guarded(pid);
                    let mut st: libc::c_int = 0;
                    libc::waitpid(pid, &mut st, 0);
                    libc::close(out_pipe[0]);
                    libc::close(err_pipe[0]);
                    return Err(SupervisorError::ScopeOperationFailed(format!(
                        "in-slot shell_exec timed out after {}ms",
                        cfg.timeout_ms
                    )));
                }
                thread::sleep(Duration::from_millis(2));
            }
            libc::close(out_pipe[0]);
            libc::close(err_pipe[0]);

            let st = exit_status.unwrap_or(1);
            let exit_code: i64 = if libc::WIFEXITED(st) {
                libc::WEXITSTATUS(st) as i64
            } else if libc::WIFSIGNALED(st) {
                -(libc::WTERMSIG(st) as i64)
            } else {
                -1
            };

            let end_mono = current_monotonic_ns()?;
            let duration_mono_ms = ((end_mono - start_mono).max(0)) / 1_000_000;
            let stdout_sha256 = hex::encode(Sha256::digest(&stdout_bytes));
            let stderr_sha256 = hex::encode(Sha256::digest(&stderr_bytes));

            let payload = vec![
                ("call_id".to_string(), JcsValue::String(cfg.call_id.clone())),
                ("cgroup_isolated".to_string(), JcsValue::Bool(true)),
                ("mntns_overlay_isolated".to_string(), JcsValue::Bool(true)),
                ("netns_isolated".to_string(), JcsValue::Bool(true)),
                ("no_new_privs".to_string(), JcsValue::Bool(true)),
                (
                    "observation_kind".to_string(),
                    JcsValue::String("in_slot_shell_exec".to_string()),
                ),
                ("seccomp_enforced".to_string(), JcsValue::Bool(true)),
            ];
            let (supervisor_exec_seq, supervisor_exec_record_hash) = self
                .sign_v2_supervisor_event(log, EventType::OsSupervisorObservation, payload)?;

            Ok(InSlotShellExecReceipt {
                supervisor_exec_seq,
                supervisor_exec_record_hash,
                exit_code,
                stdout_bytes,
                stderr_bytes,
                stdout_sha256,
                stderr_sha256,
                duration_mono_ms,
            })
        }
    }

    /// Quiesces an active overlay slot (`SPEC-C2-006(1)`): freezes `cgroup.freeze=1` and confirms
    /// `frozen 1` in `cgroup.events`, terminates and reaps any remaining PIDs (`populated 0`),
    /// explicitly unmounts OverlayFS `merged` inside `mntns_fd`, closes namespace fds, removes
    /// child `cgroup v2`, and verifies zero leaks in host `/proc/self/mountinfo`.
    pub fn quiesce_and_unmount_overlay_slot(
        &self,
        slot: &mut ActiveOverlaySlot,
        force_kill: bool,
    ) -> Result<QuiescenceReceipt, SupervisorError> {
        // Step 1: Write cgroup.freeze=1 and confirm `frozen 1` in cgroup.events BEFORE any
        // upperdir inspection or teardown so zero background tasks can mutate upperdir.
        let fr = self.freeze_scope_bounded(&slot.scope_id, slot.agent_pid, 2_000)?;
        if !fr.frozen_confirmed {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "FAIL_CLOSED: slot '{}' cgroup.freeze=1 not confirmed (cgroup.events={})",
                slot.scope_id, fr.cgroup_events_raw
            )));
        }
        slot.quiesced_frozen_confirmed = true;

        // Step 2: Terminate any remaining tasks atomically via cgroup.kill (with pidfd fallback),
        // then thaw so dying tasks exit and drain cgroup.procs to populated 0.
        let _ = force_kill;
        let _ = fs::write(slot.scope_dir.join("cgroup.kill"), b"1\n");
        let _ = fs::write(slot.scope_dir.join("cgroup.freeze"), b"0\n");

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if slot.agent_pid > 0 {
                waitpid_nohang_guarded(slot.agent_pid);
            }
            if let Some(fp) = slot.forwarder_pid {
                waitpid_nohang_guarded(fp);
            }
            if read_cgroup_populated_zero(&slot.scope_dir)? {
                break;
            }
            let _ = fs::write(slot.scope_dir.join("cgroup.kill"), b"1\n");
            let _ = fs::write(slot.scope_dir.join("cgroup.freeze"), b"0\n");
            if let Ok(procs) = read_cgroup_procs_guarded(&slot.scope_dir) {
                for p in procs {
                    unsafe {
                        let pidfd = libc::syscall(libc::SYS_pidfd_open, p, 0u32) as libc::c_int;
                        if pidfd >= 0 {
                            let still_in = read_cgroup_procs_guarded(&slot.scope_dir)
                                .map(|cur| cur.contains(&p))
                                .unwrap_or(false);
                            if still_in {
                                let _ = libc::syscall(
                                    libc::SYS_pidfd_send_signal,
                                    pidfd,
                                    libc::SIGKILL,
                                    std::ptr::null_mut::<libc::siginfo_t>(),
                                    0u32,
                                );
                            }
                            libc::close(pidfd);
                        }
                    }
                    waitpid_nohang_guarded(p);
                }
            }
            if Instant::now() >= deadline {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "FAIL_CLOSED: slot '{}' cgroup.procs not empty before unmount",
                    slot.scope_id
                )));
            }
            thread::sleep(Duration::from_millis(5));
        }

        // Explicitly umount2(merged_dir, 0) inside the pinned slot mntns_fd before closing it
        let mut overlay_merged_unmounted = true;
        if let Some(mnt_fd) = slot.mntns_fd.take() {
            let c_merged = CString::new(slot.merged_dir.as_os_str().as_bytes()).unwrap();
            let upid = unsafe { libc::fork() };
            if upid < 0 {
                return Err(SupervisorError::ScopeOperationFailed(
                    "fork() failed for slot unmount".to_string(),
                ));
            }
            if upid == 0 {
                unsafe {
                    if libc::setns(mnt_fd.as_raw_fd(), libc::CLONE_NEWNS) != 0 {
                        libc::_exit(71);
                    }
                    if libc::umount2(c_merged.as_ptr(), 0) != 0 {
                        let eno = *libc::__errno_location();
                        if eno != libc::EINVAL {
                            libc::_exit(72);
                        }
                    }
                    libc::_exit(0);
                }
            }
            let mut st: libc::c_int = 0;
            unsafe { libc::waitpid(upid, &mut st, 0) };
            drop(mnt_fd);
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                overlay_merged_unmounted = false;
            }
        }
        slot.netns_fd.take();

        if !overlay_merged_unmounted {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "FAIL_CLOSED: umount2 failed for slot '{}' merged dir",
                slot.scope_id
            )));
        }

        self.teardown_scope(&slot.scope_id, slot.agent_pid)?;
        let host_mountinfo_zero_leaks =
            check_host_mountinfo_clean(&[&slot.merged_dir, &slot.upperdir, &slot.workdir])?;
        if !host_mountinfo_zero_leaks {
            return Err(SupervisorError::ScopeOperationFailed(
                "FAIL_CLOSED: host /proc/self/mountinfo contains leaked slot mount".to_string(),
            ));
        }

        Ok(QuiescenceReceipt {
            cgroup_frozen_confirmed: true,
            cgroup_procs_empty: true,
            overlay_merged_unmounted: true,
            host_mountinfo_zero_leaks: true,
        })
    }

    /// Captures a host-side out-of-band Step 5 forensic snapshot of `upperdir` while the slot
    /// remains `FROZEN` (`SPEC-C2-004` Step 5) and emits signed `FORENSIC_SNAPSHOT_CAPTURED`.
    pub fn capture_class2_upperdir_forensic_snapshot(
        &self,
        scope_id: &str,
        upperdir: &Path,
        snapshot_out_path: &Path,
        policy: &WorkspaceCommitPolicy,
        audited_allowed_protected_paths: &HashSet<String>,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<(String, UpperdirInspectionReport), SupervisorError> {
        validate_scope_id(scope_id)?;
        let inspection =
            inspect_upperdir_for_commit(upperdir, policy, audited_allowed_protected_paths)?;
        let captured_unix_ms = current_unix_ms_wall()?;
        let captured_mono_ns = current_monotonic_ns()?;

        let snap_obj = JcsValue::Object(vec![
            (
                "blast_radius_exceeded".to_string(),
                JcsValue::Bool(inspection.blast_radius_exceeded),
            ),
            (
                "captured_mono_ns".to_string(),
                JcsValue::Integer(captured_mono_ns),
            ),
            (
                "captured_unix_ms".to_string(),
                JcsValue::Integer(captured_unix_ms),
            ),
            (
                "modified_bytes".to_string(),
                JcsValue::Integer(inspection.modified_bytes.min(i64::MAX as u64) as i64),
            ),
            (
                "modified_files_count".to_string(),
                JcsValue::Integer(inspection.modified_files_count),
            ),
            (
                "protected_paths_violated".to_string(),
                JcsValue::Bool(inspection.protected_paths_violated),
            ),
            ("scope_id".to_string(), JcsValue::String(scope_id.to_string())),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(inspection.upperdir_diff_sha256.clone()),
            ),
            (
                "violations_count".to_string(),
                JcsValue::Integer(inspection.violations.len() as i64),
            ),
            (
                "whiteouts_count".to_string(),
                JcsValue::Integer(inspection.whiteouts_count),
            ),
        ]);
        let snap_bytes = acdcr_jcs::to_canonical_bytes(&snap_obj)
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;
        if let Some(parent) = snapshot_out_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("create snapshot dir: {e}"))
            })?;
        }
        let mut f = File::create(snapshot_out_path).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("write snapshot file: {e}"))
        })?;
        f.write_all(&snap_bytes).map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("write snapshot bytes: {e}"))
        })?;
        f.sync_all().map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("fsync snapshot file: {e}"))
        })?;
        let snapshot_sha256 = hex::encode(Sha256::digest(&snap_bytes));

        let payload = vec![
            (
                "scope_id".to_string(),
                JcsValue::String(scope_id.to_string()),
            ),
            (
                "snapshot_captured_mono_ns".to_string(),
                JcsValue::Integer(captured_mono_ns),
            ),
            (
                "snapshot_captured_unix_ms".to_string(),
                JcsValue::Integer(captured_unix_ms),
            ),
            (
                "snapshot_sha256".to_string(),
                JcsValue::String(snapshot_sha256.clone()),
            ),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(inspection.upperdir_diff_sha256.clone()),
            ),
        ];
        self.sign_v2_supervisor_event(log, EventType::ForensicSnapshotCaptured, payload)?;
        Ok((snapshot_sha256, inspection))
    }

    /// Re-hashes `lowerdir` strictly via the spawn-pinned `O_PATH` fd (`pinned_lowerdir_fd`,
    /// confirming `st_dev`/`st_ino` match `lowerdir`) and asserts `lowerdir_post_tree_sha256 ==
    /// lowerdir_pre_tree_sha256` (`0` bytes modified) STRICTLY BEFORE destroying `upperdir` and
    /// `workdir`. On drift, preserves `upperdir` on disk for forensics, appends a signed failure
    /// disposition observation (propagating any signing error), and returns `Err`. Otherwise
    /// destroys `upperdir`/`workdir` and appends `os_supervisor`-signed
    /// `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` (`ATOMIC_DISCARD`).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_atomic_discard_disposition(
        &self,
        scope_id: &str,
        lowerdir: &Path,
        pinned_lowerdir_fd: RawFd,
        upperdir: &Path,
        workdir: &Path,
        lowerdir_pre_tree_sha256: &str,
        upperdir_diff_sha256: &str,
        modified_files_count: i64,
        whiteouts_count: i64,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<OverlayDispositionReceipt, SupervisorError> {
        self.execute_atomic_discard_disposition_with_staged_obs(
            scope_id,
            lowerdir,
            pinned_lowerdir_fd,
            upperdir,
            workdir,
            lowerdir_pre_tree_sha256,
            upperdir_diff_sha256,
            modified_files_count,
            whiteouts_count,
            None,
            log,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_atomic_discard_disposition_with_staged_obs(
        &self,
        scope_id: &str,
        lowerdir: &Path,
        pinned_lowerdir_fd: RawFd,
        upperdir: &Path,
        workdir: &Path,
        lowerdir_pre_tree_sha256: &str,
        upperdir_diff_sha256: &str,
        modified_files_count: i64,
        whiteouts_count: i64,
        staged_obs_seq: Option<i64>,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<OverlayDispositionReceipt, SupervisorError> {
        validate_scope_id(scope_id)?;

        // Verify st_dev/st_ino match and lowerdir_post == lowerdir_pre via pinned fd BEFORE deleting upperdir/workdir!
        let pinned_lower = PinnedWorkspaceRoot::from_pinned_dir_fd(pinned_lowerdir_fd)?;
        verify_pinned_lowerdir_matches_path(&pinned_lower, lowerdir)?;
        let (_, _, lowerdir_post_tree_sha256) =
            walk_pinned_workspace_canonical_tree_v2(&pinned_lower)?;
        if lowerdir_post_tree_sha256 != lowerdir_pre_tree_sha256 {
            let fail_payload = vec![
                (
                    "failure_stage".to_string(),
                    JcsValue::String("ATOMIC_DISCARD".to_string()),
                ),
                (
                    "lowerdir_post_tree_sha256".to_string(),
                    JcsValue::String(lowerdir_post_tree_sha256.clone()),
                ),
                (
                    "lowerdir_pre_tree_sha256".to_string(),
                    JcsValue::String(lowerdir_pre_tree_sha256.to_string()),
                ),
                (
                    "lowerdir_zero_bytes_modified".to_string(),
                    JcsValue::Bool(false),
                ),
                (
                    "observation_kind".to_string(),
                    JcsValue::String("overlay_disposition_failure".to_string()),
                ),
                (
                    "scope_id".to_string(),
                    JcsValue::String(scope_id.to_string()),
                ),
                (
                    "upperdir_diff_sha256".to_string(),
                    JcsValue::String(upperdir_diff_sha256.to_string()),
                ),
                (
                    "upperdir_preserved_for_forensics".to_string(),
                    JcsValue::Bool(true),
                ),
            ];
            self.sign_v2_supervisor_event(
                log,
                EventType::OsSupervisorObservation,
                fail_payload,
            )?;
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "ATOMIC_DISCARD_INVARIANT_VIOLATED: lowerdir mutated (pre={lowerdir_pre_tree_sha256} != post={lowerdir_post_tree_sha256}); upperdir preserved for forensics at {}",
                upperdir.display()
            )));
        }

        if upperdir.exists() {
            fs::remove_dir_all(upperdir).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("destroy upperdir: {e}"))
            })?;
        }
        if workdir.exists() {
            fs::remove_dir_all(workdir).map_err(|e| {
                SupervisorError::ScopeOperationFailed(format!("destroy workdir: {e}"))
            })?;
        }

        let payload = vec![
            ("commit_attestation_seq".to_string(), JcsValue::Null),
            (
                "disposition".to_string(),
                JcsValue::String("ATOMIC_DISCARD".to_string()),
            ),
            (
                "lowerdir_post_tree_sha256".to_string(),
                JcsValue::String(lowerdir_post_tree_sha256.clone()),
            ),
            (
                "lowerdir_pre_tree_sha256".to_string(),
                JcsValue::String(lowerdir_pre_tree_sha256.to_string()),
            ),
            ("lowerdir_zero_bytes_modified".to_string(), JcsValue::Bool(true)),
            (
                "record_kind".to_string(),
                JcsValue::String("workspace_overlay_disposition".to_string()),
            ),
            (
                "scope_id".to_string(),
                JcsValue::String(scope_id.to_string()),
            ),
            (
                "staged_obs_seq".to_string(),
                match staged_obs_seq {
                    Some(s) => JcsValue::Integer(s),
                    None => JcsValue::Null,
                },
            ),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(upperdir_diff_sha256.to_string()),
            ),
            (
                "upperdir_modified_files_count".to_string(),
                JcsValue::Integer(modified_files_count),
            ),
            (
                "upperdir_whiteouts_count".to_string(),
                JcsValue::Integer(whiteouts_count),
            ),
        ];
        let (disposition_seq, disposition_record_hash) = self.sign_v2_supervisor_event(
            log,
            EventType::WorkspaceOverlayDispositionRecorded,
            payload,
        )?;
        Ok(OverlayDispositionReceipt {
            disposition_seq,
            disposition_record_hash,
            disposition: "ATOMIC_DISCARD".to_string(),
            lowerdir_pre_tree_sha256: lowerdir_pre_tree_sha256.to_string(),
            lowerdir_post_tree_sha256,
            upperdir_diff_sha256: upperdir_diff_sha256.to_string(),
            lowerdir_zero_bytes_modified: true,
        })
    }

    /// Acyclic `VERIFIED_COMMIT` Step `seq = K` (`SPEC-C2-006`): verifies quiescence + unmount,
    /// compares the spawn-pinned `O_PATH` `lowerdir` tree hash against `slot.lowerdir_pre_tree_sha256`
    /// (refusing commit on any drift or host directory swap), validates `upperdir` entry types &
    /// protected paths, computes `expected_post_tree_sha256` purely in memory before touching
    /// `lowerdir`, and emits signed `OS_SUPERVISOR_OBSERVATION` (`pre_commit_overlay_staged`).
    pub fn stage_pre_commit_overlay_at_k(
        &self,
        slot: &ActiveOverlaySlot,
        quiescence: &QuiescenceReceipt,
        policy: &WorkspaceCommitPolicy,
        audited_allowed_protected_paths: &HashSet<String>,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<PreCommitStageReceipt, SupervisorError> {
        let scope_id = slot.scope_id.as_str();
        validate_scope_id(scope_id)?;
        if !quiescence.cgroup_frozen_confirmed
            || !quiescence.cgroup_procs_empty
            || !quiescence.overlay_merged_unmounted
        {
            return Err(SupervisorError::ScopeOperationFailed(
                "FAIL_CLOSED: cannot stage overlay commit before cgroup freeze, cgroup.procs empty, and merged unmounted"
                    .to_string(),
            ));
        }

        let pinned_lower = PinnedWorkspaceRoot::from_pinned_dir_fd(slot.lowerdir_opath_fd.as_raw_fd())?;
        verify_pinned_lowerdir_matches_path(&pinned_lower, &slot.lowerdir)?;
        let (lower_entries, _, pinned_lower_sha256) =
            walk_pinned_workspace_canonical_tree_v2(&pinned_lower)?;
        if pinned_lower_sha256 != slot.lowerdir_pre_tree_sha256 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "LOWERDIR_PRE_COMMIT_DRIFT: spawn={} != pinned_current={pinned_lower_sha256}",
                slot.lowerdir_pre_tree_sha256
            )));
        }
        let lowerdir_pre_tree_sha256 = pinned_lower_sha256;

        let inspection = inspect_upperdir_for_commit_with_lowerdir(
            &slot.upperdir,
            &lower_entries,
            policy,
            audited_allowed_protected_paths,
        )?;
        if !inspection.commit_allowed() {
            if inspection.blast_radius_exceeded {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "UPPERDIR_BLAST_RADIUS_EXCEEDED (route to ATOMIC_DISCARD): {:?}",
                    inspection.violations
                )));
            }
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "UPPERDIR_VALIDATION_FAILED (route to ATOMIC_DISCARD): {:?}",
                inspection.violations
            )));
        }

        let (_, _, expected_post_tree_sha256) =
            compute_expected_post_tree_v2(&lower_entries, &inspection.upperdir_entries)?;

        let payload = vec![
            ("cgroup_procs_empty".to_string(), JcsValue::Bool(true)),
            (
                "expected_post_tree_sha256".to_string(),
                JcsValue::String(expected_post_tree_sha256.clone()),
            ),
            (
                "lowerdir_pre_tree_sha256".to_string(),
                JcsValue::String(lowerdir_pre_tree_sha256.clone()),
            ),
            (
                "observation_kind".to_string(),
                JcsValue::String("pre_commit_overlay_staged".to_string()),
            ),
            ("overlay_merged_unmounted".to_string(), JcsValue::Bool(true)),
            (
                "scope_id".to_string(),
                JcsValue::String(scope_id.to_string()),
            ),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(inspection.upperdir_diff_sha256.clone()),
            ),
        ];
        let (staged_obs_seq, staged_obs_record_hash) =
            self.sign_v2_supervisor_event(log, EventType::OsSupervisorObservation, payload)?;

        Ok(PreCommitStageReceipt {
            staged_obs_seq,
            staged_obs_record_hash,
            lowerdir_pre_tree_sha256,
            upperdir_diff_sha256: inspection.upperdir_diff_sha256.clone(),
            expected_post_tree_sha256,
            modified_files_count: inspection.modified_files_count,
            whiteouts_count: inspection.whiteouts_count,
            inspection,
        })
    }

    /// Acyclic `v0.3-draft` Pre-Commit Staging (`seq = K`, `ACDCR-SPEC-13` `SPEC-REV-004`):
    /// validates quiescence, spawn-pinned `lowerdir` integrity, `upperdir` sanitization, and
    /// verifies `review.staged_diff_sha256` against a fresh pinned-fd `compute_canonical_staged_changeset_v3`
    /// calculation (defeating any TOCTOU drift between review and `seq = K`), then emits the
    /// 13-field `pre_commit_overlay_staged` observation signed by `os_supervisor`.
    pub fn stage_pre_commit_overlay_at_k_v3(
        &self,
        slot: &ActiveOverlaySlot,
        quiescence: &QuiescenceReceipt,
        policy: &WorkspaceCommitPolicy,
        audited_allowed_protected_paths: &HashSet<String>,
        review: &V3PreCommitReviewRecord,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<PreCommitStageReceipt, SupervisorError> {
        let scope_id = slot.scope_id.as_str();
        validate_scope_id(scope_id)?;
        if !quiescence.cgroup_frozen_confirmed
            || !quiescence.cgroup_procs_empty
            || !quiescence.overlay_merged_unmounted
        {
            return Err(SupervisorError::ScopeOperationFailed(
                "FAIL_CLOSED: cannot stage v0.3 overlay commit before cgroup freeze, cgroup.procs empty, and merged unmounted"
                    .to_string(),
            ));
        }

        let pinned_lower =
            PinnedWorkspaceRoot::from_pinned_dir_fd(slot.lowerdir_opath_fd.as_raw_fd())?;
        verify_pinned_lowerdir_matches_path(&pinned_lower, &slot.lowerdir)?;
        let (lower_entries, _, pinned_lower_sha256) =
            walk_pinned_workspace_canonical_tree_v2(&pinned_lower)?;
        if pinned_lower_sha256 != slot.lowerdir_pre_tree_sha256 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "LOWERDIR_PRE_COMMIT_DRIFT: spawn={} != pinned_current={pinned_lower_sha256}",
                slot.lowerdir_pre_tree_sha256
            )));
        }
        let lowerdir_pre_tree_sha256 = pinned_lower_sha256;

        let inspection = inspect_upperdir_for_commit_with_lowerdir(
            &slot.upperdir,
            &lower_entries,
            policy,
            audited_allowed_protected_paths,
        )?;
        if !inspection.commit_allowed() {
            if inspection.blast_radius_exceeded {
                return Err(SupervisorError::ScopeOperationFailed(format!(
                    "UPPERDIR_BLAST_RADIUS_EXCEEDED (route to ATOMIC_DISCARD): {:?}",
                    inspection.violations
                )));
            }
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "UPPERDIR_VALIDATION_FAILED (route to ATOMIC_DISCARD): {:?}",
                inspection.violations
            )));
        }

        let (_, _, expected_post_tree_sha256) =
            compute_expected_post_tree_v2(&lower_entries, &inspection.upperdir_entries)?;
        let fresh_changeset = compute_canonical_staged_changeset_v3(
            &lower_entries,
            &inspection.upperdir_entries,
            &lowerdir_pre_tree_sha256,
            &inspection.upperdir_diff_sha256,
        )?;
        if fresh_changeset.staged_diff_sha256 != review.staged_diff_sha256 {
            return Err(SupervisorError::ScopeOperationFailed(format!(
                "STAGED_DIFF_TOCTOU_MISMATCH: reviewed={} != staged={}",
                review.staged_diff_sha256, fresh_changeset.staged_diff_sha256
            )));
        }
        if fresh_changeset.staged_modified_files_count != review.staged_modified_files_count
            || fresh_changeset.staged_modified_bytes != review.staged_modified_bytes
        {
            return Err(SupervisorError::ScopeOperationFailed(
                "STAGED_DIFF_COUNT_OR_BYTES_TOCTOU_MISMATCH".to_string(),
            ));
        }

        let payload = vec![
            ("cgroup_procs_empty".to_string(), JcsValue::Bool(true)),
            (
                "expected_post_tree_sha256".to_string(),
                JcsValue::String(expected_post_tree_sha256.clone()),
            ),
            (
                "lowerdir_pre_tree_sha256".to_string(),
                JcsValue::String(lowerdir_pre_tree_sha256.clone()),
            ),
            (
                "observation_kind".to_string(),
                JcsValue::String("pre_commit_overlay_staged".to_string()),
            ),
            ("overlay_merged_unmounted".to_string(), JcsValue::Bool(true)),
            (
                "review_decision".to_string(),
                JcsValue::String(review.review_decision.clone()),
            ),
            (
                "review_policy_source".to_string(),
                JcsValue::String(review.review_policy_source.clone()),
            ),
            (
                "review_timestamp_utc".to_string(),
                JcsValue::String(review.review_timestamp_utc.clone()),
            ),
            (
                "scope_id".to_string(),
                JcsValue::String(scope_id.to_string()),
            ),
            (
                "staged_diff_sha256".to_string(),
                JcsValue::String(review.staged_diff_sha256.clone()),
            ),
            (
                "staged_modified_bytes".to_string(),
                JcsValue::Integer(review.staged_modified_bytes),
            ),
            (
                "staged_modified_files_count".to_string(),
                JcsValue::Integer(review.staged_modified_files_count),
            ),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(inspection.upperdir_diff_sha256.clone()),
            ),
        ];
        let (staged_obs_seq, staged_obs_record_hash) =
            self.sign_v2_supervisor_event(log, EventType::OsSupervisorObservation, payload)?;

        Ok(PreCommitStageReceipt {
            staged_obs_seq,
            staged_obs_record_hash,
            lowerdir_pre_tree_sha256,
            upperdir_diff_sha256: inspection.upperdir_diff_sha256.clone(),
            expected_post_tree_sha256,
            modified_files_count: inspection.modified_files_count,
            whiteouts_count: inspection.whiteouts_count,
            inspection,
        })
    }

    /// Acyclic `VERIFIED_COMMIT` Steps 3 & 4 (`seq = K + 2`, `SPEC-C2-006`): promotes validated
    /// `upperdir` deltas into `lowerdir` strictly via spawn-pinned `pinned_lowerdir_fd`
    /// (`st_dev`/`st_ino` verified) + `openat2` + `renameat2` (creating its `0700` rollback backup
    /// inside supervisor-owned `host_run_dir`), asserts `actual_lowerdir_post_tree_sha256 ==
    /// expected_post_tree_sha256`, destroys `upperdir`/`workdir`, and appends signed
    /// `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` (`VERIFIED_COMMIT`).
    #[allow(clippy::too_many_arguments)]
    pub fn promote_and_finalize_verified_commit_at_k_plus_2(
        &self,
        scope_id: &str,
        lowerdir: &Path,
        pinned_lowerdir_fd: RawFd,
        host_run_dir: &Path,
        upperdir: &Path,
        workdir: &Path,
        staged: &PreCommitStageReceipt,
        commit_attestation_seq: i64,
        log: &mut EvidenceLogBuilderV2,
    ) -> Result<OverlayDispositionReceipt, SupervisorError> {
        validate_scope_id(scope_id)?;
        if commit_attestation_seq <= staged.staged_obs_seq {
            return Err(SupervisorError::ScopeOperationFailed(
                "commit_attestation_seq must strictly exceed staged_obs_seq".to_string(),
            ));
        }

        let pinned_lower = PinnedWorkspaceRoot::from_pinned_dir_fd(pinned_lowerdir_fd)?;
        let actual_post_sha256 = promote_validated_upperdir_to_pinned_lowerdir_with_fault(
            &pinned_lower,
            Some(lowerdir),
            upperdir,
            host_run_dir,
            &staged.inspection,
            &staged.expected_post_tree_sha256,
            PromoteFaultInjection::None,
        )?;

        if upperdir.exists() {
            let _ = fs::remove_dir_all(upperdir);
        }
        if workdir.exists() {
            let _ = fs::remove_dir_all(workdir);
        }

        let zero_bytes_modified = actual_post_sha256 == staged.lowerdir_pre_tree_sha256;
        let payload = vec![
            (
                "commit_attestation_seq".to_string(),
                JcsValue::Integer(commit_attestation_seq),
            ),
            (
                "disposition".to_string(),
                JcsValue::String("VERIFIED_COMMIT".to_string()),
            ),
            (
                "lowerdir_post_tree_sha256".to_string(),
                JcsValue::String(actual_post_sha256.clone()),
            ),
            (
                "lowerdir_pre_tree_sha256".to_string(),
                JcsValue::String(staged.lowerdir_pre_tree_sha256.clone()),
            ),
            (
                "lowerdir_zero_bytes_modified".to_string(),
                JcsValue::Bool(zero_bytes_modified),
            ),
            (
                "record_kind".to_string(),
                JcsValue::String("workspace_overlay_disposition".to_string()),
            ),
            (
                "scope_id".to_string(),
                JcsValue::String(scope_id.to_string()),
            ),
            (
                "staged_obs_seq".to_string(),
                JcsValue::Integer(staged.staged_obs_seq),
            ),
            (
                "upperdir_diff_sha256".to_string(),
                JcsValue::String(staged.upperdir_diff_sha256.clone()),
            ),
            (
                "upperdir_modified_files_count".to_string(),
                JcsValue::Integer(staged.modified_files_count),
            ),
            (
                "upperdir_whiteouts_count".to_string(),
                JcsValue::Integer(staged.whiteouts_count),
            ),
        ];
        let (disposition_seq, disposition_record_hash) = self.sign_v2_supervisor_event(
            log,
            EventType::WorkspaceOverlayDispositionRecorded,
            payload,
        )?;
        Ok(OverlayDispositionReceipt {
            disposition_seq,
            disposition_record_hash,
            disposition: "VERIFIED_COMMIT".to_string(),
            lowerdir_pre_tree_sha256: staged.lowerdir_pre_tree_sha256.clone(),
            lowerdir_post_tree_sha256: actual_post_sha256,
            upperdir_diff_sha256: staged.upperdir_diff_sha256.clone(),
            lowerdir_zero_bytes_modified: zero_bytes_modified,
        })
    }

    fn sign_v2_supervisor_event(
        &self,
        log: &mut EvidenceLogBuilderV2,
        event_type: EventType,
        payload: Vec<(String, JcsValue)>,
    ) -> Result<(i64, String), SupervisorError> {
        let signer = self.supervisor_signer.lock().map_err(|_| {
            SupervisorError::ScopeOperationFailed("supervisor_signer mutex poisoned".to_string())
        })?;
        log.append_signed_event(&signer, event_type, payload)
            .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))
    }
}

/// Ensures unused imports do not trigger `-D warnings` if refactored.
#[allow(dead_code)]
fn _assert_io_traits_used(_: ErrorKind, _: &mut dyn Read) {}

// ---------------------------------------------------------------------------
// `v0.3-draft` Canonical Staged Changeset, Pinned-FD Unified Diff &
// Terminal-Escape Sanitizer (`ACDCR-SPEC-13` `SPEC-REV-003` & `SPEC-REV-004`)
// ---------------------------------------------------------------------------

pub const MAX_RENDERED_DIFF_BYTES: usize = 262_144;
pub const MAX_RENDERED_FILE_LINES: usize = 500;
pub const MAX_DIFF_READ_FILE_BYTES: usize = 1_048_576;

const STAGED_DIFF_V3_SCHEMA: &str = "acdcr-staged-diff-v3";
const STAGED_DIFF_V3_DOMAIN_PREFIX: &[u8] = b"ACDCR-STAGED-DIFF-V3\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagedChangeKind {
    Added,
    Modified,
    Deleted,
}

impl StagedChangeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Modified => "modified",
            Self::Deleted => "deleted",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedChangesetEntry {
    pub change_kind: StagedChangeKind,
    pub path: String,
    pub pre_mode: Option<u32>,
    pub pre_sha256: Option<String>,
    pub pre_size_bytes: Option<u64>,
    pub post_mode: Option<u32>,
    pub post_sha256: Option<String>,
    pub post_size_bytes: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct CanonicalStagedChangesetResult {
    pub entries: Vec<StagedChangesetEntry>,
    pub added_count: usize,
    pub modified_count: usize,
    pub deleted_count: usize,
    pub staged_modified_files_count: i64,
    pub staged_modified_bytes: i64,
    pub canonical_jcs_bytes: Vec<u8>,
    pub staged_diff_sha256: String,
}

#[derive(Debug, Clone)]
pub struct V3PreCommitReviewRecord {
    pub review_decision: String,
    pub review_policy_source: String,
    pub staged_diff_sha256: String,
    pub review_timestamp_utc: String,
    pub staged_modified_files_count: i64,
    pub staged_modified_bytes: i64,
}

/// Formats a non-negative Unix epoch millisecond timestamp into canonical RFC 3339 UTC
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`) using pure Gregorian arithmetic (zero external deps).
pub fn format_rfc3339_utc_ms(unix_ms: i64) -> String {
    let clamped = unix_ms.max(0);
    let secs = clamped.div_euclid(1_000);
    let millis = clamped.rem_euclid(1_000);
    let days = secs.div_euclid(86_400);
    let rem_secs = secs.rem_euclid(86_400);
    let hour = rem_secs / 3_600;
    let minute = (rem_secs % 3_600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant civil-from-days algorithm
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z")
}

/// Computes the normative `ACDCR-SPEC-13` `SPEC-REV-004(2)` canonical staged changeset and
/// `staged_diff_sha256 = hex_lower(SHA256("ACDCR-STAGED-DIFF-V3\0" || RestrictedJCS(changeset)))`
/// strictly from pinned `lowerdir` and `upperdir` canonical tree entries.
pub fn compute_canonical_staged_changeset_v3(
    lower_entries: &[CanonicalTreeEntry],
    upper_entries: &[CanonicalTreeEntry],
    lowerdir_pre_tree_sha256: &str,
    upperdir_diff_sha256: &str,
) -> Result<CanonicalStagedChangesetResult, SupervisorError> {
    let (post_entries, _, _) = compute_expected_post_tree_v2(lower_entries, upper_entries)?;

    let mut pre_files: BTreeMap<&str, (u32, u64, &str)> = BTreeMap::new();
    for le in lower_entries {
        if let CanonicalTreeEntry::File {
            path,
            mode,
            size_bytes,
            content_sha256,
        } = le
        {
            pre_files.insert(
                path.as_str(),
                (*mode & 0o777, *size_bytes, content_sha256.as_str()),
            );
        }
    }

    let mut post_files: BTreeMap<&str, (u32, u64, &str)> = BTreeMap::new();
    for pe in &post_entries {
        if let CanonicalTreeEntry::File {
            path,
            mode,
            size_bytes,
            content_sha256,
        } = pe
        {
            post_files.insert(
                path.as_str(),
                (*mode & 0o777, *size_bytes, content_sha256.as_str()),
            );
        }
    }

    let mut all_paths: HashSet<&str> = HashSet::with_capacity(pre_files.len() + post_files.len());
    all_paths.extend(pre_files.keys().copied());
    all_paths.extend(post_files.keys().copied());

    let mut entries: Vec<StagedChangesetEntry> = Vec::new();
    let mut added_count: usize = 0;
    let mut modified_count: usize = 0;
    let mut deleted_count: usize = 0;
    let mut total_changed_bytes: u64 = 0;

    for p in all_paths {
        match (pre_files.get(p), post_files.get(p)) {
            (None, Some(&(pm, psz, psha))) => {
                added_count += 1;
                total_changed_bytes = total_changed_bytes.saturating_add(psz);
                entries.push(StagedChangesetEntry {
                    change_kind: StagedChangeKind::Added,
                    path: p.to_string(),
                    pre_mode: None,
                    pre_sha256: None,
                    pre_size_bytes: None,
                    post_mode: Some(pm),
                    post_sha256: Some(psha.to_string()),
                    post_size_bytes: Some(psz),
                });
            }
            (Some(&(lm, lsz, lsha)), None) => {
                deleted_count += 1;
                total_changed_bytes = total_changed_bytes.saturating_add(lsz);
                entries.push(StagedChangesetEntry {
                    change_kind: StagedChangeKind::Deleted,
                    path: p.to_string(),
                    pre_mode: Some(lm),
                    pre_sha256: Some(lsha.to_string()),
                    pre_size_bytes: Some(lsz),
                    post_mode: None,
                    post_sha256: None,
                    post_size_bytes: None,
                });
            }
            (Some(&(lm, lsz, lsha)), Some(&(pm, psz, psha))) => {
                if lm != pm || lsz != psz || lsha != psha {
                    modified_count += 1;
                    total_changed_bytes = total_changed_bytes.saturating_add(psz);
                    entries.push(StagedChangesetEntry {
                        change_kind: StagedChangeKind::Modified,
                        path: p.to_string(),
                        pre_mode: Some(lm),
                        pre_sha256: Some(lsha.to_string()),
                        pre_size_bytes: Some(lsz),
                        post_mode: Some(pm),
                        post_sha256: Some(psha.to_string()),
                        post_size_bytes: Some(psz),
                    });
                }
            }
            (None, None) => {}
        }
    }

    // Normative UTF-16 code-unit sort (`SPEC-JCS-008`, `SPEC-REV-004(2)`)
    entries.sort_by(|a, b| acdcr_jcs::cmp_utf16_code_units(&a.path, &b.path));

    let jcs_entries: Vec<JcsValue> = entries
        .iter()
        .map(|e| {
            let opt_int = |v: Option<u64>| match v {
                Some(n) => JcsValue::Integer(n.min(acdcr_jcs::MAX_SAFE_INT as u64) as i64),
                None => JcsValue::Null,
            };
            let opt_mode = |v: Option<u32>| match v {
                Some(m) => JcsValue::Integer((m & 0o777) as i64),
                None => JcsValue::Null,
            };
            let opt_str = |v: &Option<String>| match v {
                Some(s) => JcsValue::String(s.clone()),
                None => JcsValue::Null,
            };
            JcsValue::Object(vec![
                (
                    "change_kind".to_string(),
                    JcsValue::String(e.change_kind.as_str().to_string()),
                ),
                ("path".to_string(), JcsValue::String(e.path.clone())),
                ("post_mode".to_string(), opt_mode(e.post_mode)),
                ("post_sha256".to_string(), opt_str(&e.post_sha256)),
                ("post_size_bytes".to_string(), opt_int(e.post_size_bytes)),
                ("pre_mode".to_string(), opt_mode(e.pre_mode)),
                ("pre_sha256".to_string(), opt_str(&e.pre_sha256)),
                ("pre_size_bytes".to_string(), opt_int(e.pre_size_bytes)),
            ])
        })
        .collect();

    let changeset_doc = JcsValue::Object(vec![
        (
            "changeset_schema".to_string(),
            JcsValue::String(STAGED_DIFF_V3_SCHEMA.to_string()),
        ),
        ("entries".to_string(), JcsValue::Array(jcs_entries)),
        (
            "lowerdir_pre_tree_sha256".to_string(),
            JcsValue::String(lowerdir_pre_tree_sha256.to_string()),
        ),
        (
            "upperdir_diff_sha256".to_string(),
            JcsValue::String(upperdir_diff_sha256.to_string()),
        ),
    ]);
    let canonical_jcs_bytes = acdcr_jcs::to_canonical_bytes(&changeset_doc)
        .map_err(|e| SupervisorError::ScopeOperationFailed(e.to_string()))?;

    let mut hasher = Sha256::new();
    hasher.update(STAGED_DIFF_V3_DOMAIN_PREFIX);
    hasher.update(&canonical_jcs_bytes);
    let staged_diff_sha256 = hex::encode(hasher.finalize());

    let staged_modified_files_count = entries.len() as i64;
    let staged_modified_bytes = total_changed_bytes.min(acdcr_jcs::MAX_SAFE_INT as u64) as i64;

    Ok(CanonicalStagedChangesetResult {
        entries,
        added_count,
        modified_count,
        deleted_count,
        staged_modified_files_count,
        staged_modified_bytes,
        canonical_jcs_bytes,
        staged_diff_sha256,
    })
}

/// Sanitizes a single line or filename for safe terminal output (`SPEC-REV-003(2)`):
/// neutralizes raw C0 controls (`0x00..=0x1F` including `ESC`, `CR`, `BS`, `BEL`, `NUL`),
/// `DEL` (`0x7F`), C1 controls (`U+0080..=U+009F` including 8-bit CSI/OSC), and Unicode
/// bidirectional overrides (`U+202A..=U+202E`, `U+2066..=U+2069`, `U+200E..=U+200F`).
/// Horizontal tabs (`\t`) expand safely to 4 spaces.
pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        let code = ch as u32;
        match ch {
            '\t' => out.push_str("    "),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\x07' => out.push_str("\\x07"),
            '\x08' => out.push_str("\\x08"),
            '\x1b' => out.push_str("\\x1b"),
            '\x7f' => out.push_str("\\x7f"),
            c if (c as u32) <= 0x1F => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            _ if (0x0080..=0x009F).contains(&code)
                || (0x202A..=0x202E).contains(&code)
                || (0x2066..=0x2069).contains(&code)
                || code == 0x200E
                || code == 0x200F =>
            {
                out.push_str(&format!("\\u{{{:04x}}}", code));
            }
            other => out.push(other),
        }
    }
    out
}

enum BoundedPinnedFile {
    Text(String),
    Binary { size_bytes: u64 },
    Oversized { size_bytes: u64 },
}

fn read_pinned_file_bounded_for_diff(
    root: &PinnedWorkspaceRoot,
    relpath: &str,
    max_bytes: usize,
) -> Result<BoundedPinnedFile, SupervisorError> {
    let (fd, st) = root.open_reg_read_beneath(relpath)?;
    let size_bytes = st.st_size.max(0) as u64;
    if size_bytes > max_bytes as u64 {
        return Ok(BoundedPinnedFile::Oversized { size_bytes });
    }
    let file = File::from(fd);
    let mut buf = Vec::with_capacity((size_bytes as usize).min(max_bytes + 1));
    file.take((max_bytes as u64) + 1)
        .read_to_end(&mut buf)
        .map_err(|e| {
            SupervisorError::ScopeOperationFailed(format!("read pinned file '{relpath}': {e}"))
        })?;
    if buf.len() > max_bytes {
        return Ok(BoundedPinnedFile::Oversized {
            size_bytes: buf.len() as u64,
        });
    }
    if buf.contains(&0u8) {
        return Ok(BoundedPinnedFile::Binary { size_bytes });
    }
    match String::from_utf8(buf) {
        Ok(s) => Ok(BoundedPinnedFile::Text(s)),
        Err(_) => Ok(BoundedPinnedFile::Binary { size_bytes }),
    }
}

fn split_lines_preserve_cr(s: &str) -> Vec<&str> {
    if s.is_empty() {
        return Vec::new();
    }
    let mut lines: Vec<&str> = s.split('\n').collect();
    if matches!(lines.last(), Some(&"")) {
        lines.pop();
    }
    lines
}

fn build_unified_diff_lines(pre_lines: &[&str], post_lines: &[&str]) -> Vec<String> {
    let mut ops: Vec<(char, &str)> = Vec::new();
    let n = pre_lines.len();
    let m = post_lines.len();

    if n.saturating_mul(m) <= 250_000 {
        // Exact LCS diff for normal text files
        let cols = m + 1;
        let mut dp = vec![0u32; (n + 1) * cols];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * cols + j] = if pre_lines[i] == post_lines[j] {
                    dp[(i + 1) * cols + (j + 1)] + 1
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < n && j < m {
            if pre_lines[i] == post_lines[j] {
                ops.push((' ', pre_lines[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
                ops.push(('-', pre_lines[i]));
                i += 1;
            } else {
                ops.push(('+', post_lines[j]));
                j += 1;
            }
        }
        while i < n {
            ops.push(('-', pre_lines[i]));
            i += 1;
        }
        while j < m {
            ops.push(('+', post_lines[j]));
            j += 1;
        }
    } else {
        // Bounded O(N+M) prefix/suffix trim for very large text files
        let mut prefix = 0usize;
        while prefix < n && prefix < m && pre_lines[prefix] == post_lines[prefix] {
            prefix += 1;
        }
        let mut suffix = 0usize;
        while suffix + prefix < n
            && suffix + prefix < m
            && pre_lines[n - 1 - suffix] == post_lines[m - 1 - suffix]
        {
            suffix += 1;
        }
        let ctx_start = prefix.saturating_sub(3);
        for &l in &pre_lines[ctx_start..prefix] {
            ops.push((' ', l));
        }
        for &l in &pre_lines[prefix..(n - suffix)] {
            ops.push(('-', l));
        }
        for &l in &post_lines[prefix..(m - suffix)] {
            ops.push(('+', l));
        }
        let ctx_end = ((n - suffix) + 3).min(n);
        for &l in &pre_lines[(n - suffix)..ctx_end] {
            ops.push((' ', l));
        }
    }

    // Group changes into hunks with 3 lines of surrounding context
    let mut changed_indices = Vec::new();
    for (idx, (tag, _)) in ops.iter().enumerate() {
        if *tag != ' ' {
            changed_indices.push(idx);
        }
    }
    if changed_indices.is_empty() {
        return Vec::new();
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in changed_indices {
        let start = idx.saturating_sub(3);
        let end = (idx + 4).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut out = Vec::new();
    for (start, end) in ranges {
        let mut pre_start = 1usize;
        let mut post_start = 1usize;
        for (tag, _) in &ops[..start] {
            match tag {
                ' ' => {
                    pre_start += 1;
                    post_start += 1;
                }
                '-' => pre_start += 1,
                '+' => post_start += 1,
                _ => {}
            }
        }
        let mut pre_cnt = 0usize;
        let mut post_cnt = 0usize;
        for (tag, _) in &ops[start..end] {
            match tag {
                ' ' => {
                    pre_cnt += 1;
                    post_cnt += 1;
                }
                '-' => pre_cnt += 1,
                '+' => post_cnt += 1,
                _ => {}
            }
        }
        out.push(format!(
            "@@ -{pre_start},{pre_cnt} +{post_start},{post_cnt} @@"
        ));
        for &(tag, line) in &ops[start..end] {
            out.push(format!("{tag}{}", sanitize_terminal_text(line)));
        }
    }
    out
}

/// Renders the concise `SPEC-REV-003(4)` summary header and bounded, ANSI/control-sanitized
/// unified diff strictly from pinned host `lowerdir` and `upperdir` descriptors.
pub fn render_pinned_staged_diff_for_terminal(
    pinned_lowerdir_fd: RawFd,
    upperdir: &Path,
    changeset: &CanonicalStagedChangesetResult,
    policy: &WorkspaceCommitPolicy,
    max_diff_bytes: usize,
    max_file_lines: usize,
) -> Result<String, SupervisorError> {
    let pinned_lower = PinnedWorkspaceRoot::from_pinned_dir_fd(pinned_lowerdir_fd)?;
    let pinned_upper = PinnedWorkspaceRoot::open(upperdir)?;

    let mut out = String::new();
    out.push_str("=== ACDCR Pre-Commit Workspace Review (cgroup FROZEN) ===\n");
    out.push_str(&format!(
        "Changeset: +{} added, ~{} modified, -{} deleted ({}/{} files, whiteouts_cap={})\n",
        changeset.added_count,
        changeset.modified_count,
        changeset.deleted_count,
        changeset.staged_modified_files_count,
        policy.max_modified_files,
        policy.max_whiteouts,
    ));
    out.push_str(&format!(
        "Bytes changed: {} / {} B\n",
        changeset.staged_modified_bytes, policy.max_modified_bytes
    ));
    out.push_str("Protected paths: CLEAN\n");
    out.push_str(&format!(
        "staged_diff_sha256: {}\n",
        changeset.staged_diff_sha256
    ));
    out.push_str("---------------------------------------------------------\n");

    if changeset.entries.is_empty() {
        out.push_str("(no workspace file changes staged)\n");
        out.push_str("---------------------------------------------------------\n");
        return Ok(out);
    }

    let diff_body_start = out.len();
    let mut truncated_total = false;
    let mut omitted_files: usize = 0;

    for (idx, entry) in changeset.entries.iter().enumerate() {
        if out.len().saturating_sub(diff_body_start) >= max_diff_bytes {
            truncated_total = true;
            omitted_files = changeset.entries.len() - idx;
            break;
        }
        let safe_path = sanitize_terminal_text(&entry.path);
        let pre_sha_str = entry.pre_sha256.as_deref().unwrap_or("none");
        let post_sha_str = entry.post_sha256.as_deref().unwrap_or("none");
        let pre_sz = entry.pre_size_bytes.unwrap_or(0);
        let post_sz = entry.post_size_bytes.unwrap_or(0);

        let mut section = String::new();
        match entry.change_kind {
            StagedChangeKind::Added => {
                section.push_str(&format!("--- /dev/null\n+++ b/{safe_path}\n"));
                match read_pinned_file_bounded_for_diff(
                    &pinned_upper,
                    &entry.path,
                    MAX_DIFF_READ_FILE_BYTES,
                )? {
                    BoundedPinnedFile::Binary { size_bytes } => {
                        section.push_str(&format!(
                            "Binary file /dev/null -> b/{safe_path} added (post={size_bytes} B sha256:{post_sha_str})\n"
                        ));
                    }
                    BoundedPinnedFile::Oversized { size_bytes } => {
                        section.push_str(&format!(
                            "[oversized file diff omitted for {safe_path}: post={size_bytes} B sha256:{post_sha_str}; exceeds {MAX_DIFF_READ_FILE_BYTES} B cap]\n"
                        ));
                    }
                    BoundedPinnedFile::Text(txt) => {
                        let post_lines = split_lines_preserve_cr(&txt);
                        let rendered = build_unified_diff_lines(&[], &post_lines);
                        append_bounded_file_lines(
                            &mut section,
                            &rendered,
                            max_file_lines,
                            &safe_path,
                            post_sha_str,
                        );
                    }
                }
            }
            StagedChangeKind::Deleted => {
                section.push_str(&format!("--- a/{safe_path}\n+++ /dev/null\n"));
                match read_pinned_file_bounded_for_diff(
                    &pinned_lower,
                    &entry.path,
                    MAX_DIFF_READ_FILE_BYTES,
                )? {
                    BoundedPinnedFile::Binary { size_bytes } => {
                        section.push_str(&format!(
                            "Binary file a/{safe_path} -> /dev/null deleted (pre={size_bytes} B sha256:{pre_sha_str})\n"
                        ));
                    }
                    BoundedPinnedFile::Oversized { size_bytes } => {
                        section.push_str(&format!(
                            "[oversized file diff omitted for {safe_path}: pre={size_bytes} B sha256:{pre_sha_str}; exceeds {MAX_DIFF_READ_FILE_BYTES} B cap]\n"
                        ));
                    }
                    BoundedPinnedFile::Text(txt) => {
                        let pre_lines = split_lines_preserve_cr(&txt);
                        let rendered = build_unified_diff_lines(&pre_lines, &[]);
                        append_bounded_file_lines(
                            &mut section,
                            &rendered,
                            max_file_lines,
                            &safe_path,
                            pre_sha_str,
                        );
                    }
                }
            }
            StagedChangeKind::Modified => {
                section.push_str(&format!("--- a/{safe_path}\n+++ b/{safe_path}\n"));
                let pre_f = read_pinned_file_bounded_for_diff(
                    &pinned_lower,
                    &entry.path,
                    MAX_DIFF_READ_FILE_BYTES,
                )?;
                let post_f = read_pinned_file_bounded_for_diff(
                    &pinned_upper,
                    &entry.path,
                    MAX_DIFF_READ_FILE_BYTES,
                )?;
                match (pre_f, post_f) {
                    (BoundedPinnedFile::Text(pre_txt), BoundedPinnedFile::Text(post_txt)) => {
                        let pre_lines = split_lines_preserve_cr(&pre_txt);
                        let post_lines = split_lines_preserve_cr(&post_txt);
                        let rendered = build_unified_diff_lines(&pre_lines, &post_lines);
                        if rendered.is_empty() {
                            section.push_str(&format!(
                                "(mode change only: {:03o} -> {:03o}, sha256:{post_sha_str})\n",
                                entry.pre_mode.unwrap_or(0),
                                entry.post_mode.unwrap_or(0)
                            ));
                        } else {
                            append_bounded_file_lines(
                                &mut section,
                                &rendered,
                                max_file_lines,
                                &safe_path,
                                post_sha_str,
                            );
                        }
                    }
                    (BoundedPinnedFile::Oversized { .. }, _)
                    | (_, BoundedPinnedFile::Oversized { .. }) => {
                        section.push_str(&format!(
                            "[oversized file diff omitted for {safe_path}: pre={pre_sz} B sha256:{pre_sha_str}, post={post_sz} B sha256:{post_sha_str}; exceeds {MAX_DIFF_READ_FILE_BYTES} B cap]\n"
                        ));
                    }
                    _ => {
                        section.push_str(&format!(
                            "Binary file a/{safe_path} -> b/{safe_path} differs (pre={pre_sz} B sha256:{pre_sha_str}, post={post_sz} B sha256:{post_sha_str})\n"
                        ));
                    }
                }
            }
        }

        let used = out.len().saturating_sub(diff_body_start);
        if used.saturating_add(section.len()) > max_diff_bytes {
            let remaining = max_diff_bytes.saturating_sub(used);
            let mut take = remaining.min(section.len());
            while take > 0 && !section.is_char_boundary(take) {
                take -= 1;
            }
            out.push_str(&section[..take]);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            truncated_total = true;
            omitted_files = changeset.entries.len() - idx - 1;
            break;
        }
        out.push_str(&section);
    }

    if truncated_total {
        out.push_str(&format!(
            "... [diff output truncated at {max_diff_bytes} bytes ({omitted_files} remaining file(s) omitted); staged_diff_sha256={}] ...\n",
            changeset.staged_diff_sha256
        ));
    }
    out.push_str("---------------------------------------------------------\n");
    Ok(out)
}

fn append_bounded_file_lines(
    section: &mut String,
    lines: &[String],
    max_file_lines: usize,
    safe_path: &str,
    digest_hex: &str,
) {
    let take = lines.len().min(max_file_lines);
    for l in &lines[..take] {
        section.push_str(l);
        section.push('\n');
    }
    if lines.len() > max_file_lines {
        let omitted = lines.len() - max_file_lines;
        section.push_str(&format!(
            "... [truncated {omitted} diff line(s) for {safe_path}; sha256={digest_hex}] ...\n"
        ));
    }
}

#[cfg(test)]
mod v3_diff_review_tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_neutralizes_ansi_csi_osc52_c1_cr_and_bidi() {
        let attack = "ok\x1b[2A\x1b[2K\x1b]52;c;cHdu\x07\u{009b}31m\u{009d}52;c;x\x08\r\x7f\u{202e}evil\u{2066}\tindented";
        let safe = sanitize_terminal_text(attack);
        assert!(!safe.contains('\x1b'), "raw ESC leaked: {safe}");
        assert!(!safe.contains('\r'), "raw CR leaked: {safe}");
        assert!(!safe.contains('\x07'), "raw BEL leaked: {safe}");
        assert!(!safe.contains('\x08'), "raw BS leaked: {safe}");
        assert!(!safe.contains('\x7f'), "raw DEL leaked: {safe}");
        assert!(!safe.contains('\u{009b}'), "raw C1 CSI leaked: {safe}");
        assert!(!safe.contains('\u{009d}'), "raw C1 OSC leaked: {safe}");
        assert!(!safe.contains('\u{202e}'), "raw BiDi RLO leaked: {safe}");
        assert!(!safe.contains('\u{2066}'), "raw BiDi LRI leaked: {safe}");
        assert!(safe.contains("\\x1b[2A"));
        assert!(safe.contains("\\x1b]52;c;cHdu\\x07"));
        assert!(safe.contains("\\u{009b}"));
        assert!(safe.contains("\\u{009d}"));
        assert!(safe.contains("\\u{202e}"));
        assert!(safe.contains("    indented"));
    }

    #[test]
    fn spec_prot_001_secret_files_and_nested_shell_rc_blocked_by_default() {
        let pol = WorkspaceCommitPolicy::default();
        let audited = HashSet::new();
        for p in [
            ".env",
            "sub/.env",
            ".env.local",
            ".env.production",
            "apps/web/.env.staging",
            ".npmrc",
            "pkg/.npmrc",
            ".pypirc",
            "tools/.pypirc",
            ".bashrc",
            "home/.bashrc",
            ".bash_profile",
            "home/.bash_profile",
            ".zshrc",
            "nested/deep/.zshrc",
            ".zshenv",
            "nested/.zshenv",
            ".zprofile",
            "nested/.zprofile",
            ".profile",
            "nested/.profile",
            ".git/hooks/pre-commit",
            "sub/.git/config",
        ] {
            assert!(
                check_protected_workspace_path(p, &pol, &audited).is_some(),
                "SPEC-PROT-001 MUST block '{p}' by default"
            );
        }
        // Normal source files remain allowed
        for ok_p in ["src/main.rs", "README.md", "env_helper.py", "my.envfile"] {
            assert!(
                check_protected_workspace_path(ok_p, &pol, &audited).is_none(),
                "normal file '{ok_p}' must not be falsely blocked"
            );
        }
    }

    #[test]
    fn format_rfc3339_utc_ms_handles_epoch_and_leap_year() {
        assert_eq!(format_rfc3339_utc_ms(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z = 1709210096789 ms
        assert_eq!(
            format_rfc3339_utc_ms(1_709_210_096_789),
            "2024-02-29T12:34:56.789Z"
        );
    }

    #[test]
    fn render_pinned_diff_handles_binary_and_truncation_safely() {
        let base = std::env::temp_dir().join(format!("acdcr-v3-diff-ut-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let lower = base.join("lower");
        let upper = base.join("upper");
        fs::create_dir_all(&lower).unwrap();
        fs::create_dir_all(&upper).unwrap();

        fs::write(lower.join("app.txt"), "line1\nline2\n").unwrap();
        // Modified text file with ANSI + OSC 52 + > 20 lines
        let mut big = String::from("line1\n\x1b[2A\x1b]52;c;QUJD\x07\n");
        for i in 0..40 {
            big.push_str(&format!("added_line_{i}\n"));
        }
        fs::write(upper.join("app.txt"), &big).unwrap();
        // Binary file with NUL bytes
        fs::write(upper.join("blob.bin"), [0x89u8, b'P', b'N', b'G', 0x00, 0xFF, 0x01]).unwrap();

        let (lower_entries, _, pre_sha) = walk_lowerdir_canonical_tree_v2(&lower).unwrap();
        let pol = WorkspaceCommitPolicy::default();
        let insp = inspect_upperdir_for_commit_with_lowerdir(&upper, &lower_entries, &pol, &HashSet::new()).unwrap();
        let cs = compute_canonical_staged_changeset_v3(
            &lower_entries,
            &insp.upperdir_entries,
            &pre_sha,
            &insp.upperdir_diff_sha256,
        )
        .unwrap();
        assert_eq!(cs.added_count, 1);
        assert_eq!(cs.modified_count, 1);
        assert_eq!(cs.deleted_count, 0);
        assert_eq!(cs.staged_modified_files_count, 2);
        assert_eq!(cs.staged_diff_sha256.len(), 64);

        let pinned_lower = PinnedWorkspaceRoot::open(&lower).unwrap();
        let rendered = render_pinned_staged_diff_for_terminal(
            pinned_lower.raw_fd(),
            &upper,
            &cs,
            &pol,
            MAX_RENDERED_DIFF_BYTES,
            10,
        )
        .unwrap();
        assert!(!rendered.contains('\x1b'), "raw ESC must never appear in rendered diff");
        assert!(!rendered.contains('\x07'), "raw BEL must never appear in rendered diff");
        assert!(rendered.contains("\\x1b[2A\\x1b]52;c;QUJD\\x07"));
        assert!(rendered.contains("Binary file /dev/null -> b/blob.bin added"));
        assert!(rendered.contains("truncated"));
        assert!(rendered.contains(&cs.staged_diff_sha256));

        let _ = fs::remove_dir_all(&base);
    }
}
