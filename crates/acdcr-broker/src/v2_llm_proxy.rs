// SPDX-License-Identifier: Apache-2.0
//! Live Streaming LLM Proxy, Host-Only Credential Vault, Zero-Redirect / Connect-Time SSRF
//! Defense, OpenSSL 3 TLS 1.2+ Transport, Pluggable `UpstreamLlmWireAdapter`, and Stream Seal
//! Barrier (`SPEC-WRAP-004`, `SPEC-STREAM-001`, `SPEC-STREAM-002`).

use crate::v2_http11::StrictHttp11Request;
use crate::v2_peer::VerifiedSlotPeer;
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilderV2};
use acdcr_evidence::EventType;
use acdcr_jcs::JcsValue;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use unicode_normalization::UnicodeNormalization;

pub const DEFAULT_STREAM_SEAL_BARRIER_MAX_WAIT_MS: u64 = 250;
pub const MAX_STREAM_SEAL_BARRIER_WAIT_MS: u64 = 2_000;
pub const MAX_SSE_EVENT_FRAME_BYTES: usize = 1024 * 1024; // 1 MiB per frame
pub const DEFAULT_MAX_STREAM_TOTAL_BYTES: usize = 64 * 1024 * 1024; // 64 MiB total stream cap
pub const DEFAULT_MAX_RETAINED_BLOB_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB per-session blob budget
pub const MAX_UPSTREAM_RESPONSE_HEADER_BYTES: usize = 16_384;
pub const MAX_UPSTREAM_CHUNK_LINE_BYTES: usize = 1_024;
pub const COALESCE_OUTBOUND_BODY_MAX_BYTES: usize = 256 * 1024;
pub const DEFAULT_ANTHROPIC_VERSION: &str = "2023-06-01";
pub const MAX_NON_2XX_GUEST_ERROR_BYTES: usize = 65_536;

/// Validates an optional guest `anthropic-version` header (`SPEC-ANTH-001(1)`).
/// Defaults to `2023-06-01` when omitted; otherwise requires strict `YYYY-MM-DD` ASCII digits.
pub(crate) fn validate_anthropic_version_header(raw: Option<&str>) -> Result<String, String> {
    let Some(v) = raw else {
        return Ok(DEFAULT_ANTHROPIC_VERSION.to_string());
    };
    let b = v.as_bytes();
    let valid_date = b.len() == 10
        && b[0].is_ascii_digit()
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
        && b[3].is_ascii_digit()
        && b[4] == b'-'
        && b[5].is_ascii_digit()
        && b[6].is_ascii_digit()
        && b[7] == b'-'
        && b[8].is_ascii_digit()
        && b[9].is_ascii_digit();
    if !valid_date {
        return Err(format!(
            "SPEC-ANTH-001: invalid anthropic-version header '{v}' (expected YYYY-MM-DD)"
        ));
    }
    Ok(v.to_string())
}

/// Validates an optional guest `anthropic-beta` header (`SPEC-ANTH-001(1)`):
/// non-empty comma-separated tokens strictly matching `[A-Za-z0-9._-]`, `<= 256` bytes.
pub(crate) fn validate_anthropic_beta_header(raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(v) = raw else {
        return Ok(None);
    };
    if v.is_empty() || v.len() > 256 {
        return Err("SPEC-ANTH-001: anthropic-beta header length out of bounds (1..=256)".to_string());
    }
    let mut cleaned_parts = Vec::new();
    for part in v.split(',') {
        let tok = part.trim();
        if tok.is_empty()
            || !tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "SPEC-ANTH-001: invalid anthropic-beta feature token '{part}'"
            ));
        }
        cleaned_parts.push(tok);
    }
    Ok(Some(cleaned_parts.join(",")))
}

// ---------------------------------------------------------------------------
// Volatile zeroization (prevents dead-store elimination on secret buffers)
// ---------------------------------------------------------------------------

pub fn zeroize_bytes_volatile(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

fn contains_header_ctl(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7F)
}

// ---------------------------------------------------------------------------
// Constant-time comparison & CSPRNG slot-scoped dummy bearer tokens (`SPEC-WRAP-004`)
// ---------------------------------------------------------------------------

pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Mints a `>= 256`-bit CSPRNG slot-scoped dummy bearer token (`acdcr-slot-v2-<hex64>`).
pub fn mint_slot_dummy_bearer_token() -> Result<String, String> {
    let mut raw = [0u8; 32];
    let mut filled = 0usize;
    while filled < raw.len() {
        let n = unsafe {
            libc::getrandom(
                raw[filled..].as_mut_ptr() as *mut libc::c_void,
                raw.len() - filled,
                0,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("CSPRNG getrandom failed: {err}"));
        }
        if n == 0 {
            return Err("CSPRNG getrandom returned 0 bytes".to_string());
        }
        filled += n as usize;
    }
    Ok(format!("acdcr-slot-v2-{}", hex::encode(raw)))
}

// ---------------------------------------------------------------------------
// Live Evidence Sink (`O_NOFOLLOW` + `fsync` durability & fault-injection hook)
// ---------------------------------------------------------------------------

pub struct LiveEvidenceSinkV2 {
    pub builder: EvidenceLogBuilderV2,
    durable_dir: Option<PathBuf>,
    flushed_event_bytes: usize,
    flushed_blobs: HashSet<String>,
    max_retained_blob_bytes: u64,
    max_session_disk_blob_bytes: u64,
    injected_append_error: Option<String>,
}

impl LiveEvidenceSinkV2 {
    pub fn new(
        mut builder: EvidenceLogBuilderV2,
        durable_dir: Option<PathBuf>,
    ) -> Result<Self, String> {
        if let Some(ref dir) = durable_dir {
            fs::create_dir_all(dir.join("blobs/sha256"))
                .map_err(|e| format!("create live custody dir {}: {e}", dir.display()))?;
        }
        builder.set_max_retained_blob_bytes(DEFAULT_MAX_RETAINED_BLOB_BYTES);
        builder.set_max_total_blob_bytes(acdcr_evidence::MAX_BUNDLE_BLOBS_TOTAL_BYTES);
        Ok(Self {
            builder,
            durable_dir,
            flushed_event_bytes: 0,
            flushed_blobs: HashSet::new(),
            max_retained_blob_bytes: DEFAULT_MAX_RETAINED_BLOB_BYTES,
            max_session_disk_blob_bytes: acdcr_evidence::MAX_BUNDLE_BLOBS_TOTAL_BYTES,
            injected_append_error: None,
        })
    }

    pub fn set_max_retained_blob_bytes(&mut self, max_bytes: u64) {
        let capped = max_bytes.min(acdcr_evidence::MAX_BUNDLE_BLOBS_TOTAL_BYTES);
        self.max_retained_blob_bytes = capped;
        self.builder.set_max_retained_blob_bytes(capped);
    }

    pub fn set_max_session_disk_blob_bytes(&mut self, max_bytes: u64) {
        let capped = max_bytes.min(acdcr_evidence::MAX_BUNDLE_BLOBS_TOTAL_BYTES);
        self.max_session_disk_blob_bytes = capped;
        self.builder.set_max_total_blob_bytes(capped);
    }

    /// Test-only deterministic fault injection hook proving fail-closed custody behavior
    /// before egress (`503`) and on mid-stream seal failure (`BrokerGateMode::FrozenClosed`).
    pub fn inject_next_append_error(&mut self, msg: impl Into<String>) {
        self.injected_append_error = Some(msg.into());
    }

    pub fn stage_blob_durable(&mut self, bytes: Vec<u8>) -> Result<(String, JcsValue), String> {
        let blob_len = bytes.len() as u64;
        if blob_len > acdcr_evidence::MAX_BLOB_BYTES {
            return Err(format!(
                "BLOB_SINGLE_TOO_LARGE: blob size {blob_len} exceeds MAX_BLOB_BYTES ({})",
                acdcr_evidence::MAX_BLOB_BYTES
            ));
        }

        if let Some(ref dir) = self.durable_dir {
            let sha = hex::encode(Sha256::digest(&bytes));
            // Pre-check quotas WITHOUT debiting so a failed disk write consumes zero budget!
            let _is_new = self
                .builder
                .check_can_stage_blob(&sha, blob_len, false)
                .map_err(|e| e.reason)?;
            if !self.flushed_blobs.contains(&sha) {
                let blobs_dir = dir.join("blobs/sha256");
                let target = blobs_dir.join(format!("{sha}.bin"));
                let tmp = blobs_dir.join(format!(".{sha}.tmp.{}", std::process::id()));
                let write_res: Result<(), String> = (|| {
                    let mut f = OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                        .mode(0o600)
                        .open(&tmp)
                        .map_err(|e| format!("create blob tmp {}: {e}", tmp.display()))?;
                    f.write_all(&bytes)
                        .map_err(|e| format!("write blob tmp: {e}"))?;
                    f.sync_all().map_err(|e| format!("fsync blob tmp: {e}"))?;
                    drop(f);
                    fs::rename(&tmp, &target).map_err(|e| format!("rename blob: {e}"))?;
                    if let Ok(df) = OpenOptions::new()
                        .read(true)
                        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
                        .open(&blobs_dir)
                    {
                        let _ = df.sync_all();
                    }
                    Ok(())
                })();
                if let Err(e) = write_res {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
                self.flushed_blobs.insert(sha.clone());
            }
            // Debit session disk quota ONLY AFTER durable disk commit succeeds, keeping RAM free.
            let blob_ref = self.builder.commit_disk_flushed_blob(sha.clone(), blob_len);
            let _ = (self.max_retained_blob_bytes, self.max_session_disk_blob_bytes);
            Ok((sha, blob_ref))
        } else {
            self.builder
                .try_stage_blob(bytes)
                .map_err(|e| e.reason)
        }
    }

    pub fn append_signed_event_durable(
        &mut self,
        signer: &DomainSigner,
        event_type: EventType,
        payload_entries: Vec<(String, JcsValue)>,
    ) -> Result<(i64, String), String> {
        if let Some(err) = self.injected_append_error.take() {
            return Err(format!("CUSTODY_SEAL_FAULT: {err}"));
        }
        let res = self
            .builder
            .append_signed_event(signer, event_type, payload_entries)
            .map_err(|e| e.to_string())?;
        self.flush_new_events_durable()?;
        Ok(res)
    }

    pub fn flush_new_events_durable(&mut self) -> Result<(), String> {
        let Some(ref dir) = self.durable_dir else {
            self.flushed_event_bytes = self.builder.raw_events_bytes().len();
            return Ok(());
        };
        let raw = self.builder.raw_events_bytes();
        if raw.len() <= self.flushed_event_bytes {
            return Ok(());
        }
        let delta = &raw[self.flushed_event_bytes..];
        let ev_path = dir.join("events.jcs.ndjson");
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o600)
            .open(&ev_path)
            .map_err(|e| format!("open live events.jcs.ndjson: {e}"))?;
        f.write_all(delta)
            .map_err(|e| format!("append live events.jcs.ndjson: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("fsync live events.jcs.ndjson: {e}"))?;
        self.flushed_event_bytes = raw.len();
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Per-Slot Stream-vs-Action Serialization Barrier (`SPEC-STREAM-002(4)`)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct StreamBarrierInner {
    in_flight_llm_streams: usize,
    seal_failed_permanently: bool,
    latest_sealed_llm_seq: Option<i64>,
}

#[derive(Clone)]
pub struct SlotStreamBarrier {
    inner: Arc<(Mutex<StreamBarrierInner>, Condvar)>,
    max_wait_ms: u64,
}

impl SlotStreamBarrier {
    pub fn new(max_wait_ms: u64) -> Self {
        let clamped = max_wait_ms.min(MAX_STREAM_SEAL_BARRIER_WAIT_MS);
        Self {
            inner: Arc::new((Mutex::new(StreamBarrierInner::default()), Condvar::new())),
            max_wait_ms: clamped,
        }
    }

    pub fn max_wait_ms(&self) -> u64 {
        self.max_wait_ms
    }

    pub fn begin_in_flight_stream(&self) -> Result<(), String> {
        let (lock, _) = &*self.inner;
        let mut st = lock.lock().unwrap();
        if st.seal_failed_permanently {
            return Err("STREAM_SEAL_BARRIER_PERMANENTLY_CLOSED".to_string());
        }
        st.in_flight_llm_streams += 1;
        Ok(())
    }

    /// Arms an RAII guard that increments `in_flight_llm_streams` immediately and guarantees
    /// fail-closed permanent barrier lock + `on_unsealed_drop()` if dropped without either
    /// `cancel_pre_egress()` (before any upstream connect) or `complete_after_durable_seal(seq)`
    /// (strictly after `LLM_STREAM_COMPLETED` is durably appended + `fsync`ed), including on panic.
    pub fn arm_in_flight_guard<'a, F: FnOnce()>(
        &'a self,
        on_unsealed_drop: F,
    ) -> Result<InFlightStreamGuard<'a, F>, String> {
        self.begin_in_flight_stream()?;
        Ok(InFlightStreamGuard {
            barrier: self,
            on_unsealed_drop: Some(on_unsealed_drop),
            resolved: false,
        })
    }

    pub fn cancel_before_egress(&self) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.in_flight_llm_streams = st.in_flight_llm_streams.saturating_sub(1);
        cv.notify_all();
    }

    pub fn complete_and_release_stream(&self, sealed_seq: i64) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.latest_sealed_llm_seq = Some(sealed_seq);
        st.in_flight_llm_streams = st.in_flight_llm_streams.saturating_sub(1);
        cv.notify_all();
    }

    /// Invoked when sealing `LLM_STREAM_COMPLETED` fails: keeps `in_flight_llm_streams > 0`
    /// and sets `seal_failed_permanently = true` so no subsequent action can pass the barrier.
    pub fn lock_permanently_on_seal_failure(&self) {
        let (lock, cv) = &*self.inner;
        let mut st = lock.lock().unwrap();
        st.seal_failed_permanently = true;
        cv.notify_all();
    }

    pub fn in_flight_count(&self) -> usize {
        self.inner.0.lock().unwrap().in_flight_llm_streams
    }

    pub fn is_permanently_closed(&self) -> bool {
        self.inner.0.lock().unwrap().seal_failed_permanently
    }

    pub fn latest_sealed_llm_seq(&self) -> Option<i64> {
        self.inner.0.lock().unwrap().latest_sealed_llm_seq
    }

    /// Waits up to `self.max_wait_ms` for `in_flight_llm_streams == 0`.
    /// Returns `Ok(latest_sealed_llm_seq)` if clear, or `Err("UNSEALED_IN_FLIGHT_LLM_STREAM")`.
    pub fn wait_for_streams_sealed(&self) -> Result<Option<i64>, &'static str> {
        let (lock, cv) = &*self.inner;
        let deadline = Instant::now() + Duration::from_millis(self.max_wait_ms);
        let mut st = lock.lock().unwrap();
        loop {
            if st.seal_failed_permanently {
                return Err("UNSEALED_IN_FLIGHT_LLM_STREAM");
            }
            if st.in_flight_llm_streams == 0 {
                return Ok(st.latest_sealed_llm_seq);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err("UNSEALED_IN_FLIGHT_LLM_STREAM");
            }
            let wait = deadline.saturating_duration_since(now);
            let (guard, timeout_res) = cv.wait_timeout(st, wait).unwrap();
            st = guard;
            if timeout_res.timed_out() && st.in_flight_llm_streams > 0 {
                return Err("UNSEALED_IN_FLIGHT_LLM_STREAM");
            }
        }
    }
}

/// RAII guard for an in-flight LLM stream on `SlotStreamBarrier`.
/// Dropping this guard unresolved (early return, seal write failure, or unwinding panic)
/// permanently locks the barrier closed and invokes `on_unsealed_drop()`.
pub struct InFlightStreamGuard<'a, F: FnOnce()> {
    barrier: &'a SlotStreamBarrier,
    on_unsealed_drop: Option<F>,
    resolved: bool,
}

impl<'a, F: FnOnce()> InFlightStreamGuard<'a, F> {
    /// Releases the barrier strictly BEFORE any upstream connection/egress when pre-egress
    /// custody failed closed (`503`).
    pub fn cancel_pre_egress(mut self) {
        self.resolved = true;
        self.on_unsealed_drop = None;
        self.barrier.cancel_before_egress();
    }

    /// Releases the barrier strictly AFTER `LLM_STREAM_COMPLETED` has been durably appended
    /// and `fsync`ed.
    pub fn complete_after_durable_seal(mut self, sealed_seq: i64) {
        self.resolved = true;
        self.on_unsealed_drop = None;
        self.barrier.complete_and_release_stream(sealed_seq);
    }
}

impl<'a, F: FnOnce()> Drop for InFlightStreamGuard<'a, F> {
    fn drop(&mut self) {
        if !self.resolved {
            self.barrier.lock_permanently_on_seal_failure();
            if let Some(cb) = self.on_unsealed_drop.take() {
                cb();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Upstream Endpoint Policy, Connect-Time SSRF IP Filter & OpenSSL 3 TLS 1.2+
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamScheme {
    Https,
    Http,
}

#[derive(Debug, Clone)]
pub struct UpstreamEndpointPolicy {
    pub scheme: UpstreamScheme,
    pub host: String,
    pub port: u16,
    pub base_path_prefix: String,
    pub allowed_endpoint_paths: HashSet<String>,
    pub upstream_secret_ref: String,
    pub allow_local_upstream_endpoints: bool,
    pub pinned_local_endpoints: HashSet<SocketAddr>,
    pub allow_plaintext_http_for_pinned_local: bool,
    pub custom_ca_cert_pem: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub stream_timeout_ms: u64,
    pub max_stream_bytes: usize,
    pub stage_request_blobs: bool,
}

impl UpstreamEndpointPolicy {
    pub fn pinned_local_http(
        addr: SocketAddr,
        upstream_secret_ref: impl Into<String>,
    ) -> Self {
        let mut allowed = HashSet::new();
        allowed.insert("/v1/chat/completions".to_string());
        allowed.insert("/v1/responses".to_string());
        allowed.insert("/v1/messages".to_string());
        let mut pinned = HashSet::new();
        pinned.insert(addr);
        Self {
            scheme: UpstreamScheme::Http,
            host: addr.ip().to_string(),
            port: addr.port(),
            base_path_prefix: String::new(),
            allowed_endpoint_paths: allowed,
            upstream_secret_ref: upstream_secret_ref.into(),
            allow_local_upstream_endpoints: true,
            pinned_local_endpoints: pinned,
            allow_plaintext_http_for_pinned_local: true,
            custom_ca_cert_pem: None,
            connect_timeout_ms: 3_000,
            stream_timeout_ms: 15_000,
            max_stream_bytes: DEFAULT_MAX_STREAM_TOTAL_BYTES,
            stage_request_blobs: true,
        }
    }

    pub fn pinned_local_https(
        host: impl Into<String>,
        addr: SocketAddr,
        ca_cert_pem: PathBuf,
        upstream_secret_ref: impl Into<String>,
    ) -> Self {
        let mut pol = Self::pinned_local_http(addr, upstream_secret_ref);
        pol.scheme = UpstreamScheme::Https;
        pol.host = host.into();
        pol.allow_plaintext_http_for_pinned_local = false;
        pol.custom_ca_cert_pem = Some(ca_cert_pem);
        pol
    }
}

fn is_disallowed_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 0.0.0.0/8 (unspecified), 10.0.0.0/8 (RFC 1918), 100.64.0.0/10 (CGNAT),
    // 127.0.0.0/8 (loopback), 169.254.0.0/16 (link-local & cloud IMDS 169.254.169.254),
    // 172.16.0.0/12 (RFC 1918), 192.168.0.0/16 (RFC 1918), 224.0.0.0/4 (multicast),
    // 240.0.0.0/4 (reserved/broadcast)
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] >= 224
}

fn is_disallowed_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 (RFC 4193 Unique Local)
        || (segs[0] & 0xfe00) == 0xfc00
        // fe80::/10 (Link-local)
        || (segs[0] & 0xffc0) == 0xfe80
        // fec0::/10 (deprecated site-local)
        || (segs[0] & 0xffc0) == 0xfec0
}

/// Connect-time resolved IP egress filter (`SPEC-STREAM-001(4)`), defeating SSRF and DNS rebinding.
pub fn validate_resolved_egress_ip(
    addr: SocketAddr,
    policy: &UpstreamEndpointPolicy,
) -> Result<(), String> {
    let blocked = match addr.ip() {
        IpAddr::V4(v4) => is_disallowed_ipv4(v4),
        IpAddr::V6(v6) => is_disallowed_ipv6(v6),
    };
    if blocked {
        if policy.allow_local_upstream_endpoints && policy.pinned_local_endpoints.contains(&addr) {
            return Ok(());
        }
        return Err(format!(
            "SPEC-STREAM-001 SSRF_BLOCKED: resolved upstream address {addr} is private/loopback/link-local/IMDS and not in pinned_local_endpoints"
        ));
    }
    Ok(())
}

// Minimal OpenSSL 3 C ABI bindings (links natively against system `libssl.so.3` / `libcrypto.so.3`,
// zero external crates added to Cargo.lock).
#[link(name = "ssl")]
#[link(name = "crypto")]
extern "C" {
    fn TLS_client_method() -> *const libc::c_void;
    fn SSL_CTX_new(meth: *const libc::c_void) -> *mut libc::c_void;
    fn SSL_CTX_free(ctx: *mut libc::c_void);
    fn SSL_CTX_ctrl(
        ctx: *mut libc::c_void,
        cmd: libc::c_int,
        larg: libc::c_long,
        parg: *mut libc::c_void,
    ) -> libc::c_long;
    fn SSL_CTX_set_default_verify_paths(ctx: *mut libc::c_void) -> libc::c_int;
    fn SSL_CTX_load_verify_locations(
        ctx: *mut libc::c_void,
        ca_file: *const libc::c_char,
        ca_path: *const libc::c_char,
    ) -> libc::c_int;
    fn SSL_CTX_set_verify(
        ctx: *mut libc::c_void,
        mode: libc::c_int,
        cb: *const libc::c_void,
    );
    fn SSL_new(ctx: *mut libc::c_void) -> *mut libc::c_void;
    fn SSL_free(ssl: *mut libc::c_void);
    fn SSL_set_fd(ssl: *mut libc::c_void, fd: libc::c_int) -> libc::c_int;
    fn SSL_set1_host(ssl: *mut libc::c_void, hostname: *const libc::c_char) -> libc::c_int;
    fn SSL_get0_param(ssl: *mut libc::c_void) -> *mut libc::c_void;
    fn X509_VERIFY_PARAM_set1_ip_asc(
        param: *mut libc::c_void,
        ipasc: *const libc::c_char,
    ) -> libc::c_int;
    fn SSL_ctrl(
        ssl: *mut libc::c_void,
        cmd: libc::c_int,
        larg: libc::c_long,
        parg: *mut libc::c_void,
    ) -> libc::c_long;
    fn SSL_connect(ssl: *mut libc::c_void) -> libc::c_int;
    fn SSL_get_verify_result(ssl: *mut libc::c_void) -> libc::c_long;
    fn SSL_get_error(ssl: *mut libc::c_void, ret_code: libc::c_int) -> libc::c_int;
    fn SSL_read(ssl: *mut libc::c_void, buf: *mut libc::c_void, num: libc::c_int) -> libc::c_int;
    fn SSL_write(
        ssl: *mut libc::c_void,
        buf: *const libc::c_void,
        num: libc::c_int,
    ) -> libc::c_int;
    fn SSL_shutdown(ssl: *mut libc::c_void) -> libc::c_int;
}

const SSL_CTRL_SET_TLSEXT_HOSTNAME: libc::c_int = 55;
const TLSEXT_NAMETYPE_HOST_NAME: libc::c_long = 0;
const SSL_CTRL_SET_MIN_PROTO_VERSION: libc::c_int = 123;
const TLS1_2_VERSION: libc::c_long = 0x0303;
const SSL_VERIFY_PEER: libc::c_int = 0x01;
const X509_V_OK: libc::c_long = 0;

struct OpenSsl3Stream {
    _tcp: TcpStream,
    ctx: *mut libc::c_void,
    ssl: *mut libc::c_void,
}

impl OpenSsl3Stream {
    fn connect_over_verified_tcp(
        tcp: TcpStream,
        hostname: &str,
        custom_ca_cert_pem: Option<&Path>,
    ) -> Result<Self, String> {
        let c_host = CString::new(hostname.as_bytes())
            .map_err(|_| "TLS hostname contains NUL".to_string())?;
        let c_ca_opt = match custom_ca_cert_pem {
            Some(ca_path) => Some(
                CString::new(ca_path.as_os_str().as_bytes())
                    .map_err(|_| "CA cert path contains NUL".to_string())?,
            ),
            None => None,
        };
        unsafe {
            let meth = TLS_client_method();
            if meth.is_null() {
                return Err("OpenSSL TLS_client_method returned null".to_string());
            }
            let ctx = SSL_CTX_new(meth);
            if ctx.is_null() {
                return Err("OpenSSL SSL_CTX_new failed".to_string());
            }
            // Enforce strict TLS 1.2+ minimum protocol version (`SPEC-STREAM-001(4)`)
            if SSL_CTX_ctrl(ctx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, std::ptr::null_mut())
                != 1
            {
                SSL_CTX_free(ctx);
                return Err("OpenSSL failed setting TLS 1.2 minimum version".to_string());
            }
            if let Some(ref c_ca) = c_ca_opt {
                if SSL_CTX_load_verify_locations(ctx, c_ca.as_ptr(), std::ptr::null()) != 1 {
                    SSL_CTX_free(ctx);
                    return Err(format!(
                        "OpenSSL failed loading custom CA cert {}",
                        custom_ca_cert_pem.unwrap().display()
                    ));
                }
            } else if SSL_CTX_set_default_verify_paths(ctx) != 1 {
                SSL_CTX_free(ctx);
                return Err("OpenSSL SSL_CTX_set_default_verify_paths failed".to_string());
            }
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, std::ptr::null());

            let ssl = SSL_new(ctx);
            if ssl.is_null() {
                SSL_CTX_free(ctx);
                return Err("OpenSSL SSL_new failed".to_string());
            }

            // Strict RFC 6125 hostname / IP SAN verification + SNI
            let is_ip = hostname.parse::<IpAddr>().is_ok();
            if is_ip {
                let param = SSL_get0_param(ssl);
                if param.is_null() || X509_VERIFY_PARAM_set1_ip_asc(param, c_host.as_ptr()) != 1 {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err("OpenSSL failed setting IP SAN verification".to_string());
                }
            } else {
                if SSL_set1_host(ssl, c_host.as_ptr()) != 1 {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err("OpenSSL SSL_set1_host failed".to_string());
                }
                if SSL_ctrl(
                    ssl,
                    SSL_CTRL_SET_TLSEXT_HOSTNAME,
                    TLSEXT_NAMETYPE_HOST_NAME,
                    c_host.as_ptr() as *mut libc::c_void,
                ) != 1
                {
                    SSL_free(ssl);
                    SSL_CTX_free(ctx);
                    return Err("OpenSSL SNI setup failed".to_string());
                }
            }

            if SSL_set_fd(ssl, tcp.as_raw_fd()) != 1 {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err("OpenSSL SSL_set_fd failed".to_string());
            }
            if SSL_connect(ssl) != 1 {
                let vres = SSL_get_verify_result(ssl);
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(format!(
                    "TLS_HANDSHAKE_FAILED: strict TLS 1.2+ certificate/hostname verification failed (verify_result={vres})"
                ));
            }
            let vres = SSL_get_verify_result(ssl);
            if vres != X509_V_OK {
                SSL_shutdown(ssl);
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                return Err(format!(
                    "TLS_VERIFY_FAILED: X509 verify result {vres} != X509_V_OK"
                ));
            }

            Ok(Self { _tcp: tcp, ctx, ssl })
        }
    }
}

#[cfg(test)]
pub(crate) const SSL_ERROR_SSL: libc::c_int = 1;
pub(crate) const SSL_ERROR_WANT_READ: libc::c_int = 2;
pub(crate) const SSL_ERROR_WANT_WRITE: libc::c_int = 3;
#[cfg(test)]
pub(crate) const SSL_ERROR_SYSCALL: libc::c_int = 5;
pub(crate) const SSL_ERROR_ZERO_RETURN: libc::c_int = 6;

/// Maps an `SSL_read` return value (`<= 0`) + `SSL_get_error` code into a strict `io::Result`.
/// Returns `Ok(0)` ONLY on authenticated TLS `close_notify` (`SSL_ERROR_ZERO_RETURN`), so abrupt
/// TCP FIN/RST without `close_notify` always surfaces as an I/O error (`UnexpectedEof`) and never
/// seals a truncated upstream response as `COMPLETED`.
pub(crate) fn map_openssl_read_outcome(
    ret: libc::c_int,
    ssl_err: libc::c_int,
    os_err: io::Error,
) -> io::Result<usize> {
    if ret > 0 {
        return Ok(ret as usize);
    }
    if ssl_err == SSL_ERROR_ZERO_RETURN {
        return Ok(0);
    }
    if matches!(os_err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        || matches!(ssl_err, SSL_ERROR_WANT_READ | SSL_ERROR_WANT_WRITE)
    {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "TLS read timed out"));
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        format!(
            "SSL_read truncated or failed without close_notify (ret={ret}, ssl_err={ssl_err}, os={os_err})"
        ),
    ))
}

impl Read for OpenSsl3Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let len = buf.len().min(libc::c_int::MAX as usize) as libc::c_int;
        let n = unsafe { SSL_read(self.ssl, buf.as_mut_ptr() as *mut libc::c_void, len) };
        if n > 0 {
            Ok(n as usize)
        } else {
            let ssl_err = unsafe { SSL_get_error(self.ssl, n) };
            let os_err = io::Error::last_os_error();
            map_openssl_read_outcome(n, ssl_err, os_err)
        }
    }
}

impl Write for OpenSsl3Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(libc::c_int::MAX as usize) as libc::c_int;
        let n = unsafe { SSL_write(self.ssl, buf.as_ptr() as *const libc::c_void, len) };
        if n > 0 {
            Ok(n as usize)
        } else {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, format!("SSL_write failed ({n})")))
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for OpenSsl3Stream {
    fn drop(&mut self) {
        // Put TCP fd in non-blocking mode before SSL_shutdown so dropping an aborted/stalled
        // upstream stream can never block the broker worker thread.
        let _ = self._tcp.set_nonblocking(true);
        unsafe {
            SSL_shutdown(self.ssl);
            SSL_free(self.ssl);
            SSL_CTX_free(self.ctx);
        }
    }
}

enum UpstreamTransport {
    Plain(TcpStream),
    Tls(OpenSsl3Stream),
}

impl Read for UpstreamTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::Tls(s) => s.read(buf),
        }
    }
}

impl Write for UpstreamTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::Tls(s) => s.flush(),
        }
    }
}

/// Resolves the policy-locked upstream host, applies connect-time SSRF IP filtering BEFORE
/// connecting (defeating DNS rebinding), and wraps in OpenSSL 3 TLS 1.2+ for `https://`.
pub fn connect_policy_locked_upstream(
    policy: &UpstreamEndpointPolicy,
) -> Result<(SocketAddr, Box<dyn ReadWriteStream>), String> {
    if policy.scheme == UpstreamScheme::Http
        && (!policy.allow_plaintext_http_for_pinned_local || !policy.allow_local_upstream_endpoints)
    {
        return Err(
            "SPEC-STREAM-001: plaintext http:// upstream prohibited unless allow_plaintext_http_for_pinned_local=true and allow_local_upstream_endpoints=true"
                .to_string(),
        );
    }

    let addrs: Vec<SocketAddr> = (policy.host.as_str(), policy.port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {}:{}: {e}", policy.host, policy.port))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "DNS resolution returned zero addresses for {}:{}",
            policy.host, policy.port
        ));
    }

    let mut verified_addr: Option<SocketAddr> = None;
    let mut last_err = String::new();
    for addr in addrs {
        match validate_resolved_egress_ip(addr, policy) {
            Ok(()) => {
                verified_addr = Some(addr);
                break;
            }
            Err(e) => last_err = e,
        }
    }
    let target = verified_addr.ok_or_else(|| last_err)?;

    if policy.scheme == UpstreamScheme::Http && !policy.pinned_local_endpoints.contains(&target) {
        return Err(format!(
            "SPEC-STREAM-001: plaintext http:// disallowed for unpinned endpoint {target}"
        ));
    }

    let tcp = TcpStream::connect_timeout(
        &target,
        Duration::from_millis(policy.connect_timeout_ms.max(100)),
    )
    .map_err(|e| format!("upstream TCP connect to {target} failed: {e}"))?;
    // Use a bounded 100ms SO_RCVTIMEO poll slice so mid-stream HOLD/containment aborts
    // even completely silent upstream sockets within <= 100ms, while enforcing exact
    // `policy.stream_timeout_ms` idle deadlines in the read loops (`SPEC-ANTH-001(3)`).
    let poll_slice = Duration::from_millis(policy.stream_timeout_ms.min(100).max(25));
    tcp.set_read_timeout(Some(poll_slice))
        .map_err(|e| format!("failed setting upstream SO_RCVTIMEO: {e}"))?;
    tcp.set_write_timeout(Some(Duration::from_millis(5_000)))
        .map_err(|e| format!("failed setting upstream SO_SNDTIMEO: {e}"))?;

    let transport = match policy.scheme {
        UpstreamScheme::Http => UpstreamTransport::Plain(tcp),
        UpstreamScheme::Https => {
            let tls = OpenSsl3Stream::connect_over_verified_tcp(
                tcp,
                &policy.host,
                policy.custom_ca_cert_pem.as_deref(),
            )?;
            UpstreamTransport::Tls(tls)
        }
    };
    Ok((target, Box::new(transport)))
}

// Keep UpstreamScheme clean (no alias needed)
pub trait ReadWriteStream: Read + Write {}
impl ReadWriteStream for UpstreamTransport {}

// ---------------------------------------------------------------------------
// Bounded Float-Tolerant RFC 8259 Wire JSON Reader (strictly for upstream LLM wire parsing;
// NEVER embedded into Restricted-JCS evidence payloads — `SPEC-V2-ENV-004(2)`)
// ---------------------------------------------------------------------------

/// Canonicalizes an RFC 8259 JSON number token strictly per RFC 8785 §3.2.2.3 / ECMA-262
/// §7.1.12.1 (`Number::toString(m, 10)` on IEEE-754 `f64`), ensuring `1`, `1.0`, `1e0` all
/// serialize to `"1"` and `0`, `-0`, `-0.0` all serialize to `"0"`. Rejects non-finite overflow.
pub(crate) fn canonicalize_rfc8785_number(raw: &str) -> Result<String, String> {
    let m: f64 = raw
        .parse::<f64>()
        .map_err(|_| format!("RFC 8785: invalid IEEE-754 number '{raw}'"))?;
    if !m.is_finite() {
        return Err(format!("RFC 8785: non-finite / overflow JSON number '{raw}'"));
    }
    if m == 0.0 {
        return Ok("0".to_string());
    }
    let neg = m.is_sign_negative();
    let abs_m = m.abs();
    // Rust's `{:e}` uses Ryū shortest round-trip decimal representation.
    let sci = format!("{abs_m:e}");
    let (mantissa, exp_str) = sci
        .split_once('e')
        .ok_or_else(|| "RFC 8785: unexpected float format".to_string())?;
    let sci_exp: i32 = exp_str
        .parse()
        .map_err(|_| "RFC 8785: invalid exponent".to_string())?;
    let mut digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i32;
    let n = sci_exp + 1;

    let body = if k <= n && n <= 21 {
        let mut s = digits;
        for _ in 0..(n - k) {
            s.push('0');
        }
        s
    } else if 0 < n && n < k {
        let split = n as usize;
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if (-5..=0).contains(&n) {
        let mut s = String::from("0.");
        for _ in 0..(-n) {
            s.push('0');
        }
        s.push_str(&digits);
        s
    } else {
        let sig = if k == 1 {
            digits
        } else {
            format!("{}.{}", &digits[..1], &digits[1..])
        };
        if sci_exp >= 0 {
            format!("{sig}e+{sci_exp}")
        } else {
            format!("{sig}e{sci_exp}")
        }
    };

    if neg {
        Ok(format!("-{body}"))
    } else {
        Ok(body)
    }
}

#[derive(Debug, Clone)]
pub(crate) enum WireJson {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<WireJson>),
    Object(Vec<(String, WireJson)>),
}

impl WireJson {
    pub(crate) fn get(&self, key: &str) -> Option<&WireJson> {
        match self {
            Self::Object(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[WireJson]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub(crate) fn as_nonneg_i64(&self) -> Option<i64> {
        match self {
            Self::Number(s) => {
                if s.contains('.') || s.contains('e') || s.contains('E') || s.starts_with('-') {
                    None
                } else {
                    s.parse::<i64>().ok().filter(|&n| n >= 0)
                }
            }
            _ => None,
        }
    }

    /// Deterministically serializes this parsed AST subtree to compact JSON bytes for hashing.
    pub(crate) fn to_canonical_json_bytes(&self) -> Vec<u8> {
        fn write_escaped_str(out: &mut Vec<u8>, s: &str) {
            out.push(b'"');
            for ch in s.chars() {
                match ch {
                    '"' => out.extend_from_slice(b"\\\""),
                    '\\' => out.extend_from_slice(b"\\\\"),
                    '\x08' => out.extend_from_slice(b"\\b"),
                    '\x0c' => out.extend_from_slice(b"\\f"),
                    '\n' => out.extend_from_slice(b"\\n"),
                    '\r' => out.extend_from_slice(b"\\r"),
                    '\t' => out.extend_from_slice(b"\\t"),
                    c if (c as u32) < 0x20 => {
                        let esc = format!("\\u{:04x}", c as u32);
                        out.extend_from_slice(esc.as_bytes());
                    }
                    c => {
                        let mut tmp = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut tmp).as_bytes());
                    }
                }
            }
            out.push(b'"');
        }
        fn write_val(out: &mut Vec<u8>, v: &WireJson) {
            match v {
                WireJson::Null => out.extend_from_slice(b"null"),
                WireJson::Bool(true) => out.extend_from_slice(b"true"),
                WireJson::Bool(false) => out.extend_from_slice(b"false"),
                WireJson::Number(n) => {
                    let canon = canonicalize_rfc8785_number(n).unwrap_or_else(|_| n.clone());
                    out.extend_from_slice(canon.as_bytes());
                }
                WireJson::String(s) => write_escaped_str(out, s),
                WireJson::Array(arr) => {
                    out.push(b'[');
                    for (i, item) in arr.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        write_val(out, item);
                    }
                    out.push(b']');
                }
                WireJson::Object(entries) => {
                    let mut sorted: Vec<&(String, WireJson)> = entries.iter().collect();
                    sorted.sort_by(|(ka, _), (kb, _)| acdcr_jcs::cmp_utf16_code_units(ka, kb));
                    out.push(b'{');
                    for (i, (k, val)) in sorted.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        write_escaped_str(out, k);
                        out.push(b':');
                        write_val(out, val);
                    }
                    out.push(b'}');
                }
            }
        }
        let mut out = Vec::new();
        write_val(&mut out, self);
        out
    }
}

pub(crate) fn parse_wire_json_bounded(input: &[u8], max_nodes: usize) -> Result<WireJson, String> {
    parse_wire_json_strict_bounded(input, max_nodes, 64)
}

/// Strict bounded RFC 8259 JSON parser (float-tolerant for LLM/MCP wire payloads) that
/// unconditionally rejects duplicate object keys and enforces explicit `(max_nodes, max_depth)`.
pub(crate) fn parse_wire_json_strict_bounded(
    input: &[u8],
    max_nodes: usize,
    max_depth: usize,
) -> Result<WireJson, String> {
    struct Parser<'a> {
        b: &'a [u8],
        pos: usize,
        nodes: usize,
        max_nodes: usize,
        depth: usize,
        max_depth: usize,
    }
    impl<'a> Parser<'a> {
        fn skip_ws(&mut self) {
            while self.pos < self.b.len()
                && matches!(self.b[self.pos], b' ' | b'\t' | b'\r' | b'\n')
            {
                self.pos += 1;
            }
        }
        fn bump_node(&mut self) -> Result<(), String> {
            self.nodes += 1;
            if self.nodes > self.max_nodes {
                return Err("wire JSON node limit exceeded".to_string());
            }
            Ok(())
        }
        fn parse_val(&mut self) -> Result<WireJson, String> {
            self.skip_ws();
            self.bump_node()?;
            if self.pos >= self.b.len() {
                return Err("unexpected EOF in wire JSON".to_string());
            }
            match self.b[self.pos] {
                b'{' => self.parse_obj(),
                b'[' => self.parse_arr(),
                b'"' => self.parse_str().map(WireJson::String),
                b't' => {
                    if self.b[self.pos..].starts_with(b"true") {
                        self.pos += 4;
                        Ok(WireJson::Bool(true))
                    } else {
                        Err("invalid literal".to_string())
                    }
                }
                b'f' => {
                    if self.b[self.pos..].starts_with(b"false") {
                        self.pos += 5;
                        Ok(WireJson::Bool(false))
                    } else {
                        Err("invalid literal".to_string())
                    }
                }
                b'n' => {
                    if self.b[self.pos..].starts_with(b"null") {
                        self.pos += 4;
                        Ok(WireJson::Null)
                    } else {
                        Err("invalid literal".to_string())
                    }
                }
                b'-' | b'0'..=b'9' => self.parse_num(),
                c => Err(format!("unexpected byte 0x{c:02x} in wire JSON")),
            }
        }
        fn parse_obj(&mut self) -> Result<WireJson, String> {
            self.depth += 1;
            if self.depth > self.max_depth {
                return Err(format!("wire JSON depth exceeded (max {})", self.max_depth));
            }
            self.pos += 1; // '{'
            let mut entries = Vec::new();
            let mut seen_keys: HashSet<String> = HashSet::new();
            self.skip_ws();
            if self.pos < self.b.len() && self.b[self.pos] == b'}' {
                self.pos += 1;
                self.depth -= 1;
                return Ok(WireJson::Object(entries));
            }
            loop {
                self.skip_ws();
                let key = self.parse_str()?;
                if !seen_keys.insert(key.clone()) {
                    return Err(format!(
                        "JSON_DUPLICATE_KEY_SMUGGLING: duplicate object key '{key}' rejected"
                    ));
                }
                self.skip_ws();
                if self.pos >= self.b.len() || self.b[self.pos] != b':' {
                    return Err("expected ':' in wire JSON object".to_string());
                }
                self.pos += 1;
                let val = self.parse_val()?;
                entries.push((key, val));
                self.skip_ws();
                if self.pos >= self.b.len() {
                    return Err("unterminated wire JSON object".to_string());
                }
                match self.b[self.pos] {
                    b',' => {
                        self.pos += 1;
                    }
                    b'}' => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(WireJson::Object(entries));
                    }
                    _ => return Err("expected ',' or '}' in wire JSON object".to_string()),
                }
            }
        }
        fn parse_arr(&mut self) -> Result<WireJson, String> {
            self.depth += 1;
            if self.depth > self.max_depth {
                return Err(format!("wire JSON depth exceeded (max {})", self.max_depth));
            }
            self.pos += 1; // '['
            let mut items = Vec::new();
            self.skip_ws();
            if self.pos < self.b.len() && self.b[self.pos] == b']' {
                self.pos += 1;
                self.depth -= 1;
                return Ok(WireJson::Array(items));
            }
            loop {
                let v = self.parse_val()?;
                items.push(v);
                self.skip_ws();
                if self.pos >= self.b.len() {
                    return Err("unterminated wire JSON array".to_string());
                }
                match self.b[self.pos] {
                    b',' => self.pos += 1,
                    b']' => {
                        self.pos += 1;
                        self.depth -= 1;
                        return Ok(WireJson::Array(items));
                    }
                    _ => return Err("expected ',' or ']' in wire JSON array".to_string()),
                }
            }
        }
        fn parse_str(&mut self) -> Result<String, String> {
            if self.pos >= self.b.len() || self.b[self.pos] != b'"' {
                return Err("expected '\"' in wire JSON string".to_string());
            }
            self.pos += 1;
            let mut out = Vec::new();
            while self.pos < self.b.len() {
                let c = self.b[self.pos];
                self.pos += 1;
                match c {
                    b'"' => {
                        return String::from_utf8(out)
                            .map_err(|_| "invalid UTF-8 in wire JSON string".to_string());
                    }
                    b'\\' => {
                        if self.pos >= self.b.len() {
                            return Err("unterminated escape".to_string());
                        }
                        let esc = self.b[self.pos];
                        self.pos += 1;
                        match esc {
                            b'"' => out.push(b'"'),
                            b'\\' => out.push(b'\\'),
                            b'/' => out.push(b'/'),
                            b'b' => out.push(0x08),
                            b'f' => out.push(0x0c),
                            b'n' => out.push(b'\n'),
                            b'r' => out.push(b'\r'),
                            b't' => out.push(b'\t'),
                            b'u' => {
                                if self.pos + 4 > self.b.len() {
                                    return Err("truncated \\u escape".to_string());
                                }
                                let hex_s = std::str::from_utf8(&self.b[self.pos..self.pos + 4])
                                    .map_err(|_| "invalid \\u hex".to_string())?;
                                let code = u16::from_str_radix(hex_s, 16)
                                    .map_err(|_| "invalid \\u hex".to_string())?;
                                self.pos += 4;
                                if (0xD800..=0xDBFF).contains(&code) {
                                    if self.pos + 6 <= self.b.len()
                                        && &self.b[self.pos..self.pos + 2] == b"\\u"
                                    {
                                        let low_s = std::str::from_utf8(
                                            &self.b[self.pos + 2..self.pos + 6],
                                        )
                                        .map_err(|_| "invalid surrogate hex".to_string())?;
                                        let low = u16::from_str_radix(low_s, 16)
                                            .map_err(|_| "invalid surrogate hex".to_string())?;
                                        if (0xDC00..=0xDFFF).contains(&low) {
                                            self.pos += 6;
                                            let cp = 0x10000
                                                + (((code as u32 - 0xD800) << 10)
                                                    | (low as u32 - 0xDC00));
                                            if let Some(ch) = char::from_u32(cp) {
                                                let mut tmp = [0u8; 4];
                                                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                                                continue;
                                            }
                                        }
                                    }
                                    return Err("unpaired surrogate".to_string());
                                }
                                let ch = char::from_u32(code as u32)
                                    .ok_or_else(|| "invalid unicode scalar".to_string())?;
                                let mut tmp = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                            }
                            _ => return Err("invalid JSON escape".to_string()),
                        }
                    }
                    0x00..=0x1F => return Err("unescaped control char in wire JSON string".to_string()),
                    other => out.push(other),
                }
            }
            Err("unterminated wire JSON string".to_string())
        }
        fn parse_num(&mut self) -> Result<WireJson, String> {
            // Strict RFC 8259 §6 JSON number grammar: [ "-" ] int [ frac ] [ exp ]
            let start = self.pos;
            if self.pos < self.b.len() && self.b[self.pos] == b'-' {
                self.pos += 1;
            }
            if self.pos >= self.b.len() {
                return Err("RFC 8259: expected digit in JSON number".to_string());
            }
            match self.b[self.pos] {
                b'0' => {
                    self.pos += 1;
                    if self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                        return Err("RFC 8259: leading zero forbidden in JSON number".to_string());
                    }
                }
                b'1'..=b'9' => {
                    self.pos += 1;
                    while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                        self.pos += 1;
                    }
                }
                _ => return Err("RFC 8259: invalid integer start in JSON number".to_string()),
            }
            if self.pos < self.b.len() && self.b[self.pos] == b'.' {
                self.pos += 1;
                let frac_start = self.pos;
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos == frac_start {
                    return Err("RFC 8259: missing digit after decimal point".to_string());
                }
            }
            if self.pos < self.b.len() && matches!(self.b[self.pos], b'e' | b'E') {
                self.pos += 1;
                if self.pos < self.b.len() && matches!(self.b[self.pos], b'+' | b'-') {
                    self.pos += 1;
                }
                let exp_start = self.pos;
                while self.pos < self.b.len() && self.b[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
                if self.pos == exp_start {
                    return Err("RFC 8259: missing digit in exponent".to_string());
                }
            }
            if self.pos < self.b.len()
                && matches!(
                    self.b[self.pos],
                    b'.' | b'+' | b'-' | b'e' | b'E' | b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z' | b'_'
                )
            {
                return Err("RFC 8259: trailing invalid token in JSON number".to_string());
            }
            let s = std::str::from_utf8(&self.b[start..self.pos])
                .map_err(|_| "invalid number".to_string())?;
            let canonical = canonicalize_rfc8785_number(s)?;
            Ok(WireJson::Number(canonical))
        }
    }

    let mut p = Parser {
        b: input,
        pos: 0,
        nodes: 0,
        max_nodes,
        depth: 0,
        max_depth,
    };
    let val = p.parse_val()?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err("trailing bytes in wire JSON".to_string());
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Pluggable `UpstreamLlmWireAdapter` (`SPEC-STREAM-001(1)`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderWireFormat {
    OpenAiChatCompletions,
    OpenAiResponses,
    AnthropicMessages,
}

impl ProviderWireFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenAiChatCompletions => "openai_chat_completions",
            Self::OpenAiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ParsedLlmRequestMeta {
    pub provider_wire_format: ProviderWireFormat,
    pub model: String,
    pub streaming: bool,
}

#[derive(Debug, Clone)]
pub struct LlmStreamSummary {
    pub assembled_text_sha256: String,
    pub chunk_count: i64,
    pub extracted_tool_call_count: i64,
    pub prompt_tokens: Option<i64>,
    pub completion_tokens: Option<i64>,
    pub finish_reason: Option<String>,
}

pub trait LlmResponseAccumulator: Send {
    fn feed_bytes(&mut self, bytes: &[u8]) -> Result<(), String>;
    fn finish(self: Box<Self>) -> LlmStreamSummary;
}

pub trait UpstreamLlmWireAdapter: Send + Sync {
    fn adapter_name(&self) -> &'static str;
    fn supports_endpoint(&self, endpoint_path: &str) -> Option<ProviderWireFormat>;
    fn inspect_request(
        &self,
        endpoint_path: &str,
        body: &[u8],
    ) -> Result<ParsedLlmRequestMeta, String>;
    fn new_response_accumulator(
        &self,
        wire_format: ProviderWireFormat,
        streaming: bool,
    ) -> Box<dyn LlmResponseAccumulator>;
}

pub struct OpenAiWireAdapter;

impl UpstreamLlmWireAdapter for OpenAiWireAdapter {
    fn adapter_name(&self) -> &'static str {
        "openai_v2_wire_adapter"
    }

    fn supports_endpoint(&self, endpoint_path: &str) -> Option<ProviderWireFormat> {
        match endpoint_path {
            "/v1/chat/completions" => Some(ProviderWireFormat::OpenAiChatCompletions),
            "/v1/responses" => Some(ProviderWireFormat::OpenAiResponses),
            _ => None,
        }
    }

    fn inspect_request(
        &self,
        endpoint_path: &str,
        body: &[u8],
    ) -> Result<ParsedLlmRequestMeta, String> {
        let fmt = self.supports_endpoint(endpoint_path).ok_or_else(|| {
            format!("unsupported OpenAI wire endpoint '{endpoint_path}'")
        })?;
        let doc = parse_wire_json_bounded(body, 32_768)
            .map_err(|e| format!("invalid LLM request JSON: {e}"))?;
        let model_raw = doc
            .get("model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "LLM request missing non-empty 'model' string".to_string())?;
        let model: String = model_raw.nfc().collect();
        let streaming = doc
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(ParsedLlmRequestMeta {
            provider_wire_format: fmt,
            model,
            streaming,
        })
    }

    fn new_response_accumulator(
        &self,
        wire_format: ProviderWireFormat,
        streaming: bool,
    ) -> Box<dyn LlmResponseAccumulator> {
        Box::new(OpenAiResponseAccumulator {
            wire_format,
            streaming,
            line_buf: Vec::new(),
            non_stream_buf: Vec::new(),
            assembled_text_hasher: Sha256::new(),
            chunk_count: 0,
            tool_call_ids_seen: HashSet::new(),
            extracted_tool_call_count: 0,
            prompt_tokens: None,
            completion_tokens: None,
            finish_reason: None,
        })
    }
}

struct OpenAiResponseAccumulator {
    wire_format: ProviderWireFormat,
    streaming: bool,
    line_buf: Vec<u8>,
    non_stream_buf: Vec<u8>,
    assembled_text_hasher: Sha256,
    chunk_count: i64,
    tool_call_ids_seen: HashSet<String>,
    extracted_tool_call_count: i64,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    finish_reason: Option<String>,
}

impl OpenAiResponseAccumulator {
    fn process_json_chunk(&mut self, json_bytes: &[u8]) {
        let Ok(doc) = parse_wire_json_bounded(json_bytes, 16_384) else {
            return;
        };
        self.chunk_count += 1;

        // Usage metrics (both chat/completions and responses)
        if let Some(usage) = doc.get("usage") {
            if let Some(pt) = usage
                .get("prompt_tokens")
                .or_else(|| usage.get("input_tokens"))
                .and_then(|v| v.as_nonneg_i64())
            {
                self.prompt_tokens = Some(pt);
            }
            if let Some(ct) = usage
                .get("completion_tokens")
                .or_else(|| usage.get("output_tokens"))
                .and_then(|v| v.as_nonneg_i64())
            {
                self.completion_tokens = Some(ct);
            }
        }

        match self.wire_format {
            ProviderWireFormat::OpenAiChatCompletions => {
                if let Some(choices) = doc.get("choices").and_then(|v| v.as_array()) {
                    for ch in choices {
                        if let Some(fr) = ch.get("finish_reason").and_then(|v| v.as_str()) {
                            if !fr.is_empty() {
                                self.finish_reason = Some(fr.nfc().collect());
                            }
                        }
                        // Streaming delta or non-streaming message
                        let container = ch.get("delta").or_else(|| ch.get("message"));
                        if let Some(obj) = container {
                            if let Some(txt) = obj.get("content").and_then(|v| v.as_str()) {
                                self.assembled_text_hasher.update(txt.as_bytes());
                            }
                            if let Some(tcs) = obj.get("tool_calls").and_then(|v| v.as_array()) {
                                for tc in tcs {
                                    if let Some(id) = tc.get("id").and_then(|v| v.as_str()) {
                                        if self.tool_call_ids_seen.insert(id.to_string()) {
                                            self.extracted_tool_call_count += 1;
                                        }
                                    } else if tc.get("function").and_then(|f| f.get("name")).is_some() {
                                        self.extracted_tool_call_count += 1;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ProviderWireFormat::OpenAiResponses => {
                if let Some(delta) = doc.get("delta").and_then(|v| v.as_str()) {
                    self.assembled_text_hasher.update(delta.as_bytes());
                }
                if let Some(txt) = doc.get("output_text").and_then(|v| v.as_str()) {
                    self.assembled_text_hasher.update(txt.as_bytes());
                }
                if let Some(ty) = doc.get("type").and_then(|v| v.as_str()) {
                    if ty == "response.completed" {
                        self.finish_reason = Some("completed".to_string());
                    } else if ty == "response.function_call_arguments.done" {
                        self.extracted_tool_call_count += 1;
                    }
                }
            }
            ProviderWireFormat::AnthropicMessages => {}
        }
    }

    fn process_sse_line(&mut self, line: &[u8]) {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if let Some(rest) = trimmed.strip_prefix(b"data:") {
            let payload = rest.strip_prefix(b" ").unwrap_or(rest);
            if payload.is_empty() || payload == b"[DONE]" {
                return;
            }
            self.process_json_chunk(payload);
        }
    }
}

impl LlmResponseAccumulator for OpenAiResponseAccumulator {
    fn feed_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        if !self.streaming {
            if self.non_stream_buf.len().saturating_add(bytes.len()) <= 4 * 1024 * 1024 {
                self.non_stream_buf.extend_from_slice(bytes);
            }
            return Ok(());
        }
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                self.process_sse_line(&line);
            } else {
                if self.line_buf.len() >= MAX_SSE_EVENT_FRAME_BYTES {
                    return Err(format!(
                        "SSE frame exceeds {MAX_SSE_EVENT_FRAME_BYTES} bytes"
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> LlmStreamSummary {
        if !self.streaming && !self.non_stream_buf.is_empty() {
            let buf = std::mem::take(&mut self.non_stream_buf);
            self.process_json_chunk(&buf);
        } else if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            self.process_sse_line(&line);
        }
        LlmStreamSummary {
            assembled_text_sha256: hex::encode(self.assembled_text_hasher.finalize()),
            chunk_count: self.chunk_count,
            extracted_tool_call_count: self.extracted_tool_call_count,
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            finish_reason: self.finish_reason,
        }
    }
}

/// Native Anthropic Messages API (`POST /v1/messages`) wire adapter (`SPEC-ANTH-001`).
pub struct AnthropicMessagesWireAdapter;

impl UpstreamLlmWireAdapter for AnthropicMessagesWireAdapter {
    fn adapter_name(&self) -> &'static str {
        "anthropic_v3_wire_adapter"
    }

    fn supports_endpoint(&self, endpoint_path: &str) -> Option<ProviderWireFormat> {
        match endpoint_path {
            "/v1/messages" => Some(ProviderWireFormat::AnthropicMessages),
            _ => None,
        }
    }

    fn inspect_request(
        &self,
        endpoint_path: &str,
        body: &[u8],
    ) -> Result<ParsedLlmRequestMeta, String> {
        let fmt = self.supports_endpoint(endpoint_path).ok_or_else(|| {
            format!("unsupported Anthropic wire endpoint '{endpoint_path}'")
        })?;
        let doc = parse_wire_json_bounded(body, 32_768)
            .map_err(|e| format!("invalid Anthropic Messages request JSON: {e}"))?;
        let model_raw = doc
            .get("model")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Anthropic Messages request missing non-empty 'model' string".to_string())?;
        let model: String = model_raw.nfc().collect();
        let streaming = doc
            .get("stream")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        Ok(ParsedLlmRequestMeta {
            provider_wire_format: fmt,
            model,
            streaming,
        })
    }

    fn new_response_accumulator(
        &self,
        _wire_format: ProviderWireFormat,
        streaming: bool,
    ) -> Box<dyn LlmResponseAccumulator> {
        Box::new(AnthropicResponseAccumulator::new(streaming))
    }
}

struct AnthropicResponseAccumulator {
    streaming: bool,
    line_buf: Vec<u8>,
    non_stream_buf: Vec<u8>,
    current_event_type: Option<String>,
    assembled_text_hasher: Sha256,
    chunk_count: i64,
    tool_call_ids_seen: HashSet<String>,
    active_tool_indices: HashSet<i64>,
    tool_input_json_bytes: u64,
    extracted_tool_call_count: i64,
    prompt_tokens: Option<i64>,
    completion_tokens: Option<i64>,
    finish_reason: Option<String>,
    saw_message_stop: bool,
}

impl AnthropicResponseAccumulator {
    fn new(streaming: bool) -> Self {
        Self {
            streaming,
            line_buf: Vec::new(),
            non_stream_buf: Vec::new(),
            current_event_type: None,
            assembled_text_hasher: Sha256::new(),
            chunk_count: 0,
            tool_call_ids_seen: HashSet::new(),
            active_tool_indices: HashSet::new(),
            tool_input_json_bytes: 0,
            extracted_tool_call_count: 0,
            prompt_tokens: None,
            completion_tokens: None,
            finish_reason: None,
            saw_message_stop: false,
        }
    }

    fn record_content_block(&mut self, block: &WireJson, index_opt: Option<i64>) {
        match block.get("type").and_then(|v| v.as_str()) {
            Some("text") => {
                if let Some(txt) = block.get("text").and_then(|v| v.as_str()) {
                    if !txt.is_empty() {
                        self.assembled_text_hasher.update(txt.as_bytes());
                    }
                }
            }
            Some("tool_use") => {
                if let Some(idx) = index_opt {
                    self.active_tool_indices.insert(idx);
                }
                if let Some(id) = block
                    .get("id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    if self.tool_call_ids_seen.insert(id.to_string()) {
                        self.extracted_tool_call_count += 1;
                    }
                } else {
                    self.extracted_tool_call_count += 1;
                }
            }
            _ => {}
        }
    }

    fn process_non_streaming_json(&mut self, json_bytes: &[u8]) {
        let Ok(doc) = parse_wire_json_bounded(json_bytes, 32_768) else {
            return;
        };
        self.chunk_count += 1;
        if let Some(usage) = doc.get("usage") {
            if let Some(pt) = usage.get("input_tokens").and_then(|v| v.as_nonneg_i64()) {
                self.prompt_tokens = Some(pt);
            }
            if let Some(ct) = usage.get("output_tokens").and_then(|v| v.as_nonneg_i64()) {
                self.completion_tokens = Some(ct);
            }
        }
        if let Some(sr) = doc
            .get("stop_reason")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            self.finish_reason = Some(sr.nfc().collect());
        } else if doc.get("type").and_then(|v| v.as_str()) == Some("error")
            && self.finish_reason.is_none()
        {
            self.finish_reason = Some("error".to_string());
        }
        if let Some(content) = doc.get("content").and_then(|v| v.as_array()) {
            for (i, block) in content.iter().enumerate() {
                self.record_content_block(block, Some(i as i64));
            }
        }
    }

    fn process_sse_json_event(&mut self, json_bytes: &[u8]) {
        let Ok(doc) = parse_wire_json_bounded(json_bytes, 16_384) else {
            return;
        };
        let event_kind = doc
            .get("type")
            .and_then(|v| v.as_str())
            .or(self.current_event_type.as_deref())
            .unwrap_or("");

        if event_kind == "ping" {
            // Safe keepalive frame (`SPEC-ANTH-001(2)`): does not inflate chunk count
            return;
        }
        self.chunk_count += 1;

        match event_kind {
            "message_start" => {
                if let Some(msg) = doc.get("message") {
                    if let Some(usage) = msg.get("usage") {
                        if let Some(pt) = usage.get("input_tokens").and_then(|v| v.as_nonneg_i64()) {
                            self.prompt_tokens = Some(pt);
                        }
                        if self.completion_tokens.is_none() {
                            if let Some(ct) =
                                usage.get("output_tokens").and_then(|v| v.as_nonneg_i64())
                            {
                                self.completion_tokens = Some(ct);
                            }
                        }
                    }
                    if let Some(content) = msg.get("content").and_then(|v| v.as_array()) {
                        for (i, block) in content.iter().enumerate() {
                            self.record_content_block(block, Some(i as i64));
                        }
                    }
                }
            }
            "content_block_start" => {
                let idx_opt = doc.get("index").and_then(|v| v.as_nonneg_i64());
                if let Some(cb) = doc.get("content_block") {
                    self.record_content_block(cb, idx_opt);
                }
            }
            "content_block_delta" => {
                let idx_opt = doc.get("index").and_then(|v| v.as_nonneg_i64());
                if let Some(delta) = doc.get("delta") {
                    match delta.get("type").and_then(|v| v.as_str()) {
                        Some("text_delta") => {
                            if let Some(txt) = delta.get("text").and_then(|v| v.as_str()) {
                                self.assembled_text_hasher.update(txt.as_bytes());
                            }
                        }
                        Some("input_json_delta") => {
                            if let Some(pj) = delta.get("partial_json").and_then(|v| v.as_str()) {
                                self.tool_input_json_bytes =
                                    self.tool_input_json_bytes.saturating_add(pj.len() as u64);
                            }
                            if let Some(idx) = idx_opt {
                                if self.active_tool_indices.insert(idx) {
                                    self.extracted_tool_call_count += 1;
                                }
                            }
                        }
                        None => {
                            if let Some(txt) = delta.get("text").and_then(|v| v.as_str()) {
                                self.assembled_text_hasher.update(txt.as_bytes());
                            }
                        }
                        _ => {}
                    }
                }
            }
            "content_block_stop" => {
                if let Some(idx) = doc.get("index").and_then(|v| v.as_nonneg_i64()) {
                    self.active_tool_indices.remove(&idx);
                }
            }
            "message_delta" => {
                if let Some(delta) = doc.get("delta") {
                    if let Some(sr) = delta
                        .get("stop_reason")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                    {
                        self.finish_reason = Some(sr.nfc().collect());
                    }
                }
                if let Some(usage) = doc.get("usage") {
                    if let Some(ct) = usage.get("output_tokens").and_then(|v| v.as_nonneg_i64()) {
                        self.completion_tokens = Some(ct);
                    }
                    if let Some(pt) = usage.get("input_tokens").and_then(|v| v.as_nonneg_i64()) {
                        self.prompt_tokens = Some(pt);
                    }
                }
            }
            "message_stop" => {
                self.saw_message_stop = true;
            }
            "error" => {
                if self.finish_reason.is_none() {
                    self.finish_reason = Some("error".to_string());
                }
            }
            _ => {}
        }
    }

    fn process_sse_line(&mut self, line: &[u8]) {
        let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
        if trimmed.is_empty() {
            self.current_event_type = None;
            return;
        }
        if trimmed.starts_with(b":") {
            return;
        }
        if let Some(rest) = trimmed.strip_prefix(b"event:") {
            let ev = rest.strip_prefix(b" ").unwrap_or(rest);
            if let Ok(s) = std::str::from_utf8(ev) {
                let name = s.trim();
                if !name.is_empty() {
                    self.current_event_type = Some(name.to_string());
                }
            }
        } else if let Some(rest) = trimmed.strip_prefix(b"data:") {
            let payload = rest.strip_prefix(b" ").unwrap_or(rest);
            if !payload.is_empty() {
                self.process_sse_json_event(payload);
            }
        }
    }
}

impl LlmResponseAccumulator for AnthropicResponseAccumulator {
    fn feed_bytes(&mut self, bytes: &[u8]) -> Result<(), String> {
        if !self.streaming {
            if self.non_stream_buf.len().saturating_add(bytes.len()) <= 4 * 1024 * 1024 {
                self.non_stream_buf.extend_from_slice(bytes);
            }
            return Ok(());
        }
        for &b in bytes {
            if b == b'\n' {
                let line = std::mem::take(&mut self.line_buf);
                self.process_sse_line(&line);
            } else {
                if self.line_buf.len() >= MAX_SSE_EVENT_FRAME_BYTES {
                    return Err(format!(
                        "Anthropic SSE frame exceeds {MAX_SSE_EVENT_FRAME_BYTES} bytes"
                    ));
                }
                self.line_buf.push(b);
            }
        }
        Ok(())
    }

    fn finish(mut self: Box<Self>) -> LlmStreamSummary {
        if !self.streaming && !self.non_stream_buf.is_empty() {
            let buf = std::mem::take(&mut self.non_stream_buf);
            self.process_non_streaming_json(&buf);
        } else if !self.line_buf.is_empty() {
            let line = std::mem::take(&mut self.line_buf);
            self.process_sse_line(&line);
        }
        let _ = (self.saw_message_stop, self.tool_input_json_bytes);
        LlmStreamSummary {
            assembled_text_sha256: hex::encode(self.assembled_text_hasher.finalize()),
            chunk_count: self.chunk_count,
            extracted_tool_call_count: self.extracted_tool_call_count,
            prompt_tokens: self.prompt_tokens,
            completion_tokens: self.completion_tokens,
            finish_reason: self.finish_reason,
        }
    }
}

/// Multi-protocol wire adapter dispatching OpenAI (`/v1/chat/completions`, `/v1/responses`)
/// and Anthropic Messages (`/v1/messages`) behind `UpstreamLlmWireAdapter` (`SPEC-ANTH-001`).
pub struct MultiProtocolLlmWireAdapter;

impl UpstreamLlmWireAdapter for MultiProtocolLlmWireAdapter {
    fn adapter_name(&self) -> &'static str {
        "multi_protocol_llm_wire_adapter"
    }

    fn supports_endpoint(&self, endpoint_path: &str) -> Option<ProviderWireFormat> {
        AnthropicMessagesWireAdapter
            .supports_endpoint(endpoint_path)
            .or_else(|| OpenAiWireAdapter.supports_endpoint(endpoint_path))
    }

    fn inspect_request(
        &self,
        endpoint_path: &str,
        body: &[u8],
    ) -> Result<ParsedLlmRequestMeta, String> {
        if AnthropicMessagesWireAdapter
            .supports_endpoint(endpoint_path)
            .is_some()
        {
            AnthropicMessagesWireAdapter.inspect_request(endpoint_path, body)
        } else {
            OpenAiWireAdapter.inspect_request(endpoint_path, body)
        }
    }

    fn new_response_accumulator(
        &self,
        wire_format: ProviderWireFormat,
        streaming: bool,
    ) -> Box<dyn LlmResponseAccumulator> {
        match wire_format {
            ProviderWireFormat::AnthropicMessages => {
                AnthropicMessagesWireAdapter.new_response_accumulator(wire_format, streaming)
            }
            ProviderWireFormat::OpenAiChatCompletions | ProviderWireFormat::OpenAiResponses => {
                OpenAiWireAdapter.new_response_accumulator(wire_format, streaming)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Live Upstream HTTP/SSE Proxy Execution (`SPEC-WRAP-004`, `SPEC-STREAM-001..002`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LlmProxyOutcome {
    pub request_seq: i64,
    pub completion_seq: Option<i64>,
    pub http_status: u16,
    pub stream_status: String,
    pub stream_bytes: i64,
    pub forwarded_to_guest_bytes: i64,
    pub stream_raw_sha256: String,
    pub forwarded_to_guest_sha256: String,
}

/// Strictly validates and whitelists upstream `Content-Type` values before emitting guest
/// response headers: rejects CR/LF/CTL bytes and maps media types to safe static literals.
pub(crate) fn sanitize_upstream_content_type(raw: &str) -> Result<&'static str, String> {
    if raw
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7F)
    {
        return Err(
            "UPSTREAM_HEADER_INJECTION: upstream Content-Type contains forbidden CR/LF/control bytes"
                .to_string(),
        );
    }
    let essence = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let safe = match essence.as_str() {
        "text/event-stream" => "text/event-stream",
        "application/json" | "application/problem+json" => "application/json",
        "text/plain" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    };
    Ok(safe)
}

/// Sliding-overlap stream redactor for non-2xx upstream responses: replaces every occurrence of
/// `secret` (even split across arbitrary TCP/chunk boundaries) with equal-length `*` bytes so
/// host credentials can never leak to guests and `forwarded_to_guest_bytes <= stream_bytes` holds.
pub(crate) struct StreamingSecretRedactor {
    secret: Vec<u8>,
    pending: Vec<u8>,
}

impl StreamingSecretRedactor {
    pub(crate) fn new(secret: &[u8]) -> Self {
        Self {
            secret: secret.to_vec(),
            pending: Vec::with_capacity(secret.len().saturating_mul(2)),
        }
    }

    fn redact_in_place(buf: &mut [u8], secret: &[u8]) {
        let slen = secret.len();
        if slen == 0 || buf.len() < slen {
            return;
        }
        let mut i = 0usize;
        while i + slen <= buf.len() {
            if &buf[i..i + slen] == secret {
                for b in &mut buf[i..i + slen] {
                    *b = b'*';
                }
                i += slen;
            } else {
                i += 1;
            }
        }
    }

    pub(crate) fn push_chunk(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.secret.is_empty() {
            return chunk.to_vec();
        }
        self.pending.extend_from_slice(chunk);
        Self::redact_in_place(&mut self.pending, &self.secret);
        let keep = (self.secret.len() - 1).min(self.pending.len());
        let emit_len = self.pending.len() - keep;
        if emit_len == 0 {
            return Vec::new();
        }
        let out = self.pending[..emit_len].to_vec();
        self.pending.drain(..emit_len);
        out
    }

    pub(crate) fn finish(&mut self) -> Vec<u8> {
        if !self.secret.is_empty() {
            Self::redact_in_place(&mut self.pending, &self.secret);
        }
        std::mem::take(&mut self.pending)
    }
}

impl Drop for StreamingSecretRedactor {
    fn drop(&mut self) {
        zeroize_bytes_volatile(&mut self.secret);
        zeroize_bytes_volatile(&mut self.pending);
    }
}

fn read_upstream_response_headers<R: Read + ?Sized>(
    up: &mut R,
    gate_open: &AtomicBool,
    deadline: Instant,
) -> Result<(u16, &'static str, bool, Option<usize>, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if !gate_open.load(Ordering::Acquire) {
            return Err("BROKER_GATE_CLOSED_DURING_HEADERS".to_string());
        }
        if Instant::now() >= deadline {
            return Err("upstream response headers timed out".to_string());
        }
        if buf.len() >= MAX_UPSTREAM_RESPONSE_HEADER_BYTES {
            return Err("upstream response headers exceed 16 KiB".to_string());
        }
        let max_read = (MAX_UPSTREAM_RESPONSE_HEADER_BYTES - buf.len()).min(tmp.len());
        match up.read(&mut tmp[..max_read]) {
            Ok(0) => return Err("upstream closed before sending HTTP response headers".to_string()),
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                if !gate_open.load(Ordering::Acquire) {
                    return Err("BROKER_GATE_CLOSED_DURING_HEADERS".to_string());
                }
                if Instant::now() >= deadline {
                    return Err("upstream response headers timed out".to_string());
                }
                continue;
            }
            Err(e) => return Err(format!("upstream header read error: {e}")),
        }
    };

    let hdr_str = std::str::from_utf8(&buf[..header_end - 4])
        .map_err(|_| "upstream response headers not UTF-8".to_string())?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "missing upstream HTTP status line".to_string())?;
    if status_line
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7F)
    {
        return Err("upstream HTTP status line contains forbidden CR/LF/control bytes".to_string());
    }
    let mut parts = status_line.split_whitespace();
    let _ver = parts
        .next()
        .ok_or_else(|| "missing upstream HTTP version".to_string())?;
    let code_str = parts
        .next()
        .ok_or_else(|| "missing upstream HTTP status code".to_string())?;
    let status_code = code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid upstream HTTP status code '{code_str}'"))?;

    let mut raw_content_type = "application/json".to_string();
    let mut is_chunked = false;
    let mut content_length = None;
    for line in lines {
        if line
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || (b < 0x20 && b != b'\t') || b == 0x7F)
        {
            return Err(
                "UPSTREAM_HEADER_INJECTION: upstream response header contains forbidden CR/LF/control bytes"
                    .to_string(),
            );
        }
        if let Some((k, v)) = line.split_once(':') {
            let lk = k.trim().to_ascii_lowercase();
            let tv = v.trim();
            if lk == "content-type" {
                raw_content_type = tv.to_string();
            } else if lk == "transfer-encoding" && tv.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            } else if lk == "content-length" {
                if let Ok(cl) = tv.parse::<usize>() {
                    content_length = Some(cl);
                }
            }
        }
    }
    let content_type = sanitize_upstream_content_type(&raw_content_type)?;
    let leftover = buf[header_end..].to_vec();
    Ok((status_code, content_type, is_chunked, content_length, leftover))
}

/// Writes `slice` to `guest`, returning `(exact_bytes_written, guest_aborted)`.
fn write_to_guest_tracking<W: Write>(guest: &mut W, slice: &[u8]) -> (usize, bool) {
    let mut written = 0usize;
    while written < slice.len() {
        match guest.write(&slice[written..]) {
            Ok(0) => return (written, true),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return (written, true),
        }
    }
    if guest.flush().is_err() {
        return (written, true);
    }
    (written, false)
}

/// Incrementally streams an RFC 9112 `Transfer-Encoding: chunked` upstream body, checking the
/// live `gate_open` flag per read/slice, strictly validating trailing `\r\n` after every chunk,
/// requiring the final zero-chunk terminator (`0\r\n...\r\n`), and forcing `UPSTREAM_ERROR` on
/// every non-clean termination so truncated responses never seal as `COMPLETED`.
#[cfg(test)]
pub(crate) fn stream_upstream_chunked_body<R, F>(
    up_stream: &mut R,
    leftover: Vec<u8>,
    gate_open: &AtomicBool,
    stream_status: &mut String,
    on_slice: F,
) where
    R: Read + ?Sized,
    F: FnMut(&[u8], &mut String) -> bool,
{
    stream_upstream_chunked_body_with_timeout(
        up_stream,
        leftover,
        gate_open,
        Duration::from_secs(15),
        stream_status,
        on_slice,
    );
}

pub(crate) fn stream_upstream_chunked_body_with_timeout<R, F>(
    up_stream: &mut R,
    leftover: Vec<u8>,
    gate_open: &AtomicBool,
    idle_timeout: Duration,
    stream_status: &mut String,
    mut on_slice: F,
) where
    R: Read + ?Sized,
    F: FnMut(&[u8], &mut String) -> bool,
{
    let mut cbuf = leftover;
    let mut cpos = 0usize;
    let mut tmp = [0u8; 4096];
    let mut saw_clean_zero_terminator = false;
    let mut last_read = Instant::now();

    'chunk_loop: loop {
        if !gate_open.load(Ordering::Acquire) {
            *stream_status = "CLIENT_ABORTED".to_string();
            break 'chunk_loop;
        }
        if cpos > 0 {
            cbuf.drain(..cpos);
            cpos = 0;
        }
        // Find chunk size line \r\n (bounded to MAX_UPSTREAM_CHUNK_LINE_BYTES)
        let line_end = loop {
            if !gate_open.load(Ordering::Acquire) {
                *stream_status = "CLIENT_ABORTED".to_string();
                break 'chunk_loop;
            }
            if let Some(rel) = cbuf[cpos..].windows(2).position(|w| w == b"\r\n") {
                break cpos + rel;
            }
            if cbuf.len() - cpos > MAX_UPSTREAM_CHUNK_LINE_BYTES {
                *stream_status = "BOUNDED_CAP_EXCEEDED".to_string();
                break 'chunk_loop;
            }
            match up_stream.read(&mut tmp) {
                Ok(0) => {
                    *stream_status = "UPSTREAM_ERROR".to_string();
                    break 'chunk_loop;
                }
                Ok(n) => {
                    last_read = Instant::now();
                    cbuf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                    if !gate_open.load(Ordering::Acquire) {
                        *stream_status = "CLIENT_ABORTED".to_string();
                        break 'chunk_loop;
                    }
                    if last_read.elapsed() >= idle_timeout {
                        *stream_status = "TIMEOUT".to_string();
                        break 'chunk_loop;
                    }
                    continue;
                }
                Err(_) => {
                    *stream_status = "UPSTREAM_ERROR".to_string();
                    break 'chunk_loop;
                }
            }
        };
        let size_line = std::str::from_utf8(&cbuf[cpos..line_end])
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if size_line.is_empty() || !size_line.bytes().all(|b| b.is_ascii_hexdigit()) {
            *stream_status = "UPSTREAM_ERROR".to_string();
            break 'chunk_loop;
        }
        let Ok(chunk_len) = usize::from_str_radix(size_line, 16) else {
            *stream_status = "UPSTREAM_ERROR".to_string();
            break 'chunk_loop;
        };
        cpos = line_end + 2;
        if chunk_len == 0 {
            // Require clean final CRLF terminator after `0\r\n` (empty trailer `\r\n`, or bounded
            // trailer headers ending in `\r\n\r\n`).
            let mut trailer_bytes_seen = 0usize;
            loop {
                if !gate_open.load(Ordering::Acquire) {
                    *stream_status = "CLIENT_ABORTED".to_string();
                    break 'chunk_loop;
                }
                if cbuf.len() - cpos >= 2 && &cbuf[cpos..cpos + 2] == b"\r\n" {
                    saw_clean_zero_terminator = true;
                    break 'chunk_loop;
                }
                if let Some(rel) = cbuf[cpos..].windows(4).position(|w| w == b"\r\n\r\n") {
                    if trailer_bytes_seen.saturating_add(rel + 4) <= MAX_UPSTREAM_CHUNK_LINE_BYTES {
                        saw_clean_zero_terminator = true;
                    } else {
                        *stream_status = "BOUNDED_CAP_EXCEEDED".to_string();
                    }
                    break 'chunk_loop;
                }
                if cbuf.len() - cpos > MAX_UPSTREAM_CHUNK_LINE_BYTES {
                    *stream_status = "BOUNDED_CAP_EXCEEDED".to_string();
                    break 'chunk_loop;
                }
                match up_stream.read(&mut tmp) {
                    Ok(0) => {
                        *stream_status = "UPSTREAM_ERROR".to_string();
                        break 'chunk_loop;
                    }
                    Ok(n) => {
                        last_read = Instant::now();
                        trailer_bytes_seen = trailer_bytes_seen.saturating_add(n);
                        cbuf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        if !gate_open.load(Ordering::Acquire) {
                            *stream_status = "CLIENT_ABORTED".to_string();
                            break 'chunk_loop;
                        }
                        if last_read.elapsed() >= idle_timeout {
                            *stream_status = "TIMEOUT".to_string();
                            break 'chunk_loop;
                        }
                        continue;
                    }
                    Err(_) => {
                        *stream_status = "UPSTREAM_ERROR".to_string();
                        break 'chunk_loop;
                    }
                }
            }
        }

        let mut remaining = chunk_len;
        while remaining > 0 {
            if !gate_open.load(Ordering::Acquire) {
                *stream_status = "CLIENT_ABORTED".to_string();
                break 'chunk_loop;
            }
            if cpos < cbuf.len() {
                let avail = (cbuf.len() - cpos).min(remaining);
                if !on_slice(&cbuf[cpos..cpos + avail], stream_status) {
                    break 'chunk_loop;
                }
                cpos += avail;
                remaining -= avail;
            } else {
                cbuf.clear();
                cpos = 0;
                match up_stream.read(&mut tmp) {
                    Ok(0) => {
                        *stream_status = "UPSTREAM_ERROR".to_string();
                        break 'chunk_loop;
                    }
                    Ok(n) => {
                        last_read = Instant::now();
                        cbuf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                        ) =>
                    {
                        if !gate_open.load(Ordering::Acquire) {
                            *stream_status = "CLIENT_ABORTED".to_string();
                            break 'chunk_loop;
                        }
                        if last_read.elapsed() >= idle_timeout {
                            *stream_status = "TIMEOUT".to_string();
                            break 'chunk_loop;
                        }
                        continue;
                    }
                    Err(_) => {
                        *stream_status = "UPSTREAM_ERROR".to_string();
                        break 'chunk_loop;
                    }
                }
            }
        }

        // Strictly read and validate trailing \r\n after chunk payload
        while cbuf.len() - cpos < 2 {
            if !gate_open.load(Ordering::Acquire) {
                *stream_status = "CLIENT_ABORTED".to_string();
                break 'chunk_loop;
            }
            match up_stream.read(&mut tmp) {
                Ok(0) => {
                    *stream_status = "UPSTREAM_ERROR".to_string();
                    break 'chunk_loop;
                }
                Ok(n) => {
                    last_read = Instant::now();
                    cbuf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                    if !gate_open.load(Ordering::Acquire) {
                        *stream_status = "CLIENT_ABORTED".to_string();
                        break 'chunk_loop;
                    }
                    if last_read.elapsed() >= idle_timeout {
                        *stream_status = "TIMEOUT".to_string();
                        break 'chunk_loop;
                    }
                    continue;
                }
                Err(_) => {
                    *stream_status = "UPSTREAM_ERROR".to_string();
                    break 'chunk_loop;
                }
            }
        }
        if &cbuf[cpos..cpos + 2] != b"\r\n" {
            *stream_status = "UPSTREAM_ERROR".to_string();
            break 'chunk_loop;
        }
        cpos += 2;
        if cpos == cbuf.len() {
            cbuf.clear();
            cpos = 0;
        }
    }

    if !saw_clean_zero_terminator && stream_status == "COMPLETED" {
        *stream_status = "UPSTREAM_ERROR".to_string();
    }
}

/// Executes a full V2 streaming LLM proxy exchange (`SPEC-WRAP-004`, `SPEC-STREAM-001`,
/// `SPEC-STREAM-002`):
/// 1. Validates dummy bearer token (constant-time) and strips guest `Authorization` header.
/// 2. Hashes raw request body (and optionally stages blob) STRICTLY BEFORE reading real host API key.
/// 3. Increments `barrier.in_flight_llm_streams` and durably commits `LLM_REQUEST_RECORDED` BEFORE
///    connecting/transmitting a single byte to upstream (failing closed `503` on custody error).
/// 4. Connects to policy-locked upstream with connect-time SSRF IP filter + OpenSSL 3 TLS 1.2+,
///    injects host-only `Authorization: Bearer <real_secret>`, and refuses any `3xx` redirect.
/// 5. Checks `gate_open` before connect, before upstream write, and per streamed slice, aborting
///    immediately if the broker gate closes mid-request.
/// 6. Passes SSE/response chunks live to `guest` while updating `stream_raw_sha256`/`stream_bytes`
///    and `forwarded_to_guest_sha256`/`forwarded_to_guest_bytes` (`forwarded <= stream`).
/// 7. Deterministically seals `LLM_STREAM_COMPLETED` on EVERY terminal outcome before releasing
///    the stream barrier; if sealing fails, invokes `on_seal_failure` and locks the barrier closed.
#[allow(clippy::too_many_arguments)]
pub fn execute_live_llm_proxy_request<W, F>(
    req: &StrictHttp11Request,
    peer: &VerifiedSlotPeer,
    call_id: &str,
    expected_dummy_token: &str,
    real_upstream_api_key: &str,
    policy: &UpstreamEndpointPolicy,
    adapter: &dyn UpstreamLlmWireAdapter,
    taint_active: bool,
    taint_source_seqs: &[i64],
    broker_signer: &DomainSigner,
    sink: &Arc<Mutex<LiveEvidenceSinkV2>>,
    barrier: &SlotStreamBarrier,
    gate_open: &AtomicBool,
    guest: &mut W,
    on_seal_failure: F,
) -> Result<LlmProxyOutcome, (u16, String)>
where
    W: Write,
    F: FnOnce(),
{
    // 1. Validate allowlisted path and method
    if req.method != "POST" {
        return Err((405, "Method Not Allowed: POST required".to_string()));
    }
    if !policy.allowed_endpoint_paths.contains(&req.path) {
        return Err((
            403,
            format!("SPEC-STREAM-001: endpoint '{}' not in policy allowlist", req.path),
        ));
    }

    // 2. Constant-time slot-scoped dummy token verification (`SPEC-WRAP-004`, `SPEC-ANTH-001(1)`)
    // All guest credential headers (`x-api-key`, `Authorization`, `Proxy-Authorization`) are
    // stripped when outbound headers are reconstructed from scratch below.
    let auth_headers: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str())
        .collect();
    let x_api_key_headers: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k == "x-api-key")
        .map(|(_, v)| v.as_str())
        .collect();

    if req.path == "/v1/messages" {
        if auth_headers.is_empty() && x_api_key_headers.is_empty() {
            return Err((
                403,
                "missing slot-scoped dummy x-api-key or Authorization bearer token".to_string(),
            ));
        }
        for hdr in &x_api_key_headers {
            if !ct_eq_bytes(hdr.as_bytes(), expected_dummy_token.as_bytes()) {
                return Err((403, "invalid or revoked slot dummy x-api-key token".to_string()));
            }
        }
        for hdr in &auth_headers {
            let provided_tok = hdr
                .strip_prefix("Bearer ")
                .ok_or_else(|| (403, "Authorization header must use Bearer scheme".to_string()))?;
            if !ct_eq_bytes(provided_tok.as_bytes(), expected_dummy_token.as_bytes()) {
                return Err((403, "invalid or revoked slot dummy bearer token".to_string()));
            }
        }
    } else {
        if auth_headers.is_empty() {
            return Err((
                403,
                "missing slot-scoped dummy Authorization bearer token".to_string(),
            ));
        }
        for hdr in &auth_headers {
            let provided_tok = hdr
                .strip_prefix("Bearer ")
                .ok_or_else(|| (403, "Authorization header must use Bearer scheme".to_string()))?;
            if !ct_eq_bytes(provided_tok.as_bytes(), expected_dummy_token.as_bytes()) {
                return Err((403, "invalid or revoked slot dummy bearer token".to_string()));
            }
        }
        for hdr in &x_api_key_headers {
            if !ct_eq_bytes(hdr.as_bytes(), expected_dummy_token.as_bytes()) {
                return Err((403, "invalid or revoked slot dummy x-api-key token".to_string()));
            }
        }
    }
    // Dummy token is now verified and NEVER forwarded upstream!

    // 3. Parse wire metadata (float-tolerant, duplicate-key rejecting!) via pluggable adapter
    if contains_header_ctl(&policy.host)
        || contains_header_ctl(&policy.base_path_prefix)
        || contains_header_ctl(real_upstream_api_key)
    {
        return Err((
            500,
            "SPEC-STREAM-001: upstream policy or secret contains forbidden CR/LF/control bytes"
                .to_string(),
        ));
    }
    let req_meta = adapter
        .inspect_request(&req.path, &req.body)
        .map_err(|e| (400, e))?;

    let (anthropic_version_opt, anthropic_beta_opt) =
        if req_meta.provider_wire_format == ProviderWireFormat::AnthropicMessages {
            let ver_hdrs: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| k == "anthropic-version")
                .map(|(_, v)| v.as_str())
                .collect();
            if ver_hdrs.len() > 1 {
                return Err((
                    400,
                    "SPEC-ANTH-001: duplicate anthropic-version headers rejected".to_string(),
                ));
            }
            let beta_hdrs: Vec<&str> = req
                .headers
                .iter()
                .filter(|(k, _)| k == "anthropic-beta")
                .map(|(_, v)| v.as_str())
                .collect();
            if beta_hdrs.len() > 1 {
                return Err((
                    400,
                    "SPEC-ANTH-001: duplicate anthropic-beta headers rejected".to_string(),
                ));
            }
            let ver = validate_anthropic_version_header(ver_hdrs.first().copied())
                .map_err(|e| (400, e))?;
            let beta = validate_anthropic_beta_header(beta_hdrs.first().copied())
                .map_err(|e| (400, e))?;
            (Some(ver), beta)
        } else {
            (None, None)
        };

    // 4. Hash raw request body (and optionally stage blob) STRICTLY BEFORE reading real API key!
    let request_body_sha256 = hex::encode(Sha256::digest(&req.body));
    let request_bytes = req.body.len() as i64;

    // 5. Arm RAII InFlightStreamGuard (increments barrier BEFORE LLM_REQUEST_RECORDED & upstream
    //    egress; dropping unresolved — including on panic — locks barrier permanently & closes gate)
    let stream_guard = barrier
        .arm_in_flight_guard(on_seal_failure)
        .map_err(|e| (403, e))?;

    let request_seq = {
        let mut guard = sink.lock().unwrap();
        let mut payload = Vec::new();
        if policy.stage_request_blobs {
            match guard.stage_blob_durable(req.body.clone()) {
                Ok((_, blob_ref)) => {
                    payload.push(("blobs_present".to_string(), JcsValue::Array(vec![blob_ref])));
                }
                Err(e) => {
                    stream_guard.cancel_pre_egress();
                    let status = if e.contains("BLOB_SINGLE_TOO_LARGE") {
                        413
                    } else if e.contains("BLOB_BUDGET_EXCEEDED") {
                        507
                    } else {
                        503
                    };
                    return Err((status, format!("CUSTODY_BLOB_WRITE_FAILED: {e}")));
                }
            }
        }
        payload.extend([
            ("call_id".to_string(), JcsValue::String(call_id.to_string())),
            ("endpoint_path".to_string(), JcsValue::String(req.path.clone())),
            ("model".to_string(), JcsValue::String(req_meta.model.clone())),
            ("peer_cgroup_verified".to_string(), JcsValue::Bool(peer.peer_cgroup_verified)),
            ("peer_gid".to_string(), JcsValue::Integer(peer.peer_gid)),
            ("peer_pid".to_string(), JcsValue::Integer(peer.peer_pid)),
            ("peer_pidfd_verified".to_string(), JcsValue::Bool(peer.peer_pidfd_verified)),
            ("peer_uid".to_string(), JcsValue::Integer(peer.peer_uid)),
            ("prompt_taint_active".to_string(), JcsValue::Bool(taint_active)),
            ("provider_wire_format".to_string(), JcsValue::String(req_meta.provider_wire_format.as_str().to_string())),
            ("record_kind".to_string(), JcsValue::String("llm_request".to_string())),
            ("request_body_sha256".to_string(), JcsValue::String(request_body_sha256)),
            ("request_bytes".to_string(), JcsValue::Integer(request_bytes)),
            ("streaming".to_string(), JcsValue::Bool(req_meta.streaming)),
            (
                "taint_source_seqs".to_string(),
                JcsValue::Array(taint_source_seqs.iter().map(|&s| JcsValue::Integer(s)).collect()),
            ),
        ]);
        match guard.append_signed_event_durable(
            broker_signer,
            EventType::LlmRequestRecorded,
            payload,
        ) {
            Ok((seq, _)) => seq,
            Err(e) => {
                // Fail closed BEFORE transmitting first upstream byte (`SPEC-STREAM-002(1)`)
                stream_guard.cancel_pre_egress();
                return Err((503, format!("PRE_EGRESS_CUSTODY_FAILED: {e}")));
            }
        }
    };

    // Helper closure to seal LLM_STREAM_COMPLETED deterministically on EVERY exit path
    let start_instant = Instant::now();
    let seal_completion = |http_status: u16,
                           stream_status: &str,
                           stream_raw_sha256: String,
                           stream_bytes: i64,
                           forwarded_to_guest_sha256: String,
                           forwarded_to_guest_bytes: i64,
                           summary: LlmStreamSummary,
                           ttft_mono_ms: i64|
     -> Result<i64, String> {
        let duration_mono_ms = start_instant.elapsed().as_millis() as i64;
        let payload = vec![
            (
                "assembled_text_sha256".to_string(),
                JcsValue::String(summary.assembled_text_sha256),
            ),
            ("call_id".to_string(), JcsValue::String(call_id.to_string())),
            ("chunk_count".to_string(), JcsValue::Integer(summary.chunk_count)),
            (
                "completion_tokens".to_string(),
                summary
                    .completion_tokens
                    .map(JcsValue::Integer)
                    .unwrap_or(JcsValue::Null),
            ),
            ("duration_mono_ms".to_string(), JcsValue::Integer(duration_mono_ms)),
            (
                "extracted_tool_call_count".to_string(),
                JcsValue::Integer(summary.extracted_tool_call_count),
            ),
            (
                "finish_reason".to_string(),
                summary
                    .finish_reason
                    .map(JcsValue::String)
                    .unwrap_or(JcsValue::Null),
            ),
            (
                "forwarded_to_guest_bytes".to_string(),
                JcsValue::Integer(forwarded_to_guest_bytes),
            ),
            (
                "forwarded_to_guest_sha256".to_string(),
                JcsValue::String(forwarded_to_guest_sha256),
            ),
            ("http_status".to_string(), JcsValue::Integer(http_status as i64)),
            (
                "prompt_tokens".to_string(),
                summary
                    .prompt_tokens
                    .map(JcsValue::Integer)
                    .unwrap_or(JcsValue::Null),
            ),
            (
                "record_kind".to_string(),
                JcsValue::String("llm_stream_complete".to_string()),
            ),
            ("request_seq".to_string(), JcsValue::Integer(request_seq)),
            ("stream_bytes".to_string(), JcsValue::Integer(stream_bytes)),
            ("stream_raw_sha256".to_string(), JcsValue::String(stream_raw_sha256)),
            (
                "stream_status".to_string(),
                JcsValue::String(stream_status.to_string()),
            ),
            ("ttft_mono_ms".to_string(), JcsValue::Integer(ttft_mono_ms)),
        ];
        let mut guard = sink.lock().unwrap();
        guard
            .append_signed_event_durable(broker_signer, EventType::LlmStreamCompleted, payload)
            .map(|(seq, _)| seq)
    };

    let empty_sha = hex::encode(Sha256::digest(b""));
    let empty_summary = LlmStreamSummary {
        assembled_text_sha256: empty_sha.clone(),
        chunk_count: 0,
        extracted_tool_call_count: 0,
        prompt_tokens: None,
        completion_tokens: None,
        finish_reason: None,
    };

    // 6. Re-check live gate_open BEFORE connecting upstream (close gate revocation race)
    if !gate_open.load(Ordering::Acquire) {
        let seal_res = seal_completion(
            403,
            "CLIENT_ABORTED",
            empty_sha.clone(),
            0,
            empty_sha.clone(),
            0,
            empty_summary,
            0,
        );
        if let Ok(cseq) = seal_res {
            stream_guard.complete_after_durable_seal(cseq);
        } else {
            drop(stream_guard);
        }
        return Err((403, "BROKER_GATE_CLOSED_BEFORE_CONNECT".to_string()));
    }

    // Connect to policy-locked upstream with SSRF IP filtering & TLS 1.2+
    let (_, mut up_stream) = match connect_policy_locked_upstream(policy) {
        Ok(conn) => conn,
        Err(e) => {
            // Scrub any accidental key echo (never present here, defense-in-depth)
            let safe_err = e.replace(real_upstream_api_key, "[REDACTED]");
            let seal_res = seal_completion(
                502,
                "UPSTREAM_ERROR",
                empty_sha.clone(),
                0,
                empty_sha.clone(),
                0,
                empty_summary,
                0,
            );
            if let Ok(cseq) = seal_res {
                stream_guard.complete_after_durable_seal(cseq);
            } else {
                drop(stream_guard);
            }
            return Err((502, safe_err));
        }
    };

    // 7. Re-check live gate_open BEFORE formatting or writing real API key to upstream socket
    if !gate_open.load(Ordering::Acquire) {
        drop(up_stream);
        let seal_res = seal_completion(
            403,
            "CLIENT_ABORTED",
            empty_sha.clone(),
            0,
            empty_sha.clone(),
            0,
            empty_summary,
            0,
        );
        if let Ok(cseq) = seal_res {
            stream_guard.complete_after_durable_seal(cseq);
        } else {
            drop(stream_guard);
        }
        return Err((403, "BROKER_GATE_CLOSED_BEFORE_UPSTREAM_WRITE".to_string()));
    }

    // Reconstruct outbound HTTP/1.1 request strictly from scratch (ZERO raw guest headers
    //    forwarded: no guest Authorization, Proxy-Authorization, Connection, Transfer-Encoding,
    //    or arbitrary headers), injecting REAL host-only API key strictly on egress, coalescing
    //    small bodies (<= 256 KiB) into one write_all to avoid split-record TLS RSTs, and
    //    volatile-zeroizing the transient credential buffer with a SeqCst compiler fence.
    let full_target = format!("{}{}", policy.base_path_prefix, req.path);
    let host_hdr = if (policy.scheme == UpstreamScheme::Https && policy.port == 443)
        || (policy.scheme == UpstreamScheme::Http && policy.port == 80)
    {
        policy.host.clone()
    } else {
        format!("{}:{}", policy.host, policy.port)
    };
    let mut outbound_hdr = match req_meta.provider_wire_format {
        ProviderWireFormat::AnthropicMessages => {
            let ver = anthropic_version_opt
                .as_deref()
                .unwrap_or(DEFAULT_ANTHROPIC_VERSION);
            let mut h = format!(
                "POST {full_target} HTTP/1.1\r\nHost: {host_hdr}\r\nx-api-key: {real_upstream_api_key}\r\nanthropic-version: {ver}\r\n"
            );
            if let Some(ref beta) = anthropic_beta_opt {
                h.push_str(&format!("anthropic-beta: {beta}\r\n"));
            }
            h.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                req.body.len()
            ));
            h.into_bytes()
        }
        ProviderWireFormat::OpenAiChatCompletions | ProviderWireFormat::OpenAiResponses => format!(
            "POST {full_target} HTTP/1.1\r\nHost: {host_hdr}\r\nAuthorization: Bearer {real_upstream_api_key}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            req.body.len()
        )
        .into_bytes(),
    };

    let send_res = if req.body.len() <= COALESCE_OUTBOUND_BODY_MAX_BYTES {
        let mut combined = Vec::with_capacity(outbound_hdr.len() + req.body.len());
        combined.extend_from_slice(&outbound_hdr);
        combined.extend_from_slice(&req.body);
        zeroize_bytes_volatile(&mut outbound_hdr);
        let r = up_stream.write_all(&combined).and_then(|_| up_stream.flush());
        zeroize_bytes_volatile(&mut combined);
        r
    } else {
        let r = up_stream
            .write_all(&outbound_hdr)
            .and_then(|_| up_stream.write_all(&req.body))
            .and_then(|_| up_stream.flush());
        zeroize_bytes_volatile(&mut outbound_hdr);
        r
    };
    drop(outbound_hdr);

    if let Err(e) = send_res {
        drop(up_stream);
        let safe_err = format!("upstream write failed: {e}").replace(real_upstream_api_key, "[REDACTED]");
        let seal_res = seal_completion(
            502,
            "UPSTREAM_ERROR",
            empty_sha.clone(),
            0,
            empty_sha.clone(),
            0,
            empty_summary,
            0,
        );
        if let Ok(cseq) = seal_res {
            stream_guard.complete_after_durable_seal(cseq);
        } else {
            drop(stream_guard);
        }
        return Err((502, safe_err));
    }

    // 8. Read upstream response status & headers under wall-clock deadline; enforce ZERO HTTP 3xx redirects (`max_redirects = 0`)
    let hdr_deadline = Instant::now() + Duration::from_millis(policy.stream_timeout_ms.max(500));
    let (http_status, content_type, is_chunked, content_length, leftover) =
        match read_upstream_response_headers(&mut *up_stream, gate_open, hdr_deadline) {
            Ok(v) => v,
            Err(e) => {
                drop(up_stream);
                let (http_err, status_label) = if e.contains("BROKER_GATE_CLOSED") {
                    (403, "CLIENT_ABORTED")
                } else if e.contains("timed out") {
                    (502, "TIMEOUT")
                } else {
                    (502, "UPSTREAM_ERROR")
                };
                let seal_res = seal_completion(
                    http_err,
                    status_label,
                    empty_sha.clone(),
                    0,
                    empty_sha.clone(),
                    0,
                    empty_summary,
                    0,
                );
                if let Ok(cseq) = seal_res {
                    stream_guard.complete_after_durable_seal(cseq);
                } else {
                    drop(stream_guard);
                }
                return Err((http_err, e.replace(real_upstream_api_key, "[REDACTED]")));
            }
        };

    if (300..=399).contains(&http_status) {
        // SPEC-STREAM-001(3): NEVER follow redirects! Drop upstream socket immediately.
        drop(up_stream);
        let seal_res = seal_completion(
            http_status,
            "UPSTREAM_ERROR",
            empty_sha.clone(),
            0,
            empty_sha.clone(),
            0,
            empty_summary,
            0,
        );
        if let Ok(cseq) = seal_res {
            stream_guard.complete_after_durable_seal(cseq);
        } else {
            drop(stream_guard);
        }
        return Err((
            502,
            format!("SPEC-STREAM-001 UPSTREAM_REDIRECT_FORBIDDEN: upstream returned HTTP {http_status} (max_redirects=0)"),
        ));
    }

    // 9. Stream live to guest while computing dual streaming SHA-256 hashers
    let mut stream_raw_hasher = Sha256::new();
    let mut stream_bytes: i64 = 0;
    let mut forwarded_hasher = Sha256::new();
    let mut forwarded_to_guest_bytes: i64 = 0;
    let mut ttft_mono_ms: Option<i64> = None;
    let mut acc = adapter.new_response_accumulator(req_meta.provider_wire_format, req_meta.streaming);

    // Send response status & headers to guest immediately (zero full-response buffering!)
    // `content_type` is strictly whitelisted & CR/LF-free from `sanitize_upstream_content_type`.
    let is_2xx = (200..=299).contains(&http_status);
    let reason_phrase = if is_2xx { "OK" } else { "Error" };
    let guest_hdr = format!(
        "HTTP/1.1 {http_status} {reason_phrase}\r\nContent-Type: {content_type}\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n"
    );
    let (_, mut guest_aborted) = write_to_guest_tracking(guest, guest_hdr.as_bytes());

    let mut stream_status = if is_2xx {
        "COMPLETED".to_string()
    } else {
        "UPSTREAM_ERROR".to_string()
    };

    // On non-2xx responses (e.g., 401/429 echoing Authorization), stream-redact the host API key
    // with `(key_len - 1)` sliding overlap so the host key can NEVER reach the guest.
    let mut non2xx_redactor = if !is_2xx && !real_upstream_api_key.is_empty() {
        Some(StreamingSecretRedactor::new(real_upstream_api_key.as_bytes()))
    } else {
        None
    };

    // Process helper for decoded upstream body slices
    let mut handle_slice = |slice: &[u8],
                            guest_w: &mut W,
                            aborted: &mut bool,
                            status_out: &mut String|
     -> bool {
        if !gate_open.load(Ordering::Acquire) {
            *status_out = "CLIENT_ABORTED".to_string();
            return false;
        }
        if slice.is_empty() {
            return true;
        }
        if (stream_bytes as usize).saturating_add(slice.len()) > policy.max_stream_bytes {
            *status_out = "BOUNDED_CAP_EXCEEDED".to_string();
            return false;
        }
        if ttft_mono_ms.is_none() {
            ttft_mono_ms = Some(start_instant.elapsed().as_millis() as i64);
        }
        stream_raw_hasher.update(slice);
        stream_bytes += slice.len() as i64;

        let redacted_owned;
        let out_slice: &[u8] = if let Some(ref mut red) = non2xx_redactor {
            redacted_owned = red.push_chunk(slice);
            &redacted_owned
        } else {
            slice
        };

        if !out_slice.is_empty() {
            if acc.feed_bytes(out_slice).is_err() {
                *status_out = "BOUNDED_CAP_EXCEEDED".to_string();
                return false;
            }
            if !*aborted {
                let to_forward: &[u8] = if !is_2xx {
                    let rem = MAX_NON_2XX_GUEST_ERROR_BYTES
                        .saturating_sub(forwarded_to_guest_bytes as usize);
                    &out_slice[..out_slice.len().min(rem)]
                } else {
                    out_slice
                };
                if !to_forward.is_empty() {
                    let (nw, did_abort) = write_to_guest_tracking(guest_w, to_forward);
                    if nw > 0 {
                        forwarded_hasher.update(&to_forward[..nw]);
                        forwarded_to_guest_bytes += nw as i64;
                    }
                    if did_abort {
                        *aborted = true;
                        *status_out = "CLIENT_ABORTED".to_string();
                        return false;
                    }
                }
            } else {
                *status_out = "CLIENT_ABORTED".to_string();
                return false;
            }
        }
        true
    };

    let stream_idle_timeout = Duration::from_millis(policy.stream_timeout_ms.max(500));
    if is_chunked {
        stream_upstream_chunked_body_with_timeout(
            &mut *up_stream,
            leftover,
            gate_open,
            stream_idle_timeout,
            &mut stream_status,
            |slice, status_out| handle_slice(slice, guest, &mut guest_aborted, status_out),
        );
    } else {
        // Non-chunked (Content-Length or EOF-delimited SSE stream)
        let mut remaining_cl = content_length;
        let mut continue_streaming = true;
        let mut last_read = Instant::now();
        if let Some(cl) = remaining_cl {
            if cl > policy.max_stream_bytes {
                stream_status = "BOUNDED_CAP_EXCEEDED".to_string();
                continue_streaming = false;
            }
        }
        if continue_streaming && !leftover.is_empty() {
            let take = remaining_cl.map_or(leftover.len(), |r| r.min(leftover.len()));
            continue_streaming = handle_slice(
                &leftover[..take],
                guest,
                &mut guest_aborted,
                &mut stream_status,
            );
            if let Some(ref mut r) = remaining_cl {
                *r = r.saturating_sub(take);
            }
        }
        let mut tmp = [0u8; 4096];
        while continue_streaming {
            if !gate_open.load(Ordering::Acquire) {
                stream_status = "CLIENT_ABORTED".to_string();
                break;
            }
            if remaining_cl == Some(0) {
                break;
            }
            let max_r = remaining_cl.map_or(tmp.len(), |r| r.min(tmp.len()));
            match up_stream.read(&mut tmp[..max_r]) {
                Ok(0) => {
                    if let Some(rem) = remaining_cl {
                        if rem > 0 {
                            stream_status = "UPSTREAM_ERROR".to_string();
                        }
                    }
                    break;
                }
                Ok(n) => {
                    last_read = Instant::now();
                    continue_streaming = handle_slice(
                        &tmp[..n],
                        guest,
                        &mut guest_aborted,
                        &mut stream_status,
                    );
                    if let Some(ref mut r) = remaining_cl {
                        *r = r.saturating_sub(n);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                    if !gate_open.load(Ordering::Acquire) {
                        stream_status = "CLIENT_ABORTED".to_string();
                        break;
                    }
                    if last_read.elapsed() >= stream_idle_timeout {
                        stream_status = "TIMEOUT".to_string();
                        break;
                    }
                    continue;
                }
                Err(_) => {
                    stream_status = "UPSTREAM_ERROR".to_string();
                    break;
                }
            }
        }
    }

    // Flush any remaining overlap tail from the non-2xx secret redactor before closing
    drop(handle_slice);
    if let Some(ref mut red) = non2xx_redactor {
        let tail = red.finish();
        if !tail.is_empty()
            && !guest_aborted
            && gate_open.load(Ordering::Acquire)
            && stream_status != "BOUNDED_CAP_EXCEEDED"
        {
            if acc.feed_bytes(&tail).is_ok() {
                let rem = MAX_NON_2XX_GUEST_ERROR_BYTES
                    .saturating_sub(forwarded_to_guest_bytes as usize);
                let to_forward = &tail[..tail.len().min(rem)];
                if !to_forward.is_empty() {
                    let (nw, did_abort) = write_to_guest_tracking(guest, to_forward);
                    if nw > 0 {
                        forwarded_hasher.update(&to_forward[..nw]);
                        forwarded_to_guest_bytes += nw as i64;
                    }
                    if did_abort {
                        stream_status = "CLIENT_ABORTED".to_string();
                    }
                }
            } else {
                stream_status = "BOUNDED_CAP_EXCEEDED".to_string();
            }
        }
    }

    // Close upstream socket IMMEDIATELY on exit (especially CLIENT_ABORTED / BOUNDED_CAP_EXCEEDED)
    // so we never drain an unbounded upstream stream before sealing!
    drop(up_stream);

    let stream_raw_sha256 = hex::encode(stream_raw_hasher.finalize());
    let forwarded_to_guest_sha256 = hex::encode(forwarded_hasher.finalize());
    let summary = acc.finish();

    // 10. Deterministically seal LLM_STREAM_COMPLETED BEFORE releasing RAII barrier guard!
    let completion_seq = match seal_completion(
        http_status,
        &stream_status,
        stream_raw_sha256.clone(),
        stream_bytes,
        forwarded_to_guest_sha256.clone(),
        forwarded_to_guest_bytes,
        summary,
        ttft_mono_ms.unwrap_or(0),
    ) {
        Ok(cseq) => {
            stream_guard.complete_after_durable_seal(cseq);
            Some(cseq)
        }
        Err(_) => {
            // SPEC-STREAM-002(3): dropping stream_guard unresolved automatically locks barrier
            // permanently closed and invokes on_seal_failure() (close gate + revoke lease/token)!
            drop(stream_guard);
            None
        }
    };

    Ok(LlmProxyOutcome {
        request_seq,
        completion_seq,
        http_status,
        stream_status,
        stream_bytes,
        forwarded_to_guest_bytes,
        stream_raw_sha256,
        forwarded_to_guest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_time_ssrf_filter_blocks_private_loopback_imds_and_ipv4_mapped_ipv6() {
        let mut pol = UpstreamEndpointPolicy::pinned_local_http(
            "127.0.0.1:19999".parse().unwrap(),
            "ref",
        );
        pol.allow_local_upstream_endpoints = false;
        pol.pinned_local_endpoints.clear();

        for blocked in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "172.16.5.4:443",
            "192.168.1.10:443",
            "169.254.169.254:80",
            "100.64.0.1:443",
            "0.0.0.0:443",
            "[::1]:443",
            "[fe80::1]:443",
            "[fc00::1]:443",
            "[::ffff:127.0.0.1]:443",
            "[::ffff:169.254.169.254]:80",
        ] {
            let addr: SocketAddr = blocked.parse().unwrap();
            assert!(
                validate_resolved_egress_ip(addr, &pol).is_err(),
                "SSRF filter MUST block {blocked}"
            );
        }

        // Public IP passes
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        assert!(validate_resolved_egress_ip(pub_addr, &pol).is_ok());

        // Exact pinned local ip:port passes ONLY when allow_local_upstream_endpoints=true
        let pinned: SocketAddr = "127.0.0.1:18443".parse().unwrap();
        pol.allow_local_upstream_endpoints = true;
        pol.pinned_local_endpoints.insert(pinned);
        assert!(validate_resolved_egress_ip(pinned, &pol).is_ok());
        assert!(validate_resolved_egress_ip("127.0.0.1:18444".parse().unwrap(), &pol).is_err());
    }

    #[test]
    fn openai_wire_adapter_handles_floats_and_sse_extraction() {
        let adapter = OpenAiWireAdapter;
        let body = br#"{"model":"gpt-4o","temperature":0.7,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
        let meta = adapter.inspect_request("/v1/chat/completions", body).unwrap();
        assert_eq!(meta.model, "gpt-4o");
        assert!(meta.streaming);

        let mut acc = adapter.new_response_accumulator(meta.provider_wire_format, true);
        acc.feed_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n").unwrap();
        acc.feed_bytes(b"data: {\"choices\":[{\"delta\":{\"content\":\"lo\",\"tool_calls\":[{\"id\":\"tc_1\",\"function\":{\"name\":\"read\"}}]},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":5}}\n\n").unwrap();
        acc.feed_bytes(b"data: [DONE]\n\n").unwrap();
        let sum = acc.finish();
        assert_eq!(sum.assembled_text_sha256, hex::encode(Sha256::digest(b"Hello")));
        assert_eq!(sum.chunk_count, 2);
        assert_eq!(sum.extracted_tool_call_count, 1);
        assert_eq!(sum.prompt_tokens, Some(12));
        assert_eq!(sum.completion_tokens, Some(5));
        assert_eq!(sum.finish_reason.as_deref(), Some("tool_calls"));
    }

    #[test]
    fn anthropic_wire_adapter_parses_full_sse_lifecycle_and_non_streaming_json() {
        let adapter = MultiProtocolLlmWireAdapter;
        assert_eq!(
            adapter.supports_endpoint("/v1/messages"),
            Some(ProviderWireFormat::AnthropicMessages)
        );
        let req_body = br#"{"model":"anthropic-sonnet-4-5","max_tokens":256,"temperature":0.2,"stream":true,"system":"You are helpful.","messages":[{"role":"user","content":"Check workspace"}]}"#;
        let meta = adapter.inspect_request("/v1/messages", req_body).unwrap();
        assert_eq!(meta.provider_wire_format, ProviderWireFormat::AnthropicMessages);
        assert_eq!(meta.model, "anthropic-sonnet-4-5");
        assert!(meta.streaming);

        let mut acc = adapter.new_response_accumulator(meta.provider_wire_format, true);
        let sse_payload = concat!(
            "event: message_start\n",
            "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"anthropic-sonnet-4-5\",\"usage\":{\"input_tokens\":18,\"output_tokens\":1}}}\n\n",
            "event: ping\n",
            "data: {\"type\":\"ping\"}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Hel\"}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"lo!\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "event: content_block_start\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu_01\",\"name\":\"read_doc\",\"input\":{}}}\n\n",
            "event: content_block_delta\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\\\"a.md\\\"}\"}}\n\n",
            "event: content_block_stop\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "event: message_delta\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":27}}\n\n",
            "event: message_stop\n",
            "data: {\"type\":\"message_stop\"}\n\n"
        );
        acc.feed_bytes(sse_payload.as_bytes()).unwrap();
        let sum = acc.finish();
        assert_eq!(sum.assembled_text_sha256, hex::encode(Sha256::digest(b"Hello!")));
        assert_eq!(sum.chunk_count, 10); // 11 SSE events minus 1 ping keepalive
        assert_eq!(sum.extracted_tool_call_count, 1);
        assert_eq!(sum.prompt_tokens, Some(18));
        assert_eq!(sum.completion_tokens, Some(27));
        assert_eq!(sum.finish_reason.as_deref(), Some("tool_use"));

        // Non-streaming Anthropic JSON response
        let mut ns_acc =
            adapter.new_response_accumulator(ProviderWireFormat::AnthropicMessages, false);
        let ns_body = br#"{"id":"msg_02","type":"message","role":"assistant","content":[{"type":"text","text":"Summary ready."},{"type":"tool_use","id":"toolu_02","name":"echo","input":{"x":1}}],"stop_reason":"end_turn","usage":{"input_tokens":11,"output_tokens":7}}"#;
        ns_acc.feed_bytes(ns_body).unwrap();
        let ns_sum = ns_acc.finish();
        assert_eq!(
            ns_sum.assembled_text_sha256,
            hex::encode(Sha256::digest(b"Summary ready."))
        );
        assert_eq!(ns_sum.chunk_count, 1);
        assert_eq!(ns_sum.extracted_tool_call_count, 1);
        assert_eq!(ns_sum.prompt_tokens, Some(11));
        assert_eq!(ns_sum.completion_tokens, Some(7));
        assert_eq!(ns_sum.finish_reason.as_deref(), Some("end_turn"));

        // Header validation checks
        assert_eq!(validate_anthropic_version_header(None).unwrap(), "2023-06-01");
        assert_eq!(
            validate_anthropic_version_header(Some("2023-06-01")).unwrap(),
            "2023-06-01"
        );
        assert!(validate_anthropic_version_header(Some("2023-06-01\r\nX-Evil: 1")).is_err());
        assert!(validate_anthropic_version_header(Some("latest")).is_err());
        assert_eq!(
            validate_anthropic_beta_header(Some("prompt-caching-2024-07-31,tools-2024-04-04"))
                .unwrap()
                .as_deref(),
            Some("prompt-caching-2024-07-31,tools-2024-04-04")
        );
        assert!(validate_anthropic_beta_header(Some("bad beta;evil=1")).is_err());
    }

    #[test]
    fn anthropic_midstream_hold_aborts_silent_sse_stream_immediately() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let first_sent = Arc::new(AtomicBool::new(false));
        let first_sent_srv = Arc::clone(&first_sent);
        let srv_done = Arc::new(AtomicBool::new(false));
        let srv_done_bg = Arc::clone(&srv_done);

        let srv = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut req_buf = [0u8; 2048];
            let _ = s.read(&mut req_buf);
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = s.write_all(hdr.as_bytes());
            let first = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"PRE_HOLD_CHUNK\"}}\n\n";
            let frame = format!("{:x}\r\n{}\r\n", first.len(), first);
            let _ = s.write_all(frame.as_bytes());
            let _ = s.flush();
            first_sent_srv.store(true, Ordering::SeqCst);
            // Hold stream silently for 3 seconds (well past our <=100ms HOLD kill threshold!)
            for _ in 0..60 {
                if srv_done_bg.load(Ordering::Relaxed) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let late = "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"POST_HOLD_LEAK\"}}\n\n";
            let late_frame = format!("{:x}\r\n{}\r\n", late.len(), late);
            let _ = s.write_all(late_frame.as_bytes());
            let _ = s.write_all(b"0\r\n\r\n");
        });

        let gate_open = Arc::new(AtomicBool::new(true));
        let gate_killer = Arc::clone(&gate_open);
        let first_wait = Arc::clone(&first_sent);
        let killer = std::thread::spawn(move || {
            while !first_wait.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(10));
            }
            std::thread::sleep(Duration::from_millis(40));
            // Simulate instant HOLD transition mid-stream!
            gate_killer.store(false, Ordering::SeqCst);
        });

        let signer = DomainSigner::from_seed(
            "key-brk-anth-kill",
            acdcr_evidence::TrustDomain::BrokerGateway,
            [91u8; 32],
            false,
        );
        let builder = EvidenceLogBuilderV2::new_v3(
            "b-ak",
            "s-ak",
            "r-ak",
            "primary",
            "agent-ak",
            1_798_400_000_000,
        );
        let sink = Arc::new(Mutex::new(LiveEvidenceSinkV2::new(builder, None).unwrap()));
        let barrier = SlotStreamBarrier::new(250);
        let policy = UpstreamEndpointPolicy::pinned_local_http(addr, "env:ANTHROPIC_API_KEY");
        let req = StrictHttp11Request {
            method: "POST".to_string(),
            path: "/v1/messages".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![
                ("host".to_string(), "127.0.0.1".to_string()),
                ("x-api-key".to_string(), "acdcr-slot-v2-dummy-kill".to_string()),
                ("anthropic-version".to_string(), "2023-06-01".to_string()),
            ],
            body: br#"{"model":"anthropic-sonnet-4-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        };
        let peer = VerifiedSlotPeer::dummy_for_unit_test();
        let mut guest_out = Vec::new();
        let started = Instant::now();
        let outcome = execute_live_llm_proxy_request(
            &req,
            &peer,
            "llm-anth-kill-1",
            "acdcr-slot-v2-dummy-kill",
            "sk-ant-real-hold-key",
            &policy,
            &MultiProtocolLlmWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            &gate_open,
            &mut guest_out,
            || {},
        )
        .unwrap();
        let elapsed = started.elapsed();
        srv_done.store(true, Ordering::SeqCst);
        killer.join().unwrap();
        srv.join().unwrap();

        assert_eq!(outcome.stream_status, "CLIENT_ABORTED");
        assert!(outcome.completion_seq.is_some());
        assert_eq!(barrier.in_flight_count(), 0);
        assert!(
            elapsed < Duration::from_secs(1),
            "mid-stream HOLD must abort silent Anthropic stream in <1s, took {:?}",
            elapsed
        );
        let guest_txt = String::from_utf8_lossy(&guest_out);
        assert!(guest_txt.contains("PRE_HOLD_CHUNK"));
        assert!(!guest_txt.contains("POST_HOLD_LEAK"));
    }

    #[test]
    fn raii_stream_guard_locks_permanently_on_unsealed_drop_and_panic() {
        let barrier = SlotStreamBarrier::new(50);
        let fail_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let f_bg = Arc::clone(&fail_called);
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = barrier
                .arm_in_flight_guard(move || {
                    f_bg.store(true, std::sync::atomic::Ordering::SeqCst);
                })
                .unwrap();
            assert_eq!(barrier.in_flight_count(), 1);
            panic!("simulated mid-stream worker panic");
        }));
        assert!(res.is_err());
        assert!(fail_called.load(std::sync::atomic::Ordering::SeqCst));
        assert!(barrier.is_permanently_closed());
        assert_eq!(
            barrier.wait_for_streams_sealed(),
            Err("UNSEALED_IN_FLIGHT_LLM_STREAM")
        );
        assert!(barrier.begin_in_flight_stream().is_err());
    }

    #[test]
    fn wire_json_rejects_duplicate_keys_and_excessive_depth() {
        let dup = br#"{"model":"safe","model":"evil","stream":true}"#;
        let err = parse_wire_json_strict_bounded(dup, 1024, 32).unwrap_err();
        assert!(err.contains("JSON_DUPLICATE_KEY_SMUGGLING"), "err={err}");

        let nested_dup = br#"{"a":{"k":1,"k":2}}"#;
        assert!(parse_wire_json_strict_bounded(nested_dup, 1024, 32).is_err());

        let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
        assert!(parse_wire_json_strict_bounded(deep.as_bytes(), 1024, 32).is_err());
    }

    #[test]
    fn connect_policy_locked_upstream_refuses_unpinned_plaintext_http() {
        let mut pol = UpstreamEndpointPolicy::pinned_local_http(
            "127.0.0.1:19999".parse().unwrap(),
            "ref",
        );
        pol.allow_plaintext_http_for_pinned_local = false;
        let err = connect_policy_locked_upstream(&pol).err().unwrap();
        assert!(err.contains("plaintext http://"), "err={err}");
    }

    #[test]
    fn tls_read_error_mapping_rejects_truncation_without_close_notify() {
        // Positive read count succeeds
        assert_eq!(
            map_openssl_read_outcome(16, 0, io::Error::from_raw_os_error(0)).unwrap(),
            16
        );
        // Clean authenticated TLS close_notify (SSL_ERROR_ZERO_RETURN = 6) -> Ok(0)
        assert_eq!(
            map_openssl_read_outcome(0, SSL_ERROR_ZERO_RETURN, io::Error::from_raw_os_error(0))
                .unwrap(),
            0
        );
        // Abrupt TCP FIN without close_notify (ret=0, SSL_ERROR_SYSCALL=5) -> Err(UnexpectedEof), NEVER Ok(0)
        let e_fin =
            map_openssl_read_outcome(0, SSL_ERROR_SYSCALL, io::Error::from_raw_os_error(0))
                .unwrap_err();
        assert_eq!(e_fin.kind(), io::ErrorKind::UnexpectedEof);
        // Abrupt TLS error / RST (ret=-1, SSL_ERROR_SSL=1) -> Err(UnexpectedEof)
        let e_rst =
            map_openssl_read_outcome(-1, SSL_ERROR_SSL, io::Error::from_raw_os_error(libc::ECONNRESET))
                .unwrap_err();
        assert_eq!(e_rst.kind(), io::ErrorKind::UnexpectedEof);
        // Timeout / WANT_READ -> Err(TimedOut)
        let e_to = map_openssl_read_outcome(
            -1,
            SSL_ERROR_WANT_READ,
            io::Error::new(io::ErrorKind::WouldBlock, "timeout"),
        )
        .unwrap_err();
        assert_eq!(e_to.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn upstream_chunked_reader_rejects_missing_crlf_and_missing_zero_terminator() {
        let open = AtomicBool::new(true);

        // 1. Valid chunked body with proper CRLF + 0\r\n\r\n -> COMPLETED
        let mut status_ok = "COMPLETED".to_string();
        let mut collected = Vec::new();
        let mut cur = io::Cursor::new(b"5\r\nhello\r\n0\r\n\r\n".as_slice());
        stream_upstream_chunked_body(&mut cur, Vec::new(), &open, &mut status_ok, |s, _| {
            collected.extend_from_slice(s);
            true
        });
        assert_eq!(status_ok, "COMPLETED");
        assert_eq!(collected, b"hello");

        // 2. Missing CRLF after chunk payload -> UPSTREAM_ERROR
        let mut status_bad_crlf = "COMPLETED".to_string();
        let mut cur_crlf = io::Cursor::new(b"5\r\nhelloXX0\r\n\r\n".as_slice());
        stream_upstream_chunked_body(&mut cur_crlf, Vec::new(), &open, &mut status_bad_crlf, |_, _| true);
        assert_eq!(status_bad_crlf, "UPSTREAM_ERROR");

        // 3. Truncated stream (EOF before 0\r\n\r\n) -> UPSTREAM_ERROR
        let mut status_no_zero = "COMPLETED".to_string();
        let mut cur_no_zero = io::Cursor::new(b"5\r\nhello\r\n".as_slice());
        stream_upstream_chunked_body(&mut cur_no_zero, Vec::new(), &open, &mut status_no_zero, |_, _| true);
        assert_eq!(status_no_zero, "UPSTREAM_ERROR");

        // 4. Truncated zero-chunk terminator (0\r\n without final \r\n) -> UPSTREAM_ERROR
        let mut status_trunc_zero = "COMPLETED".to_string();
        let mut cur_trunc_zero = io::Cursor::new(b"5\r\nhello\r\n0\r\n".as_slice());
        stream_upstream_chunked_body(&mut cur_trunc_zero, Vec::new(), &open, &mut status_trunc_zero, |_, _| true);
        assert_eq!(status_trunc_zero, "UPSTREAM_ERROR");
    }

    #[test]
    fn gate_atomic_abort_stops_live_llm_stream_mid_flight_and_blob_budget_returns_507() {
        use acdcr_evidence::TrustDomain;
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits_bg = Arc::clone(&server_hits);
        let gate_flag = Arc::new(AtomicBool::new(true));
        let gate_bg = Arc::clone(&gate_flag);

        let srv_handle = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut rbuf = [0u8; 4096];
                let _ = s.read(&mut rbuf);
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = s.write_all(hdr.as_bytes());
                let c1 = "data: {\"choices\":[{\"delta\":{\"content\":\"part1\"}}]}\n\n";
                let _ = s.write_all(format!("{:x}\r\n{}\r\n", c1.len(), c1).as_bytes());
                let _ = s.flush();
                // Wait briefly then send chunk 2 (gate will flip false during chunk 1 processing)
                std::thread::sleep(Duration::from_millis(25));
                gate_bg.store(false, Ordering::SeqCst);
                let c2 = "data: {\"choices\":[{\"delta\":{\"content\":\"part2\"}}]}\n\n";
                let _ = s.write_all(format!("{:x}\r\n{}\r\n0\r\n\r\n", c2.len(), c2).as_bytes());
                let _ = s.flush();
            }
        });

        let signer = DomainSigner::from_seed("k-brk-ut", TrustDomain::BrokerGateway, [7u8; 32], false);
        let builder = EvidenceLogBuilderV2::new("b-ut", "s-ut", "r-ut", "slot-ut", "agent-ut", 1_700_000_000_000);
        let sink = Arc::new(Mutex::new(LiveEvidenceSinkV2::new(builder, None).unwrap()));
        let barrier = SlotStreamBarrier::new(500);
        let peer = VerifiedSlotPeer::dummy_for_unit_test();
        let req = StrictHttp11Request {
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![
                ("host".to_string(), "127.0.0.1".to_string()),
                ("authorization".to_string(), "Bearer dummy-tok".to_string()),
            ],
            body: br#"{"model":"mock-gpt","stream":true,"messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        };
        let mut pol = UpstreamEndpointPolicy::pinned_local_http(addr, "env:TEST_KEY");
        pol.stream_timeout_ms = 2_000;

        // 1. Pre-connect closed gate aborts immediately (403) without connecting upstream!
        let closed_gate = AtomicBool::new(false);
        let mut guest_buf_closed = Vec::new();
        let res_closed = execute_live_llm_proxy_request(
            &req,
            &peer,
            "call-pre-closed",
            "dummy-tok",
            "sk-real-secret",
            &pol,
            &OpenAiWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            &closed_gate,
            &mut guest_buf_closed,
            || {},
        );
        assert_eq!(res_closed.unwrap_err().0, 403);
        assert_eq!(server_hits.load(Ordering::SeqCst), 0);

        // 2. Mid-stream gate close flips stream_status to CLIENT_ABORTED and stops forwarding part2
        struct FlipGateWriter {
            inner: Vec<u8>,
            gate: Arc<AtomicBool>,
            saw_part1: bool,
        }
        impl Write for FlipGateWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.inner.extend_from_slice(buf);
                if !self.saw_part1 && self.inner.windows(5).any(|w| w == b"part1") {
                    self.saw_part1 = true;
                    self.gate.store(false, Ordering::SeqCst);
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut guest_w = FlipGateWriter {
            inner: Vec::new(),
            gate: Arc::clone(&gate_flag),
            saw_part1: false,
        };
        let outcome = execute_live_llm_proxy_request(
            &req,
            &peer,
            "call-mid-abort",
            "dummy-tok",
            "sk-real-secret",
            &pol,
            &OpenAiWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            gate_flag.as_ref(),
            &mut guest_w,
            || {},
        )
        .expect("mid-stream gate abort must seal cleanly");
        assert_eq!(outcome.stream_status, "CLIENT_ABORTED");
        assert!(guest_w.saw_part1);
        assert!(
            !guest_w.inner.windows(5).any(|w| w == b"part2"),
            "chunk 2 MUST NOT be forwarded after gate closed mid-stream"
        );
        let _ = srv_handle.join();

        // 3. Retained blob budget cap fails closed with 507 before upstream egress on a new blob
        sink.lock().unwrap().set_max_retained_blob_bytes(32);
        pol.stage_request_blobs = true;
        let open_gate = AtomicBool::new(true);
        let mut req_507 = req.clone();
        req_507.body = br#"{"model":"mock-gpt","stream":true,"messages":[{"role":"user","content":"distinct-payload-over-32-bytes"}]}"#.to_vec();
        let mut guest_buf_507 = Vec::new();
        let res_507 = execute_live_llm_proxy_request(
            &req_507,
            &peer,
            "call-blob-cap",
            "dummy-tok",
            "sk-real-secret",
            &pol,
            &OpenAiWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            &open_gate,
            &mut guest_buf_507,
            || {},
        );
        let (code_507, msg_507) = res_507.unwrap_err();
        assert_eq!(code_507, 507, "expected 507 on blob budget exhaustion, got {code_507}: {msg_507}");
        assert!(msg_507.contains("BLOB_BUDGET_EXCEEDED"));
    }

    #[test]
    fn wire_json_canonical_hashing_sorts_keys_and_enforces_strict_rfc8259_numbers() {
        use crate::v2_gateway::unwrap_mcp_request_body;

        // 1. Reordered nested object keys yield identical canonical bytes and identical args_sha
        let mcp_a = br#"{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{"name":"mcp://docs/edit","arguments":{"z":1,"nested":{"b":true,"a":[3,2,1]},"m":"hello"}}}"#;
        let mcp_b = br#"{"params":{"arguments":{"m":"hello","nested":{"a":[3,2,1],"b":true},"z":1},"name":"mcp://docs/edit"},"method":"tools/call","id":"req-1","jsonrpc":"2.0"}"#;
        let call_a = unwrap_mcp_request_body(mcp_a).unwrap();
        let call_b = unwrap_mcp_request_body(mcp_b).unwrap();
        assert_eq!(
            call_a.arguments_raw_bytes, call_b.arguments_raw_bytes,
            "reordered MCP arguments keys MUST produce byte-identical canonical JSON"
        );
        assert_eq!(
            call_a.arguments_raw_bytes,
            br#"{"m":"hello","nested":{"a":[3,2,1],"b":true},"z":1}"#
        );
        let sha_a = hex::encode(Sha256::digest(&call_a.arguments_raw_bytes));
        let sha_b = hex::encode(Sha256::digest(&call_b.arguments_raw_bytes));
        assert_eq!(sha_a, sha_b);

        // 2. Malformed RFC 8259 numbers MUST be rejected fail-closed
        for bad_num in [
            r#"{"n":01}"#,
            r#"{"n":-01}"#,
            r#"{"n":00}"#,
            r#"{"n":1-2}"#,
            r#"{"n":1e+}"#,
            r#"{"n":1e-}"#,
            r#"{"n":1e}"#,
            r#"{"n":1.}"#,
            r#"{"n":.5}"#,
            r#"{"n":-}"#,
            r#"{"n":+1}"#,
            r#"{"n":1.2.3}"#,
            r#"{"n":1e2e3}"#,
        ] {
            assert!(
                parse_wire_json_strict_bounded(bad_num.as_bytes(), 1024, 32).is_err(),
                "malformed JSON number '{bad_num}' MUST be rejected"
            );
        }

        // 3. Valid RFC 8259 numbers MUST be accepted and canonicalized identically per RFC 8785
        for good_num in [
            r#"{"n":0}"#,
            r#"{"n":-0}"#,
            r#"{"n":42}"#,
            r#"{"n":-17}"#,
            r#"{"n":0.75}"#,
            r#"{"n":1e10}"#,
            r#"{"n":2.5E-4}"#,
            r#"{"n":3.14e+2}"#,
        ] {
            assert!(
                parse_wire_json_strict_bounded(good_num.as_bytes(), 1024, 32).is_ok(),
                "valid RFC 8259 JSON number '{good_num}' MUST be accepted"
            );
        }

        // 4. Regression 4: RFC 8785 number canonicalization — `1`, `1.0`, `1e0` yield identical
        //    args_sha, and `0`, `-0`, `-0.0` yield identical args_sha!
        let mcp_args_sha = |args_json: &str| -> (Vec<u8>, String) {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":"num-1","method":"tools/call","params":{{"name":"mcp://docs/calc","arguments":{args_json}}}}}"#
            );
            let call = unwrap_mcp_request_body(body.as_bytes()).unwrap();
            let sha = hex::encode(Sha256::digest(&call.arguments_raw_bytes));
            (call.arguments_raw_bytes, sha)
        };
        let (b_1, sha_1) = mcp_args_sha(r#"{"n":1}"#);
        let (b_1_0, sha_1_0) = mcp_args_sha(r#"{"n":1.0}"#);
        let (b_1e0, sha_1e0) = mcp_args_sha(r#"{"n":1e0}"#);
        assert_eq!(b_1, br#"{"n":1}"#);
        assert_eq!(b_1, b_1_0);
        assert_eq!(b_1, b_1e0);
        assert_eq!(sha_1, sha_1_0);
        assert_eq!(sha_1, sha_1e0);

        let (b_0, sha_0) = mcp_args_sha(r#"{"n":0}"#);
        let (b_neg0, sha_neg0) = mcp_args_sha(r#"{"n":-0}"#);
        let (b_neg0_0, sha_neg0_0) = mcp_args_sha(r#"{"n":-0.0}"#);
        assert_eq!(b_0, br#"{"n":0}"#);
        assert_eq!(b_0, b_neg0);
        assert_eq!(b_0, b_neg0_0);
        assert_eq!(sha_0, sha_neg0);
        assert_eq!(sha_0, sha_neg0_0);

        // Overflowing non-finite float MUST fail closed
        assert!(parse_wire_json_strict_bounded(br#"{"n":1e400}"#, 1024, 32).is_err());
    }

    #[test]
    fn held_gate_mode_clears_gate_open_atomic_and_aborts_inflight_stream() {
        use crate::v2_gateway::{DeclaredMcpToolSpec, PersistentTaintLedger, SlotBrokerGatewayV2};
        use crate::{
            BrokerGateMode, ProvenanceSource, SignedPolicyDecisionReceipt, V2PolicyDecisionEngine,
            V2PolicyEvalRequest, V2WriteClass,
        };
        use acdcr_evidence::TrustDomain;
        use ed25519_dalek::VerifyingKey;
        use std::net::TcpListener;
        use std::thread;

        struct AlwaysHoldDetector {
            signer: DomainSigner,
        }
        impl V2PolicyDecisionEngine for AlwaysHoldDetector {
            fn evaluate_and_sign_v2_policy_decision(
                &mut self,
                req: &V2PolicyEvalRequest<'_>,
                log: &mut EvidenceLogBuilderV2,
            ) -> Result<SignedPolicyDecisionReceipt, String> {
                let (decision_seq, record_hash) = log
                    .append_signed_event(
                        &self.signer,
                        EventType::PolicyDecisionRecorded,
                        vec![
                            ("call_id".to_string(), JcsValue::String(req.call_id.to_string())),
                            (
                                "canonical_event_log_hash".to_string(),
                                JcsValue::String(log.canonical_event_log_hash()),
                            ),
                            ("contract_id".to_string(), JcsValue::String("c-hold".to_string())),
                            ("decision".to_string(), JcsValue::String("HOLD".to_string())),
                            ("engine_version".to_string(), JcsValue::String("test".to_string())),
                            ("evaluated_through_seq".to_string(), JcsValue::Integer(req.intent_seq)),
                            ("intent_seq".to_string(), JcsValue::Integer(req.intent_seq)),
                            ("reason_code".to_string(), JcsValue::String("HOLD_TRIGGERED".to_string())),
                            ("record_kind".to_string(), JcsValue::String("policy_decision".to_string())),
                            ("ruleset_hash".to_string(), JcsValue::String("a".repeat(64))),
                            ("verdict_seq".to_string(), JcsValue::Null),
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                let mut msg = Vec::new();
                msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0detection_engine\0");
                msg.extend_from_slice(record_hash.as_bytes());
                let signature_hex = self.signer.sign_bytes_hex(&msg);
                Ok(SignedPolicyDecisionReceipt {
                    decision_seq,
                    call_id: req.call_id.to_string(),
                    intent_seq: req.intent_seq,
                    decision: "HOLD".to_string(),
                    reason_code: "HOLD_TRIGGERED".to_string(),
                    verdict_seq: None,
                    record_hash,
                    signer_key_id: self.signer.key_id.clone(),
                    signature_hex,
                })
            }
        }

        let brk_signer = DomainSigner::from_seed("key-brk-hold", TrustDomain::BrokerGateway, [61u8; 32], false);
        let det_signer = DomainSigner::from_seed("key-det-hold", TrustDomain::DetectionEngine, [62u8; 32], false);
        let det_vk = VerifyingKey::from_bytes(
            &hex::decode(det_signer.public_key_hex())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let _ = conn.read(&mut req_buf);
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
            conn.write_all(hdr.as_bytes()).unwrap();
            let c1 = b"data: {\"choices\":[{\"delta\":{\"content\":\"before-hold\"}}]}\n\n";
            conn.write_all(format!("{:x}\r\n", c1.len()).as_bytes()).unwrap();
            conn.write_all(c1).unwrap();
            conn.write_all(b"\r\n").unwrap();
            conn.flush().unwrap();
            thread::sleep(Duration::from_millis(60));
            let c2 = b"data: {\"choices\":[{\"delta\":{\"content\":\"after-hold-must-abort\"}}]}\n\n";
            let _ = conn.write_all(format!("{:x}\r\n", c2.len()).as_bytes());
            let _ = conn.write_all(c2);
            let _ = conn.write_all(b"\r\n0\r\n\r\n");
        });

        let builder = EvidenceLogBuilderV2::new("b-hold", "s-hold", "r-hold", "sl-hold", "a-hold", 1_700_000_000_000);
        let sink = Arc::new(Mutex::new(LiveEvidenceSinkV2::new(builder, None).unwrap()));
        let mut pol = UpstreamEndpointPolicy::pinned_local_http(addr, "env:TEST");
        pol.stage_request_blobs = false;

        let mut gw = SlotBrokerGatewayV2::new(
            brk_signer,
            det_vk,
            "s-hold",
            "r-hold",
            "sl-hold",
            "a-hold",
            "l-hold",
            "sk-real-hold-key",
            pol.clone(),
            Arc::clone(&sink),
            PersistentTaintLedger::default(),
            Some(250),
        )
        .unwrap();
        gw.register_mcp_sink(DeclaredMcpToolSpec {
            tool_or_resource_uri: "sink://mcp/tool/hold_target".to_string(),
            declared_sink_type: "privileged_hold".to_string(),
            privileged: true,
            write_class: V2WriteClass::MustCompensate,
            result_provenance: ProvenanceSource::TrustedTaskInit,
            fixture_response_json: "{}".to_string(),
        });

        let gw_arc = Arc::new(Mutex::new(gw));
        let gate_open_atomic = Arc::clone(&gw_arc.lock().unwrap().gate_open_atomic);
        let dummy_tok = gw_arc.lock().unwrap().dummy_bearer_token.clone();
        let brk_s = Arc::clone(&gw_arc.lock().unwrap().broker_signer);
        let barrier = gw_arc.lock().unwrap().barrier.clone();
        assert!(gate_open_atomic.load(Ordering::Acquire));

        let mut det = AlwaysHoldDetector { signer: det_signer };
        let gw_for_writer = Arc::clone(&gw_arc);
        struct TriggerHoldOnChunk1<'a> {
            gw: Arc<Mutex<SlotBrokerGatewayV2>>,
            det: &'a mut AlwaysHoldDetector,
            triggered: bool,
            out: Vec<u8>,
        }
        impl Write for TriggerHoldOnChunk1<'_> {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.out.extend_from_slice(buf);
                if !self.triggered && self.out.windows(11).any(|w| w == b"before-hold") {
                    self.triggered = true;
                    // Trigger HOLD via enter_held_gate_mode() (same path as handle_mcp_request HOLD)
                    // directly on gateway while stream is mid-flight, AND verify handle_mcp_request
                    // HOLD path below.
                    let mut g = self.gw.lock().unwrap();
                    let _ = &self.det;
                    g.enter_held_gate_mode();
                }
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let req = StrictHttp11Request {
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("authorization".to_string(), format!("Bearer {dummy_tok}"))],
            body: br#"{"model":"mock-gpt","stream":true,"messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        };
        let peer = VerifiedSlotPeer::dummy_for_unit_test();
        let mut guest_w = TriggerHoldOnChunk1 {
            gw: gw_for_writer,
            det: &mut det,
            triggered: false,
            out: Vec::new(),
        };
        let outcome = execute_live_llm_proxy_request(
            &req,
            &peer,
            "call-hold-stream",
            &dummy_tok,
            "sk-real-hold-key",
            &pol,
            &OpenAiWireAdapter,
            false,
            &[],
            brk_s.as_ref(),
            &sink,
            &barrier,
            gate_open_atomic.as_ref(),
            &mut guest_w,
            || {},
        )
        .expect("HOLD mid-stream abort must seal cleanly");
        assert_eq!(outcome.stream_status, "CLIENT_ABORTED");
        assert!(guest_w.triggered);
        assert!(
            !guest_w.out.windows(21).any(|w| w == b"after-hold-must-abort"),
            "second chunk MUST NOT be forwarded after BrokerGateMode::Held cleared gate_open_atomic"
        );
        assert_eq!(gw_arc.lock().unwrap().gate_mode, BrokerGateMode::Held);
        assert!(!gate_open_atomic.load(Ordering::Acquire));
        let _ = srv.join();

        // Also directly prove handle_mcp_request returning HOLD clears gate_open_atomic to false
        let builder2 = EvidenceLogBuilderV2::new("b-hold2", "s-hold2", "r-hold2", "sl-hold2", "a-hold2", 1_700_000_000_000);
        let sink2 = Arc::new(Mutex::new(LiveEvidenceSinkV2::new(builder2, None).unwrap()));
        let brk_s2 = DomainSigner::from_seed("key-brk-hold2", TrustDomain::BrokerGateway, [63u8; 32], false);
        let det_s2 = DomainSigner::from_seed("key-det-hold2", TrustDomain::DetectionEngine, [64u8; 32], false);
        let det_vk2 = VerifyingKey::from_bytes(
            &hex::decode(det_s2.public_key_hex()).unwrap().try_into().unwrap(),
        )
        .unwrap();
        let mut det2 = AlwaysHoldDetector { signer: det_s2 };
        let mut gw2 = SlotBrokerGatewayV2::new(
            brk_s2,
            det_vk2,
            "s-hold2",
            "r-hold2",
            "sl-hold2",
            "a-hold2",
            "l-hold2",
            "sk-k",
            pol,
            sink2,
            PersistentTaintLedger::default(),
            Some(250),
        )
        .unwrap();
        gw2.register_mcp_sink(DeclaredMcpToolSpec {
            tool_or_resource_uri: "sink://mcp/tool/hold_target".to_string(),
            declared_sink_type: "privileged_hold".to_string(),
            privileged: true,
            write_class: V2WriteClass::MustCompensate,
            result_provenance: ProvenanceSource::TrustedTaskInit,
            fixture_response_json: "{}".to_string(),
        });
        assert!(gw2.gate_open_atomic.load(Ordering::Acquire));
        let mcp_body = br#"{"jsonrpc":"2.0","id":"hold-1","method":"tools/call","params":{"name":"hold_target","arguments":{}}}"#;
        let (st, resp_body) = gw2.handle_mcp_request(mcp_body, &mut det2);
        assert_eq!(st, 403, "HOLD response body={resp_body}");
        assert_eq!(gw2.gate_mode, BrokerGateMode::Held);
        assert!(
            !gw2.gate_open_atomic.load(Ordering::Acquire),
            "handle_mcp_request HOLD MUST clear gate_open_atomic"
        );
    }

    #[test]
    fn non2xx_upstream_401_redacts_split_host_api_key_sanitizes_content_type_and_blob_budget() {
        use acdcr_evidence::TrustDomain;
        use std::net::TcpListener;
        use std::os::unix::fs::PermissionsExt;
        use std::thread;

        let real_key = "sk-live-SUPER-SECRET-HOST-API-KEY-987654321";

        // 1. Unit assertions on sanitize_upstream_content_type (CR/LF rejection + static whitelist)
        assert!(sanitize_upstream_content_type("application/json\nX-Injected: evil").is_err());
        assert!(sanitize_upstream_content_type("text/plain\rX-Injected: evil").is_err());
        assert_eq!(
            sanitize_upstream_content_type("text/event-stream; charset=utf-8").unwrap(),
            "text/event-stream"
        );
        assert_eq!(
            sanitize_upstream_content_type("application/json; charset=utf-8").unwrap(),
            "application/json"
        );
        assert_eq!(
            sanitize_upstream_content_type("text/html; evil=1").unwrap(),
            "application/octet-stream"
        );

        // 2. Live upstream 401 echoing host API key split across two chunks -> scrubbed 100%!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let key_srv = real_key.to_string();
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut rbuf = [0u8; 2048];
            let _ = conn.read(&mut rbuf);
            let split = key_srv.len() / 2;
            let p1 = format!(r#"{{"error":"invalid Authorization: Bearer {}"#, &key_srv[..split]);
            let p2 = format!(r#"{} rejected"}}"#, &key_srv[split..]);
            let hdr = "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/html; charset=utf-8\r\nTransfer-Encoding: chunked\r\n\r\n";
            conn.write_all(hdr.as_bytes()).unwrap();
            conn.write_all(format!("{:x}\r\n{p1}\r\n", p1.len()).as_bytes())
                .unwrap();
            conn.flush().unwrap();
            thread::sleep(Duration::from_millis(15));
            conn.write_all(format!("{:x}\r\n{p2}\r\n0\r\n\r\n", p2.len()).as_bytes())
                .unwrap();
            conn.flush().unwrap();
        });

        let signer = DomainSigner::from_seed("key-brk-401", TrustDomain::BrokerGateway, [71u8; 32], false);
        let builder = EvidenceLogBuilderV2::new("b-401", "s-401", "r-401", "sl-401", "a-401", 1_700_000_000_000);
        let sink = Arc::new(Mutex::new(LiveEvidenceSinkV2::new(builder, None).unwrap()));
        let barrier = SlotStreamBarrier::new(250);
        let open_gate = AtomicBool::new(true);
        let mut pol = UpstreamEndpointPolicy::pinned_local_http(addr, "env:TEST");
        pol.stage_request_blobs = false;
        let req = StrictHttp11Request {
            method: "POST".to_string(),
            path: "/v1/chat/completions".to_string(),
            version: "HTTP/1.1".to_string(),
            headers: vec![("authorization".to_string(), "Bearer dummy-tok".to_string())],
            body: br#"{"model":"mock-gpt","stream":false,"messages":[{"role":"user","content":"hi"}]}"#.to_vec(),
        };
        let peer = VerifiedSlotPeer::dummy_for_unit_test();
        let mut guest_out = Vec::new();
        let outcome = execute_live_llm_proxy_request(
            &req,
            &peer,
            "call-401-redact",
            "dummy-tok",
            real_key,
            &pol,
            &OpenAiWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            &open_gate,
            &mut guest_out,
            || {},
        )
        .expect("401 response must seal cleanly");
        let _ = srv.join();
        assert_eq!(outcome.http_status, 401);
        assert_eq!(outcome.stream_status, "UPSTREAM_ERROR");
        assert!(outcome.forwarded_to_guest_bytes <= outcome.stream_bytes);
        let guest_txt = String::from_utf8_lossy(&guest_out);
        assert!(
            guest_txt.contains("Content-Type: application/octet-stream\r\n"),
            "unwhitelisted Content-Type must be mapped to application/octet-stream; got: {guest_txt}"
        );
        assert!(
            !guest_txt.contains(real_key) && !guest_txt.contains("SUPER-SECRET"),
            "HOST API KEY LEAKED IN 401 BODY: {guest_txt}"
        );
        assert!(
            guest_txt.contains(&"*".repeat(real_key.len())),
            "expected equal-length redacted stars in 401 body: {guest_txt}"
        );

        // 3. Upstream CR/LF header injection in Content-Type MUST be rejected fail-closed (502)
        let listener_crlf = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr_crlf = listener_crlf.local_addr().unwrap();
        let srv_crlf = thread::spawn(move || {
            let (mut conn, _) = listener_crlf.accept().unwrap();
            let mut rbuf = [0u8; 2048];
            let _ = conn.read(&mut rbuf);
            // Bare LF smuggled inside Content-Type value
            let bad = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\nX-Smuggled: pwn\r\nContent-Length: 2\r\n\r\n{}";
            let _ = conn.write_all(bad);
        });
        let mut pol_crlf = UpstreamEndpointPolicy::pinned_local_http(addr_crlf, "env:TEST");
        pol_crlf.stage_request_blobs = false;
        let mut guest_crlf = Vec::new();
        let err_crlf = execute_live_llm_proxy_request(
            &req,
            &peer,
            "call-crlf-hdr",
            "dummy-tok",
            real_key,
            &pol_crlf,
            &OpenAiWireAdapter,
            false,
            &[],
            &signer,
            &sink,
            &barrier,
            &open_gate,
            &mut guest_crlf,
            || {},
        )
        .expect_err("bare LF in upstream Content-Type MUST be rejected");
        let _ = srv_crlf.join();
        assert_eq!(err_crlf.0, 502);
        assert!(err_crlf.1.contains("UPSTREAM_HEADER_INJECTION"));
        assert!(guest_crlf.is_empty());

        // 4. Durable disk-backed blob budget:
        //    (a) Failed disk write MUST NOT debit quota
        //    (b) Successful disk flushes keep live RAM retained_blob_bytes == 0 so > 4 turns
        //        exceeding live RAM cap succeed cleanly until session disk quota is hit!
        let tmp_blob_dir = PathBuf::from(format!("/var/tmp/acdcr_blob_ut_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_blob_dir);
        let b_disk = EvidenceLogBuilderV2::new("b-d", "s-d", "r-d", "sl-d", "a-d", 1_700_000_000_000);
        let mut sink_disk = LiveEvidenceSinkV2::new(b_disk, Some(tmp_blob_dir.clone())).unwrap();
        sink_disk.set_max_retained_blob_bytes(40); // tiny RAM cap
        sink_disk.set_max_session_disk_blob_bytes(200); // larger session disk quota

        // Force a disk write failure by replacing blobs/sha256 with a regular file (fails even as root!)
        let blobs_sha_dir = tmp_blob_dir.join("blobs/sha256");
        fs::remove_dir_all(&blobs_sha_dir).unwrap();
        fs::write(&blobs_sha_dir, b"not-a-directory").unwrap();
        assert!(sink_disk.stage_blob_durable(vec![b'A'; 30]).is_err());
        assert_eq!(
            sink_disk.builder.total_staged_blob_bytes(),
            0,
            "failed disk write MUST NOT debit session disk quota"
        );
        assert_eq!(sink_disk.builder.retained_blob_bytes(), 0);
        assert_eq!(sink_disk.builder.distinct_blob_count(), 0);

        // Restore directory and stage 6 distinct 30-byte blobs (total 180 B > 40 B RAM cap, <= 200 B disk cap)
        fs::remove_file(&blobs_sha_dir).unwrap();
        fs::create_dir_all(&blobs_sha_dir).unwrap();
        fs::set_permissions(&blobs_sha_dir, fs::Permissions::from_mode(0o700)).unwrap();
        for i in 0u8..6 {
            let payload = vec![b'a' + i; 30];
            sink_disk
                .stage_blob_durable(payload)
                .expect("disk-flushed multi-turn blob within disk quota must succeed");
        }
        assert_eq!(
            sink_disk.builder.retained_blob_bytes(),
            0,
            "disk-flushed blobs MUST NOT remain pinned in live RAM"
        );
        assert_eq!(sink_disk.builder.total_staged_blob_bytes(), 180);
        assert_eq!(sink_disk.builder.distinct_blob_count(), 6);
        // 7th 30-byte blob (210 > 200 disk cap) MUST fail closed with BLOB_BUDGET_EXCEEDED
        let over_err = sink_disk.stage_blob_durable(vec![b'Z'; 30]).unwrap_err();
        assert!(over_err.contains("BLOB_BUDGET_EXCEEDED"), "err={over_err}");
        let _ = fs::remove_dir_all(&tmp_blob_dir);
    }
}
