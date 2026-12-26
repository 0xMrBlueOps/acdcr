// SPDX-License-Identifier: Apache-2.0
//! Strict RFC 9112 HTTP/1.1 Parser & Anti-Smuggling Guard (`SPEC-WRAP-003`, `SPEC-STREAM-001`):
//! - Bounded header ceiling (`<= 16,384` B, `<= 64` headers) and body ceiling (`<= 16 MiB`, or
//!   `<= 65,536` B on `/telemetry/adapter`)
//! - Strict CRLF validation (rejects bare CR or bare LF)
//! - Rejects `Content-Length` + `Transfer-Encoding` smuggling, duplicate/conflicting `Content-Length`,
//!   `obs-fold`, whitespace before `:`, unsupported `Transfer-Encoding`, chunk extensions, and
//!   HTTP/1.1 pipelining (`400 Bad Request` + close)
//! - Rejects guest `Host` overrides, `:authority`, `X-Forwarded-*`, absolute-URI targets, and
//!   path traversal (`..`, `%2e%2e`, `%2f`, `%5c`, `%00`).

use std::io::Read;
use std::os::unix::io::RawFd;
use std::time::{Duration, Instant};

pub const HTTP_MAX_HEADER_BYTES: usize = 16_384;
pub const HTTP_MAX_HEADER_COUNT: usize = 64;
pub const TELEMETRY_MAX_BODY_BYTES: usize = 65_536;
pub const DEFAULT_MAX_LLM_REQUEST_BYTES: usize = 16 * 1024 * 1024;
pub const HTTP_REQUEST_TOTAL_DEADLINE_MS: u64 = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrictHttp11Request {
    pub method: String,
    pub path: String,
    pub version: String,
    /// Lowercased header names paired with trimmed values.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl StrictHttp11Request {
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == lower_name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Http11ParseError {
    EofOrIo(String),
    BadRequest(String),
    PayloadTooLarge(String),
}

impl std::fmt::Display for Http11ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EofOrIo(m) => write!(f, "IO/EOF: {m}"),
            Self::BadRequest(m) => write!(f, "400 Bad Request: {m}"),
            Self::PayloadTooLarge(m) => write!(f, "413 Payload Too Large: {m}"),
        }
    }
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn contains_forbidden_ctl(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| (b < 0x20 && b != b'\t') || b == 0x7F)
}

fn is_allowed_local_host_header(val: &str) -> bool {
    if val.is_empty() || val.contains('@') || val.contains('/') || val.contains(' ') {
        return false;
    }
    let host_part = if let Some(rest) = val.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_s) = after.strip_prefix(':') else {
                return false;
            };
            if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        ipv6
    } else if let Some((h, p)) = val.rsplit_once(':') {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        val
    };
    matches!(
        host_part.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "::1" | "broker.sock"
    )
}

/// Validates origin-form request-target strictly per `SPEC-STREAM-001(2)`.
pub fn validate_origin_form_target(raw_target: &str) -> Result<String, Http11ParseError> {
    if raw_target.is_empty() {
        return Err(Http11ParseError::BadRequest(
            "empty HTTP request-target".to_string(),
        ));
    }
    if !raw_target.starts_with('/') {
        return Err(Http11ParseError::BadRequest(format!(
            "SPEC-STREAM-001: non-origin-form request-target rejected: '{raw_target}'"
        )));
    }
    if raw_target.starts_with("//") {
        return Err(Http11ParseError::BadRequest(
            "scheme-relative '//' request-target rejected".to_string(),
        ));
    }
    if raw_target.bytes().any(|b| b <= 0x20 || b >= 0x7F) {
        return Err(Http11ParseError::BadRequest(
            "control/non-ASCII byte in request-target".to_string(),
        ));
    }
    if raw_target.contains('@')
        || raw_target.contains('#')
        || raw_target.contains('?')
        || raw_target.contains('\\')
    {
        return Err(Http11ParseError::BadRequest(
            "forbidden character (@, #, ?, \\) in locked request-target".to_string(),
        ));
    }
    let lower = raw_target.to_ascii_lowercase();
    for forbidden in ["%2e", "%2f", "%5c", "%00", "%0d", "%0a"] {
        if lower.contains(forbidden) {
            return Err(Http11ParseError::BadRequest(format!(
                "percent-encoded path traversal/control sequence '{forbidden}' rejected"
            )));
        }
    }
    for seg in raw_target[1..].split('/') {
        if seg == "." || seg == ".." {
            return Err(Http11ParseError::BadRequest(
                "dot-segment path traversal rejected".to_string(),
            ));
        }
    }
    Ok(raw_target.to_string())
}

/// Validates that a raw header block contains ONLY strict `\r\n` line breaks (zero bare `\r` or `\n`).
fn find_strict_header_end(buf: &[u8]) -> Result<Option<usize>, Http11ParseError> {
    let mut i = 0;
    while i < buf.len() {
        match buf[i] {
            b'\r' => {
                if i + 1 >= buf.len() {
                    // Wait for next byte to see if \n arrives
                    return Ok(None);
                }
                if buf[i + 1] != b'\n' {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112 violation: bare CR in HTTP header".to_string(),
                    ));
                }
                if i + 3 < buf.len() && buf[i + 2] == b'\r' && buf[i + 3] == b'\n' {
                    return Ok(Some(i + 4));
                }
                i += 2;
            }
            b'\n' => {
                return Err(Http11ParseError::BadRequest(
                    "RFC 9112 violation: bare LF in HTTP header".to_string(),
                ));
            }
            _ => i += 1,
        }
    }
    Ok(None)
}

fn read_more_chunk<R: Read>(
    stream: &mut R,
    out: &mut Vec<u8>,
    max_add: usize,
    deadline: Instant,
) -> Result<usize, Http11ParseError> {
    if Instant::now() >= deadline {
        return Err(Http11ParseError::EofOrIo(
            "HTTP request read deadline exceeded (Slowloris guard)".to_string(),
        ));
    }
    let mut tmp = [0u8; 4096];
    let to_read = max_add.min(tmp.len());
    loop {
        if Instant::now() >= deadline {
            return Err(Http11ParseError::EofOrIo(
                "HTTP request read deadline exceeded (Slowloris guard)".to_string(),
            ));
        }
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => return Ok(0),
            Ok(n) => {
                out.extend_from_slice(&tmp[..n]);
                return Ok(n);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Http11ParseError::EofOrIo(e.to_string())),
        }
    }
}

/// Decodes a strict RFC 9112 `Transfer-Encoding: chunked` body rejecting chunk extensions (`;`),
/// bare CR/LF, trailing headers, and payloads exceeding `max_body_bytes` or `max_raw_wire_bytes`.
/// Compacts `buf` per chunk (`buf.drain(..cursor); cursor = 0`) so memory stays bounded.
fn decode_strict_chunked_body<R: Read>(
    stream: &mut R,
    buf: &mut Vec<u8>,
    mut cursor: usize,
    max_body_bytes: usize,
    max_raw_wire_bytes: usize,
    raw_wire_bytes: &mut usize,
    deadline: Instant,
) -> Result<(Vec<u8>, usize), Http11ParseError> {
    let mut decoded = Vec::new();
    let read_capped = |stream: &mut R,
                       buf: &mut Vec<u8>,
                       max_add: usize,
                       raw_wire_bytes: &mut usize|
     -> Result<usize, Http11ParseError> {
        let remaining_wire = max_raw_wire_bytes.saturating_sub(*raw_wire_bytes);
        if remaining_wire == 0 {
            return Err(Http11ParseError::PayloadTooLarge(format!(
                "HTTP request total raw wire bytes exceeded limit of {max_raw_wire_bytes} bytes"
            )));
        }
        let n = read_more_chunk(stream, buf, max_add.min(remaining_wire), deadline)?;
        *raw_wire_bytes = raw_wire_bytes.saturating_add(n);
        if *raw_wire_bytes > max_raw_wire_bytes {
            return Err(Http11ParseError::PayloadTooLarge(format!(
                "HTTP request total raw wire bytes exceeded limit of {max_raw_wire_bytes} bytes"
            )));
        }
        Ok(n)
    };

    loop {
        // Compact consumed prefix per chunk so `buf` stays bounded even across many small chunks
        if cursor > 0 {
            buf.drain(..cursor);
            cursor = 0;
        }
        // Read chunk-size line terminated strictly by \r\n (bounded to 64 bytes)
        let line_end = loop {
            let mut found = None;
            let mut j = cursor;
            while j < buf.len() {
                if buf[j] == b'\r' {
                    if j + 1 < buf.len() {
                        if buf[j + 1] != b'\n' {
                            return Err(Http11ParseError::BadRequest(
                                "RFC 9112: bare CR in chunked size line".to_string(),
                            ));
                        }
                        found = Some(j);
                        break;
                    } else {
                        break;
                    }
                } else if buf[j] == b'\n' {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112: bare LF in chunked size line".to_string(),
                    ));
                }
                j += 1;
            }
            if let Some(pos) = found {
                break pos;
            }
            if buf.len() - cursor > 64 {
                return Err(Http11ParseError::BadRequest(
                    "chunk size line exceeds 64 bytes".to_string(),
                ));
            }
            if read_capped(stream, buf, 4096, raw_wire_bytes)? == 0 {
                return Err(Http11ParseError::BadRequest(
                    "truncated chunked request body".to_string(),
                ));
            }
        };

        let size_slice = &buf[cursor..line_end];
        if size_slice.is_empty() {
            return Err(Http11ParseError::BadRequest(
                "empty chunk size line".to_string(),
            ));
        }
        if size_slice.contains(&b';') {
            return Err(Http11ParseError::BadRequest(
                "SPEC-WRAP-003: chunk extensions prohibited".to_string(),
            ));
        }
        if !size_slice.iter().all(|b| b.is_ascii_hexdigit()) {
            return Err(Http11ParseError::BadRequest(
                "invalid non-hex chunk size".to_string(),
            ));
        }
        let size_str = std::str::from_utf8(size_slice).map_err(|_| {
            Http11ParseError::BadRequest("non-UTF-8 chunk size".to_string())
        })?;
        let chunk_len = usize::from_str_radix(size_str, 16).map_err(|_| {
            Http11ParseError::BadRequest("chunk size integer overflow".to_string())
        })?;
        cursor = line_end + 2; // skip \r\n

        if chunk_len == 0 {
            // Require immediate empty trailer block `\r\n` (no trailer headers permitted)
            while buf.len() - cursor < 2 {
                let rem = 2 - (buf.len() - cursor);
                if read_capped(stream, buf, rem, raw_wire_bytes)? == 0 {
                    return Err(Http11ParseError::BadRequest(
                        "truncated final chunk terminator".to_string(),
                    ));
                }
            }
            if &buf[cursor..cursor + 2] != b"\r\n" {
                return Err(Http11ParseError::BadRequest(
                    "chunked trailer headers or non-CRLF final terminator rejected".to_string(),
                ));
            }
            cursor += 2;
            buf.drain(..cursor);
            return Ok((decoded, 0));
        }

        if decoded.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(Http11ParseError::PayloadTooLarge(format!(
                "chunked body exceeds limit of {max_body_bytes} bytes"
            )));
        }

        let needed_end = cursor
            .checked_add(chunk_len)
            .and_then(|v| v.checked_add(2))
            .ok_or_else(|| Http11ParseError::PayloadTooLarge("chunk offset overflow".to_string()))?;
        while buf.len() < needed_end {
            let rem = needed_end - buf.len();
            if read_capped(stream, buf, rem.min(4096), raw_wire_bytes)? == 0 {
                return Err(Http11ParseError::BadRequest(
                    "truncated chunk data before CRLF".to_string(),
                ));
            }
        }
        if &buf[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err(Http11ParseError::BadRequest(
                "RFC 9112: missing CRLF after chunk payload".to_string(),
            ));
        }
        decoded.extend_from_slice(&buf[cursor..cursor + chunk_len]);
        cursor = needed_end;
    }
}

/// Reads and strictly validates a single RFC 9112 HTTP/1.1 request from `stream`.
///
/// If `socket_raw_fd` is `Some(fd)`, also executes a non-blocking `recv(fd, MSG_PEEK | MSG_DONTWAIT)`
/// after reading the framed body to detect and reject pipelined follow-on requests (`400 Bad Request`).
pub fn read_strict_rfc9112_request<R: Read>(
    stream: &mut R,
    socket_raw_fd: Option<RawFd>,
    max_body_override: Option<usize>,
) -> Result<StrictHttp11Request, Http11ParseError> {
    let mut buf = Vec::with_capacity(4096);
    let deadline = Instant::now() + Duration::from_millis(HTTP_REQUEST_TOTAL_DEADLINE_MS);

    let header_end = loop {
        if let Some(end) = find_strict_header_end(&buf)? {
            break end;
        }
        if buf.len() >= HTTP_MAX_HEADER_BYTES {
            return Err(Http11ParseError::BadRequest(format!(
                "HTTP header exceeds {HTTP_MAX_HEADER_BYTES} bytes"
            )));
        }
        let max_add = HTTP_MAX_HEADER_BYTES - buf.len();
        let n = read_more_chunk(stream, &mut buf, max_add, deadline)?;
        if n == 0 {
            return Err(Http11ParseError::EofOrIo(
                "EOF before end of HTTP headers".to_string(),
            ));
        }
    };

    if header_end > HTTP_MAX_HEADER_BYTES {
        return Err(Http11ParseError::BadRequest(format!(
            "HTTP header exceeds {HTTP_MAX_HEADER_BYTES} bytes"
        )));
    }

    let header_str = std::str::from_utf8(&buf[..header_end - 4]).map_err(|_| {
        Http11ParseError::BadRequest("HTTP header block is not valid UTF-8".to_string())
    })?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or_else(|| {
        Http11ParseError::BadRequest("missing HTTP request line".to_string())
    })?;

    // Strict RFC 9112 §3: single SP (0x20) delimiters only, exact 3 tokens
    if req_line.contains('\t') {
        return Err(Http11ParseError::BadRequest(
            "HTAB forbidden in HTTP request line".to_string(),
        ));
    }
    let req_parts: Vec<&str> = req_line.split(' ').collect();
    if req_parts.len() != 3 {
        return Err(Http11ParseError::BadRequest(
            "malformed HTTP request line (expected exact 'METHOD TARGET VERSION')".to_string(),
        ));
    }
    let method = req_parts[0].to_string();
    let raw_target = req_parts[1];
    let version = req_parts[2].to_string();

    if method.is_empty() || !method.bytes().all(is_http_tchar) {
        return Err(Http11ParseError::BadRequest(
            "invalid HTTP method token".to_string(),
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(Http11ParseError::BadRequest(format!(
            "unsupported HTTP version '{version}'"
        )));
    }
    let path = validate_origin_form_target(raw_target)?;

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut transfer_encoding_chunked = false;
    let mut saw_transfer_encoding = false;
    let mut saw_host = false;

    for line in lines {
        if line.is_empty() {
            return Err(Http11ParseError::BadRequest(
                "unexpected empty line inside HTTP headers".to_string(),
            ));
        }
        // RFC 9112 §5.2: obs-fold MUST be rejected
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(Http11ParseError::BadRequest(
                "RFC 9112 violation: obs-fold header continuation rejected".to_string(),
            ));
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(Http11ParseError::BadRequest(
                "malformed HTTP header line without ':'".to_string(),
            ));
        };
        // RFC 9112 §5.1: NO whitespace allowed between field-name and colon; strictly tchar
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_tchar) {
            return Err(Http11ParseError::BadRequest(
                "RFC 9112 violation: invalid header field-name or whitespace before ':'".to_string(),
            ));
        }
        if contains_forbidden_ctl(raw_val.as_bytes()) {
            return Err(Http11ParseError::BadRequest(
                "control character in HTTP header value".to_string(),
            ));
        }
        if headers.len() >= HTTP_MAX_HEADER_COUNT {
            return Err(Http11ParseError::BadRequest(format!(
                "HTTP header count exceeds {HTTP_MAX_HEADER_COUNT}"
            )));
        }

        let lower_name = raw_name.to_ascii_lowercase();
        let trimmed_val = raw_val.trim_matches(|c| c == ' ' || c == '\t');

        match lower_name.as_str() {
            "content-length" => {
                if content_length.is_some() {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112 smuggling defense: duplicate Content-Length header rejected"
                            .to_string(),
                    ));
                }
                if trimmed_val.is_empty() || !trimmed_val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112: invalid non-digit Content-Length".to_string(),
                    ));
                }
                let parsed = trimmed_val.parse::<usize>().map_err(|_| {
                    Http11ParseError::BadRequest("Content-Length integer overflow".to_string())
                })?;
                content_length = Some(parsed);
            }
            "transfer-encoding" => {
                if saw_transfer_encoding {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112 smuggling defense: duplicate Transfer-Encoding header rejected"
                            .to_string(),
                    ));
                }
                saw_transfer_encoding = true;
                if trimmed_val.eq_ignore_ascii_case("chunked") {
                    transfer_encoding_chunked = true;
                } else {
                    return Err(Http11ParseError::BadRequest(format!(
                        "SPEC-WRAP-003: unsupported Transfer-Encoding '{trimmed_val}'"
                    )));
                }
            }
            "host" => {
                if saw_host {
                    return Err(Http11ParseError::BadRequest(
                        "RFC 9112: duplicate Host header rejected".to_string(),
                    ));
                }
                saw_host = true;
                if !is_allowed_local_host_header(trimmed_val) {
                    return Err(Http11ParseError::BadRequest(format!(
                        "SPEC-STREAM-001: external/override Host header '{trimmed_val}' rejected"
                    )));
                }
            }
            "x-forwarded-host"
            | "x-forwarded-for"
            | "x-forwarded-proto"
            | "forwarded"
            | "x-original-url"
            | "x-rewrite-url" => {
                return Err(Http11ParseError::BadRequest(format!(
                    "SPEC-STREAM-001: forwarding override header '{lower_name}' rejected"
                )));
            }
            _ => {}
        }

        headers.push((lower_name, trimmed_val.to_string()));
    }

    // RFC 9112 §6.1: Reject CL + TE smuggling unconditionally
    if saw_transfer_encoding && content_length.is_some() {
        return Err(Http11ParseError::BadRequest(
            "RFC 9112 smuggling defense: Content-Length + Transfer-Encoding combination rejected"
                .to_string(),
        ));
    }

    let max_body_bytes = max_body_override.unwrap_or_else(|| {
        if path == "/telemetry/adapter" {
            TELEMETRY_MAX_BODY_BYTES
        } else {
            DEFAULT_MAX_LLM_REQUEST_BYTES
        }
    });

    let max_raw_wire_bytes = HTTP_MAX_HEADER_BYTES
        .saturating_add(max_body_bytes.saturating_mul(2).max(65_536));
    let mut raw_wire_bytes = buf.len();
    if raw_wire_bytes > max_raw_wire_bytes {
        return Err(Http11ParseError::PayloadTooLarge(format!(
            "HTTP request total raw wire bytes exceeded limit of {max_raw_wire_bytes} bytes"
        )));
    }

    let (body, consumed_end) = if transfer_encoding_chunked {
        decode_strict_chunked_body(
            stream,
            &mut buf,
            header_end,
            max_body_bytes,
            max_raw_wire_bytes,
            &mut raw_wire_bytes,
            deadline,
        )?
    } else {
        let cl = content_length.unwrap_or(0);
        if cl > max_body_bytes {
            return Err(Http11ParseError::PayloadTooLarge(format!(
                "Content-Length {cl} exceeds limit of {max_body_bytes} bytes"
            )));
        }
        let target_len = header_end
            .checked_add(cl)
            .ok_or_else(|| Http11ParseError::PayloadTooLarge("body length overflow".to_string()))?;
        while buf.len() < target_len {
            let rem = target_len - buf.len();
            let n = read_more_chunk(stream, &mut buf, rem.min(65_536), deadline)?;
            if n == 0 {
                return Err(Http11ParseError::BadRequest(
                    "truncated HTTP body before Content-Length satisfied".to_string(),
                ));
            }
        }
        (buf[header_end..target_len].to_vec(), target_len)
    };

    // Anti-pipelining check 1: any extra bytes already buffered after body end
    if buf.len() > consumed_end {
        return Err(Http11ParseError::BadRequest(
            "HTTP_PIPELINING_FORBIDDEN: extra pipelined bytes detected after framed body"
                .to_string(),
        ));
    }
    // Anti-pipelining check 2: non-blocking MSG_PEEK on socket fd
    if let Some(fd) = socket_raw_fd {
        let mut peek_byte = [0u8; 1];
        let n = unsafe {
            libc::recv(
                fd,
                peek_byte.as_mut_ptr() as *mut libc::c_void,
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n > 0 {
            return Err(Http11ParseError::BadRequest(
                "HTTP_PIPELINING_FORBIDDEN: queued pipelined request detected on socket"
                    .to_string(),
            ));
        }
    }

    Ok(StrictHttp11Request {
        method,
        path,
        version,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn strict_rfc9112_accepts_valid_cl_and_chunked_requests() {
        let mut c = Cursor::new(b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nContent-Length: 15\r\n\r\n{\"stream\":true}".as_slice());
        let req = read_strict_rfc9112_request(&mut c, None, None).unwrap();
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/v1/chat/completions");
        assert_eq!(req.body, br#"{"stream":true}"#);

        let mut ch = Cursor::new(
            b"POST /v1/chat/completions HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n".as_slice(),
        );
        let req2 = read_strict_rfc9112_request(&mut ch, None, None).unwrap();
        assert_eq!(req2.body, b"hello");
    }

    #[test]
    fn strict_rfc9112_rejects_smuggling_pipelining_host_override_and_traversal() {
        let cases: &[(&str, &[u8])] = &[
            ("CL+TE", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
            ("dup CL", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi"),
            ("obs-fold", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Foo: a\r\n b\r\nContent-Length: 0\r\n\r\n"),
            ("space before colon", b"POST /v1/chat/completions HTTP/1.1\r\nHost : 127.0.0.1\r\nContent-Length: 0\r\n\r\n"),
            ("bare LF", b"POST /v1/chat/completions HTTP/1.1\nHost: 127.0.0.1\nContent-Length: 0\n\n"),
            ("bare CR", b"POST /v1/chat/completions HTTP/1.1\rHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"),
            ("chunk extension", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\ntest\r\n0\r\n\r\n"),
            ("pipelining", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n\r\n{}GET /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"),
            ("external Host", b"POST /v1/chat/completions HTTP/1.1\r\nHost: evil.attacker.example\r\nContent-Length: 0\r\n\r\n"),
            ("X-Forwarded-Host", b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Host: evil.example\r\nContent-Length: 0\r\n\r\n"),
            ("absolute URI", b"POST http://169.254.169.254/latest/meta-data HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"),
            ("dotdot traversal", b"POST /v1/../admin HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"),
            ("percent traversal", b"POST /v1/%2e%2e/admin HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n"),
        ];
        for (label, raw) in cases {
            let mut c = Cursor::new(*raw);
            let res = read_strict_rfc9112_request(&mut c, None, None);
            assert!(
                matches!(res, Err(Http11ParseError::BadRequest(_))),
                "case '{label}' MUST fail with 400 BadRequest, got: {res:?}"
            );
        }
    }

    #[test]
    fn chunked_decoder_compacts_buffer_enforces_wire_cap_and_does_not_overread() {
        // Custom reader feeding 128 bytes at a time and recording max read request size
        struct RecordingReader {
            data: Vec<u8>,
            pos: usize,
            max_requested: usize,
        }
        impl Read for RecordingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.max_requested = self.max_requested.max(buf.len());
                if self.pos >= self.data.len() {
                    return Ok(0);
                }
                let take = buf.len().min(64).min(self.data.len() - self.pos);
                buf[..take].copy_from_slice(&self.data[self.pos..self.pos + take]);
                self.pos += take;
                Ok(take)
            }
        }

        // 1. Many chunks decode cleanly with bounded buffer compaction and never request > 4096 bytes
        let mut wire = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        let mut expected_body = Vec::new();
        for _ in 0..250 {
            wire.extend_from_slice(b"10\r\n0123456789abcdef\r\n");
            expected_body.extend_from_slice(b"0123456789abcdef");
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let mut rr = RecordingReader {
            data: wire,
            pos: 0,
            max_requested: 0,
        };
        let req = read_strict_rfc9112_request(&mut rr, None, Some(8192)).unwrap();
        assert_eq!(req.body, expected_body);
        assert!(rr.max_requested <= 4096);

        // 2. Chunked pipelined trailing bytes after 0\r\n\r\n are STILL rejected after compaction
        let piped = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\nGET /evil HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        let mut c_pipe = Cursor::new(piped.as_slice());
        assert!(matches!(
            read_strict_rfc9112_request(&mut c_pipe, None, Some(1024)),
            Err(Http11ParseError::BadRequest(m)) if m.contains("PIPELINING")
        ));

        // 3. Pathological 1-byte-chunk framing flood exceeding max_raw_wire_bytes fails closed (413)
        // With max_body_override = 100_000, max_raw_wire_bytes = 16384 + 200_000 = 216_384.
        // 40_000 1-byte chunks = 40_000 decoded bytes (< 100_000) but 240_000 raw wire bytes (> 216_384)!
        let mut flood = b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for _ in 0..40_000 {
            flood.extend_from_slice(b"1\r\nx\r\n");
        }
        flood.extend_from_slice(b"0\r\n\r\n");
        let mut c_flood = Cursor::new(flood.as_slice());
        let flood_err = read_strict_rfc9112_request(&mut c_flood, None, Some(100_000)).unwrap_err();
        assert!(
            matches!(flood_err, Http11ParseError::PayloadTooLarge(ref m) if m.contains("raw wire bytes")),
            "expected PayloadTooLarge for raw wire framing flood, got {flood_err:?}"
        );
    }
}
