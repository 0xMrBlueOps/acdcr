// SPDX-License-Identifier: Apache-2.0
//! Normative Restricted RFC 8785 JCS (`ACDCR-SPEC-01` `v0.1-draft+a1` / `RFC-0001`)
//! iterative non-recursive parser, resource-bound validator, and iterative canonicalizer.

use std::collections::HashSet;
use std::fmt;
use unicode_normalization::UnicodeNormalization;

pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;

/// `SPEC-JCS-011`: Maximum container nesting depth (`[` and `{`, inclusive of empty containers).
pub const MAX_CONTAINER_DEPTH: usize = 64;
/// `SPEC-JCS-012`: Maximum raw encoded bytes for a standalone `.jcs.json` document or single `.ndjson` line.
pub const MAX_ENCODED_DOC_BYTES: usize = 1_048_576;
/// `SPEC-JCS-012`: Maximum raw encoded bytes for an entire `.ndjson` stream (`64 MiB`).
pub const MAX_ENCODED_NDJSON_BYTES: usize = 67_108_864;
/// `SPEC-JCS-012`: Maximum number of record lines in an `.ndjson` stream.
pub const MAX_NDJSON_RECORDS: usize = 65_536;
/// `SPEC-JCS-013`: Maximum decoded UTF-8 byte length for any string value or object member key (`64 KiB`).
pub const MAX_STRING_UTF8_BYTES: usize = 65_536;
/// `SPEC-JCS-014`: Maximum direct key-value pairs per JSON Object.
pub const MAX_OBJECT_MEMBERS: usize = 1_024;
/// `SPEC-JCS-015`: Maximum direct elements per JSON Array.
pub const MAX_ARRAY_ELEMENTS: usize = 4_096;
/// `SPEC-JCS-016`: Maximum total JSON value nodes per document or `.ndjson` record line.
pub const MAX_TOTAL_NODES: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsValue {
    Null,
    Bool(bool),
    Integer(i64),
    String(String),
    Array(Vec<JcsValue>),
    /// Stored sorted by RFC 8785 UTF-16 code units with unique NFC keys.
    Object(Vec<(String, JcsValue)>),
}

impl JcsValue {
    pub fn as_object(&self) -> Option<&[(String, JcsValue)]> {
        match self {
            JcsValue::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JcsValue]> {
        match self {
            JcsValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JcsValue::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JcsValue::Integer(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JcsValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn is_null(&self) -> bool {
        matches!(self, JcsValue::Null)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JcsError {
    Utf8BomProhibited,
    InvalidUtf8,
    UnexpectedEof,
    UnexpectedByte(usize, u8),
    TrailingBytes(usize),
    MaxDepthExceeded,
    MaxDocumentBytesExceeded,
    MaxNdjsonStreamBytesExceeded,
    MaxNdjsonRecordsExceeded,
    MaxStringBytesExceeded,
    MaxObjectMembersExceeded,
    MaxArrayElementsExceeded,
    MaxTotalNodesExceeded,
    ControlCharInString(usize),
    InvalidEscape(usize),
    LoneSurrogate(usize),
    NonNfcString,
    NonNfcObjectKey,
    DuplicateObjectKey(String),
    FloatOrInvalidNumber(usize),
    NegativeZeroProhibited(usize),
    LeadingZeroProhibited(usize),
    IntegerOutOfSafeRange,
    EmptyNdjsonLine,
    UnterminatedNdjsonRecord,
    WireNonCanonical,
}

impl fmt::Display for JcsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            JcsError::Utf8BomProhibited => write!(f, "UTF-8 BOM (0xEFBBBF) is prohibited (SPEC-JCS-001)"),
            JcsError::InvalidUtf8 => write!(f, "input is not valid UTF-8 (SPEC-JCS-001)"),
            JcsError::UnexpectedEof => write!(f, "unexpected end of JSON input"),
            JcsError::UnexpectedByte(pos, b) => write!(f, "unexpected byte 0x{b:02x} at offset {pos}"),
            JcsError::TrailingBytes(pos) => write!(f, "trailing bytes at offset {pos} (SPEC-JCS-009/010)"),
            JcsError::MaxDepthExceeded => write!(f, "container nesting depth exceeds {MAX_CONTAINER_DEPTH} (SPEC-JCS-011)"),
            JcsError::MaxDocumentBytesExceeded => write!(f, "encoded document/line exceeds {MAX_ENCODED_DOC_BYTES} bytes (SPEC-JCS-012)"),
            JcsError::MaxNdjsonStreamBytesExceeded => write!(f, "encoded NDJSON stream exceeds {MAX_ENCODED_NDJSON_BYTES} bytes (SPEC-JCS-012)"),
            JcsError::MaxNdjsonRecordsExceeded => write!(f, "NDJSON record count exceeds {MAX_NDJSON_RECORDS} (SPEC-JCS-012)"),
            JcsError::MaxStringBytesExceeded => write!(f, "decoded string/key exceeds {MAX_STRING_UTF8_BYTES} UTF-8 bytes (SPEC-JCS-013)"),
            JcsError::MaxObjectMembersExceeded => write!(f, "object member count exceeds {MAX_OBJECT_MEMBERS} (SPEC-JCS-014)"),
            JcsError::MaxArrayElementsExceeded => write!(f, "array element count exceeds {MAX_ARRAY_ELEMENTS} (SPEC-JCS-015)"),
            JcsError::MaxTotalNodesExceeded => write!(f, "total AST value nodes exceed {MAX_TOTAL_NODES} (SPEC-JCS-016)"),
            JcsError::ControlCharInString(pos) => write!(f, "unescaped control character in string at offset {pos}"),
            JcsError::InvalidEscape(pos) => write!(f, "invalid string escape sequence at offset {pos}"),
            JcsError::LoneSurrogate(pos) => write!(f, "unpaired UTF-16 surrogate escape at offset {pos} (SPEC-JCS-001)"),
            JcsError::NonNfcString => write!(f, "string value is not Unicode NFC normalized (SPEC-JCS-005)"),
            JcsError::NonNfcObjectKey => write!(f, "object member key is not Unicode NFC normalized (SPEC-JCS-005)"),
            JcsError::DuplicateObjectKey(k) => write!(f, "duplicate JSON object key '{k}' (SPEC-JCS-006)"),
            JcsError::FloatOrInvalidNumber(pos) => write!(f, "floating-point, exponent, or invalid numeric token at offset {pos} (SPEC-JCS-003)"),
            JcsError::NegativeZeroProhibited(pos) => write!(f, "negative zero '-0' is prohibited at offset {pos} (SPEC-JCS-003)"),
            JcsError::LeadingZeroProhibited(pos) => write!(f, "leading zero in integer is prohibited at offset {pos} (SPEC-JCS-003)"),
            JcsError::IntegerOutOfSafeRange => write!(f, "integer outside safe range [-9007199254740991, 9007199254740991] (SPEC-JCS-004)"),
            JcsError::EmptyNdjsonLine => write!(f, "empty or CRLF line in NDJSON stream (SPEC-JCS-010)"),
            JcsError::UnterminatedNdjsonRecord => write!(f, "non-empty NDJSON stream missing terminating 0x0A LF on final record (SPEC-JCS-010)"),
            JcsError::WireNonCanonical => write!(f, "stored document bytes deviate from canonical Restricted-JCS output (SPEC-JCS-010)"),
        }
    }
}

impl std::error::Error for JcsError {}

pub fn is_strict_nfc(s: &str) -> bool {
    s.nfc().eq(s.chars())
}

pub fn cmp_utf16_code_units(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Parses a Restricted-JCS value iteratively (`SPEC-JCS-017`), enforcing `SPEC-JCS-001..016`.
pub fn parse_restricted_jcs(raw_bytes: &[u8]) -> Result<JcsValue, JcsError> {
    if raw_bytes.len() > MAX_ENCODED_DOC_BYTES {
        return Err(JcsError::MaxDocumentBytesExceeded);
    }
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JcsError::Utf8BomProhibited);
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|_| JcsError::InvalidUtf8)?;
    let mut parser = IterativeParser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
        total_nodes: 0,
    };
    parser.skip_ws();
    let val = parser.parse_document_iterative()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JcsError::TrailingBytes(parser.pos));
    }
    Ok(val)
}

/// Enforces `SPEC-JCS-001` through `SPEC-JCS-017` on a standalone `.jcs.json` file
/// (checking `raw_bytes.len() <= MAX_ENCODED_DOC_BYTES` prior to stripping optional trailing LF).
pub fn parse_wire_canonical_doc(raw_bytes: &[u8]) -> Result<JcsValue, JcsError> {
    if raw_bytes.len() > MAX_ENCODED_DOC_BYTES {
        return Err(JcsError::MaxDocumentBytesExceeded);
    }
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JcsError::Utf8BomProhibited);
    }
    let body = raw_bytes.strip_suffix(b"\n").unwrap_or(raw_bytes);
    if body.is_empty() {
        return Err(JcsError::UnexpectedEof);
    }
    let val = parse_restricted_jcs(body)?;
    let canonical = to_canonical_bytes(&val)?;
    if body != canonical.as_slice() {
        return Err(JcsError::WireNonCanonical);
    }
    Ok(val)
}

/// Enforces `SPEC-JCS-001` through `SPEC-JCS-017` line-by-line on an `.ndjson` stream.
pub fn parse_wire_canonical_ndjson(raw_bytes: &[u8]) -> Result<Vec<JcsValue>, JcsError> {
    if raw_bytes.len() > MAX_ENCODED_NDJSON_BYTES {
        return Err(JcsError::MaxNdjsonStreamBytesExceeded);
    }
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JcsError::Utf8BomProhibited);
    }
    if raw_bytes.is_empty() {
        return Ok(Vec::new());
    }
    if raw_bytes == b"\n" {
        return Err(JcsError::EmptyNdjsonLine);
    }
    if !raw_bytes.ends_with(b"\n") {
        return Err(JcsError::UnterminatedNdjsonRecord);
    }
    let body = &raw_bytes[..raw_bytes.len() - 1];
    let mut out = Vec::new();
    for line in body.split(|&b| b == b'\n') {
        if out.len() >= MAX_NDJSON_RECORDS {
            return Err(JcsError::MaxNdjsonRecordsExceeded);
        }
        if line.is_empty() || line.ends_with(b"\r") {
            return Err(JcsError::EmptyNdjsonLine);
        }
        if line.len() > MAX_ENCODED_DOC_BYTES {
            return Err(JcsError::MaxDocumentBytesExceeded);
        }
        let val = parse_restricted_jcs(line)?;
        let canonical = to_canonical_bytes(&val)?;
        if line != canonical.as_slice() {
            return Err(JcsError::WireNonCanonical);
        }
        out.push(val);
    }
    Ok(out)
}

enum SerStep<'a> {
    Value(&'a JcsValue, usize),
    RawByte(u8),
    ObjectKey(&'a str),
}

/// Serializes a `JcsValue` into canonical Restricted-JCS UTF-8 bytes iteratively (`SPEC-JCS-017`),
/// enforcing `SPEC-JCS-004`, `005`, `007..009`, and `011..016`.
pub fn to_canonical_bytes(root: &JcsValue) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::with_capacity(128);
    let mut stack: Vec<SerStep<'_>> = Vec::with_capacity(MAX_CONTAINER_DEPTH * 2 + 4);
    let mut total_nodes: usize = 0;

    stack.push(SerStep::Value(root, 0));

    while let Some(step) = stack.pop() {
        match step {
            SerStep::RawByte(b) => out.push(b),
            SerStep::ObjectKey(k) => {
                if k.len() > MAX_STRING_UTF8_BYTES {
                    return Err(JcsError::MaxStringBytesExceeded);
                }
                if !is_strict_nfc(k) {
                    return Err(JcsError::NonNfcObjectKey);
                }
                write_escaped_string(k, &mut out);
                out.push(b':');
            }
            SerStep::Value(val, depth) => {
                total_nodes += 1;
                if total_nodes > MAX_TOTAL_NODES {
                    return Err(JcsError::MaxTotalNodesExceeded);
                }
                match val {
                    JcsValue::Null => out.extend_from_slice(b"null"),
                    JcsValue::Bool(true) => out.extend_from_slice(b"true"),
                    JcsValue::Bool(false) => out.extend_from_slice(b"false"),
                    JcsValue::Integer(n) => {
                        if *n < MIN_SAFE_INT || *n > MAX_SAFE_INT {
                            return Err(JcsError::IntegerOutOfSafeRange);
                        }
                        out.extend_from_slice(n.to_string().as_bytes());
                    }
                    JcsValue::String(s) => {
                        if s.len() > MAX_STRING_UTF8_BYTES {
                            return Err(JcsError::MaxStringBytesExceeded);
                        }
                        if !is_strict_nfc(s) {
                            return Err(JcsError::NonNfcString);
                        }
                        write_escaped_string(s, &mut out);
                    }
                    JcsValue::Array(items) => {
                        let next_depth = depth + 1;
                        if next_depth > MAX_CONTAINER_DEPTH {
                            return Err(JcsError::MaxDepthExceeded);
                        }
                        if items.len() > MAX_ARRAY_ELEMENTS {
                            return Err(JcsError::MaxArrayElementsExceeded);
                        }
                        out.push(b'[');
                        stack.push(SerStep::RawByte(b']'));
                        for (idx, item) in items.iter().enumerate().rev() {
                            stack.push(SerStep::Value(item, next_depth));
                            if idx > 0 {
                                stack.push(SerStep::RawByte(b','));
                            }
                        }
                    }
                    JcsValue::Object(entries) => {
                        let next_depth = depth + 1;
                        if next_depth > MAX_CONTAINER_DEPTH {
                            return Err(JcsError::MaxDepthExceeded);
                        }
                        if entries.len() > MAX_OBJECT_MEMBERS {
                            return Err(JcsError::MaxObjectMembersExceeded);
                        }
                        let mut sorted_refs: Vec<&(String, JcsValue)> = entries.iter().collect();
                        sorted_refs.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
                        out.push(b'{');
                        stack.push(SerStep::RawByte(b'}'));
                        for (idx, (k, v)) in sorted_refs.into_iter().enumerate().rev() {
                            stack.push(SerStep::Value(v, next_depth));
                            stack.push(SerStep::ObjectKey(k));
                            if idx > 0 {
                                stack.push(SerStep::RawByte(b','));
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(out)
}

fn write_escaped_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        let cp = ch as u32;
        match cp {
            0x22 => out.extend_from_slice(b"\\\""),
            0x5C => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x09 => out.extend_from_slice(b"\\t"),
            0x0A => out.extend_from_slice(b"\\n"),
            0x0C => out.extend_from_slice(b"\\f"),
            0x0D => out.extend_from_slice(b"\\r"),
            0x00..=0x1F => {
                let hex = b"0123456789abcdef";
                out.extend_from_slice(&[
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    hex[((cp >> 4) & 0x0F) as usize],
                    hex[(cp & 0x0F) as usize],
                ]);
            }
            _ => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

enum ContainerFrame {
    Array {
        items: Vec<JcsValue>,
    },
    Object {
        entries: Vec<(String, JcsValue)>,
        seen_keys: HashSet<String>,
        pending_key: String,
    },
}

enum ParseState {
    ExpectValue,
    AfterValue(JcsValue),
}

struct IterativeParser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
    total_nodes: usize,
}

impl<'a> IterativeParser<'a> {
    #[inline]
    fn bump_node(&mut self) -> Result<(), JcsError> {
        self.total_nodes += 1;
        if self.total_nodes > MAX_TOTAL_NODES {
            Err(JcsError::MaxTotalNodesExceeded)
        } else {
            Ok(())
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_object_member_header(
        &mut self,
        seen_keys: &mut HashSet<String>,
    ) -> Result<String, JcsError> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            let b = self.peek().ok_or(JcsError::UnexpectedEof)?;
            return Err(JcsError::UnexpectedByte(self.pos, b));
        }
        let key = self.parse_string_bounded(true)?;
        if !seen_keys.insert(key.clone()) {
            return Err(JcsError::DuplicateObjectKey(key));
        }
        self.skip_ws();
        match self.peek() {
            Some(b':') => {
                self.pos += 1;
                Ok(key)
            }
            Some(other) => Err(JcsError::UnexpectedByte(self.pos, other)),
            None => Err(JcsError::UnexpectedEof),
        }
    }

    /// 100% iterative state machine (`SPEC-JCS-017`): zero call-stack recursion.
    fn parse_document_iterative(&mut self) -> Result<JcsValue, JcsError> {
        let mut stack: Vec<ContainerFrame> = Vec::with_capacity(MAX_CONTAINER_DEPTH);
        let mut state = ParseState::ExpectValue;

        loop {
            match state {
                ParseState::ExpectValue => {
                    self.skip_ws();
                    let b = self.peek().ok_or(JcsError::UnexpectedEof)?;
                    match b {
                        b'[' => {
                            if stack.len() + 1 > MAX_CONTAINER_DEPTH {
                                return Err(JcsError::MaxDepthExceeded);
                            }
                            self.bump_node()?;
                            self.pos += 1; // consume '['
                            self.skip_ws();
                            if self.peek() == Some(b']') {
                                self.pos += 1;
                                state = ParseState::AfterValue(JcsValue::Array(Vec::new()));
                            } else {
                                stack.push(ContainerFrame::Array { items: Vec::new() });
                                state = ParseState::ExpectValue;
                            }
                        }
                        b'{' => {
                            if stack.len() + 1 > MAX_CONTAINER_DEPTH {
                                return Err(JcsError::MaxDepthExceeded);
                            }
                            self.bump_node()?;
                            self.pos += 1; // consume '{'
                            self.skip_ws();
                            if self.peek() == Some(b'}') {
                                self.pos += 1;
                                state = ParseState::AfterValue(JcsValue::Object(Vec::new()));
                            } else {
                                let mut seen_keys = HashSet::new();
                                let first_key = self.parse_object_member_header(&mut seen_keys)?;
                                stack.push(ContainerFrame::Object {
                                    entries: Vec::new(),
                                    seen_keys,
                                    pending_key: first_key,
                                });
                                state = ParseState::ExpectValue;
                            }
                        }
                        b'n' => {
                            self.bump_node()?;
                            let v = self.parse_literal(b"null", JcsValue::Null)?;
                            state = ParseState::AfterValue(v);
                        }
                        b't' => {
                            self.bump_node()?;
                            let v = self.parse_literal(b"true", JcsValue::Bool(true))?;
                            state = ParseState::AfterValue(v);
                        }
                        b'f' => {
                            self.bump_node()?;
                            let v = self.parse_literal(b"false", JcsValue::Bool(false))?;
                            state = ParseState::AfterValue(v);
                        }
                        b'"' => {
                            self.bump_node()?;
                            let s = self.parse_string_bounded(false)?;
                            state = ParseState::AfterValue(JcsValue::String(s));
                        }
                        b'-' | b'0'..=b'9' => {
                            self.bump_node()?;
                            let v = self.parse_integer()?;
                            state = ParseState::AfterValue(v);
                        }
                        b'+' | b'.' | b'I' | b'N' => {
                            return Err(JcsError::FloatOrInvalidNumber(self.pos));
                        }
                        other => return Err(JcsError::UnexpectedByte(self.pos, other)),
                    }
                }
                ParseState::AfterValue(val) => match stack.pop() {
                    None => return Ok(val),
                    Some(ContainerFrame::Array { mut items }) => {
                        if items.len() >= MAX_ARRAY_ELEMENTS {
                            return Err(JcsError::MaxArrayElementsExceeded);
                        }
                        items.push(val);
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                if items.len() >= MAX_ARRAY_ELEMENTS {
                                    return Err(JcsError::MaxArrayElementsExceeded);
                                }
                                self.pos += 1;
                                stack.push(ContainerFrame::Array { items });
                                state = ParseState::ExpectValue;
                            }
                            Some(b']') => {
                                self.pos += 1;
                                state = ParseState::AfterValue(JcsValue::Array(items));
                            }
                            Some(other) => return Err(JcsError::UnexpectedByte(self.pos, other)),
                            None => return Err(JcsError::UnexpectedEof),
                        }
                    }
                    Some(ContainerFrame::Object {
                        mut entries,
                        mut seen_keys,
                        pending_key,
                    }) => {
                        if entries.len() >= MAX_OBJECT_MEMBERS {
                            return Err(JcsError::MaxObjectMembersExceeded);
                        }
                        entries.push((pending_key, val));
                        self.skip_ws();
                        match self.peek() {
                            Some(b',') => {
                                if entries.len() >= MAX_OBJECT_MEMBERS {
                                    return Err(JcsError::MaxObjectMembersExceeded);
                                }
                                self.pos += 1;
                                let next_key = self.parse_object_member_header(&mut seen_keys)?;
                                stack.push(ContainerFrame::Object {
                                    entries,
                                    seen_keys,
                                    pending_key: next_key,
                                });
                                state = ParseState::ExpectValue;
                            }
                            Some(b'}') => {
                                self.pos += 1;
                                entries.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
                                state = ParseState::AfterValue(JcsValue::Object(entries));
                            }
                            Some(other) => return Err(JcsError::UnexpectedByte(self.pos, other)),
                            None => return Err(JcsError::UnexpectedEof),
                        }
                    }
                },
            }
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JcsValue) -> Result<JcsValue, JcsError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JcsError::UnexpectedByte(self.pos, self.bytes[self.pos]))
        }
    }

    fn parse_integer(&mut self) -> Result<JcsValue, JcsError> {
        let start = self.pos;
        if self.bytes[self.pos] == b'-' {
            self.pos += 1;
            let next = self.peek().ok_or(JcsError::UnexpectedEof)?;
            if next == b'0' {
                let after_zero = self.bytes.get(self.pos + 1).copied();
                if matches!(after_zero, Some(b'.' | b'e' | b'E')) {
                    return Err(JcsError::FloatOrInvalidNumber(start));
                }
                if matches!(after_zero, Some(b'0'..=b'9')) {
                    return Err(JcsError::LeadingZeroProhibited(start));
                }
                return Err(JcsError::NegativeZeroProhibited(start));
            }
            if !next.is_ascii_digit() {
                return Err(JcsError::FloatOrInvalidNumber(start));
            }
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        } else if self.bytes[self.pos] == b'0' {
            self.pos += 1;
            if let Some(next) = self.peek() {
                if matches!(next, b'.' | b'e' | b'E') {
                    return Err(JcsError::FloatOrInvalidNumber(start));
                }
                if next.is_ascii_digit() {
                    return Err(JcsError::LeadingZeroProhibited(start));
                }
            }
        } else {
            while let Some(d) = self.peek() {
                if d.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }

        if let Some(next) = self.peek() {
            if matches!(next, b'.' | b'e' | b'E' | b'+') || next.is_ascii_alphabetic() {
                return Err(JcsError::FloatOrInvalidNumber(start));
            }
        }

        let token = &self.text[start..self.pos];
        if token.len() > 20 {
            return Err(JcsError::IntegerOutOfSafeRange);
        }
        let parsed: i128 = token.parse().map_err(|_| JcsError::IntegerOutOfSafeRange)?;
        if parsed < (MIN_SAFE_INT as i128) || parsed > (MAX_SAFE_INT as i128) {
            return Err(JcsError::IntegerOutOfSafeRange);
        }
        Ok(JcsValue::Integer(parsed as i64))
    }

    fn parse_hex4(&mut self) -> Result<u16, JcsError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(JcsError::UnexpectedEof);
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let b = self.bytes[self.pos + i];
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(JcsError::InvalidEscape(self.pos + i)),
            };
            val = (val << 4) | digit;
        }
        self.pos += 4;
        Ok(val)
    }

    #[inline]
    fn push_bounded_char(out: &mut String, ch: char) -> Result<(), JcsError> {
        if out.len() + ch.len_utf8() > MAX_STRING_UTF8_BYTES {
            return Err(JcsError::MaxStringBytesExceeded);
        }
        out.push(ch);
        Ok(())
    }

    fn parse_string_bounded(&mut self, is_key: bool) -> Result<String, JcsError> {
        if self.peek() != Some(b'"') {
            return Err(JcsError::UnexpectedByte(self.pos, self.bytes[self.pos]));
        }
        self.pos += 1; // skip opening quote
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                if !is_strict_nfc(&out) {
                    return Err(if is_key {
                        JcsError::NonNfcObjectKey
                    } else {
                        JcsError::NonNfcString
                    });
                }
                return Ok(out);
            }
            if b == b'\\' {
                let esc_pos = self.pos;
                self.pos += 1;
                let esc = self.peek().ok_or(JcsError::UnexpectedEof)?;
                self.pos += 1;
                let decoded = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{0008}',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.pos + 2 > self.bytes.len()
                                || self.bytes[self.pos] != b'\\'
                                || self.bytes[self.pos + 1] != b'u'
                            {
                                return Err(JcsError::LoneSurrogate(esc_pos));
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(JcsError::LoneSurrogate(esc_pos));
                            }
                            let scalar = 0x10000u32
                                + (((code - 0xD800) as u32) << 10)
                                + ((low - 0xDC00) as u32);
                            char::from_u32(scalar).ok_or(JcsError::LoneSurrogate(esc_pos))?
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JcsError::LoneSurrogate(esc_pos));
                        } else {
                            char::from_u32(code as u32).ok_or(JcsError::InvalidEscape(esc_pos))?
                        }
                    }
                    _ => return Err(JcsError::InvalidEscape(esc_pos)),
                };
                Self::push_bounded_char(&mut out, decoded)?;
            } else if b < 0x20 {
                return Err(JcsError::ControlCharInString(self.pos));
            } else {
                let ch = self.text[self.pos..].chars().next().ok_or(JcsError::InvalidUtf8)?;
                Self::push_bounded_char(&mut out, ch)?;
                self.pos += ch.len_utf8();
            }
        }
        Err(JcsError::UnexpectedEof)
    }
}

/// Iterative destructor helper so dropping deeply nested `JcsValue` trees never recurses on the call stack.
impl Drop for JcsValue {
    fn drop(&mut self) {
        let mut stack: Vec<JcsValue> = Vec::new();
        match self {
            JcsValue::Array(items) if !items.is_empty() => {
                stack.extend(std::mem::take(items));
            }
            JcsValue::Object(entries) if !entries.is_empty() => {
                for (_, v) in std::mem::take(entries) {
                    stack.push(v);
                }
            }
            _ => return,
        }
        while let Some(mut node) = stack.pop() {
            match &mut node {
                JcsValue::Array(items) => {
                    stack.extend(std::mem::take(items));
                }
                JcsValue::Object(entries) => {
                    for (_, v) in std::mem::take(entries) {
                        stack.push(v);
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_supplementary_sorts_before_bmp_pua() {
        let v = parse_restricted_jcs("{\"\\ue000\":1,\"\\ud800\\udc00\":2}".as_bytes()).unwrap();
        let bytes = to_canonical_bytes(&v).unwrap();
        let expected = format!("{{\"{}\":2,\"{}\":1}}", '\u{10000}', '\u{e000}');
        assert_eq!(bytes, expected.as_bytes());
    }

    #[test]
    fn rejects_floats_neg_zero_dups_and_non_nfc() {
        assert!(parse_restricted_jcs(b"{\"a\":1.0}").is_err());
        assert!(parse_restricted_jcs(b"{\"a\":-0}").is_err());
        assert!(parse_restricted_jcs(b"{\"a\":01}").is_err());
        assert!(parse_restricted_jcs(b"{\"a\":9007199254740992}").is_err());
        assert!(parse_restricted_jcs(b"{\"a\":1,\"a\":2}").is_err());
        assert!(parse_restricted_jcs(b"{\"a\":1,\"\\u0061\":2}").is_err());
        assert!(parse_restricted_jcs("{\"a\":\"cafe\u{0301}\"}".as_bytes()).is_err());
    }
}
