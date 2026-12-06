// SPDX-License-Identifier: Apache-2.0
//! Normative Restricted RFC 8785 JCS (`ACDCR-SPEC-01`) parser, validator, and canonicalizer.

use std::collections::HashSet;
use std::fmt;
use unicode_normalization::UnicodeNormalization;

pub const MIN_SAFE_INT: i64 = -9_007_199_254_740_991;
pub const MAX_SAFE_INT: i64 = 9_007_199_254_740_991;
const MAX_NESTING_DEPTH: usize = 64;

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
            JcsError::MaxDepthExceeded => write!(f, "maximum JSON nesting depth exceeded"),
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

/// Parses a Restricted-JCS value (allowing JSON whitespace during general parse; use
/// `parse_wire_canonical_doc` when enforcing wire-canonical byte identity per `SPEC-JCS-010`).
pub fn parse_restricted_jcs(raw_bytes: &[u8]) -> Result<JcsValue, JcsError> {
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JcsError::Utf8BomProhibited);
    }
    let text = std::str::from_utf8(raw_bytes).map_err(|_| JcsError::InvalidUtf8)?;
    let mut parser = Parser {
        bytes: text.as_bytes(),
        text,
        pos: 0,
    };
    parser.skip_ws();
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JcsError::TrailingBytes(parser.pos));
    }
    Ok(val)
}

/// Enforces `SPEC-JCS-001` through `SPEC-JCS-010` on a standalone `.jcs.json` file
/// (allowing at most one optional trailing LF `0x0A` at end-of-file).
pub fn parse_wire_canonical_doc(raw_bytes: &[u8]) -> Result<JcsValue, JcsError> {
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

/// Enforces `SPEC-JCS-001` through `SPEC-JCS-010` line-by-line on an `.ndjson` stream.
/// Returns `Ok(vec![])` if `raw_bytes` is completely empty (`0` bytes) so callers can classify
/// empty event logs under `SPEC-CHAIN-002` (`Exit 12`).
pub fn parse_wire_canonical_ndjson(raw_bytes: &[u8]) -> Result<Vec<JcsValue>, JcsError> {
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(JcsError::Utf8BomProhibited);
    }
    if raw_bytes.is_empty() {
        return Ok(Vec::new());
    }
    // Single bare LF is an empty line, which is prohibited.
    if raw_bytes == b"\n" {
        return Err(JcsError::EmptyNdjsonLine);
    }
    let body = raw_bytes.strip_suffix(b"\n").unwrap_or(raw_bytes);
    let mut out = Vec::new();
    for line in body.split(|&b| b == b'\n') {
        if line.is_empty() || line.ends_with(b"\r") {
            return Err(JcsError::EmptyNdjsonLine);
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

/// Serializes a `JcsValue` into canonical Restricted-JCS UTF-8 bytes (`SPEC-JCS-007..009`).
pub fn to_canonical_bytes(val: &JcsValue) -> Result<Vec<u8>, JcsError> {
    let mut out = Vec::with_capacity(128);
    write_canonical_into(val, &mut out)?;
    Ok(out)
}

fn write_canonical_into(val: &JcsValue, out: &mut Vec<u8>) -> Result<(), JcsError> {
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
            if !is_strict_nfc(s) {
                return Err(JcsError::NonNfcString);
            }
            write_escaped_string(s, out);
        }
        JcsValue::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_into(item, out)?;
            }
            out.push(b']');
        }
        JcsValue::Object(entries) => {
            let mut sorted_refs: Vec<&(String, JcsValue)> = entries.iter().collect();
            sorted_refs.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
            out.push(b'{');
            for (idx, (k, v)) in sorted_refs.iter().enumerate() {
                if !is_strict_nfc(k) {
                    return Err(JcsError::NonNfcObjectKey);
                }
                if idx > 0 {
                    out.push(b',');
                }
                write_escaped_string(k, out);
                out.push(b':');
                write_canonical_into(v, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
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

struct Parser<'a> {
    bytes: &'a [u8],
    text: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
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

    fn parse_value(&mut self, depth: usize) -> Result<JcsValue, JcsError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(JcsError::MaxDepthExceeded);
        }
        let b = self.peek().ok_or(JcsError::UnexpectedEof)?;
        match b {
            b'n' => self.parse_literal(b"null", JcsValue::Null),
            b't' => self.parse_literal(b"true", JcsValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JcsValue::Bool(false)),
            b'"' => {
                let s = self.parse_string()?;
                if !is_strict_nfc(&s) {
                    return Err(JcsError::NonNfcString);
                }
                Ok(JcsValue::String(s))
            }
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_integer(),
            b'+' | b'.' | b'I' | b'N' => Err(JcsError::FloatOrInvalidNumber(self.pos)),
            other => Err(JcsError::UnexpectedByte(self.pos, other)),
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
                // Check if -0.x or -0e vs -0 or -01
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

    fn parse_string(&mut self) -> Result<String, JcsError> {
        if self.peek() != Some(b'"') {
            return Err(JcsError::UnexpectedByte(self.pos, self.bytes[self.pos]));
        }
        self.pos += 1; // skip opening quote
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                let esc_pos = self.pos;
                self.pos += 1;
                let esc = self.peek().ok_or(JcsError::UnexpectedEof)?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            // High surrogate must be followed immediately by \uDC00..\uDFFF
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
                            let ch = char::from_u32(scalar).ok_or(JcsError::LoneSurrogate(esc_pos))?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(JcsError::LoneSurrogate(esc_pos));
                        } else {
                            let ch = char::from_u32(code as u32).ok_or(JcsError::InvalidEscape(esc_pos))?;
                            out.push(ch);
                        }
                    }
                    _ => return Err(JcsError::InvalidEscape(esc_pos)),
                }
            } else if b < 0x20 {
                return Err(JcsError::ControlCharInString(self.pos));
            } else {
                // Valid UTF-8 scalar value from validated self.text
                let ch = self.text[self.pos..].chars().next().ok_or(JcsError::InvalidUtf8)?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err(JcsError::UnexpectedEof)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JcsValue, JcsError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(JcsError::MaxDepthExceeded);
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JcsValue::Array(items));
        }
        loop {
            self.skip_ws();
            let item = self.parse_value(depth)?;
            items.push(item);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                Some(other) => return Err(JcsError::UnexpectedByte(self.pos, other)),
                None => return Err(JcsError::UnexpectedEof),
            }
        }
        Ok(JcsValue::Array(items))
    }

    fn parse_object(&mut self, depth: usize) -> Result<JcsValue, JcsError> {
        if depth > MAX_NESTING_DEPTH {
            return Err(JcsError::MaxDepthExceeded);
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, JcsValue)> = Vec::new();
        let mut seen_keys: HashSet<String> = HashSet::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JcsValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                let b = self.peek().ok_or(JcsError::UnexpectedEof)?;
                return Err(JcsError::UnexpectedByte(self.pos, b));
            }
            let key = self.parse_string()?;
            if !is_strict_nfc(&key) {
                return Err(JcsError::NonNfcObjectKey);
            }
            if !seen_keys.insert(key.clone()) {
                return Err(JcsError::DuplicateObjectKey(key));
            }
            self.skip_ws();
            match self.peek() {
                Some(b':') => self.pos += 1,
                Some(other) => return Err(JcsError::UnexpectedByte(self.pos, other)),
                None => return Err(JcsError::UnexpectedEof),
            }
            self.skip_ws();
            let val = self.parse_value(depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                Some(other) => return Err(JcsError::UnexpectedByte(self.pos, other)),
                None => return Err(JcsError::UnexpectedEof),
            }
        }
        entries.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
        Ok(JcsValue::Object(entries))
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
