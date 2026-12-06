// SPDX-License-Identifier: Apache-2.0
//! Fixed-budget deterministic PRNG + structure-aware + byte-mutation fuzzer for `acdcr-jcs`.
//! Checks:
//! 1. Zero panics across 500,000 arbitrary & adversarial byte/JSON mutations.
//! 2. Roundtrip & canonical idempotency invariants on every accepted input:
//!    - `c1 = to_canonical_bytes(v)` succeeds
//!    - `v2 = parse_wire_canonical_doc(&c1)` succeeds and `v2 == v`
//!    - `c2 = to_canonical_bytes(&v2)` equals `c1` byte-for-byte
//! 3. Emits a sampled corpus of 1,500 adversarial test inputs to JSON for cross-language
//!    differential checking against the clean-room Python JCS parser.

use acdcr_jcs::{
    parse_restricted_jcs, parse_wire_canonical_doc, parse_wire_canonical_ndjson,
    to_canonical_bytes, MAX_SAFE_INT, MIN_SAFE_INT,
};
use std::env;
use std::fs;
use std::time::Instant;

struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self { state: seed.max(1) }
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

fn gen_adversarial_input(rng: &mut XorShift64, iter: usize) -> Vec<u8> {
    match iter % 10 {
        0 => {
            // Pure random bytes
            let len = rng.next_usize(96);
            (0..len).map(|_| (rng.next_u64() & 0xFF) as u8).collect()
        }
        1 => {
            // Deeply nested arrays / objects probing depth limits (1..90)
            let depth = 1 + rng.next_usize(90);
            let mut out = Vec::with_capacity(depth * 2 + 4);
            if rng.next_usize(2) == 0 {
                out.extend(std::iter::repeat(b'[').take(depth));
                out.push(b'0');
                out.extend(std::iter::repeat(b']').take(depth));
            } else {
                for _ in 0..depth {
                    out.extend_from_slice(b"{\"a\":");
                }
                out.push(b'1');
                out.extend(std::iter::repeat(b'}').take(depth));
            }
            out
        }
        2 => {
            // Numeric boundary & float/exponent/zero edge cases
            let candidates: &[&[u8]] = &[
                b"0",
                b"-0",
                b"00",
                b"-01",
                b"+1",
                b"1.0",
                b"-0.0",
                b"1e0",
                b"1E-2",
                b"9007199254740991",
                b"-9007199254740991",
                b"9007199254740992",
                b"-9007199254740992",
                b"18446744073709551615",
                b"99999999999999999999999999999999999999999",
                b"-",
                b"1.",
                b".5",
                b"NaN",
                b"Infinity",
            ];
            let pick = candidates[rng.next_usize(candidates.len())];
            let mut out = b"{\"n\":".to_vec();
            out.extend_from_slice(pick);
            out.push(b'}');
            out
        }
        3 => {
            // Surrogate pairs, lone surrogates, control escapes, solidus, DEL
            let str_cases: &[&[u8]] = &[
                b"\"\\ud800\"",
                b"\"\\udfff\"",
                b"\"\\ud800\\u0041\"",
                b"\"\\ud800\\udc00\"",
                b"\"\\ud83d\\ude00\"",
                b"\"\\/\"",
                b"\"\\u001f\"",
                b"\"\\u001F\"",
                b"\"\\u0020\"",
                b"\"\\u007f\"",
                b"\"\x7f\"",
                b"\"\x1f\"",
                b"\"\\x41\"",
                b"\"\\u123\"",
            ];
            let pick = str_cases[rng.next_usize(str_cases.len())];
            let mut out = b"{\"s\":".to_vec();
            out.extend_from_slice(pick);
            out.push(b'}');
            out
        }
        4 => {
            // Unicode NFC vs NFD & UTF-16 vs UTF-8 sorting edge cases
            let cases: Vec<Vec<u8>> = vec![
                "{\"k\":\"caf\u{00e9}\"}".as_bytes().to_vec(),
                "{\"k\":\"cafe\u{0301}\"}".as_bytes().to_vec(),
                "{\"\u{10000}\":1,\"\u{e000}\":2}".as_bytes().to_vec(),
                "{\"\u{e000}\":2,\"\u{10000}\":1}".as_bytes().to_vec(),
                "{\"\\ud800\\udc00\":1,\"\\ue000\":2}".as_bytes().to_vec(),
                "{\"a\":1,\"a\":2}".as_bytes().to_vec(),
                "{\"a\":1,\"\\u0061\":2}".as_bytes().to_vec(),
                "\u{feff}{\"a\":1}".as_bytes().to_vec(),
            ];
            cases[rng.next_usize(cases.len())].clone()
        }
        _ => {
            // Valid structured JSON with random mutations injected
            let a = (rng.next_u64() % 2000) as i64 - 1000;
            let b_int = if rng.next_usize(4) == 0 {
                MAX_SAFE_INT
            } else if rng.next_usize(4) == 1 {
                MIN_SAFE_INT
            } else {
                (rng.next_u64() % 100_000) as i64
            };
            let mut base = format!(
                "{{\"alpha\":{a},\"beta\":[true,false,null,{b_int}],\"gamma\":\"ok-\\n-\\t-end\"}}"
            )
            .into_bytes();
            // Apply 0..=2 byte mutations
            let muts = rng.next_usize(3);
            for _ in 0..muts {
                if !base.is_empty() {
                    let pos = rng.next_usize(base.len());
                    base[pos] ^= (1u8 << (rng.next_usize(8))) as u8;
                }
            }
            base
        }
    }
}

fn main() {
    if env::args().nth(1).as_deref() == Some("--batch-stdin") {
        use std::io::{self, BufRead, Write};
        let stdin = io::stdin();
        let mut stdout = io::stdout();
        for line in stdin.lock().lines() {
            let hex_s = line.expect("line");
            let raw: Vec<u8> = (0..hex_s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex_s[i..i + 2], 16).unwrap())
                .collect();
            let doc_ok = parse_wire_canonical_doc(&raw).is_ok() as u8;
            let nd_ok = parse_wire_canonical_ndjson(&raw).is_ok() as u8;
            writeln!(stdout, "{doc_ok},{nd_ok}").unwrap();
        }
        return;
    }

    let budget: usize = env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(500_000);
    let sample_out = env::args().nth(2);

    let mut rng = XorShift64::new(0xACDC_2026_0101_BEEF);
    let start = Instant::now();

    let mut accepted_lenient = 0usize;
    let mut accepted_wire = 0usize;
    let mut accepted_ndjson = 0usize;
    let mut invariant_failures: Vec<String> = Vec::new();
    let mut differential_samples: Vec<String> = Vec::with_capacity(1500);

    for i in 0..budget {
        let raw = gen_adversarial_input(&mut rng, i);
        if i < 1500 {
            let hex_raw: String = raw.iter().map(|b| format!("{b:02x}")).collect();
            differential_samples.push(hex_raw);
        }

        if let Ok(val) = parse_restricted_jcs(&raw) {
            accepted_lenient += 1;
            match to_canonical_bytes(&val) {
                Ok(canon1) => match parse_wire_canonical_doc(&canon1) {
                    Ok(val2) => {
                        if val2 != val {
                            invariant_failures.push(format!("iter {i}: roundtrip value mismatch"));
                        }
                        let canon2 = to_canonical_bytes(&val2).expect("re-canonicalize");
                        if canon1 != canon2 {
                            invariant_failures.push(format!("iter {i}: canonical idempotency failed"));
                        }
                    }
                    Err(e) => {
                        invariant_failures.push(format!(
                            "iter {i}: canonical output rejected by parse_wire_canonical_doc: {e}"
                        ));
                    }
                },
                Err(e) => {
                    invariant_failures.push(format!("iter {i}: to_canonical_bytes failed on parsed val: {e}"));
                }
            }
        }

        if parse_wire_canonical_doc(&raw).is_ok() {
            accepted_wire += 1;
        }
        if parse_wire_canonical_ndjson(&raw).is_ok() {
            accepted_ndjson += 1;
        }
    }

    let elapsed_ms = start.elapsed().as_millis();
    if let Some(path) = sample_out {
        let json_lines = differential_samples.join("\n") + "\n";
        fs::write(path, json_lines).expect("write differential fuzz sample corpus");
    }

    println!(
        "{{\"budget\":{budget},\"elapsed_ms\":{elapsed_ms},\"accepted_lenient\":{accepted_lenient},\"accepted_wire\":{accepted_wire},\"accepted_ndjson\":{accepted_ndjson},\"invariant_failures\":{}}}",
        invariant_failures.len()
    );
    if !invariant_failures.is_empty() {
        for f in &invariant_failures {
            eprintln!("INVARIANT_FAILURE: {f}");
        }
        std::process::exit(1);
    }
}
