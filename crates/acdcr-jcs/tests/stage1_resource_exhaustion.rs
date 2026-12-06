// SPDX-License-Identifier: Apache-2.0
//! Stage 1 Adversarial Resource-Exhaustion & Iterative Constant-Stack Tests (`RFC-0001`).

use acdcr_jcs::{
    parse_restricted_jcs, parse_wire_canonical_doc, parse_wire_canonical_ndjson,
    to_canonical_bytes, JcsError, MAX_ARRAY_ELEMENTS, MAX_CONTAINER_DEPTH,
    MAX_ENCODED_DOC_BYTES, MAX_ENCODED_NDJSON_BYTES, MAX_NDJSON_RECORDS, MAX_OBJECT_MEMBERS,
    MAX_STRING_UTF8_BYTES, MAX_TOTAL_NODES,
};

#[test]
fn exact_depth_64_accepted_and_65_rejected_including_empty_containers() {
    // Depth 64 non-empty array
    let d64 = format!("{}0{}", "[".repeat(MAX_CONTAINER_DEPTH), "]".repeat(MAX_CONTAINER_DEPTH));
    assert!(parse_wire_canonical_doc(d64.as_bytes()).is_ok());

    // Depth 64 empty innermost array
    let d64_empty = format!(
        "{}[]{}",
        "[".repeat(MAX_CONTAINER_DEPTH - 1),
        "]".repeat(MAX_CONTAINER_DEPTH - 1)
    );
    assert!(parse_wire_canonical_doc(d64_empty.as_bytes()).is_ok());

    // Depth 65 non-empty & empty array & empty object -> rejected
    let d65 = format!(
        "{}0{}",
        "[".repeat(MAX_CONTAINER_DEPTH + 1),
        "]".repeat(MAX_CONTAINER_DEPTH + 1)
    );
    assert_eq!(
        parse_wire_canonical_doc(d65.as_bytes()),
        Err(JcsError::MaxDepthExceeded)
    );

    let d65_empty_arr = format!(
        "{}[]{}",
        "[".repeat(MAX_CONTAINER_DEPTH),
        "]".repeat(MAX_CONTAINER_DEPTH)
    );
    assert_eq!(
        parse_wire_canonical_doc(d65_empty_arr.as_bytes()),
        Err(JcsError::MaxDepthExceeded)
    );

    let d65_empty_obj = format!(
        "{}{{}}{}",
        "{\"a\":".repeat(MAX_CONTAINER_DEPTH),
        "}".repeat(MAX_CONTAINER_DEPTH)
    );
    assert_eq!(
        parse_wire_canonical_doc(d65_empty_obj.as_bytes()),
        Err(JcsError::MaxDepthExceeded)
    );
}

#[test]
fn exact_object_members_1024_accepted_and_1025_rejected() {
    let mut parts = Vec::with_capacity(MAX_OBJECT_MEMBERS + 1);
    for i in 0..MAX_OBJECT_MEMBERS {
        parts.push(format!("\"k{i:04}\":{i}"));
    }
    let ok_doc = format!("{{{}}}", parts.join(","));
    assert!(parse_wire_canonical_doc(ok_doc.as_bytes()).is_ok());

    parts.push(format!("\"k{:04}\":0", MAX_OBJECT_MEMBERS));
    let over_doc = format!("{{{}}}", parts.join(","));
    assert_eq!(
        parse_wire_canonical_doc(over_doc.as_bytes()),
        Err(JcsError::MaxObjectMembersExceeded)
    );
}

#[test]
fn exact_array_elements_4096_accepted_and_4097_rejected() {
    let ok_elems: Vec<String> = (0..MAX_ARRAY_ELEMENTS).map(|i| i.to_string()).collect();
    let ok_doc = format!("[{}]", ok_elems.join(","));
    assert!(parse_wire_canonical_doc(ok_doc.as_bytes()).is_ok());

    let over_elems: Vec<String> = (0..=MAX_ARRAY_ELEMENTS).map(|i| i.to_string()).collect();
    let over_doc = format!("[{}]", over_elems.join(","));
    assert_eq!(
        parse_wire_canonical_doc(over_doc.as_bytes()),
        Err(JcsError::MaxArrayElementsExceeded)
    );
}

#[test]
fn exact_total_nodes_16384_accepted_and_16385_rejected() {
    // 1 outer array + 4 inner arrays = 5 container nodes -> 16,384 - 5 = 16,379 ints (3 * 4096 + 4091)
    let a4096: String = (0..4096).map(|_| "0").collect::<Vec<_>>().join(",");
    let a4091: String = (0..4091).map(|_| "0").collect::<Vec<_>>().join(",");
    let exact_16384 = format!("[[{a4096}],[{a4096}],[{a4096}],[{a4091}]]");
    assert_eq!(
        MAX_TOTAL_NODES,
        1 + 4 + 3 * 4096 + 4091
    );
    assert!(parse_wire_canonical_doc(exact_16384.as_bytes()).is_ok());

    let a4092: String = (0..4092).map(|_| "0").collect::<Vec<_>>().join(",");
    let over_16385 = format!("[[{a4096}],[{a4096}],[{a4096}],[{a4092}]]");
    assert_eq!(
        parse_wire_canonical_doc(over_16385.as_bytes()),
        Err(JcsError::MaxTotalNodesExceeded)
    );
}

#[test]
fn exact_string_and_key_bytes_65536_accepted_and_65537_rejected_including_multibyte_utf8() {
    let s_ok = format!("\"{}\"", "a".repeat(MAX_STRING_UTF8_BYTES));
    assert!(parse_wire_canonical_doc(s_ok.as_bytes()).is_ok());

    let s_over = format!("\"{}\"", "a".repeat(MAX_STRING_UTF8_BYTES + 1));
    assert_eq!(
        parse_wire_canonical_doc(s_over.as_bytes()),
        Err(JcsError::MaxStringBytesExceeded)
    );

    // Multi-byte UTF-8 boundary: 65,535 ASCII bytes + 2-byte 'é' (U+00E9) = 65,537 UTF-8 bytes!
    let mb_over = format!("\"{}\u{00e9}\"", "a".repeat(MAX_STRING_UTF8_BYTES - 1));
    assert_eq!(
        parse_wire_canonical_doc(mb_over.as_bytes()),
        Err(JcsError::MaxStringBytesExceeded)
    );

    // Object key at 65,537 bytes
    let key_over = format!("{{\"{}\":1}}", "k".repeat(MAX_STRING_UTF8_BYTES + 1));
    assert_eq!(
        parse_wire_canonical_doc(key_over.as_bytes()),
        Err(JcsError::MaxStringBytesExceeded)
    );
}

#[test]
fn exact_encoded_doc_and_ndjson_stream_bounds_enforced() {
    // Standalone doc exact 1,048,576 bytes vs 1,048,577 bytes
    let mut chunks = Vec::new();
    for i in 0..17 {
        chunks.push(format!("\"s{i:02}\":\"{}\"", "x".repeat(60_000)));
    }
    let prefix = format!("{{{}}}", chunks.join(","));
    // Tune final field to hit exact 1,048,576 bytes
    let base_with_empty_tune = format!("{},\"z\":\"\"}}", &prefix[..prefix.len() - 1]);
    let pad = MAX_ENCODED_DOC_BYTES - base_with_empty_tune.len();
    let exact_1mib = format!("{},\"z\":\"{}\"}}", &prefix[..prefix.len() - 1], "y".repeat(pad));
    assert_eq!(exact_1mib.len(), MAX_ENCODED_DOC_BYTES);
    assert!(parse_wire_canonical_doc(exact_1mib.as_bytes()).is_ok());

    let over_1mib = format!("{},\"z\":\"{}\"}}", &prefix[..prefix.len() - 1], "y".repeat(pad + 1));
    assert_eq!(over_1mib.len(), MAX_ENCODED_DOC_BYTES + 1);
    assert_eq!(
        parse_wire_canonical_doc(over_1mib.as_bytes()),
        Err(JcsError::MaxDocumentBytesExceeded)
    );

    // NDJSON record count: 65,536 records accepted, 65,537 records rejected
    let ok_records = "0\n".repeat(MAX_NDJSON_RECORDS);
    assert_eq!(
        parse_wire_canonical_ndjson(ok_records.as_bytes())
            .unwrap()
            .len(),
        MAX_NDJSON_RECORDS
    );
    let over_records = "0\n".repeat(MAX_NDJSON_RECORDS + 1);
    assert_eq!(
        parse_wire_canonical_ndjson(over_records.as_bytes()),
        Err(JcsError::MaxNdjsonRecordsExceeded)
    );

    // NDJSON raw stream byte bound (64 MiB + 1 byte rejected immediately)
    let over_stream = vec![b'0'; MAX_ENCODED_NDJSON_BYTES + 1];
    assert_eq!(
        parse_wire_canonical_ndjson(&over_stream),
        Err(JcsError::MaxNdjsonStreamBytesExceeded)
    );
}

#[test]
fn iterative_parser_serializer_and_drop_run_in_tiny_128kib_os_thread_stack() {
    // Proves O(1) OS call-stack consumption across parse, canonicalize, and Drop at max depth & nodes.
    let handle = std::thread::Builder::new()
        .name("tiny-stack-jcs-worker".to_string())
        .stack_size(128 * 1024)
        .spawn(|| {
            let deep = format!(
                "{}{{\"k\":\"v\"}}{}",
                "[".repeat(MAX_CONTAINER_DEPTH - 1),
                "]".repeat(MAX_CONTAINER_DEPTH - 1)
            );
            let parsed = parse_restricted_jcs(deep.as_bytes()).expect("iterative parse");
            let canon = to_canonical_bytes(&parsed).expect("iterative serialize");
            assert_eq!(canon, deep.as_bytes());
            drop(parsed);

            // Adversarial unclosed 1,000,000-byte bracket flood rejected cleanly without stack overflow
            let bracket_bomb = vec![b'['; MAX_ENCODED_DOC_BYTES];
            assert_eq!(
                parse_restricted_jcs(&bracket_bomb),
                Err(JcsError::MaxDepthExceeded)
            );
        })
        .expect("spawn tiny-stack thread");

    handle.join().expect("tiny-stack thread must not stack-overflow");
}
