// SPDX-License-Identifier: Apache-2.0
//! Runs the standalone `acdcr-verify` binary offline against all 72 vectors in
//! `acdcr-spec/conformance/v0.1/`, all 33 vectors in `acdcr-spec/conformance/v0.2/`,
//! all 8 vectors in `acdcr-spec/conformance/v0.3/`,
//! all 5 `ACDCR-TREE-V2` canonical tree hash vectors, and ephemeral POSIX blob/FIFO/size-cap tests.

use acdcr_evidence::{compute_canonical_tree_v2, CanonicalTreeEntry};
use acdcr_jcs::parse_wire_canonical_doc;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn passes_entire_v0_1_conformance_corpus() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let conformance_root = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.1")
        .canonicalize()
        .expect("conformance/v0.1 directory exists");

    let raw_manifest = fs::read(conformance_root.join("vectors_manifest.json"))
        .expect("read vectors_manifest.json");
    let doc = acdcr_jcs::parse_restricted_jcs(&raw_manifest).expect("parse vectors_manifest.json");
    let obj = doc.as_object().expect("manifest object");

    let vectors = obj
        .iter()
        .find(|(k, _)| k == "vectors")
        .and_then(|(_, v)| v.as_array())
        .expect("vectors array");

    assert_eq!(vectors.len(), 72, "expected 72 frozen v0.1 conformance vectors");

    for vec_entry in vectors {
        let entries = vec_entry.as_object().expect("vector entry object");
        let get_str = |key: &str| -> String {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_str())
                .unwrap()
                .to_string()
        };
        let expected_exit = entries
            .iter()
            .find(|(k, _)| k == "expected_exit_code")
            .and_then(|(_, v)| v.as_i64())
            .unwrap() as i32;

        let vector_id = get_str("vector_id");
        let bundle_path = conformance_root.join(get_str("bundle_relpath"));
        let ts_path = conformance_root.join(get_str("trust_store_relpath"));

        let output = Command::new(bin)
            .arg("--bundle")
            .arg(&bundle_path)
            .arg("--trust-store")
            .arg(&ts_path)
            .arg("--json")
            .output()
            .expect("invoke acdcr-verify");

        let actual_exit = output.status.code().unwrap_or(-1);
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            actual_exit, expected_exit,
            "Vector '{vector_id}' expected exit {expected_exit}, got {actual_exit}. stdout={stdout_str}"
        );

        // Verify --json stdout is itself wire-canonical Restricted-JCS (SPEC-CLI-005)
        parse_wire_canonical_doc(&output.stdout).unwrap_or_else(|e| {
            panic!("Vector '{vector_id}' emitted non-canonical --json stdout: {e}; raw={stdout_str}")
        });
    }
}

fn contains_posix_symlink_recursive(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p) {
            if meta.file_type().is_symlink() {
                return true;
            }
            if meta.file_type().is_dir() && contains_posix_symlink_recursive(&p) {
                return true;
            }
        }
    }
    false
}

#[test]
fn passes_entire_v0_2_conformance_corpus() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let conformance_root = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.2")
        .canonicalize()
        .expect("conformance/v0.2 directory exists");

    let raw_manifest = fs::read(conformance_root.join("vectors_manifest.json"))
        .expect("read v0.2 vectors_manifest.json");
    let doc =
        acdcr_jcs::parse_restricted_jcs(&raw_manifest).expect("parse v0.2 vectors_manifest.json");
    let obj = doc.as_object().expect("manifest object");

    let vectors = obj
        .iter()
        .find(|(k, _)| k == "vectors")
        .and_then(|(_, v)| v.as_array())
        .expect("vectors array");

    assert_eq!(vectors.len(), 33, "expected 33 v0.2 conformance vectors");

    for vec_entry in vectors {
        let entries = vec_entry.as_object().expect("vector entry object");
        let get_str = |key: &str| -> String {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_str())
                .unwrap()
                .to_string()
        };
        let expected_exit = entries
            .iter()
            .find(|(k, _)| k == "expected_exit_code")
            .and_then(|(_, v)| v.as_i64())
            .unwrap() as i32;
        let requires_posix_symlink = entries
            .iter()
            .find(|(k, _)| k == "requires_posix_symlink")
            .and_then(|(_, v)| v.as_bool())
            .unwrap_or(false);

        let vector_id = get_str("vector_id");
        let bundle_path = conformance_root.join(get_str("bundle_relpath"));
        let ts_path = conformance_root.join(get_str("trust_store_relpath"));

        if requires_posix_symlink {
            assert!(
                contains_posix_symlink_recursive(&bundle_path),
                "Vector '{vector_id}' declares requires_posix_symlink=true, but no POSIX symlink (S_ISLNK) exists in {}",
                bundle_path.display()
            );
        }

        let output = Command::new(bin)
            .arg("--bundle")
            .arg(&bundle_path)
            .arg("--trust-store")
            .arg(&ts_path)
            .arg("--json")
            .output()
            .expect("invoke acdcr-verify");

        let actual_exit = output.status.code().unwrap_or(-1);
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            actual_exit, expected_exit,
            "v0.2 Vector '{vector_id}' expected exit {expected_exit}, got {actual_exit}. stdout={stdout_str}"
        );

        parse_wire_canonical_doc(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "v0.2 Vector '{vector_id}' emitted non-canonical --json stdout: {e}; raw={stdout_str}"
            )
        });
    }
}

#[test]
fn passes_all_v0_2_canonical_tree_hash_vectors() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vectors_path = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.2/tree_hash_vectors.jcs.json")
        .canonicalize()
        .expect("tree_hash_vectors.jcs.json exists");

    let raw = fs::read(&vectors_path).expect("read tree_hash_vectors.jcs.json");
    let doc = parse_wire_canonical_doc(&raw).expect("parse wire-canonical tree_hash_vectors");
    let obj = doc.as_object().expect("root object");
    let vectors = obj
        .iter()
        .find(|(k, _)| k == "vectors")
        .and_then(|(_, v)| v.as_array())
        .expect("vectors array");

    assert_eq!(vectors.len(), 5, "expected 5 ACDCR-TREE-V2 vectors");

    for vec_entry in vectors {
        let m = vec_entry.as_object().expect("vector object");
        let get_str = |k: &str| -> &str {
            m.iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_str())
                .unwrap()
        };
        let vector_id = get_str("vector_id");
        let expected_jcs = get_str("expected_tree_jcs");
        let expected_sha256 = get_str("expected_tree_sha256");

        let tree_obj = m
            .iter()
            .find(|(ek, _)| ek == "canonical_tree")
            .and_then(|(_, v)| v.as_object())
            .expect("canonical_tree object");
        let raw_entries = tree_obj
            .iter()
            .find(|(ek, _)| ek == "entries")
            .and_then(|(_, v)| v.as_array())
            .expect("entries array");

        let mut parsed_entries: Vec<CanonicalTreeEntry> = Vec::with_capacity(raw_entries.len());
        for entry_val in raw_entries {
            let em = entry_val.as_object().expect("entry object");
            let e_str = |k: &str| -> &str {
                em.iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_str())
                    .unwrap()
            };
            let e_i64 = |k: &str| -> i64 {
                em.iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_i64())
                    .unwrap()
            };
            let e_bool = |k: &str| -> bool {
                em.iter()
                    .find(|(ek, _)| ek == k)
                    .and_then(|(_, v)| v.as_bool())
                    .unwrap()
            };
            match e_str("kind") {
                "file" => parsed_entries.push(CanonicalTreeEntry::File {
                    path: e_str("path").to_string(),
                    mode: e_i64("mode") as u32,
                    size_bytes: e_i64("size_bytes") as u64,
                    content_sha256: e_str("content_sha256").to_string(),
                }),
                "dir" => parsed_entries.push(CanonicalTreeEntry::Dir {
                    path: e_str("path").to_string(),
                    mode: e_i64("mode") as u32,
                    opaque: e_bool("opaque"),
                }),
                "whiteout" => parsed_entries.push(CanonicalTreeEntry::Whiteout {
                    path: e_str("path").to_string(),
                }),
                other => panic!("unexpected entry kind '{other}' in vector '{vector_id}'"),
            }
        }

        // Verify exact match both in original order AND reversed order (proving UTF-16 sort)
        let (jcs_bytes, sha256) =
            compute_canonical_tree_v2(&parsed_entries).expect("compute tree hash");
        assert_eq!(
            String::from_utf8(jcs_bytes).unwrap(),
            expected_jcs,
            "tree JCS mismatch on vector '{vector_id}'"
        );
        assert_eq!(
            sha256, expected_sha256,
            "tree SHA-256 mismatch on vector '{vector_id}'"
        );

        parsed_entries.reverse();
        let (rev_jcs_bytes, rev_sha256) =
            compute_canonical_tree_v2(&parsed_entries).expect("compute reversed tree hash");
        assert_eq!(
            String::from_utf8(rev_jcs_bytes).unwrap(),
            expected_jcs,
            "reversed-input tree JCS mismatch on vector '{vector_id}'"
        );
        assert_eq!(
            rev_sha256, expected_sha256,
            "reversed-input tree SHA-256 mismatch on vector '{vector_id}'"
        );
    }
}

#[test]
fn bounded_file_ingestion_rejects_128mib_sparse_manifest_with_exit_10() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let pos01 = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.1/bundles/pos-01-nominal-run")
        .canonicalize()
        .expect("pos-01 exists");

    let tmp_bundle = std::env::temp_dir().join("acdcr-stage1-128mib-sparse-test");
    let _ = fs::remove_dir_all(&tmp_bundle);
    fs::create_dir_all(&tmp_bundle).unwrap();
    for fname in ["events.jcs.ndjson", "chain_head.jcs.json", "trust_store.jcs.json"] {
        fs::copy(pos01.join(fname), tmp_bundle.join(fname)).unwrap();
    }
    // Create a 128 MiB sparse file as manifest.jcs.json
    let giant_manifest = fs::File::create(tmp_bundle.join("manifest.jcs.json")).unwrap();
    giant_manifest.set_len(128 * 1024 * 1024).unwrap();
    drop(giant_manifest);

    let start = std::time::Instant::now();
    let out = Command::new(bin)
        .arg("--bundle")
        .arg(&tmp_bundle)
        .arg("--trust-store")
        .arg(tmp_bundle.join("trust_store.jcs.json"))
        .arg("--json")
        .output()
        .expect("invoke acdcr-verify on 128 MiB file");
    let elapsed_ms = start.elapsed().as_millis();
    let _ = fs::remove_dir_all(&tmp_bundle);

    assert_eq!(
        out.status.code(),
        Some(10),
        "128 MiB oversized manifest MUST fail with Exit 10; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        elapsed_ms < 2000,
        "Bounded LIMIT+1 read should reject 128 MiB file rapidly, took {elapsed_ms}ms"
    );
    parse_wire_canonical_doc(&out.stdout).expect("canonical --json error");
}

#[cfg(unix)]
#[test]
fn rejects_named_pipes_symlinks_directories_and_char_devices_without_blocking() {
    use std::ffi::CString;
    use std::os::unix::fs::symlink;

    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let pos01 = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.1/bundles/pos-01-nominal-run")
        .canonicalize()
        .expect("pos-01 exists");

    let base = std::env::temp_dir().join(format!("acdcr-spec-cli-006-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let clone_pos01 = |name: &str| -> PathBuf {
        let d = base.join(name);
        fs::create_dir_all(&d).unwrap();
        for f in [
            "manifest.jcs.json",
            "events.jcs.ndjson",
            "chain_head.jcs.json",
            "trust_store.jcs.json",
        ] {
            fs::copy(pos01.join(f), d.join(f)).unwrap();
        }
        d
    };

    // 1. Writerless FIFO at manifest.jcs.json -> MUST fail closed with Exit 2 without hanging!
    let b_fifo = clone_pos01("fifo-manifest");
    fs::remove_file(b_fifo.join("manifest.jcs.json")).unwrap();
    let fifo_c = CString::new(b_fifo.join("manifest.jcs.json").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
    let t0 = std::time::Instant::now();
    let out = Command::new(bin)
        .args([
            "--bundle",
            b_fifo.to_str().unwrap(),
            "--trust-store",
            b_fifo.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(t0.elapsed().as_millis() < 1000, "FIFO must never block");

    // 2. Writerless FIFO at chain_head.jcs.json -> Exit 14 without hanging!
    let b_fifo_anc = clone_pos01("fifo-anchor");
    fs::remove_file(b_fifo_anc.join("chain_head.jcs.json")).unwrap();
    let fifo_anc_c =
        CString::new(b_fifo_anc.join("chain_head.jcs.json").to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_anc_c.as_ptr(), 0o600) }, 0);
    let out_anc = Command::new(bin)
        .args([
            "--bundle",
            b_fifo_anc.to_str().unwrap(),
            "--trust-store",
            b_fifo_anc.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_anc.status.code(), Some(14));

    // 3. Symlink to valid regular file at manifest.jcs.json -> Exit 2!
    let b_sym = clone_pos01("symlink-manifest");
    let real_man = base.join("real-manifest.jcs.json");
    fs::rename(b_sym.join("manifest.jcs.json"), &real_man).unwrap();
    symlink(&real_man, b_sym.join("manifest.jcs.json")).unwrap();
    let out_sym = Command::new(bin)
        .args([
            "--bundle",
            b_sym.to_str().unwrap(),
            "--trust-store",
            b_sym.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_sym.status.code(), Some(2));

    // 4. Broken symlink at recovery_attestation.jcs.json -> Exit 2 (not silently ignored)!
    let b_broken = clone_pos01("broken-att-symlink");
    symlink(
        base.join("does-not-exist.jcs.json"),
        b_broken.join("recovery_attestation.jcs.json"),
    )
    .unwrap();
    let out_broken = Command::new(bin)
        .args([
            "--bundle",
            b_broken.to_str().unwrap(),
            "--trust-store",
            b_broken.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_broken.status.code(), Some(2));

    // 5. Character device /dev/zero as --trust-store -> Exit 2 (rejected in Phase A, not streamed)!
    let b_dev = clone_pos01("chardev-trust");
    let out_dev = Command::new(bin)
        .args([
            "--bundle",
            b_dev.to_str().unwrap(),
            "--trust-store",
            "/dev/zero",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(out_dev.status.code(), Some(2));

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
fn clone_v2_pos02_for_blob_test(name: &str) -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let src = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.2/bundles/pos-v2-02-verified-commit-acyclic-dag-and-blobs")
        .canonicalize()
        .expect("pos-v2-02 exists");
    let dst = PathBuf::from("/tmp").join(format!("acdcr-v2-blob-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dst);
    fs::create_dir_all(dst.join("blobs/sha256")).unwrap();
    for f in [
        "manifest.jcs.json",
        "events.jcs.ndjson",
        "chain_head.jcs.json",
        "trust_store.jcs.json",
    ] {
        fs::copy(src.join(f), dst.join(f)).unwrap();
    }
    for entry in fs::read_dir(src.join("blobs/sha256")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), dst.join("blobs/sha256").join(entry.file_name())).unwrap();
    }
    dst
}

#[cfg(unix)]
#[test]
fn rejects_fifo_blob_without_blocking_with_exit_2() {
    use std::ffi::CString;

    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let bundle = clone_v2_pos02_for_blob_test("fifo");
    let fifo_path = bundle.join("blobs/sha256").join(format!("{}.bin", "a".repeat(64)));
    let fifo_c = CString::new(fifo_path.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);

    let t0 = std::time::Instant::now();
    let out = Command::new(bin)
        .args([
            "--bundle",
            bundle.to_str().unwrap(),
            "--trust-store",
            bundle.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("invoke acdcr-verify on FIFO blob");
    let elapsed_ms = t0.elapsed().as_millis();
    let _ = fs::remove_dir_all(&bundle);

    assert_eq!(
        out.status.code(),
        Some(2),
        "FIFO blob MUST fail Phase A with Exit 2; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(
        elapsed_ms < 1000,
        "FIFO blob MUST fail without blocking (< 1000ms), took {elapsed_ms}ms"
    );
    parse_wire_canonical_doc(&out.stdout).expect("canonical --json error");
}

#[cfg(unix)]
#[test]
fn rejects_single_blob_over_64mib_sparse_with_exit_10() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let bundle = clone_v2_pos02_for_blob_test("over64mib");
    let sparse_path = bundle.join("blobs/sha256").join(format!("{}.bin", "b".repeat(64)));
    let f = fs::File::create(&sparse_path).unwrap();
    f.set_len(67_108_865).unwrap(); // 64 MiB + 1 byte
    drop(f);

    let out = Command::new(bin)
        .args([
            "--bundle",
            bundle.to_str().unwrap(),
            "--trust-store",
            bundle.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("invoke acdcr-verify on >64 MiB sparse blob");
    let _ = fs::remove_dir_all(&bundle);

    assert_eq!(
        out.status.code(),
        Some(10),
        "Single >64 MiB (67,108,865 B) blob MUST fail Phase B with Exit 10; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    parse_wire_canonical_doc(&out.stdout).expect("canonical --json error");
}

#[cfg(unix)]
#[test]
fn rejects_aggregate_blobs_over_256mib_sparse_with_exit_10() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let bundle = clone_v2_pos02_for_blob_test("over256mib");
    let blob_size: u64 = 52 * 1024 * 1024; // 52 MiB each * 5 = 260 MiB > 256 MiB
    for i in 0..5u8 {
        let hex_char = (b'0' + i) as char;
        let p = bundle
            .join("blobs/sha256")
            .join(format!("{}.bin", hex_char.to_string().repeat(64)));
        let f = fs::File::create(&p).unwrap();
        f.set_len(blob_size).unwrap();
        drop(f);
    }

    let out = Command::new(bin)
        .args([
            "--bundle",
            bundle.to_str().unwrap(),
            "--trust-store",
            bundle.join("trust_store.jcs.json").to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("invoke acdcr-verify on >256 MiB aggregate sparse blobs");
    let _ = fs::remove_dir_all(&bundle);

    assert_eq!(
        out.status.code(),
        Some(10),
        "Aggregate >256 MiB (5 x 52 MiB) blobs MUST fail Phase B with Exit 10; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    parse_wire_canonical_doc(&out.stdout).expect("canonical --json error");
}

#[cfg(unix)]
#[test]
fn differential_parity_rejects_orig_seq_ge_idx_and_trailing_newline_hex_strings() {
    use acdcr_jcs::{to_canonical_bytes, JcsValue};

    let rust_bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let py_verifier = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../acdcr-cleanroom-verifier-py/acdcr_verify_cleanroom.py")
        .canonicalize()
        .expect("cleanroom python verifier exists");

    let run_both = |bundle: &Path, label: &str| {
        let ts = bundle.join("trust_store.jcs.json");
        let r = Command::new(rust_bin)
            .args([
                "--bundle",
                bundle.to_str().unwrap(),
                "--trust-store",
                ts.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run rust acdcr-verify");
        let p = Command::new("python3")
            .args([
                py_verifier.to_str().unwrap(),
                "--bundle",
                bundle.to_str().unwrap(),
                "--trust-store",
                ts.to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("run python acdcr_verify_cleanroom.py");
        assert_eq!(
            r.status.code(),
            Some(11),
            "[{label}] Rust expected Exit 11, got {:?}; stdout={}",
            r.status.code(),
            String::from_utf8_lossy(&r.stdout)
        );
        assert_eq!(
            p.status.code(),
            Some(11),
            "[{label}] Python expected Exit 11, got {:?}; stdout={} stderr={}",
            p.status.code(),
            String::from_utf8_lossy(&p.stdout),
            String::from_utf8_lossy(&p.stderr)
        );
    };

    // Case 1: MCP_CALL_INTENT_RECORDED with originating_llm_seq == idx (and > idx)
    for (tag, delta) in [("orig-eq-idx", 0i64), ("orig-gt-idx", 3i64)] {
        let bundle = clone_v2_pos02_for_blob_test(tag);
        let raw_ev = fs::read(bundle.join("events.jcs.ndjson")).unwrap();
        let mut out_ndjson = Vec::new();
        let mut mutated = false;
        for (idx, line) in raw_ev.split(|&b| b == b'\n').filter(|l| !l.is_empty()).enumerate() {
            let mut doc = parse_wire_canonical_doc(line).unwrap();
            if let JcsValue::Object(ref mut fields) = doc {
                let is_mcp_intent = fields
                    .iter()
                    .any(|(k, v)| k == "event_type" && v.as_str() == Some("MCP_CALL_INTENT_RECORDED"));
                if is_mcp_intent && !mutated {
                    if let Some((_, JcsValue::Object(ref mut payload))) =
                        fields.iter_mut().find(|(k, _)| k == "payload")
                    {
                        if let Some((_, val)) =
                            payload.iter_mut().find(|(k, _)| k == "originating_llm_seq")
                        {
                            *val = JcsValue::Integer(idx as i64 + delta);
                            mutated = true;
                        }
                    }
                }
            }
            out_ndjson.extend_from_slice(&to_canonical_bytes(&doc).unwrap());
            out_ndjson.push(b'\n');
        }
        assert!(mutated, "expected MCP_CALL_INTENT_RECORDED in pos-v2-02");
        fs::write(bundle.join("events.jcs.ndjson"), out_ndjson).unwrap();
        run_both(&bundle, tag);
        let _ = fs::remove_dir_all(&bundle);
    }

    // Case 2: Trailing-newline hex string in trust_store.public_key_hex
    {
        let bundle = clone_v2_pos02_for_blob_test("nl-pubkey");
        let ts_raw = fs::read(bundle.join("trust_store.jcs.json")).unwrap();
        let mut ts_doc = parse_wire_canonical_doc(&ts_raw).unwrap();
        if let JcsValue::Object(ref mut fields) = ts_doc {
            if let Some((_, JcsValue::Array(ref mut keys))) =
                fields.iter_mut().find(|(k, _)| k == "keys")
            {
                if let Some(JcsValue::Object(ref mut kobj)) = keys.first_mut() {
                    if let Some((_, JcsValue::String(ref mut pk))) =
                        kobj.iter_mut().find(|(k, _)| k == "public_key_hex")
                    {
                        pk.push('\n');
                    }
                }
            }
        }
        fs::write(
            bundle.join("trust_store.jcs.json"),
            to_canonical_bytes(&ts_doc).unwrap(),
        )
        .unwrap();
        run_both(&bundle, "trailing-newline-public_key_hex");
        let _ = fs::remove_dir_all(&bundle);
    }

    // Case 3: Trailing-newline hex string in event signature (128 hex chars + "\n")
    {
        let bundle = clone_v2_pos02_for_blob_test("nl-sig");
        let raw_ev = fs::read(bundle.join("events.jcs.ndjson")).unwrap();
        let mut out_ndjson = Vec::new();
        let mut mutated = false;
        for line in raw_ev.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut doc = parse_wire_canonical_doc(line).unwrap();
            if !mutated {
                if let JcsValue::Object(ref mut fields) = doc {
                    if let Some((_, JcsValue::String(ref mut sig))) =
                        fields.iter_mut().find(|(k, _)| k == "signature")
                    {
                        sig.push('\n');
                        mutated = true;
                    }
                }
            }
            out_ndjson.extend_from_slice(&to_canonical_bytes(&doc).unwrap());
            out_ndjson.push(b'\n');
        }
        assert!(mutated);
        fs::write(bundle.join("events.jcs.ndjson"), out_ndjson).unwrap();
        run_both(&bundle, "trailing-newline-signature");
        let _ = fs::remove_dir_all(&bundle);
    }
}

#[test]
fn passes_entire_v0_3_conformance_corpus() {
    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let conformance_root = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.3")
        .canonicalize()
        .expect("conformance/v0.3 directory exists");

    let raw_manifest = fs::read(conformance_root.join("vectors_manifest.json"))
        .expect("read v0.3 vectors_manifest.json");
    let doc =
        acdcr_jcs::parse_restricted_jcs(&raw_manifest).expect("parse v0.3 vectors_manifest.json");
    let obj = doc.as_object().expect("manifest object");

    let vectors = obj
        .iter()
        .find(|(k, _)| k == "vectors")
        .and_then(|(_, v)| v.as_array())
        .expect("vectors array");

    assert_eq!(vectors.len(), 8, "expected 8 v0.3 conformance vectors");

    for vec_entry in vectors {
        let entries = vec_entry.as_object().expect("vector entry object");
        let get_str = |key: &str| -> String {
            entries
                .iter()
                .find(|(k, _)| k == key)
                .and_then(|(_, v)| v.as_str())
                .unwrap()
                .to_string()
        };
        let expected_exit = entries
            .iter()
            .find(|(k, _)| k == "expected_exit_code")
            .and_then(|(_, v)| v.as_i64())
            .unwrap() as i32;

        let vector_id = get_str("vector_id");
        let bundle_path = conformance_root.join(get_str("bundle_relpath"));
        let ts_path = conformance_root.join(get_str("trust_store_relpath"));

        let output = Command::new(bin)
            .arg("--bundle")
            .arg(&bundle_path)
            .arg("--trust-store")
            .arg(&ts_path)
            .arg("--json")
            .output()
            .expect("invoke acdcr-verify");

        let actual_exit = output.status.code().unwrap_or(-1);
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        assert_eq!(
            actual_exit, expected_exit,
            "v0.3 Vector '{vector_id}' expected exit {expected_exit}, got {actual_exit}. stdout={stdout_str}"
        );

        parse_wire_canonical_doc(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "v0.3 Vector '{vector_id}' emitted non-canonical --json stdout: {e}; raw={stdout_str}"
            )
        });
    }
}

#[test]
fn v0_3_rejects_bad_rfc3339_timestamps_coupling_and_disabled_auto_commit() {
    use acdcr_jcs::{to_canonical_bytes, JcsValue};

    let bin = env!("CARGO_BIN_EXE_acdcr-verify");
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let v3_bundles = manifest_dir
        .join("../../../acdcr-spec/conformance/v0.3/bundles")
        .canonicalize()
        .expect("conformance/v0.3/bundles exists");

    let clone_v3 = |src_name: &str, tag: &str| -> PathBuf {
        let src = v3_bundles.join(src_name);
        let dst = std::env::temp_dir().join(format!(
            "acdcr-v03-neg-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dst);
        fs::create_dir_all(&dst).unwrap();
        for fname in [
            "manifest.jcs.json",
            "events.jcs.ndjson",
            "chain_head.jcs.json",
            "trust_store.jcs.json",
        ] {
            fs::copy(src.join(fname), dst.join(fname)).unwrap();
        }
        dst
    };

    let mutate_events = |bundle: &Path, mutator: &mut dyn FnMut(&str, &mut Vec<(String, JcsValue)>)| {
        let raw_ev = fs::read(bundle.join("events.jcs.ndjson")).unwrap();
        let mut out_ndjson = Vec::new();
        for line in raw_ev.split(|&b| b == b'\n').filter(|l| !l.is_empty()) {
            let mut doc = parse_wire_canonical_doc(line).unwrap();
            if let JcsValue::Object(ref mut fields) = doc {
                let ev_type = fields
                    .iter()
                    .find(|(k, _)| k == "event_type")
                    .and_then(|(_, v)| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if let Some((_, JcsValue::Object(ref mut payload))) =
                    fields.iter_mut().find(|(k, _)| k == "payload")
                {
                    mutator(&ev_type, payload);
                }
            }
            out_ndjson.extend_from_slice(&to_canonical_bytes(&doc).unwrap());
            out_ndjson.push(b'\n');
        }
        fs::write(bundle.join("events.jcs.ndjson"), out_ndjson).unwrap();
    };

    let assert_exit_11 = |bundle: &Path, label: &str| {
        let out = Command::new(bin)
            .args([
                "--bundle",
                bundle.to_str().unwrap(),
                "--trust-store",
                bundle.join("trust_store.jcs.json").to_str().unwrap(),
                "--json",
            ])
            .output()
            .expect("invoke acdcr-verify");
        assert_eq!(
            out.status.code(),
            Some(11),
            "[{label}] expected Exit 11, got {:?}; stdout={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout)
        );
        parse_wire_canonical_doc(&out.stdout).expect("canonical --json error");
    };

    // 1. Invalid RFC 3339 UTC timestamps (non-leap Feb 29, month 13, non-Z offset, hour 24)
    for (tag, bad_ts) in [
        ("ts-nonleap", "2026-02-29T18:00:00Z"),
        ("ts-month13", "2026-13-01T00:00:00Z"),
        ("ts-offset", "2026-12-28T18:00:00+00:00"),
        ("ts-hour24", "2026-12-28T24:00:00Z"),
    ] {
        let b = clone_v3("pos-v3-01-human-approved-verified-commit", tag);
        mutate_events(&b, &mut |ev_type, payload| {
            if ev_type == "OS_SUPERVISOR_OBSERVATION" {
                if let Some((_, v)) = payload
                    .iter_mut()
                    .find(|(k, _)| k == "review_timestamp_utc")
                {
                    *v = JcsValue::String(bad_ts.to_string());
                }
            }
        });
        assert_exit_11(&b, tag);
        let _ = fs::remove_dir_all(&b);
    }

    // 2. Decision-to-source coupling violation: HUMAN_APPROVED + CLI_AUTO_COMMIT
    {
        let b = clone_v3("pos-v3-01-human-approved-verified-commit", "couple-human-cli");
        mutate_events(&b, &mut |ev_type, payload| {
            if ev_type == "OS_SUPERVISOR_OBSERVATION" {
                if let Some((_, v)) = payload
                    .iter_mut()
                    .find(|(k, _)| k == "review_policy_source")
                {
                    *v = JcsValue::String("CLI_AUTO_COMMIT".to_string());
                }
            }
        });
        assert_exit_11(&b, "HUMAN_APPROVED+CLI_AUTO_COMMIT");
        let _ = fs::remove_dir_all(&b);
    }

    // 3. Decision-to-source coupling violation: AUTO_COMMIT + DEFAULT_INTERACTIVE
    {
        let b = clone_v3("pos-v3-02-auto-commit-within-policy-thresholds", "couple-auto-interactive");
        mutate_events(&b, &mut |ev_type, payload| {
            if ev_type == "OS_SUPERVISOR_OBSERVATION" {
                if let Some((_, v)) = payload
                    .iter_mut()
                    .find(|(k, _)| k == "review_policy_source")
                {
                    *v = JcsValue::String("DEFAULT_INTERACTIVE".to_string());
                }
            }
        });
        assert_exit_11(&b, "AUTO_COMMIT+DEFAULT_INTERACTIVE");
        let _ = fs::remove_dir_all(&b);
    }

    // 4. commit_review_policy.allow_auto_commit == false rejects AUTO_COMMIT
    {
        let b = clone_v3("pos-v3-02-auto-commit-within-policy-thresholds", "allow-auto-false");
        mutate_events(&b, &mut |ev_type, payload| {
            if ev_type == "CAPABILITY_CONTRACT_BOUND" {
                if let Some((_, JcsValue::Object(ref mut pol))) = payload
                    .iter_mut()
                    .find(|(k, _)| k == "commit_review_policy")
                {
                    if let Some((_, v)) = pol.iter_mut().find(|(k, _)| k == "allow_auto_commit") {
                        *v = JcsValue::Bool(false);
                    }
                }
            }
        });
        assert_exit_11(&b, "allow_auto_commit=false");
        let _ = fs::remove_dir_all(&b);
    }

    // 5. commit_review_policy.require_human_approval_above_files exceeded rejects AUTO_COMMIT
    {
        let b = clone_v3("pos-v3-02-auto-commit-within-policy-thresholds", "files-cap-exceeded");
        mutate_events(&b, &mut |ev_type, payload| {
            if ev_type == "OS_SUPERVISOR_OBSERVATION" {
                if let Some((_, v)) = payload
                    .iter_mut()
                    .find(|(k, _)| k == "staged_modified_files_count")
                {
                    *v = JcsValue::Integer(6);
                }
            }
        });
        assert_exit_11(&b, "staged_modified_files_count>5");
        let _ = fs::remove_dir_all(&b);
    }
}
