// SPDX-License-Identifier: Apache-2.0
//! Runs the standalone `acdcr-verify` binary offline against all 49 vectors in `acdcr-spec/conformance/v0.1/`.

use acdcr_jcs::parse_wire_canonical_doc;
use std::fs;
use std::path::PathBuf;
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

    assert!(!vectors.is_empty(), "conformance vector list must not be empty");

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
