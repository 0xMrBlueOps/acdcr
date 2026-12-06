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
