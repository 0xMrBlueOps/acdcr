// SPDX-License-Identifier: Apache-2.0
//! Out-of-band evidence bundle writer and domain-separated Ed25519 signer.
//! Strictly conforms to `ACDCR-SPEC-01` and `ACDCR-SPEC-02` without altering `verify_bundle_inputs`.

use crate::{
    compute_record_hash, EventType, ExitCode, TrustDomain, VerifyError, SPEC_VERSION,
    SPEC_VERSION_V2, SPEC_VERSION_V3,
};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub const MAX_BUNDLE_DISTINCT_BLOBS: usize = 4_096;

const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

pub struct DomainSigner {
    pub key_id: String,
    pub trust_domain: TrustDomain,
    pub off_host_sealed: bool,
    signing_key: SigningKey,
}

impl DomainSigner {
    pub fn from_seed(
        key_id: impl Into<String>,
        trust_domain: TrustDomain,
        seed: [u8; 32],
        off_host_sealed: bool,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            trust_domain,
            off_host_sealed,
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn from_custody_file(
        key_id: impl Into<String>,
        trust_domain: TrustDomain,
        seed_path: &Path,
        off_host_sealed: bool,
    ) -> Result<Self, String> {
        let bytes = fs::read(seed_path)
            .map_err(|e| format!("failed reading key seed {}: {e}", seed_path.display()))?;
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| format!("invalid 32-byte Ed25519 seed in {}", seed_path.display()))?;
        Ok(Self::from_seed(key_id, trust_domain, seed, off_host_sealed))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn trust_key_jcs(&self) -> JcsValue {
        JcsValue::Object(vec![
            ("key_id".to_string(), JcsValue::String(self.key_id.clone())),
            (
                "off_host_sealed".to_string(),
                JcsValue::Bool(self.off_host_sealed),
            ),
            (
                "public_key_hex".to_string(),
                JcsValue::String(self.public_key_hex()),
            ),
            (
                "trust_domain".to_string(),
                JcsValue::String(self.trust_domain.as_str().to_string()),
            ),
        ])
    }

    pub fn sign_bytes_hex(&self, msg: &[u8]) -> String {
        hex::encode(self.signing_key.sign(msg).to_bytes())
    }
}

pub struct EvidenceLogBuilder {
    pub bundle_id: String,
    pub run_id: String,
    pub agent_id: String,
    pub created_at_unix_ms: i64,
    records_ndjson: Vec<u8>,
    next_seq: i64,
    last_record_hash: String,
    next_ts_ms: i64,
}

impl EvidenceLogBuilder {
    pub fn new(
        bundle_id: impl Into<String>,
        run_id: impl Into<String>,
        agent_id: impl Into<String>,
        created_at_unix_ms: i64,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            run_id: run_id.into(),
            agent_id: agent_id.into(),
            created_at_unix_ms,
            records_ndjson: Vec::new(),
            next_seq: 0,
            last_record_hash: GENESIS_PREV_HASH.to_string(),
            next_ts_ms: created_at_unix_ms + 10,
        }
    }

    pub fn current_seq(&self) -> Option<i64> {
        if self.next_seq == 0 {
            None
        } else {
            Some(self.next_seq - 1)
        }
    }

    pub fn head_record_hash(&self) -> &str {
        &self.last_record_hash
    }

    pub fn raw_events_bytes(&self) -> &[u8] {
        &self.records_ndjson
    }

    pub fn canonical_event_log_hash(&self) -> String {
        hex::encode(Sha256::digest(&self.records_ndjson))
    }

    pub fn append_signed_event(
        &mut self,
        signer: &DomainSigner,
        event_type: EventType,
        payload_entries: Vec<(String, JcsValue)>,
    ) -> Result<(i64, String), VerifyError> {
        if signer.trust_domain != event_type.required_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "signer domain '{}' not authorized for event_type",
                    signer.trust_domain.as_str()
                ),
            ));
        }
        let seq = self.next_seq;
        let ts = self.next_ts_ms;
        self.next_ts_ms += 10;

        let unsigned = JcsValue::Object(vec![
            (
                "event_type".to_string(),
                JcsValue::String(event_type_as_str(event_type).to_string()),
            ),
            ("payload".to_string(), JcsValue::Object(payload_entries)),
            (
                "prev_hash".to_string(),
                JcsValue::String(self.last_record_hash.clone()),
            ),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            ("seq".to_string(), JcsValue::Integer(seq)),
            (
                "signer_key_id".to_string(),
                JcsValue::String(signer.key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
            ("timestamp_unix_ms".to_string(), JcsValue::Integer(ts)),
            (
                "trust_domain".to_string(),
                JcsValue::String(signer.trust_domain.as_str().to_string()),
            ),
        ]);

        let rec_hash = compute_record_hash(&unsigned)?;
        let mut sig_msg = Vec::with_capacity(120);
        sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0");
        sig_msg.extend_from_slice(signer.trust_domain.as_str().as_bytes());
        sig_msg.push(0);
        sig_msg.extend_from_slice(rec_hash.as_bytes());
        let sig_hex = signer.sign_bytes_hex(&sig_msg);

        let mut full_entries = unsigned.as_object().unwrap().to_vec();
        full_entries.push(("record_hash".to_string(), JcsValue::String(rec_hash.clone())));
        full_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
        let full_rec = JcsValue::Object(full_entries);
        let line_bytes = to_canonical_bytes(&full_rec)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;

        self.records_ndjson.extend_from_slice(&line_bytes);
        self.records_ndjson.push(b'\n');
        self.last_record_hash = rec_hash.clone();
        self.next_seq += 1;

        Ok((seq, rec_hash))
    }

    /// Appends an event whose signature is produced by an isolated external process/HSM
    /// without exposing the private key to the calling process.
    pub fn append_externally_signed_event<F>(
        &mut self,
        signer_key_id: &str,
        trust_domain: TrustDomain,
        event_type: EventType,
        payload_entries: Vec<(String, JcsValue)>,
        external_sign_record_hash: F,
    ) -> Result<(i64, String), VerifyError>
    where
        F: FnOnce(&str) -> Result<String, String>,
    {
        if trust_domain != event_type.required_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "unauthorized domain for event_type",
            ));
        }
        let seq = self.next_seq;
        let ts = self.next_ts_ms;
        self.next_ts_ms += 10;

        let unsigned = JcsValue::Object(vec![
            (
                "event_type".to_string(),
                JcsValue::String(event_type_as_str(event_type).to_string()),
            ),
            ("payload".to_string(), JcsValue::Object(payload_entries)),
            (
                "prev_hash".to_string(),
                JcsValue::String(self.last_record_hash.clone()),
            ),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            ("seq".to_string(), JcsValue::Integer(seq)),
            (
                "signer_key_id".to_string(),
                JcsValue::String(signer_key_id.to_string()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
            ("timestamp_unix_ms".to_string(), JcsValue::Integer(ts)),
            (
                "trust_domain".to_string(),
                JcsValue::String(trust_domain.as_str().to_string()),
            ),
        ]);

        let rec_hash = compute_record_hash(&unsigned)?;
        let sig_hex = external_sign_record_hash(&rec_hash)
            .map_err(|e| VerifyError::new(ExitCode::SignatureOrDomainError, e))?;

        let mut full_entries = unsigned.as_object().unwrap().to_vec();
        full_entries.push(("record_hash".to_string(), JcsValue::String(rec_hash.clone())));
        full_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
        let full_rec = JcsValue::Object(full_entries);
        let line_bytes = to_canonical_bytes(&full_rec)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;

        self.records_ndjson.extend_from_slice(&line_bytes);
        self.records_ndjson.push(b'\n');
        self.last_record_hash = rec_hash.clone();
        self.next_seq += 1;

        Ok((seq, rec_hash))
    }

    pub fn build_manifest_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        let manifest = JcsValue::Object(vec![
            (
                "agent_id".to_string(),
                JcsValue::String(self.agent_id.clone()),
            ),
            (
                "bundle_id".to_string(),
                JcsValue::String(self.bundle_id.clone()),
            ),
            (
                "created_at_unix_ms".to_string(),
                JcsValue::Integer(self.created_at_unix_ms),
            ),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
        ]);
        let mut b = to_canonical_bytes(&manifest)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        b.push(b'\n');
        Ok(b)
    }

    pub fn build_signed_anchor_bytes(&self, anchor_signer: &DomainSigner) -> Result<Vec<u8>, VerifyError> {
        let head_seq = self.current_seq().ok_or_else(|| {
            VerifyError::new(
                ExitCode::SequenceOrChainError,
                "cannot sign chain_head on empty log",
            )
        })?;
        if !anchor_signer.trust_domain.is_authorized_anchor_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "unauthorized anchor signer domain",
            ));
        }
        let log_sha256 = self.canonical_event_log_hash();
        let unsigned = JcsValue::Object(vec![
            (
                "anchor_trust_domain".to_string(),
                JcsValue::String(anchor_signer.trust_domain.as_str().to_string()),
            ),
            (
                "anchored_at_unix_ms".to_string(),
                JcsValue::Integer(self.next_ts_ms),
            ),
            (
                "bundle_id".to_string(),
                JcsValue::String(self.bundle_id.clone()),
            ),
            ("event_log_sha256".to_string(), JcsValue::String(log_sha256)),
            (
                "head_record_hash".to_string(),
                JcsValue::String(self.last_record_hash.clone()),
            ),
            ("head_seq".to_string(), JcsValue::Integer(head_seq)),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            (
                "signer_key_id".to_string(),
                JcsValue::String(anchor_signer.key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
        ]);
        let unsigned_bytes = to_canonical_bytes(&unsigned)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        let mut msg = Vec::with_capacity(20 + 32 + 1 + unsigned_bytes.len());
        msg.extend_from_slice(b"ACDCR-ANCHOR-SIG-V1\0");
        msg.extend_from_slice(anchor_signer.trust_domain.as_str().as_bytes());
        msg.push(0);
        msg.extend_from_slice(&unsigned_bytes);
        let sig_hex = anchor_signer.sign_bytes_hex(&msg);

        let mut full = unsigned.as_object().unwrap().to_vec();
        full.push(("signature".to_string(), JcsValue::String(sig_hex)));
        let mut out = to_canonical_bytes(&JcsValue::Object(full))
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        out.push(b'\n');
        Ok(out)
    }

    pub fn write_bundle_to_dir(
        &self,
        bundle_dir: &Path,
        anchor_signer: &DomainSigner,
        trust_signers: &[&DomainSigner],
        attestation_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        self.write_bundle_with_extra_pubkeys(
            bundle_dir,
            anchor_signer,
            trust_signers,
            &[],
            attestation_bytes,
        )
    }

    pub fn write_bundle_with_extra_pubkeys(
        &self,
        bundle_dir: &Path,
        anchor_signer: &DomainSigner,
        trust_signers: &[&DomainSigner],
        extra_public_keys: &[JcsValue],
        attestation_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        fs::create_dir_all(bundle_dir).map_err(|e| e.to_string())?;
        let man = self.build_manifest_bytes().map_err(|e| e.to_string())?;
        let anc = self
            .build_signed_anchor_bytes(anchor_signer)
            .map_err(|e| e.to_string())?;
        let mut keys_vec: Vec<JcsValue> = trust_signers.iter().map(|s| s.trust_key_jcs()).collect();
        keys_vec.extend_from_slice(extra_public_keys);
        let ts_obj = JcsValue::Object(vec![
            ("keys".to_string(), JcsValue::Array(keys_vec)),
            (
                "spec_version".to_string(),
                JcsValue::String(SPEC_VERSION.to_string()),
            ),
        ]);
        let mut ts_bytes = to_canonical_bytes(&ts_obj).map_err(|e| e.to_string())?;
        ts_bytes.push(b'\n');

        fs::write(bundle_dir.join("manifest.jcs.json"), man).map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("events.jcs.ndjson"), &self.records_ndjson)
            .map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("chain_head.jcs.json"), anc).map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("trust_store.jcs.json"), ts_bytes).map_err(|e| e.to_string())?;
        if let Some(att) = attestation_bytes {
            fs::write(bundle_dir.join("recovery_attestation.jcs.json"), att)
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

fn event_type_as_str(et: EventType) -> &'static str {
    et.as_str()
}

/// Out-of-band `v0.2-draft` (`RFC-0010` / `ACDCR-SPEC-11..12`) evidence bundle writer.
/// Emits 7-field `manifest.jcs.json`, 14-field `EvidenceRecord` lines (`session_id`, `slot_id`,
/// `agent_id`), 11-field `chain_head.jcs.json` (`session_id`), `trust_store.jcs.json`, optional
/// `recovery_attestation.jcs.json`, and content-addressed `blobs/sha256/<hex64>.bin` files.
pub struct EvidenceLogBuilderV2 {
    pub bundle_id: String,
    pub session_id: String,
    pub run_id: String,
    pub slot_id: String,
    pub agent_id: String,
    pub created_at_unix_ms: i64,
    spec_version: String,
    records_ndjson: Vec<u8>,
    record_hashes: Vec<String>,
    next_seq: i64,
    last_record_hash: String,
    next_ts_ms: i64,
    blobs: Vec<(String, Vec<u8>)>,
    known_blobs: HashSet<String>,
    retained_blob_bytes: u64,
    max_retained_blob_bytes: u64,
    total_staged_blob_bytes: u64,
    max_total_blob_bytes: u64,
    max_distinct_blobs: usize,
}

impl EvidenceLogBuilderV2 {
    pub fn new(
        bundle_id: impl Into<String>,
        session_id: impl Into<String>,
        run_id: impl Into<String>,
        slot_id: impl Into<String>,
        agent_id: impl Into<String>,
        created_at_unix_ms: i64,
    ) -> Self {
        Self {
            bundle_id: bundle_id.into(),
            session_id: session_id.into(),
            run_id: run_id.into(),
            slot_id: slot_id.into(),
            agent_id: agent_id.into(),
            created_at_unix_ms,
            spec_version: SPEC_VERSION_V2.to_string(),
            records_ndjson: Vec::new(),
            record_hashes: Vec::new(),
            next_seq: 0,
            last_record_hash: GENESIS_PREV_HASH.to_string(),
            next_ts_ms: created_at_unix_ms + 10,
            blobs: Vec::new(),
            known_blobs: HashSet::new(),
            retained_blob_bytes: 0,
            max_retained_blob_bytes: crate::MAX_BUNDLE_BLOBS_TOTAL_BYTES,
            total_staged_blob_bytes: 0,
            max_total_blob_bytes: crate::MAX_BUNDLE_BLOBS_TOTAL_BYTES,
            max_distinct_blobs: MAX_BUNDLE_DISTINCT_BLOBS,
        }
    }

    pub fn new_v3(
        bundle_id: impl Into<String>,
        session_id: impl Into<String>,
        run_id: impl Into<String>,
        slot_id: impl Into<String>,
        agent_id: impl Into<String>,
        created_at_unix_ms: i64,
    ) -> Self {
        Self::new(
            bundle_id,
            session_id,
            run_id,
            slot_id,
            agent_id,
            created_at_unix_ms,
        )
        .with_spec_version(SPEC_VERSION_V3)
    }

    pub fn with_spec_version(mut self, spec_version: impl Into<String>) -> Self {
        self.spec_version = spec_version.into();
        self
    }

    pub fn spec_version(&self) -> &str {
        &self.spec_version
    }

    pub fn current_seq(&self) -> Option<i64> {
        if self.next_seq == 0 {
            None
        } else {
            Some(self.next_seq - 1)
        }
    }

    pub fn next_seq(&self) -> i64 {
        self.next_seq
    }

    pub fn head_record_hash(&self) -> &str {
        &self.last_record_hash
    }

    pub fn record_hash_at(&self, seq: usize) -> Option<&str> {
        self.record_hashes.get(seq).map(|s| s.as_str())
    }

    pub fn raw_events_bytes(&self) -> &[u8] {
        &self.records_ndjson
    }

    pub fn canonical_event_log_hash(&self) -> String {
        hex::encode(Sha256::digest(&self.records_ndjson))
    }

    pub fn retained_blob_bytes(&self) -> u64 {
        self.retained_blob_bytes
    }

    pub fn total_staged_blob_bytes(&self) -> u64 {
        self.total_staged_blob_bytes
    }

    pub fn distinct_blob_count(&self) -> usize {
        self.known_blobs.len()
    }

    pub fn set_max_retained_blob_bytes(&mut self, max_bytes: u64) {
        self.max_retained_blob_bytes = max_bytes.min(crate::MAX_BUNDLE_BLOBS_TOTAL_BYTES);
    }

    pub fn set_max_total_blob_bytes(&mut self, max_bytes: u64) {
        self.max_total_blob_bytes = max_bytes.min(crate::MAX_BUNDLE_BLOBS_TOTAL_BYTES);
    }

    pub fn set_max_distinct_blobs(&mut self, max_count: usize) {
        self.max_distinct_blobs = max_count.min(MAX_BUNDLE_DISTINCT_BLOBS);
    }

    /// Pre-checks single-blob size, distinct-blob count, session total disk blob quota, and
    /// optional in-RAM retention quota WITHOUT debiting any budget (so failed disk writes never
    /// consume quota). Returns `Ok(true)` if the blob is new, `Ok(false)` if already staged.
    pub fn check_can_stage_blob(
        &self,
        sha256_hex: &str,
        blob_len: u64,
        retain_in_ram: bool,
    ) -> Result<bool, VerifyError> {
        if blob_len > crate::MAX_BLOB_BYTES {
            return Err(VerifyError::new(
                ExitCode::JcsCanonicalizationError,
                format!(
                    "BLOB_SINGLE_TOO_LARGE: blob size {blob_len} exceeds MAX_BLOB_BYTES ({})",
                    crate::MAX_BLOB_BYTES
                ),
            ));
        }
        if self.known_blobs.contains(sha256_hex) {
            return Ok(false);
        }
        if self.known_blobs.len() >= self.max_distinct_blobs {
            return Err(VerifyError::new(
                ExitCode::JcsCanonicalizationError,
                format!(
                    "BLOB_BUDGET_EXCEEDED: distinct blob count {} reached cap {}",
                    self.known_blobs.len(),
                    self.max_distinct_blobs
                ),
            ));
        }
        let new_total = self.total_staged_blob_bytes.saturating_add(blob_len);
        if new_total > self.max_total_blob_bytes {
            return Err(VerifyError::new(
                ExitCode::JcsCanonicalizationError,
                format!(
                    "BLOB_BUDGET_EXCEEDED: total session blob bytes {new_total} exceeds cap {}",
                    self.max_total_blob_bytes
                ),
            ));
        }
        if retain_in_ram {
            let new_ram = self.retained_blob_bytes.saturating_add(blob_len);
            if new_ram > self.max_retained_blob_bytes {
                return Err(VerifyError::new(
                    ExitCode::JcsCanonicalizationError,
                    format!(
                        "BLOB_BUDGET_EXCEEDED: retained RAM blob bytes {new_ram} exceeds cap {}",
                        self.max_retained_blob_bytes
                    ),
                ));
            }
        }
        Ok(true)
    }

    /// Records a blob that has ALREADY been durably fsynced to disk, debiting only the session
    /// disk quota (`total_staged_blob_bytes`) and `known_blobs` without retaining `Vec<u8>` in RAM.
    pub fn commit_disk_flushed_blob(&mut self, sha256_hex: String, blob_len: u64) -> JcsValue {
        if self.known_blobs.insert(sha256_hex.clone()) {
            self.total_staged_blob_bytes = self.total_staged_blob_bytes.saturating_add(blob_len);
        }
        JcsValue::Object(vec![
            ("sha256".to_string(), JcsValue::String(sha256_hex)),
            ("size_bytes".to_string(), JcsValue::Integer(blob_len as i64)),
        ])
    }

    /// Bounded content-addressed in-RAM blob staging under `MAX_BLOB_BYTES`, `max_distinct_blobs`,
    /// `max_total_blob_bytes`, and `max_retained_blob_bytes`. Fails closed before retaining bytes.
    pub fn try_stage_blob(&mut self, bytes: Vec<u8>) -> Result<(String, JcsValue), VerifyError> {
        let blob_len = bytes.len() as u64;
        let sha256_hex = hex::encode(Sha256::digest(&bytes));
        let is_new = self.check_can_stage_blob(&sha256_hex, blob_len, true)?;
        if is_new {
            self.known_blobs.insert(sha256_hex.clone());
            self.retained_blob_bytes = self.retained_blob_bytes.saturating_add(blob_len);
            self.total_staged_blob_bytes = self.total_staged_blob_bytes.saturating_add(blob_len);
            self.blobs.push((sha256_hex.clone(), bytes));
        }
        let blob_ref = JcsValue::Object(vec![
            ("sha256".to_string(), JcsValue::String(sha256_hex.clone())),
            ("size_bytes".to_string(), JcsValue::Integer(blob_len as i64)),
        ]);
        Ok((sha256_hex, blob_ref))
    }

    /// Stages a content-addressed blob for materialization under `<bundle>/blobs/sha256/<hex64>.bin`
    /// and returns `(sha256_hex, BlobRef JcsValue)`.
    pub fn stage_blob(&mut self, bytes: Vec<u8>) -> (String, JcsValue) {
        self.try_stage_blob(bytes)
            .expect("stage_blob exceeded bundle blob retention cap")
    }

    pub fn append_signed_event(
        &mut self,
        signer: &DomainSigner,
        event_type: EventType,
        payload_entries: Vec<(String, JcsValue)>,
    ) -> Result<(i64, String), VerifyError> {
        if signer.trust_domain != event_type.required_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "signer domain '{}' not authorized for event_type '{}'",
                    signer.trust_domain.as_str(),
                    event_type.as_str()
                ),
            ));
        }
        let seq = self.next_seq;
        let ts = self.next_ts_ms;
        self.next_ts_ms += 10;

        let unsigned = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "event_type".to_string(),
                JcsValue::String(event_type_as_str(event_type).to_string()),
            ),
            ("payload".to_string(), JcsValue::Object(payload_entries)),
            (
                "prev_hash".to_string(),
                JcsValue::String(self.last_record_hash.clone()),
            ),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            ("seq".to_string(), JcsValue::Integer(seq)),
            (
                "session_id".to_string(),
                JcsValue::String(self.session_id.clone()),
            ),
            (
                "signer_key_id".to_string(),
                JcsValue::String(signer.key_id.clone()),
            ),
            ("slot_id".to_string(), JcsValue::String(self.slot_id.clone())),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
            ("timestamp_unix_ms".to_string(), JcsValue::Integer(ts)),
            (
                "trust_domain".to_string(),
                JcsValue::String(signer.trust_domain.as_str().to_string()),
            ),
        ]);

        let rec_hash = compute_record_hash(&unsigned)?;
        let mut sig_msg = Vec::with_capacity(120);
        sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0");
        sig_msg.extend_from_slice(signer.trust_domain.as_str().as_bytes());
        sig_msg.push(0);
        sig_msg.extend_from_slice(rec_hash.as_bytes());
        let sig_hex = signer.sign_bytes_hex(&sig_msg);

        let mut full_entries = unsigned.as_object().unwrap().to_vec();
        full_entries.push(("record_hash".to_string(), JcsValue::String(rec_hash.clone())));
        full_entries.push(("signature".to_string(), JcsValue::String(sig_hex)));
        let full_rec = JcsValue::Object(full_entries);
        let line_bytes = to_canonical_bytes(&full_rec)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;

        self.records_ndjson.extend_from_slice(&line_bytes);
        self.records_ndjson.push(b'\n');
        self.record_hashes.push(rec_hash.clone());
        self.last_record_hash = rec_hash.clone();
        self.next_seq += 1;

        Ok((seq, rec_hash))
    }

    /// Appends a pre-signed wire-canonical `v0.2-draft` `EvidenceRecord` line produced by an
    /// isolated separate process (e.g., `acdcr-recovery-verifier --attest-workspace-commit`),
    /// checking exact `seq`, `prev_hash`, `session_id`, `run_id`, `slot_id`, `agent_id`,
    /// `(event_type, trust_domain)` binding, and recomputing `record_hash` from the unsigned record.
    pub fn append_presigned_record_line(
        &mut self,
        raw_line: &[u8],
    ) -> Result<(i64, String), VerifyError> {
        let trimmed = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        let doc = parse_wire_canonical_doc(trimmed)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        let entries = doc.as_object().ok_or_else(|| {
            VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record must be JSON object",
            )
        })?;
        let find_str = |k: &str| -> Result<&str, VerifyError> {
            entries
                .iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| {
                    VerifyError::new(
                        ExitCode::SchemaValidationError,
                        format!("presigned record missing string field '{k}'"),
                    )
                })
        };
        let seq = entries
            .iter()
            .find(|(ek, _)| ek == "seq")
            .and_then(|(_, v)| v.as_i64())
            .ok_or_else(|| {
                VerifyError::new(
                    ExitCode::SchemaValidationError,
                    "presigned record missing integer 'seq'",
                )
            })?;
        if seq != self.next_seq {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!(
                    "presigned record seq {} != expected next_seq {}",
                    seq, self.next_seq
                ),
            ));
        }
        let sv = find_str("spec_version")?;
        if sv != self.spec_version {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                format!(
                    "presigned record spec_version '{sv}' != '{}'",
                    self.spec_version
                ),
            ));
        }
        let prev_hash = find_str("prev_hash")?;
        if prev_hash != self.last_record_hash {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                "presigned record prev_hash does not match builder head_record_hash",
            ));
        }
        if find_str("session_id")? != self.session_id
            || find_str("run_id")? != self.run_id
            || find_str("slot_id")? != self.slot_id
            || find_str("agent_id")? != self.agent_id
        {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                "presigned record session_id/run_id/slot_id/agent_id mismatch",
            ));
        }
        let ev_type = EventType::from_str(find_str("event_type")?).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record has unrecognized event_type",
            )
        })?;
        let domain = TrustDomain::from_str(find_str("trust_domain")?).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "presigned record has unrecognized trust_domain",
            )
        })?;
        if domain != ev_type.required_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "presigned record trust_domain '{}' not authorized for event_type '{}'",
                    domain.as_str(),
                    ev_type.as_str()
                ),
            ));
        }
        let rec_hash = find_str("record_hash")?.to_string();
        if rec_hash.len() != 64
            || !rec_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record record_hash must be 64-char lowercase hex",
            ));
        }
        let sig_hex = find_str("signature")?;
        if sig_hex.len() != 128
            || !sig_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record signature must be 128-char lowercase hex",
            ));
        }
        let unsigned_entries: Vec<(String, JcsValue)> = entries
            .iter()
            .filter(|(k, _)| k != "record_hash" && k != "signature")
            .cloned()
            .collect();
        let computed_hash = compute_record_hash(&JcsValue::Object(unsigned_entries))?;
        if computed_hash != rec_hash {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!(
                    "presigned record record_hash mismatch: declared={rec_hash} != computed={computed_hash}"
                ),
            ));
        }
        let ts = entries
            .iter()
            .find(|(ek, _)| ek == "timestamp_unix_ms")
            .and_then(|(_, v)| v.as_i64())
            .unwrap_or(self.next_ts_ms);

        let canonical = to_canonical_bytes(&doc)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        self.records_ndjson.extend_from_slice(&canonical);
        self.records_ndjson.push(b'\n');
        self.record_hashes.push(rec_hash.clone());
        self.last_record_hash = rec_hash.clone();
        self.next_seq += 1;
        if ts >= self.next_ts_ms {
            self.next_ts_ms = ts + 10;
        }
        Ok((seq, rec_hash))
    }

    /// Cryptographically verifies a pre-signed wire-canonical `v0.2-draft` record BEFORE appending
    /// it to the event log: checks expected `event_type`, `trust_domain`, `signer_key_id`,
    /// recomputed `record_hash`, and strict Ed25519 signature against `expected_vk`.
    pub fn append_verified_presigned_record_line(
        &mut self,
        raw_line: &[u8],
        expected_event_type: EventType,
        expected_domain: TrustDomain,
        expected_signer_key_id: &str,
        expected_vk: &VerifyingKey,
    ) -> Result<(i64, String), VerifyError> {
        let trimmed = raw_line.strip_suffix(b"\n").unwrap_or(raw_line);
        let doc = parse_wire_canonical_doc(trimmed)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        let entries = doc.as_object().ok_or_else(|| {
            VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record must be JSON object",
            )
        })?;
        let find_str = |k: &str| -> Result<&str, VerifyError> {
            entries
                .iter()
                .find(|(ek, _)| ek == k)
                .and_then(|(_, v)| v.as_str())
                .ok_or_else(|| {
                    VerifyError::new(
                        ExitCode::SchemaValidationError,
                        format!("presigned record missing string field '{k}'"),
                    )
                })
        };
        let ev_type = EventType::from_str(find_str("event_type")?).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record has unrecognized event_type",
            )
        })?;
        if ev_type != expected_event_type {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                format!(
                    "presigned record event_type '{}' != expected '{}'",
                    ev_type.as_str(),
                    expected_event_type.as_str()
                ),
            ));
        }
        let domain = TrustDomain::from_str(find_str("trust_domain")?).ok_or_else(|| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "presigned record has unrecognized trust_domain",
            )
        })?;
        if domain != expected_domain || domain != ev_type.required_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "presigned record trust_domain '{}' != expected '{}'",
                    domain.as_str(),
                    expected_domain.as_str()
                ),
            ));
        }
        let signer_key_id = find_str("signer_key_id")?;
        if signer_key_id != expected_signer_key_id {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!(
                    "presigned record signer_key_id '{signer_key_id}' != expected '{expected_signer_key_id}'"
                ),
            ));
        }
        let rec_hash = find_str("record_hash")?;
        if rec_hash.len() != 64
            || !rec_hash
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record record_hash must be 64-char lowercase hex",
            ));
        }
        let unsigned_entries: Vec<(String, JcsValue)> = entries
            .iter()
            .filter(|(k, _)| k != "record_hash" && k != "signature")
            .cloned()
            .collect();
        let computed_hash = compute_record_hash(&JcsValue::Object(unsigned_entries))?;
        if computed_hash != rec_hash {
            return Err(VerifyError::new(
                ExitCode::SequenceOrChainError,
                format!(
                    "presigned record record_hash mismatch: declared={rec_hash} != computed={computed_hash}"
                ),
            ));
        }
        let sig_hex = find_str("signature")?;
        if sig_hex.len() != 128
            || !sig_hex
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(VerifyError::new(
                ExitCode::SchemaValidationError,
                "presigned record signature must be 128-char lowercase hex",
            ));
        }
        let sig_bytes = hex::decode(sig_hex).map_err(|_| {
            VerifyError::new(ExitCode::SignatureOrDomainError, "invalid signature hex")
        })?;
        let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "signature must be 64 bytes",
            )
        })?;
        let sig = Signature::from_bytes(&sig_arr);
        let mut sig_msg = Vec::with_capacity(120);
        sig_msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0");
        sig_msg.extend_from_slice(domain.as_str().as_bytes());
        sig_msg.push(0);
        sig_msg.extend_from_slice(rec_hash.as_bytes());
        expected_vk.verify_strict(&sig_msg, &sig).map_err(|e| {
            VerifyError::new(
                ExitCode::SignatureOrDomainError,
                format!("presigned record Ed25519 verify_strict failed: {e}"),
            )
        })?;

        self.append_presigned_record_line(raw_line)
    }

    pub fn build_manifest_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        let manifest = JcsValue::Object(vec![
            ("agent_id".to_string(), JcsValue::String(self.agent_id.clone())),
            (
                "bundle_id".to_string(),
                JcsValue::String(self.bundle_id.clone()),
            ),
            (
                "created_at_unix_ms".to_string(),
                JcsValue::Integer(self.created_at_unix_ms),
            ),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            (
                "session_id".to_string(),
                JcsValue::String(self.session_id.clone()),
            ),
            ("slot_id".to_string(), JcsValue::String(self.slot_id.clone())),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
        ]);
        to_canonical_bytes(&manifest)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))
    }

    pub fn build_trust_store_bytes(
        trust_signers: &[&DomainSigner],
        extra_public_keys: &[JcsValue],
    ) -> Result<Vec<u8>, VerifyError> {
        Self::build_trust_store_bytes_for_version(
            SPEC_VERSION_V2,
            trust_signers,
            extra_public_keys,
        )
    }

    pub fn build_trust_store_bytes_for_version(
        spec_version: &str,
        trust_signers: &[&DomainSigner],
        extra_public_keys: &[JcsValue],
    ) -> Result<Vec<u8>, VerifyError> {
        let mut keys_vec: Vec<JcsValue> = trust_signers.iter().map(|s| s.trust_key_jcs()).collect();
        keys_vec.extend_from_slice(extra_public_keys);
        let ts_obj = JcsValue::Object(vec![
            ("keys".to_string(), JcsValue::Array(keys_vec)),
            (
                "spec_version".to_string(),
                JcsValue::String(spec_version.to_string()),
            ),
        ]);
        to_canonical_bytes(&ts_obj)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))
    }

    pub fn build_signed_anchor_bytes(
        &self,
        anchor_signer: &DomainSigner,
    ) -> Result<Vec<u8>, VerifyError> {
        let head_seq = self.current_seq().ok_or_else(|| {
            VerifyError::new(
                ExitCode::SequenceOrChainError,
                "cannot sign chain_head on empty log",
            )
        })?;
        if !anchor_signer.trust_domain.is_authorized_anchor_domain() {
            return Err(VerifyError::new(
                ExitCode::SignatureOrDomainError,
                "unauthorized anchor signer domain",
            ));
        }
        let log_sha256 = self.canonical_event_log_hash();
        let unsigned = JcsValue::Object(vec![
            (
                "anchor_trust_domain".to_string(),
                JcsValue::String(anchor_signer.trust_domain.as_str().to_string()),
            ),
            (
                "anchored_at_unix_ms".to_string(),
                JcsValue::Integer(self.next_ts_ms),
            ),
            (
                "bundle_id".to_string(),
                JcsValue::String(self.bundle_id.clone()),
            ),
            ("event_log_sha256".to_string(), JcsValue::String(log_sha256)),
            (
                "head_record_hash".to_string(),
                JcsValue::String(self.last_record_hash.clone()),
            ),
            ("head_seq".to_string(), JcsValue::Integer(head_seq)),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            (
                "session_id".to_string(),
                JcsValue::String(self.session_id.clone()),
            ),
            (
                "signer_key_id".to_string(),
                JcsValue::String(anchor_signer.key_id.clone()),
            ),
            (
                "spec_version".to_string(),
                JcsValue::String(self.spec_version.clone()),
            ),
        ]);
        let unsigned_bytes = to_canonical_bytes(&unsigned)
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))?;
        let mut msg = Vec::with_capacity(20 + 32 + 1 + unsigned_bytes.len());
        msg.extend_from_slice(b"ACDCR-ANCHOR-SIG-V1\0");
        msg.extend_from_slice(anchor_signer.trust_domain.as_str().as_bytes());
        msg.push(0);
        msg.extend_from_slice(&unsigned_bytes);
        let sig_hex = anchor_signer.sign_bytes_hex(&msg);

        let mut full = unsigned.as_object().unwrap().to_vec();
        full.push(("signature".to_string(), JcsValue::String(sig_hex)));
        to_canonical_bytes(&JcsValue::Object(full))
            .map_err(|e| VerifyError::new(ExitCode::JcsCanonicalizationError, e.to_string()))
    }

    pub fn write_bundle_to_dir(
        &self,
        bundle_dir: &Path,
        anchor_signer: &DomainSigner,
        trust_signers: &[&DomainSigner],
        attestation_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        self.write_bundle_with_extra_pubkeys(
            bundle_dir,
            anchor_signer,
            trust_signers,
            &[],
            attestation_bytes,
        )
    }

    pub fn write_bundle_with_extra_pubkeys(
        &self,
        bundle_dir: &Path,
        anchor_signer: &DomainSigner,
        trust_signers: &[&DomainSigner],
        extra_public_keys: &[JcsValue],
        attestation_bytes: Option<&[u8]>,
    ) -> Result<(), String> {
        fs::create_dir_all(bundle_dir).map_err(|e| e.to_string())?;
        let man = self.build_manifest_bytes().map_err(|e| e.to_string())?;
        let anc = self
            .build_signed_anchor_bytes(anchor_signer)
            .map_err(|e| e.to_string())?;
        let ts_bytes = Self::build_trust_store_bytes_for_version(
            &self.spec_version,
            trust_signers,
            extra_public_keys,
        )
        .map_err(|e| e.to_string())?;

        fs::write(bundle_dir.join("manifest.jcs.json"), man).map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("events.jcs.ndjson"), &self.records_ndjson)
            .map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("chain_head.jcs.json"), anc).map_err(|e| e.to_string())?;
        fs::write(bundle_dir.join("trust_store.jcs.json"), ts_bytes).map_err(|e| e.to_string())?;
        if let Some(att) = attestation_bytes {
            fs::write(bundle_dir.join("recovery_attestation.jcs.json"), att)
                .map_err(|e| e.to_string())?;
        }
        if !self.blobs.is_empty() {
            let bdir = bundle_dir.join("blobs").join("sha256");
            fs::create_dir_all(&bdir).map_err(|e| e.to_string())?;
            for (sha, raw) in &self.blobs {
                fs::write(bdir.join(format!("{sha}.bin")), raw).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_verified_presigned_record_rejects_tampered_hash_wrong_domain_and_forged_sig() {
        let rec_signer =
            DomainSigner::from_seed("key-rec-ut", TrustDomain::RecoveryVerifier, [9u8; 32], true);
        let wrong_signer =
            DomainSigner::from_seed("key-rec-ut", TrustDomain::RecoveryVerifier, [8u8; 32], true);
        let rec_vk = VerifyingKey::from_bytes(
            &hex::decode(rec_signer.public_key_hex())
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap();

        let make_line = |signer: &DomainSigner, ev_type: EventType, prev_hash: &str| -> Vec<u8> {
            let unsigned = JcsValue::Object(vec![
                ("agent_id".to_string(), JcsValue::String("a1".to_string())),
                (
                    "event_type".to_string(),
                    JcsValue::String(ev_type.as_str().to_string()),
                ),
                ("payload".to_string(), JcsValue::Object(vec![])),
                ("prev_hash".to_string(), JcsValue::String(prev_hash.to_string())),
                ("run_id".to_string(), JcsValue::String("r1".to_string())),
                ("seq".to_string(), JcsValue::Integer(0)),
                ("session_id".to_string(), JcsValue::String("s1".to_string())),
                (
                    "signer_key_id".to_string(),
                    JcsValue::String(signer.key_id.clone()),
                ),
                ("slot_id".to_string(), JcsValue::String("sl1".to_string())),
                (
                    "spec_version".to_string(),
                    JcsValue::String(SPEC_VERSION_V2.to_string()),
                ),
                ("timestamp_unix_ms".to_string(), JcsValue::Integer(1_700_000_000_010)),
                (
                    "trust_domain".to_string(),
                    JcsValue::String(signer.trust_domain.as_str().to_string()),
                ),
            ]);
            let rh = compute_record_hash(&unsigned).unwrap();
            let mut msg = Vec::new();
            msg.extend_from_slice(b"ACDCR-EVENT-SIG-V1\0");
            msg.extend_from_slice(signer.trust_domain.as_str().as_bytes());
            msg.push(0);
            msg.extend_from_slice(rh.as_bytes());
            let sig = signer.sign_bytes_hex(&msg);
            let mut entries = unsigned.as_object().unwrap().to_vec();
            entries.push(("record_hash".to_string(), JcsValue::String(rh)));
            entries.push(("signature".to_string(), JcsValue::String(sig)));
            to_canonical_bytes(&JcsValue::Object(entries)).unwrap()
        };

        let mut builder = EvidenceLogBuilderV2::new("b1", "s1", "r1", "sl1", "a1", 1_700_000_000_000);

        // 1. Forged signature (wrong key) rejected without mutating builder
        let forged_line = make_line(&wrong_signer, EventType::WorkspaceCommitAttested, GENESIS_PREV_HASH);
        assert!(builder
            .append_verified_presigned_record_line(
                &forged_line,
                EventType::WorkspaceCommitAttested,
                TrustDomain::RecoveryVerifier,
                "key-rec-ut",
                &rec_vk,
            )
            .is_err());
        assert_eq!(builder.next_seq(), 0);
        assert!(builder.raw_events_bytes().is_empty());

        // 2. Tampered record_hash rejected without mutating builder
        let good_line = make_line(&rec_signer, EventType::WorkspaceCommitAttested, GENESIS_PREV_HASH);
        let mut tampered_doc = parse_wire_canonical_doc(&good_line).unwrap();
        if let JcsValue::Object(ref mut fields) = tampered_doc {
            if let Some((_, JcsValue::String(ref mut rh))) =
                fields.iter_mut().find(|(k, _)| k == "record_hash")
            {
                *rh = "0".repeat(64);
            }
        }
        let tampered_line = to_canonical_bytes(&tampered_doc).unwrap();
        assert!(builder
            .append_verified_presigned_record_line(
                &tampered_line,
                EventType::WorkspaceCommitAttested,
                TrustDomain::RecoveryVerifier,
                "key-rec-ut",
                &rec_vk,
            )
            .is_err());
        assert_eq!(builder.next_seq(), 0);

        // 3. Wrong expected event_type rejected without mutating builder
        assert!(builder
            .append_verified_presigned_record_line(
                &good_line,
                EventType::RecoveryAttestation,
                TrustDomain::RecoveryVerifier,
                "key-rec-ut",
                &rec_vk,
            )
            .is_err());
        assert_eq!(builder.next_seq(), 0);

        // 4. Genuine K+1 signed line succeeds and advances next_seq to 1
        let (seq, _) = builder
            .append_verified_presigned_record_line(
                &good_line,
                EventType::WorkspaceCommitAttested,
                TrustDomain::RecoveryVerifier,
                "key-rec-ut",
                &rec_vk,
            )
            .unwrap();
        assert_eq!(seq, 0);
        assert_eq!(builder.next_seq(), 1);
    }
}
