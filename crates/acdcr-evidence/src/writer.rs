// SPDX-License-Identifier: Apache-2.0
//! Out-of-band evidence bundle writer and domain-separated Ed25519 signer.
//! Strictly conforms to `ACDCR-SPEC-01` and `ACDCR-SPEC-02` without altering `verify_bundle_inputs`.

use crate::{compute_record_hash, EventType, ExitCode, TrustDomain, VerifyError, SPEC_VERSION};
use acdcr_jcs::{to_canonical_bytes, JcsValue};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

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
    match et {
        EventType::RunLeaseIssued => "RUN_LEASE_ISSUED",
        EventType::CapabilityContractBound => "CAPABILITY_CONTRACT_BOUND",
        EventType::PromptAssemblyRecorded => "PROMPT_ASSEMBLY_RECORDED",
        EventType::BrokerActionEvaluated => "BROKER_ACTION_EVALUATED",
        EventType::OsSupervisorObservation => "OS_SUPERVISOR_OBSERVATION",
        EventType::DetectionVerdict => "DETECTION_VERDICT",
        EventType::ContainmentStateTransition => "CONTAINMENT_STATE_TRANSITION",
        EventType::ForensicSnapshotCaptured => "FORENSIC_SNAPSHOT_CAPTURED",
        EventType::ShadowSinkExchange => "SHADOW_SINK_EXCHANGE",
        EventType::RecoveryAttestation => "RECOVERY_ATTESTATION",
    }
}
