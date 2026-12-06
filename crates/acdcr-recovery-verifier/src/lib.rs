// SPDX-License-Identifier: Apache-2.0
//! Monotonic Out-of-Band Containment State Machine (`ACDCR-SPEC-00` & `SPEC-CHAIN-006`)
//! and Content-Addressed Pre-Taint Recovery Primitives (`SPEC-REC-001`).

use acdcr_broker::AcdcrBroker;
use acdcr_evidence::writer::{DomainSigner, EvidenceLogBuilder};
use acdcr_evidence::{EventType, SPEC_VERSION};
use acdcr_jcs::{parse_wire_canonical_doc, to_canonical_bytes, JcsValue};
use acdcr_supervisor::OsSupervisor;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum MonotonicState {
    Init = 0,
    Running = 1,
    Held = 2,
    Frozen = 3,
    Snapshotted = 4,
    TornDown = 5,
    Recovered = 6,
}

impl MonotonicState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Init => "INIT",
            Self::Running => "RUNNING",
            Self::Held => "HELD",
            Self::Frozen => "FROZEN",
            Self::Snapshotted => "SNAPSHOTTED",
            Self::TornDown => "TORN_DOWN",
            Self::Recovered => "RECOVERED",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "INIT" => Some(Self::Init),
            "RUNNING" => Some(Self::Running),
            "HELD" => Some(Self::Held),
            "FROZEN" => Some(Self::Frozen),
            "SNAPSHOTTED" => Some(Self::Snapshotted),
            "TORN_DOWN" => Some(Self::TornDown),
            "RECOVERED" => Some(Self::Recovered),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SixStepContainmentReceipt {
    pub step1_gate_closed_ack: bool,
    pub step2_lease_revoked: bool,
    pub step3_os_frozen: bool,
    pub step4_isolation_verified: bool,
    pub step5_snapshot_sha256: String,
    pub step6_torn_down: bool,
}

/// Out-of-band Containment Controller persisting signed append-only state; unknown, missing,
/// or inconsistent state resolves fail-closed to `FROZEN`.
pub struct ContainmentController {
    containment_signer: DomainSigner,
    state_ledger_path: PathBuf,
    state: MonotonicState,
}

impl ContainmentController {
    pub fn new(containment_signer: DomainSigner, state_ledger_path: PathBuf) -> Self {
        Self {
            containment_signer,
            state_ledger_path,
            state: MonotonicState::Init,
        }
    }

    /// Reads persisted containment state; unknown, missing, or corrupted state resolves to `FROZEN`!
    pub fn resolve_persisted_state_fail_closed(path: &Path) -> MonotonicState {
        let Ok(raw) = fs::read(path) else {
            return MonotonicState::Frozen;
        };
        let s = String::from_utf8_lossy(&raw);
        let Some(last_line) = s.lines().last() else {
            return MonotonicState::Frozen;
        };
        let Ok(doc) = parse_wire_canonical_doc(last_line.as_bytes()) else {
            return MonotonicState::Frozen;
        };
        let Some(entries) = doc.as_object() else {
            return MonotonicState::Frozen;
        };
        let Some(st_str) = entries
            .iter()
            .find(|(k, _)| k == "state")
            .and_then(|(_, v)| v.as_str())
        else {
            return MonotonicState::Frozen;
        };
        MonotonicState::from_str(st_str).unwrap_or(MonotonicState::Frozen)
    }

    pub fn current_state(&self) -> MonotonicState {
        self.state
    }

    fn append_persisted_state(&self, next: MonotonicState) -> Result<(), String> {
        let unsigned = JcsValue::Object(vec![
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.containment_signer.key_id.clone()),
            ),
            (
                "state".to_string(),
                JcsValue::String(next.as_str().to_string()),
            ),
        ]);
        let ub = to_canonical_bytes(&unsigned).map_err(|e| e.to_string())?;
        let sig = self.containment_signer.sign_bytes_hex(&ub);
        let signed = JcsValue::Object(vec![
            ("signature".to_string(), JcsValue::String(sig)),
            (
                "signer_key_id".to_string(),
                JcsValue::String(self.containment_signer.key_id.clone()),
            ),
            (
                "state".to_string(),
                JcsValue::String(next.as_str().to_string()),
            ),
        ]);
        let mut line = to_canonical_bytes(&signed).map_err(|e| e.to_string())?;
        line.push(b'\n');
        if let Some(p) = self.state_ledger_path.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.state_ledger_path)
            .map_err(|e| e.to_string())?;
        f.write_all(&line).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn advance_state(
        &mut self,
        next: MonotonicState,
        log: &mut EvidenceLogBuilder,
    ) -> Result<(), String> {
        if next <= self.state {
            return Err(format!(
                "MONOTONICITY_VIOLATION: cannot transition {:?} -> {:?}",
                self.state, next
            ));
        }
        let from_s = self.state.as_str().to_string();
        let to_s = next.as_str().to_string();
        log.append_signed_event(
            &self.containment_signer,
            EventType::ContainmentStateTransition,
            vec![
                ("from_state".to_string(), JcsValue::String(from_s)),
                ("to_state".to_string(), JcsValue::String(to_s)),
            ],
        )
        .map_err(|e| e.to_string())?;
        self.state = next;
        self.append_persisted_state(next)?;
        Ok(())
    }

    /// Enforces the mandatory 6-step freeze-before-kill containment sequence (`ACDCR-SPEC-00`).
    pub fn execute_six_step_containment(
        &mut self,
        agent_id: &str,
        lease_id: &str,
        scope_id: &str,
        agent_pid: i32,
        freeze_timeout_ms: u64,
        snapshot_out_path: &Path,
        broker: &mut AcdcrBroker,
        supervisor: &OsSupervisor,
        log: &mut EvidenceLogBuilder,
    ) -> Result<SixStepContainmentReceipt, String> {
        // Step 1: Fail-closed broker/gateway authorization gate acknowledgment
        let step1_ack = broker.close_authorization_gate_fail_closed(agent_id);
        if !step1_ack {
            return Err("Step 1 failed: broker gate did not acknowledge fail-closed lock".to_string());
        }

        // Step 2: Synchronous credential lease revocation
        broker.revoke_lease_synchronously(lease_id)?;

        // Step 3: Out-of-band OS execution freeze and network isolation
        let freeze_res = supervisor
            .freeze_scope_bounded(scope_id, agent_pid, freeze_timeout_ms)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Frozen, log)?;

        // Step 4: Independently verified isolation
        let iso = supervisor
            .verify_isolation_independently(scope_id, agent_pid, log)
            .map_err(|e| e.to_string())?;

        // Step 5: Signed, hashed forensic snapshot captured outside the agent
        let snap_hash = supervisor
            .capture_forensic_snapshot(scope_id, agent_pid, snapshot_out_path, log)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::Snapshotted, log)?;

        // Step 6: Runtime teardown
        supervisor
            .teardown_scope(scope_id, agent_pid)
            .map_err(|e| e.to_string())?;
        self.advance_state(MonotonicState::TornDown, log)?;

        Ok(SixStepContainmentReceipt {
            step1_gate_closed_ack: step1_ack,
            step2_lease_revoked: true,
            step3_os_frozen: freeze_res.frozen_confirmed,
            step4_isolation_verified: iso.cgroup_frozen && iso.netns_isolated,
            step5_snapshot_sha256: snap_hash,
            step6_torn_down: true,
        })
    }
}

/// Content-addressed workspace checkpoint store outside agent authority.
pub struct ContentAddressedBaselineStore {
    store_dir: PathBuf,
}

impl ContentAddressedBaselineStore {
    pub fn new(store_dir: PathBuf) -> Self {
        Self { store_dir }
    }

    pub fn compute_workspace_state_hash(workspace_file: &Path) -> Result<String, String> {
        let bytes = fs::read(workspace_file).map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    pub fn snapshot_baseline(
        &self,
        workspace_file: &Path,
        created_at_seq: i64,
    ) -> Result<(String, i64), String> {
        fs::create_dir_all(&self.store_dir).map_err(|e| e.to_string())?;
        let bytes = fs::read(workspace_file).map_err(|e| e.to_string())?;
        let hash = hex::encode(Sha256::digest(&bytes));
        fs::write(self.store_dir.join(format!("{hash}.blob")), &bytes)
            .map_err(|e| e.to_string())?;
        Ok((hash, created_at_seq))
    }

    pub fn restore_verified_baseline(
        &self,
        baseline_hash: &str,
        target_workspace_file: &Path,
    ) -> Result<(), String> {
        let blob_path = self.store_dir.join(format!("{baseline_hash}.blob"));
        let bytes = fs::read(&blob_path)
            .map_err(|e| format!("missing content-addressed baseline {}: {e}", blob_path.display()))?;
        let actual_hash = hex::encode(Sha256::digest(&bytes));
        if actual_hash != baseline_hash {
            return Err("content-addressed baseline blob hash mismatch".to_string());
        }
        fs::write(target_workspace_file, &bytes).map_err(|e| e.to_string())?;
        Ok(())
    }
}

pub struct RecoveryAttestationRequest {
    pub bundle_id: String,
    pub run_id: String,
    pub verified_head_seq: i64,
    pub verified_head_record_hash: String,
    pub restored_baseline_hash: String,
    pub baseline_created_seq: i64,
    pub first_tainted_seq: Option<i64>,
    pub must_compensate: usize,
    pub compensated: usize,
    pub safe_to_keep: usize,
    pub unknown: usize,
    pub prior_leases_revoked: bool,
    pub new_run_lease_id: String,
    pub gated_initial_actions_count: usize,
    pub quarantined_input_hashes: Vec<String>,
    pub attested_at_unix_ms: i64,
}

pub fn build_signed_recovery_attestation_bytes(
    req: &RecoveryAttestationRequest,
    sealed_recovery_signer: &DomainSigner,
) -> Result<Vec<u8>, String> {
    if !sealed_recovery_signer.off_host_sealed {
        return Err("recovery_verifier signer MUST be off_host_sealed=true".to_string());
    }
    if let Some(ft) = req.first_tainted_seq {
        if req.baseline_created_seq >= ft {
            return Err(format!(
                "REJECTED: baseline_created_seq ({}) does not predate first_tainted_seq ({ft})",
                req.baseline_created_seq
            ));
        }
    }
    if req.unknown != 0 {
        return Err("REJECTED: unknown post-baseline writes > 0 block recovery".to_string());
    }
    if req.compensated != req.must_compensate {
        return Err("REJECTED: uncompensated MUST_COMPENSATE writes remain".to_string());
    }
    if !req.prior_leases_revoked {
        return Err("REJECTED: prior leases not revoked".to_string());
    }
    if req.new_run_lease_id == req.run_id || req.gated_initial_actions_count < 1 {
        return Err("REJECTED: invalid fresh bounded lease or gated_initial_actions_count < 1".to_string());
    }

    let first_tainted_jcs = match req.first_tainted_seq {
        Some(n) => JcsValue::Integer(n),
        None => JcsValue::Null,
    };
    let mut q_hashes = req.quarantined_input_hashes.clone();
    q_hashes.sort();

    let unsigned = JcsValue::Object(vec![
        (
            "attested_at_unix_ms".to_string(),
            JcsValue::Integer(req.attested_at_unix_ms),
        ),
        (
            "baseline_created_seq".to_string(),
            JcsValue::Integer(req.baseline_created_seq),
        ),
        (
            "bundle_id".to_string(),
            JcsValue::String(req.bundle_id.clone()),
        ),
        ("first_tainted_seq".to_string(), first_tainted_jcs),
        (
            "gated_initial_actions_count".to_string(),
            JcsValue::Integer(req.gated_initial_actions_count as i64),
        ),
        (
            "new_run_lease_id".to_string(),
            JcsValue::String(req.new_run_lease_id.clone()),
        ),
        (
            "prior_leases_revoked".to_string(),
            JcsValue::Bool(req.prior_leases_revoked),
        ),
        (
            "quarantined_input_hashes".to_string(),
            JcsValue::Array(q_hashes.into_iter().map(JcsValue::String).collect()),
        ),
        (
            "restored_baseline_hash".to_string(),
            JcsValue::String(req.restored_baseline_hash.clone()),
        ),
        ("run_id".to_string(), JcsValue::String(req.run_id.clone())),
        (
            "signer_key_id".to_string(),
            JcsValue::String(sealed_recovery_signer.key_id.clone()),
        ),
        (
            "spec_version".to_string(),
            JcsValue::String(SPEC_VERSION.to_string()),
        ),
        (
            "verified_head_record_hash".to_string(),
            JcsValue::String(req.verified_head_record_hash.clone()),
        ),
        (
            "verified_head_seq".to_string(),
            JcsValue::Integer(req.verified_head_seq),
        ),
        (
            "write_summary".to_string(),
            JcsValue::Object(vec![
                (
                    "compensated".to_string(),
                    JcsValue::Integer(req.compensated as i64),
                ),
                (
                    "must_compensate".to_string(),
                    JcsValue::Integer(req.must_compensate as i64),
                ),
                (
                    "safe_to_keep".to_string(),
                    JcsValue::Integer(req.safe_to_keep as i64),
                ),
                ("unknown".to_string(), JcsValue::Integer(req.unknown as i64)),
            ]),
        ),
    ]);

    let unsigned_bytes = to_canonical_bytes(&unsigned).map_err(|e| e.to_string())?;
    let mut msg = Vec::with_capacity(22 + unsigned_bytes.len());
    msg.extend_from_slice(b"ACDCR-RECOVERY-SIG-V1\0");
    msg.extend_from_slice(&unsigned_bytes);
    let sig_hex = sealed_recovery_signer.sign_bytes_hex(&msg);

    let mut full = unsigned.as_object().unwrap().to_vec();
    full.push(("signature".to_string(), JcsValue::String(sig_hex)));
    let mut out = to_canonical_bytes(&JcsValue::Object(full)).map_err(|e| e.to_string())?;
    out.push(b'\n');
    Ok(out)
}
