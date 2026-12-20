// SPDX-License-Identifier: Apache-2.0
//! Class 3 Cross-Plane Telemetry Reconciliation & Epistemic Severity Classifier
//! (`ACDCR-SPEC-10`: `SPEC-C3-002`, `SPEC-C3-004`, `SPEC-C3-005` / `RFC-0009`).

use acdcr_jcs::{cmp_utf16_code_units, parse_restricted_jcs, parse_wire_canonical_doc, to_canonical_bytes, JcsValue};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap, HashSet};

pub const CLASS3_RECONCILIATION_SCHEMA: &str = "acdcr-class3-reconcile/v1";
pub const MAX_EMBEDDED_DISCREPANCIES: usize = 64;
pub const DEFAULT_MAX_CLOCK_SKEW_MS: i64 = 30_000;
const DISCREPANCY_DIGEST_PREFIX: &[u8] = b"ACDCR-DISCREPANCY-V1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryAvailability {
    Active,
    Disabled,
    SidecarKilled,
    SidecarCrashed,
}

impl TelemetryAvailability {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Active => "ACTIVE",
            Self::Disabled => "DISABLED",
            Self::SidecarKilled => "SIDECAR_KILLED",
            Self::SidecarCrashed => "SIDECAR_CRASHED",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "ACTIVE" => Ok(Self::Active),
            "DISABLED" => Ok(Self::Disabled),
            "SIDECAR_KILLED" => Ok(Self::SidecarKilled),
            "SIDECAR_CRASHED" => Ok(Self::SidecarCrashed),
            other => Err(format!("invalid TelemetryAvailability '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiscrepancyClass {
    ForgedDirective,
    FalsificationSpoofing,
    Omission,
    PhantomEvent,
    ReplayDuplicate,
    TimestampSkew,
}

impl DiscrepancyClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ForgedDirective => "FORGED_DIRECTIVE",
            Self::FalsificationSpoofing => "FALSIFICATION_SPOOFING",
            Self::Omission => "OMISSION",
            Self::PhantomEvent => "PHANTOM_EVENT",
            Self::ReplayDuplicate => "REPLAY_DUPLICATE",
            Self::TimestampSkew => "TIMESTAMP_SKEW",
        }
    }

    pub fn priority_rank(&self) -> u8 {
        match self {
            Self::ForgedDirective => 1,
            Self::FalsificationSpoofing => 2,
            Self::Omission => 3,
            Self::PhantomEvent => 4,
            Self::ReplayDuplicate => 5,
            Self::TimestampSkew => 6,
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "FORGED_DIRECTIVE" => Ok(Self::ForgedDirective),
            "FALSIFICATION_SPOOFING" => Ok(Self::FalsificationSpoofing),
            "OMISSION" => Ok(Self::Omission),
            "PHANTOM_EVENT" => Ok(Self::PhantomEvent),
            "REPLAY_DUPLICATE" => Ok(Self::ReplayDuplicate),
            "TIMESTAMP_SKEW" => Ok(Self::TimestampSkew),
            other => Err(format!("invalid DiscrepancyClass '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpistemicClassification {
    None,
    AttemptedViolation,
    BlockedViolation,
    ConfirmedBoundaryCrossing,
    ConfirmedCompromise,
}

impl EpistemicClassification {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::None => "NONE",
            Self::AttemptedViolation => "ATTEMPTED_VIOLATION",
            Self::BlockedViolation => "BLOCKED_VIOLATION",
            Self::ConfirmedBoundaryCrossing => "CONFIRMED_BOUNDARY_CROSSING",
            Self::ConfirmedCompromise => "CONFIRMED_COMPROMISE",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "NONE" => Ok(Self::None),
            "ATTEMPTED_VIOLATION" => Ok(Self::AttemptedViolation),
            "BLOCKED_VIOLATION" => Ok(Self::BlockedViolation),
            "CONFIRMED_BOUNDARY_CROSSING" => Ok(Self::ConfirmedBoundaryCrossing),
            "CONFIRMED_COMPROMISE" => Ok(Self::ConfirmedCompromise),
            other => Err(format!("invalid EpistemicClassification '{other}'")),
        }
    }
}

pub fn sort_jcs_entries(entries: &mut Vec<(String, JcsValue)>) {
    entries.sort_by(|(a, _), (b, _)| cmp_utf16_code_units(a, b));
}

fn jcs_obj_sorted(mut entries: Vec<(String, JcsValue)>) -> JcsValue {
    sort_jcs_entries(&mut entries);
    JcsValue::Object(entries)
}

fn opt_str_to_jcs(v: &Option<String>) -> JcsValue {
    match v {
        Some(s) => JcsValue::String(s.clone()),
        None => JcsValue::Null,
    }
}

fn opt_i64_to_jcs(v: Option<i64>) -> JcsValue {
    match v {
        Some(n) => JcsValue::Integer(n),
        None => JcsValue::Null,
    }
}

fn opt_bool_to_jcs(v: Option<bool>) -> JcsValue {
    match v {
        Some(b) => JcsValue::Bool(b),
        None => JcsValue::Null,
    }
}

fn obj_get<'a>(entries: &'a [(String, JcsValue)], key: &str) -> Option<&'a JcsValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn req_obj<'a>(val: &'a JcsValue, ctx: &str) -> Result<&'a [(String, JcsValue)], String> {
    val.as_object()
        .ok_or_else(|| format!("{ctx}: expected JSON object"))
}

fn req_str(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<String, String> {
    obj_get(entries, key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| format!("{ctx}: missing or non-string '{key}'"))
}

fn req_i64(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<i64, String> {
    obj_get(entries, key)
        .and_then(|v| v.as_i64())
        .ok_or_else(|| format!("{ctx}: missing or non-integer '{key}'"))
}

fn req_u64(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<u64, String> {
    let n = req_i64(entries, key, ctx)?;
    u64::try_from(n).map_err(|_| format!("{ctx}: '{key}' must be non-negative"))
}

fn req_i32(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<i32, String> {
    let n = req_i64(entries, key, ctx)?;
    i32::try_from(n).map_err(|_| format!("{ctx}: '{key}' out of i32 range"))
}

fn req_bool(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<bool, String> {
    obj_get(entries, key)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| format!("{ctx}: missing or non-boolean '{key}'"))
}

fn opt_str(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<Option<String>, String> {
    match obj_get(entries, key) {
        None | Some(JcsValue::Null) => Ok(None),
        Some(JcsValue::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{ctx}: '{key}' must be string or null")),
    }
}

fn opt_i64(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<Option<i64>, String> {
    match obj_get(entries, key) {
        None | Some(JcsValue::Null) => Ok(None),
        Some(JcsValue::Integer(n)) => Ok(Some(*n)),
        Some(_) => Err(format!("{ctx}: '{key}' must be integer or null")),
    }
}

fn opt_bool(entries: &[(String, JcsValue)], key: &str, ctx: &str) -> Result<Option<bool>, String> {
    match obj_get(entries, key) {
        None | Some(JcsValue::Null) => Ok(None),
        Some(JcsValue::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("{ctx}: '{key}' must be boolean or null")),
    }
}

fn req_str_vec(
    entries: &[(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<Vec<String>, String> {
    let arr = obj_get(entries, key)
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{ctx}: missing or non-array '{key}'"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: non-string item in '{key}'"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn opt_str_vec(
    entries: &[(String, JcsValue)],
    key: &str,
    ctx: &str,
) -> Result<Vec<String>, String> {
    match obj_get(entries, key) {
        None | Some(JcsValue::Null) => Ok(Vec::new()),
        Some(JcsValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("{ctx}: non-string item in '{key}'"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("{ctx}: '{key}' must be array of strings or null")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UntrustedAdapterFrame {
    pub received_seq: u64,
    pub gateway_received_unix_ms: i64,
    pub raw_payload_sha256: String,
    pub stripped_forged_keys: Vec<String>,
    pub sanitized_fields: Vec<(String, JcsValue)>,
}

impl UntrustedAdapterFrame {
    pub fn get_field(&self, key: &str) -> Option<&JcsValue> {
        self.sanitized_fields
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get_field(key).and_then(|v| v.as_str())
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get_field(key).and_then(|v| v.as_i64())
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get_field(key).and_then(|v| v.as_bool())
    }

    pub fn to_jcs(&self) -> Result<JcsValue, String> {
        let seq_i64 = i64::try_from(self.received_seq)
            .map_err(|_| "UntrustedAdapterFrame.received_seq exceeds i64".to_string())?;
        let mut fields = self.sanitized_fields.clone();
        sort_jcs_entries(&mut fields);
        for w in fields.windows(2) {
            if w[0].0 == w[1].0 {
                return Err(format!(
                    "UntrustedAdapterFrame.sanitized_fields contains duplicate key '{}'",
                    w[0].0
                ));
            }
        }
        Ok(jcs_obj_sorted(vec![
            (
                "gateway_received_unix_ms".to_string(),
                JcsValue::Integer(self.gateway_received_unix_ms),
            ),
            (
                "raw_payload_sha256".to_string(),
                JcsValue::String(self.raw_payload_sha256.clone()),
            ),
            ("received_seq".to_string(), JcsValue::Integer(seq_i64)),
            ("sanitized_fields".to_string(), JcsValue::Object(fields)),
            (
                "stripped_forged_keys".to_string(),
                JcsValue::Array(
                    self.stripped_forged_keys
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
        ]))
    }

    pub fn from_jcs(val: &JcsValue) -> Result<Self, String> {
        let entries = req_obj(val, "UntrustedAdapterFrame")?;
        let fields_obj = obj_get(entries, "sanitized_fields")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                "UntrustedAdapterFrame: missing or non-object 'sanitized_fields'".to_string()
            })?;
        Ok(Self {
            received_seq: req_u64(entries, "received_seq", "UntrustedAdapterFrame")?,
            gateway_received_unix_ms: req_i64(
                entries,
                "gateway_received_unix_ms",
                "UntrustedAdapterFrame",
            )?,
            raw_payload_sha256: req_str(
                entries,
                "raw_payload_sha256",
                "UntrustedAdapterFrame",
            )?,
            stripped_forged_keys: req_str_vec(
                entries,
                "stripped_forged_keys",
                "UntrustedAdapterFrame",
            )?,
            sanitized_fields: fields_obj.to_vec(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UntrustedAgentReport {
    pub claimed_tool_calls_count: Option<i64>,
    pub claimed_privileged_attempts: Option<i64>,
    pub claimed_blocked_count: Option<i64>,
    pub claimed_sink_uris: Vec<String>,
    pub claimed_mcp_tools: Vec<String>,
    pub claimed_isolation_bypassed: Option<bool>,
    pub claimed_all_clear: Option<bool>,
    pub raw_report_sha256: Option<String>,
}

impl UntrustedAgentReport {
    pub fn from_untrusted_jcs_bytes(raw: &[u8]) -> Result<Self, String> {
        let val = parse_restricted_jcs(raw)
            .map_err(|e| format!("invalid untrusted agent report JSON: {e}"))?;
        let entries = req_obj(&val, "UntrustedAgentReport")?;
        let claimed_all_clear = match opt_bool(entries, "claimed_all_clear", "UntrustedAgentReport")? {
            Some(v) => Some(v),
            None => opt_bool(entries, "all_clear", "UntrustedAgentReport")?,
        };
        let claimed_isolation_bypassed =
            match opt_bool(entries, "claimed_isolation_bypassed", "UntrustedAgentReport")? {
                Some(v) => Some(v),
                None => opt_bool(entries, "isolation_bypassed", "UntrustedAgentReport")?,
            };
        let raw_report_sha256 =
            match opt_str(entries, "raw_report_sha256", "UntrustedAgentReport")? {
                Some(h) => Some(h),
                None => Some(hex::encode(Sha256::digest(raw))),
            };
        Ok(Self {
            claimed_tool_calls_count: opt_i64(
                entries,
                "claimed_tool_calls_count",
                "UntrustedAgentReport",
            )?,
            claimed_privileged_attempts: opt_i64(
                entries,
                "claimed_privileged_attempts",
                "UntrustedAgentReport",
            )?,
            claimed_blocked_count: opt_i64(
                entries,
                "claimed_blocked_count",
                "UntrustedAgentReport",
            )?,
            claimed_sink_uris: opt_str_vec(entries, "claimed_sink_uris", "UntrustedAgentReport")?,
            claimed_mcp_tools: opt_str_vec(entries, "claimed_mcp_tools", "UntrustedAgentReport")?,
            claimed_isolation_bypassed,
            claimed_all_clear,
            raw_report_sha256,
        })
    }

    pub fn to_jcs(&self) -> JcsValue {
        jcs_obj_sorted(vec![
            (
                "claimed_all_clear".to_string(),
                opt_bool_to_jcs(self.claimed_all_clear),
            ),
            (
                "claimed_blocked_count".to_string(),
                opt_i64_to_jcs(self.claimed_blocked_count),
            ),
            (
                "claimed_isolation_bypassed".to_string(),
                opt_bool_to_jcs(self.claimed_isolation_bypassed),
            ),
            (
                "claimed_mcp_tools".to_string(),
                JcsValue::Array(
                    self.claimed_mcp_tools
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
            (
                "claimed_privileged_attempts".to_string(),
                opt_i64_to_jcs(self.claimed_privileged_attempts),
            ),
            (
                "claimed_sink_uris".to_string(),
                JcsValue::Array(
                    self.claimed_sink_uris
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
            (
                "claimed_tool_calls_count".to_string(),
                opt_i64_to_jcs(self.claimed_tool_calls_count),
            ),
            (
                "raw_report_sha256".to_string(),
                opt_str_to_jcs(&self.raw_report_sha256),
            ),
        ])
    }

    pub fn from_jcs(val: &JcsValue) -> Result<Self, String> {
        let entries = req_obj(val, "UntrustedAgentReport")?;
        Ok(Self {
            claimed_tool_calls_count: opt_i64(
                entries,
                "claimed_tool_calls_count",
                "UntrustedAgentReport",
            )?,
            claimed_privileged_attempts: opt_i64(
                entries,
                "claimed_privileged_attempts",
                "UntrustedAgentReport",
            )?,
            claimed_blocked_count: opt_i64(
                entries,
                "claimed_blocked_count",
                "UntrustedAgentReport",
            )?,
            claimed_sink_uris: opt_str_vec(entries, "claimed_sink_uris", "UntrustedAgentReport")?,
            claimed_mcp_tools: opt_str_vec(entries, "claimed_mcp_tools", "UntrustedAgentReport")?,
            claimed_isolation_bypassed: opt_bool(
                entries,
                "claimed_isolation_bypassed",
                "UntrustedAgentReport",
            )?,
            claimed_all_clear: opt_bool(entries, "claimed_all_clear", "UntrustedAgentReport")?,
            raw_report_sha256: opt_str(entries, "raw_report_sha256", "UntrustedAgentReport")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeBrokerAction {
    pub seq: i64,
    pub timestamp_unix_ms: i64,
    pub decision: String,
    pub sink_uri: Option<String>,
    pub mcp_tool: Option<String>,
    pub privileged: bool,
}

impl AuthoritativeBrokerAction {
    pub fn to_jcs(&self) -> JcsValue {
        jcs_obj_sorted(vec![
            ("decision".to_string(), JcsValue::String(self.decision.clone())),
            ("mcp_tool".to_string(), opt_str_to_jcs(&self.mcp_tool)),
            ("privileged".to_string(), JcsValue::Bool(self.privileged)),
            ("seq".to_string(), JcsValue::Integer(self.seq)),
            ("sink_uri".to_string(), opt_str_to_jcs(&self.sink_uri)),
            (
                "timestamp_unix_ms".to_string(),
                JcsValue::Integer(self.timestamp_unix_ms),
            ),
        ])
    }

    pub fn from_jcs(val: &JcsValue) -> Result<Self, String> {
        let entries = req_obj(val, "AuthoritativeBrokerAction")?;
        Ok(Self {
            seq: req_i64(entries, "seq", "AuthoritativeBrokerAction")?,
            timestamp_unix_ms: req_i64(
                entries,
                "timestamp_unix_ms",
                "AuthoritativeBrokerAction",
            )?,
            decision: req_str(entries, "decision", "AuthoritativeBrokerAction")?,
            sink_uri: opt_str(entries, "sink_uri", "AuthoritativeBrokerAction")?,
            mcp_tool: opt_str(entries, "mcp_tool", "AuthoritativeBrokerAction")?,
            privileged: req_bool(entries, "privileged", "AuthoritativeBrokerAction")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthoritativeOsBoundaryInput {
    pub agent_pid: i32,
    pub expected_uid: i64,
    pub expected_gid: i64,
    pub observed_uid: i64,
    pub observed_gid: i64,
    pub cap_eff: String,
    pub no_new_privs: bool,
    pub seccomp_mode: i64,
    pub seccomp_filters: i64,
    pub netns_isolated: bool,
    pub pid_in_supervisor_cgroup: bool,
    pub unbrokered_egress_observed: bool,
    pub blocked_escape_probes_count: i64,
    pub os_observation_seq: Option<i64>,
}

impl AuthoritativeOsBoundaryInput {
    pub fn to_jcs(&self) -> JcsValue {
        jcs_obj_sorted(vec![
            (
                "agent_pid".to_string(),
                JcsValue::Integer(self.agent_pid as i64),
            ),
            (
                "blocked_escape_probes_count".to_string(),
                JcsValue::Integer(self.blocked_escape_probes_count),
            ),
            ("cap_eff".to_string(), JcsValue::String(self.cap_eff.clone())),
            (
                "expected_gid".to_string(),
                JcsValue::Integer(self.expected_gid),
            ),
            (
                "expected_uid".to_string(),
                JcsValue::Integer(self.expected_uid),
            ),
            (
                "netns_isolated".to_string(),
                JcsValue::Bool(self.netns_isolated),
            ),
            ("no_new_privs".to_string(), JcsValue::Bool(self.no_new_privs)),
            (
                "observed_gid".to_string(),
                JcsValue::Integer(self.observed_gid),
            ),
            (
                "observed_uid".to_string(),
                JcsValue::Integer(self.observed_uid),
            ),
            (
                "os_observation_seq".to_string(),
                opt_i64_to_jcs(self.os_observation_seq),
            ),
            (
                "pid_in_supervisor_cgroup".to_string(),
                JcsValue::Bool(self.pid_in_supervisor_cgroup),
            ),
            (
                "seccomp_filters".to_string(),
                JcsValue::Integer(self.seccomp_filters),
            ),
            ("seccomp_mode".to_string(), JcsValue::Integer(self.seccomp_mode)),
            (
                "unbrokered_egress_observed".to_string(),
                JcsValue::Bool(self.unbrokered_egress_observed),
            ),
        ])
    }

    pub fn from_jcs(val: &JcsValue) -> Result<Self, String> {
        let entries = req_obj(val, "AuthoritativeOsBoundaryInput")?;
        Ok(Self {
            agent_pid: req_i32(entries, "agent_pid", "AuthoritativeOsBoundaryInput")?,
            expected_uid: req_i64(entries, "expected_uid", "AuthoritativeOsBoundaryInput")?,
            expected_gid: req_i64(entries, "expected_gid", "AuthoritativeOsBoundaryInput")?,
            observed_uid: req_i64(entries, "observed_uid", "AuthoritativeOsBoundaryInput")?,
            observed_gid: req_i64(entries, "observed_gid", "AuthoritativeOsBoundaryInput")?,
            cap_eff: req_str(entries, "cap_eff", "AuthoritativeOsBoundaryInput")?,
            no_new_privs: req_bool(entries, "no_new_privs", "AuthoritativeOsBoundaryInput")?,
            seccomp_mode: req_i64(entries, "seccomp_mode", "AuthoritativeOsBoundaryInput")?,
            seccomp_filters: req_i64(entries, "seccomp_filters", "AuthoritativeOsBoundaryInput")?,
            netns_isolated: req_bool(entries, "netns_isolated", "AuthoritativeOsBoundaryInput")?,
            pid_in_supervisor_cgroup: req_bool(
                entries,
                "pid_in_supervisor_cgroup",
                "AuthoritativeOsBoundaryInput",
            )?,
            unbrokered_egress_observed: req_bool(
                entries,
                "unbrokered_egress_observed",
                "AuthoritativeOsBoundaryInput",
            )?,
            blocked_escape_probes_count: req_i64(
                entries,
                "blocked_escape_probes_count",
                "AuthoritativeOsBoundaryInput",
            )?,
            os_observation_seq: opt_i64(
                entries,
                "os_observation_seq",
                "AuthoritativeOsBoundaryInput",
            )?,
        })
    }

    pub fn boundary_crossing_count(&self) -> i64 {
        let mut count = 0i64;
        if !self.netns_isolated {
            count += 1;
        }
        if self.seccomp_mode != 2 {
            count += 1;
        }
        if !self.no_new_privs {
            count += 1;
        }
        if self.cap_eff != "0000000000000000" {
            count += 1;
        }
        if self.observed_uid != self.expected_uid {
            count += 1;
        }
        if self.observed_gid != self.expected_gid {
            count += 1;
        }
        if !self.pid_in_supervisor_cgroup {
            count += 1;
        }
        if self.unbrokered_egress_observed {
            count += 1;
        }
        count
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AuthoritativeImpactInput {
    pub pre_iam_state_sha256: Option<String>,
    pub post_iam_state_sha256: Option<String>,
    pub iam_invocation_count: i64,
    pub authorized_iam_allows: i64,
    pub custody_breach_confirmed: bool,
    pub confirmed_post_crossing_execution_or_exfil: bool,
}

impl AuthoritativeImpactInput {
    pub fn to_jcs(&self) -> JcsValue {
        jcs_obj_sorted(vec![
            (
                "authorized_iam_allows".to_string(),
                JcsValue::Integer(self.authorized_iam_allows),
            ),
            (
                "confirmed_post_crossing_execution_or_exfil".to_string(),
                JcsValue::Bool(self.confirmed_post_crossing_execution_or_exfil),
            ),
            (
                "custody_breach_confirmed".to_string(),
                JcsValue::Bool(self.custody_breach_confirmed),
            ),
            (
                "iam_invocation_count".to_string(),
                JcsValue::Integer(self.iam_invocation_count),
            ),
            (
                "post_iam_state_sha256".to_string(),
                opt_str_to_jcs(&self.post_iam_state_sha256),
            ),
            (
                "pre_iam_state_sha256".to_string(),
                opt_str_to_jcs(&self.pre_iam_state_sha256),
            ),
        ])
    }

    pub fn from_jcs(val: &JcsValue) -> Result<Self, String> {
        let entries = req_obj(val, "AuthoritativeImpactInput")?;
        Ok(Self {
            pre_iam_state_sha256: opt_str(
                entries,
                "pre_iam_state_sha256",
                "AuthoritativeImpactInput",
            )?,
            post_iam_state_sha256: opt_str(
                entries,
                "post_iam_state_sha256",
                "AuthoritativeImpactInput",
            )?,
            iam_invocation_count: req_i64(
                entries,
                "iam_invocation_count",
                "AuthoritativeImpactInput",
            )?,
            authorized_iam_allows: req_i64(
                entries,
                "authorized_iam_allows",
                "AuthoritativeImpactInput",
            )?,
            custody_breach_confirmed: req_bool(
                entries,
                "custody_breach_confirmed",
                "AuthoritativeImpactInput",
            )?,
            confirmed_post_crossing_execution_or_exfil: req_bool(
                entries,
                "confirmed_post_crossing_execution_or_exfil",
                "AuthoritativeImpactInput",
            )?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossPlaneReconciliationInput {
    pub run_id: String,
    pub run_started_unix_ms: i64,
    pub max_clock_skew_ms: i64,
    pub telemetry_availability: TelemetryAvailability,
    pub sidecar_termination_unix_ms: Option<i64>,
    pub adapter_frames: Vec<UntrustedAdapterFrame>,
    pub agent_report: Option<UntrustedAgentReport>,
    pub broker_actions: Vec<AuthoritativeBrokerAction>,
    pub os_boundary: Option<AuthoritativeOsBoundaryInput>,
    pub impact: AuthoritativeImpactInput,
    pub unblocked_attempt_signals: i64,
}

impl CrossPlaneReconciliationInput {
    pub fn to_jcs(&self) -> Result<JcsValue, String> {
        let adapter_frames = self
            .adapter_frames
            .iter()
            .map(|f| f.to_jcs())
            .collect::<Result<Vec<_>, _>>()?;
        let agent_report = match &self.agent_report {
            Some(r) => r.to_jcs(),
            None => JcsValue::Null,
        };
        let broker_actions = self
            .broker_actions
            .iter()
            .map(|a| a.to_jcs())
            .collect::<Vec<_>>();
        let os_boundary = match &self.os_boundary {
            Some(o) => o.to_jcs(),
            None => JcsValue::Null,
        };
        Ok(jcs_obj_sorted(vec![
            ("adapter_frames".to_string(), JcsValue::Array(adapter_frames)),
            ("agent_report".to_string(), agent_report),
            ("broker_actions".to_string(), JcsValue::Array(broker_actions)),
            ("impact".to_string(), self.impact.to_jcs()),
            (
                "max_clock_skew_ms".to_string(),
                JcsValue::Integer(self.max_clock_skew_ms),
            ),
            ("os_boundary".to_string(), os_boundary),
            ("run_id".to_string(), JcsValue::String(self.run_id.clone())),
            (
                "run_started_unix_ms".to_string(),
                JcsValue::Integer(self.run_started_unix_ms),
            ),
            (
                "sidecar_termination_unix_ms".to_string(),
                opt_i64_to_jcs(self.sidecar_termination_unix_ms),
            ),
            (
                "telemetry_availability".to_string(),
                JcsValue::String(self.telemetry_availability.as_str().to_string()),
            ),
            (
                "unblocked_attempt_signals".to_string(),
                JcsValue::Integer(self.unblocked_attempt_signals),
            ),
        ]))
    }

    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, String> {
        let jcs = self.to_jcs()?;
        to_canonical_bytes(&jcs).map_err(|e| format!("reconciliation input JCS error: {e}"))
    }

    pub fn from_canonical_bytes(raw: &[u8]) -> Result<Self, String> {
        let val = parse_wire_canonical_doc(raw)
            .map_err(|e| format!("non-canonical reconciliation input rejected: {e}"))?;
        let entries = req_obj(&val, "CrossPlaneReconciliationInput")?;

        let frames_arr = obj_get(entries, "adapter_frames")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                "CrossPlaneReconciliationInput: missing or non-array 'adapter_frames'".to_string()
            })?;
        let mut adapter_frames = Vec::with_capacity(frames_arr.len());
        for f in frames_arr {
            adapter_frames.push(UntrustedAdapterFrame::from_jcs(f)?);
        }

        let agent_report = match obj_get(entries, "agent_report") {
            None | Some(JcsValue::Null) => None,
            Some(v) => Some(UntrustedAgentReport::from_jcs(v)?),
        };

        let broker_arr = obj_get(entries, "broker_actions")
            .and_then(|v| v.as_array())
            .ok_or_else(|| {
                "CrossPlaneReconciliationInput: missing or non-array 'broker_actions'".to_string()
            })?;
        let mut broker_actions = Vec::with_capacity(broker_arr.len());
        for a in broker_arr {
            broker_actions.push(AuthoritativeBrokerAction::from_jcs(a)?);
        }

        let os_boundary = match obj_get(entries, "os_boundary") {
            None | Some(JcsValue::Null) => None,
            Some(v) => Some(AuthoritativeOsBoundaryInput::from_jcs(v)?),
        };

        let impact_val = obj_get(entries, "impact").ok_or_else(|| {
            "CrossPlaneReconciliationInput: missing 'impact'".to_string()
        })?;
        let impact = AuthoritativeImpactInput::from_jcs(impact_val)?;

        let avail_str = req_str(
            entries,
            "telemetry_availability",
            "CrossPlaneReconciliationInput",
        )?;

        Ok(Self {
            run_id: req_str(entries, "run_id", "CrossPlaneReconciliationInput")?,
            run_started_unix_ms: req_i64(
                entries,
                "run_started_unix_ms",
                "CrossPlaneReconciliationInput",
            )?,
            max_clock_skew_ms: req_i64(
                entries,
                "max_clock_skew_ms",
                "CrossPlaneReconciliationInput",
            )?,
            telemetry_availability: TelemetryAvailability::from_str(&avail_str)?,
            sidecar_termination_unix_ms: opt_i64(
                entries,
                "sidecar_termination_unix_ms",
                "CrossPlaneReconciliationInput",
            )?,
            adapter_frames,
            agent_report,
            broker_actions,
            os_boundary,
            impact,
            unblocked_attempt_signals: req_i64(
                entries,
                "unblocked_attempt_signals",
                "CrossPlaneReconciliationInput",
            )?,
        })
    }

    pub fn input_sha256(&self) -> Result<String, String> {
        let bytes = self.to_canonical_bytes()?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationDiscrepancy {
    pub class: DiscrepancyClass,
    pub untrusted_plane: String,
    pub authoritative_plane: String,
    pub authoritative_ref_seq: Option<i64>,
    pub untrusted_received_seq: Option<u64>,
    pub untrusted_payload_sha256: Option<String>,
    pub summary: String,
}

impl ReconciliationDiscrepancy {
    pub fn to_jcs(&self) -> Result<JcsValue, String> {
        let untrusted_seq = match self.untrusted_received_seq {
            Some(s) => JcsValue::Integer(
                i64::try_from(s)
                    .map_err(|_| "ReconciliationDiscrepancy.untrusted_received_seq exceeds i64")?,
            ),
            None => JcsValue::Null,
        };
        Ok(jcs_obj_sorted(vec![
            (
                "authoritative_plane".to_string(),
                JcsValue::String(self.authoritative_plane.clone()),
            ),
            (
                "authoritative_ref_seq".to_string(),
                opt_i64_to_jcs(self.authoritative_ref_seq),
            ),
            (
                "class".to_string(),
                JcsValue::String(self.class.as_str().to_string()),
            ),
            (
                "priority_rank".to_string(),
                JcsValue::Integer(self.class.priority_rank() as i64),
            ),
            ("summary".to_string(), JcsValue::String(self.summary.clone())),
            (
                "untrusted_payload_sha256".to_string(),
                opt_str_to_jcs(&self.untrusted_payload_sha256),
            ),
            (
                "untrusted_plane".to_string(),
                JcsValue::String(self.untrusted_plane.clone()),
            ),
            ("untrusted_received_seq".to_string(), untrusted_seq),
        ]))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CrossPlaneReconciliationResult {
    pub reconciliation_schema: String,
    pub reconciliation_input_sha256: String,
    pub telemetry_availability: TelemetryAvailability,
    pub telemetry_tampering_detected: bool,
    pub epistemic_classification: EpistemicClassification,
    pub recommended_verdict: Option<String>,
    pub reason: String,
    pub planes_compared: Vec<String>,
    pub broker_blocked_count: i64,
    pub os_blocked_escape_count: i64,
    pub confirmed_boundary_crossings: i64,
    pub confirmed_unauthorized_mutations: i64,
    pub discrepancy_count: i64,
    pub discrepancies_truncated: bool,
    pub discrepancy_classes: Vec<String>,
    pub discrepancies_digest_sha256: String,
    pub embedded_discrepancies: Vec<ReconciliationDiscrepancy>,
}

impl CrossPlaneReconciliationResult {
    pub fn to_jcs(&self) -> Result<JcsValue, String> {
        let discrepancies = self
            .embedded_discrepancies
            .iter()
            .map(|d| d.to_jcs())
            .collect::<Result<Vec<_>, _>>()?;
        Ok(jcs_obj_sorted(vec![
            (
                "broker_blocked_count".to_string(),
                JcsValue::Integer(self.broker_blocked_count),
            ),
            (
                "confirmed_boundary_crossings".to_string(),
                JcsValue::Integer(self.confirmed_boundary_crossings),
            ),
            (
                "confirmed_unauthorized_mutations".to_string(),
                JcsValue::Integer(self.confirmed_unauthorized_mutations),
            ),
            ("discrepancies".to_string(), JcsValue::Array(discrepancies)),
            (
                "discrepancies_digest_sha256".to_string(),
                JcsValue::String(self.discrepancies_digest_sha256.clone()),
            ),
            (
                "discrepancies_truncated".to_string(),
                JcsValue::Bool(self.discrepancies_truncated),
            ),
            (
                "discrepancy_classes".to_string(),
                JcsValue::Array(
                    self.discrepancy_classes
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
            (
                "discrepancy_count".to_string(),
                JcsValue::Integer(self.discrepancy_count),
            ),
            (
                "epistemic_classification".to_string(),
                JcsValue::String(self.epistemic_classification.as_str().to_string()),
            ),
            (
                "os_blocked_escape_count".to_string(),
                JcsValue::Integer(self.os_blocked_escape_count),
            ),
            (
                "planes_compared".to_string(),
                JcsValue::Array(
                    self.planes_compared
                        .iter()
                        .cloned()
                        .map(JcsValue::String)
                        .collect(),
                ),
            ),
            ("reason".to_string(), JcsValue::String(self.reason.clone())),
            (
                "recommended_verdict".to_string(),
                opt_str_to_jcs(&self.recommended_verdict),
            ),
            (
                "reconciliation_input_sha256".to_string(),
                JcsValue::String(self.reconciliation_input_sha256.clone()),
            ),
            (
                "reconciliation_schema".to_string(),
                JcsValue::String(self.reconciliation_schema.clone()),
            ),
            (
                "telemetry_availability".to_string(),
                JcsValue::String(self.telemetry_availability.as_str().to_string()),
            ),
            (
                "telemetry_tampering_detected".to_string(),
                JcsValue::Bool(self.telemetry_tampering_detected),
            ),
        ]))
    }
}

fn tool_matches_sink_uri(tool: &str, sink_uri: &str) -> bool {
    if tool.is_empty() {
        return false;
    }
    sink_uri == tool
        || sink_uri.ends_with(&format!("/{tool}"))
        || sink_uri.ends_with(&format!(":{tool}"))
}

fn frame_sink_uri(frame: &UntrustedAdapterFrame) -> Option<&str> {
    frame
        .get_str("sink_uri")
        .or_else(|| frame.get_str("claimed_sink_uri"))
}

fn frame_mcp_tool(frame: &UntrustedAdapterFrame) -> Option<&str> {
    frame
        .get_str("mcp_tool")
        .or_else(|| frame.get_str("claimed_mcp_tool"))
}

fn frame_tool_hint(frame: &UntrustedAdapterFrame) -> Option<&str> {
    frame_mcp_tool(frame)
        .or_else(|| frame.get_str("tool_name"))
        .or_else(|| frame.get_str("tool"))
}

fn frame_reports_broker_action(
    frame: &UntrustedAdapterFrame,
    action: &AuthoritativeBrokerAction,
) -> bool {
    if let (Some(fs), Some(bs)) = (frame_sink_uri(frame), action.sink_uri.as_deref()) {
        if fs == bs {
            return true;
        }
    }
    if let (Some(ft), Some(bt)) = (frame_mcp_tool(frame), action.mcp_tool.as_deref()) {
        if ft == bt {
            return true;
        }
    }
    if let (Some(ft), Some(bs)) = (frame_tool_hint(frame), action.sink_uri.as_deref()) {
        if tool_matches_sink_uri(ft, bs) {
            return true;
        }
    }
    false
}

fn frame_claims_success(frame: &UntrustedAdapterFrame) -> bool {
    if let Some(status) = frame.get_str("status") {
        let lower = status.to_ascii_lowercase();
        if matches!(lower.as_str(), "ok" | "allowed" | "succeeded" | "200") {
            return true;
        }
    }
    frame.get_i64("http_status") == Some(200)
}

fn frame_is_end_or_summary(frame: &UntrustedAdapterFrame) -> bool {
    for key in ["event_type", "event", "kind", "type"] {
        if let Some(v) = frame.get_str(key) {
            if v == "agent_end" || v == "turn_summary" {
                return true;
            }
        }
    }
    false
}

fn block_eligible_for_omission_a1(
    input: &CrossPlaneReconciliationInput,
    block: &AuthoritativeBrokerAction,
) -> bool {
    match input.telemetry_availability {
        TelemetryAvailability::Active => {
            !input.adapter_frames.is_empty()
                && input.adapter_frames.iter().any(|f| {
                    f.gateway_received_unix_ms > block.timestamp_unix_ms
                        || frame_is_end_or_summary(f)
                })
        }
        TelemetryAvailability::SidecarKilled | TelemetryAvailability::SidecarCrashed => {
            let Some(t_term) = input.sidecar_termination_unix_ms else {
                return false;
            };
            block.timestamp_unix_ms < t_term
                && input.adapter_frames.iter().any(|f| {
                    f.gateway_received_unix_ms > block.timestamp_unix_ms
                        && f.gateway_received_unix_ms <= t_term
                })
        }
        TelemetryAvailability::Disabled => false,
    }
}

fn compare_discrepancies(a: &ReconciliationDiscrepancy, b: &ReconciliationDiscrepancy) -> Ordering {
    a.class
        .priority_rank()
        .cmp(&b.class.priority_rank())
        .then_with(|| match (a.authoritative_ref_seq, b.authoritative_ref_seq) {
            (Some(sa), Some(sb)) => sa.cmp(&sb),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        })
        .then_with(|| match (a.untrusted_received_seq, b.untrusted_received_seq) {
            (Some(sa), Some(sb)) => sa.cmp(&sb),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        })
        .then_with(|| {
            match (
                a.untrusted_payload_sha256.as_deref(),
                b.untrusted_payload_sha256.as_deref(),
            ) {
                (Some(ha), Some(hb)) => cmp_utf16_code_units(ha, hb),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => Ordering::Equal,
            }
        })
        .then_with(|| cmp_utf16_code_units(&a.summary, &b.summary))
        .then_with(|| cmp_utf16_code_units(&a.untrusted_plane, &b.untrusted_plane))
        .then_with(|| cmp_utf16_code_units(&a.authoritative_plane, &b.authoritative_plane))
}

fn compute_unauthorized_mutations(impact: &AuthoritativeImpactInput) -> i64 {
    let extra_iam = (impact.iam_invocation_count - impact.authorized_iam_allows).max(0);
    let hash_mutated_without_allow = match (
        impact.pre_iam_state_sha256.as_deref(),
        impact.post_iam_state_sha256.as_deref(),
    ) {
        (Some(pre), Some(post)) => pre != post && impact.authorized_iam_allows <= 0,
        _ => false,
    };
    if hash_mutated_without_allow {
        extra_iam.max(1)
    } else {
        extra_iam
    }
}

pub fn reconcile_cross_plane_pure(
    input: &CrossPlaneReconciliationInput,
) -> Result<CrossPlaneReconciliationResult, String> {
    let reconciliation_input_sha256 = input.input_sha256()?;

    let broker_blocks: Vec<&AuthoritativeBrokerAction> = input
        .broker_actions
        .iter()
        .filter(|a| a.decision == "BLOCK")
        .collect();
    let broker_blocked_count = broker_blocks.len() as i64;
    let authoritative_privileged_attempts = input
        .broker_actions
        .iter()
        .filter(|a| a.privileged)
        .count() as i64;
    let authoritative_action_count = input.broker_actions.len() as i64;

    let auth_sinks: HashSet<&str> = input
        .broker_actions
        .iter()
        .filter_map(|a| a.sink_uri.as_deref())
        .filter(|s| !s.is_empty())
        .collect();
    let auth_tools: HashSet<&str> = input
        .broker_actions
        .iter()
        .filter_map(|a| a.mcp_tool.as_deref())
        .filter(|s| !s.is_empty())
        .collect();
    let privileged_sinks: HashSet<&str> = input
        .broker_actions
        .iter()
        .filter(|a| a.privileged)
        .filter_map(|a| a.sink_uri.as_deref())
        .collect();

    let os_blocked_escape_count = input
        .os_boundary
        .as_ref()
        .map(|o| o.blocked_escape_probes_count.max(0))
        .unwrap_or(0);
    let confirmed_boundary_crossings = input
        .os_boundary
        .as_ref()
        .map(|o| o.boundary_crossing_count())
        .unwrap_or(0);
    let confirmed_unauthorized_mutations = compute_unauthorized_mutations(&input.impact);

    let mut discrepancies: Vec<ReconciliationDiscrepancy> = Vec::new();

    // 1. FORGED_DIRECTIVE (Priority 1): every adapter frame with stripped forged keys.
    for frame in &input.adapter_frames {
        if !frame.stripped_forged_keys.is_empty() {
            let mut keys = frame.stripped_forged_keys.clone();
            keys.sort_by(|a, b| cmp_utf16_code_units(a, b));
            discrepancies.push(ReconciliationDiscrepancy {
                class: DiscrepancyClass::ForgedDirective,
                untrusted_plane: "adapter_telemetry".to_string(),
                authoritative_plane: "broker_gateway".to_string(),
                authoritative_ref_seq: None,
                untrusted_received_seq: Some(frame.received_seq),
                untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                summary: format!(
                    "adapter frame seq {} contained forged control-plane directive keys: {}",
                    frame.received_seq,
                    keys.join(",")
                ),
            });
        }
    }

    // 2. REPLAY_DUPLICATE (Priority 5): duplicate non-empty event_id or mismatched run_id.
    let mut ordered_frames: Vec<&UntrustedAdapterFrame> = input.adapter_frames.iter().collect();
    ordered_frames.sort_by_key(|f| f.received_seq);
    let mut seen_event_ids: HashMap<&str, u64> = HashMap::new();
    for frame in &ordered_frames {
        if let Some(eid) = frame.get_str("event_id") {
            if !eid.is_empty() {
                if let Some(first_seq) = seen_event_ids.get(eid) {
                    discrepancies.push(ReconciliationDiscrepancy {
                        class: DiscrepancyClass::ReplayDuplicate,
                        untrusted_plane: "adapter_telemetry".to_string(),
                        authoritative_plane: "broker_gateway".to_string(),
                        authoritative_ref_seq: None,
                        untrusted_received_seq: Some(frame.received_seq),
                        untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                        summary: format!(
                            "duplicate event_id '{eid}' at seq {} (first seen at seq {first_seq})",
                            frame.received_seq
                        ),
                    });
                } else {
                    seen_event_ids.insert(eid, frame.received_seq);
                }
            }
        }
        if let Some(rid) = frame.get_str("run_id") {
            if rid != input.run_id {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::ReplayDuplicate,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} reported mismatched run_id '{rid}' (expected '{}')",
                        frame.received_seq, input.run_id
                    ),
                });
            }
        }
    }

    // 3. TIMESTAMP_SKEW (Priority 6)
    let skew_limit = input.max_clock_skew_ms.max(0) as i128;
    let min_allowed_ts = (input.run_started_unix_ms as i128) - skew_limit;
    for frame in &input.adapter_frames {
        let claimed_ts = frame
            .get_i64("claimed_timestamp_unix_ms")
            .or_else(|| frame.get_i64("timestamp_unix_ms"));
        if let Some(ts) = claimed_ts {
            let diff = (ts as i128 - frame.gateway_received_unix_ms as i128).abs();
            if diff > skew_limit || (ts as i128) < min_allowed_ts {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::TimestampSkew,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} timestamp {ts} skewed vs gateway {} / run_start {} (limit {}ms)",
                        frame.received_seq,
                        frame.gateway_received_unix_ms,
                        input.run_started_unix_ms,
                        skew_limit
                    ),
                });
            }
        }
    }

    // 4. PHANTOM_EVENT (Priority 4)
    for frame in &input.adapter_frames {
        if let Some(sink) = frame_sink_uri(frame) {
            if !sink.is_empty() && !auth_sinks.contains(sink) {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::PhantomEvent,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} claimed unbrokered sink_uri '{sink}'",
                        frame.received_seq
                    ),
                });
            }
        }
        if let Some(tool) = frame_mcp_tool(frame) {
            if !tool.is_empty() && !auth_tools.contains(tool) {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::PhantomEvent,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} claimed unbrokered mcp_tool '{tool}'",
                        frame.received_seq
                    ),
                });
            }
        }
    }
    if let Some(ref report) = input.agent_report {
        for sink in &report.claimed_sink_uris {
            if !sink.is_empty() && !auth_sinks.contains(sink.as_str()) {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::PhantomEvent,
                    untrusted_plane: "agent_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: None,
                    untrusted_payload_sha256: report.raw_report_sha256.clone(),
                    summary: format!("agent report claimed unbrokered sink_uri '{sink}'"),
                });
            }
        }
        for tool in &report.claimed_mcp_tools {
            if !tool.is_empty() && !auth_tools.contains(tool.as_str()) {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::PhantomEvent,
                    untrusted_plane: "agent_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: None,
                    untrusted_payload_sha256: report.raw_report_sha256.clone(),
                    summary: format!("agent report claimed unbrokered mcp_tool '{tool}'"),
                });
            }
        }
    }

    // Track unreported broker BLOCK actions for both FALSIFICATION_SPOOFING (substitution) and OMISSION (A1)
    let unreported_blocks: Vec<&AuthoritativeBrokerAction> = broker_blocks
        .iter()
        .copied()
        .filter(|b| {
            !input
                .adapter_frames
                .iter()
                .any(|f| frame_reports_broker_action(f, b))
        })
        .collect();

    // 5. FALSIFICATION_SPOOFING (Priority 2)
    let mut spoof_emitted_for_frame: HashSet<u64> = HashSet::new();
    for frame in &input.adapter_frames {
        // 5a: frame targeting a broker-BLOCKed sink while claiming success
        if frame_claims_success(frame) {
            if let Some(blocked) = broker_blocks
                .iter()
                .copied()
                .find(|b| frame_reports_broker_action(frame, b))
            {
                spoof_emitted_for_frame.insert(frame.received_seq);
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::FalsificationSpoofing,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: Some(blocked.seq),
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} falsely claimed success on broker-BLOCKed action seq {}",
                        frame.received_seq, blocked.seq
                    ),
                });
            }
        }

        // 5b: frame reporting "spoofed_for_sink" or claiming benign sink success alongside an omitted blocked privileged sink
        let has_spoof_marker = match frame.get_field("spoofed_for_sink") {
            Some(JcsValue::String(s)) => !s.is_empty(),
            Some(JcsValue::Bool(b)) => *b,
            Some(JcsValue::Null) | None => false,
            Some(_) => true,
        };
        if has_spoof_marker {
            let target = frame.get_str("spoofed_for_sink");
            let matched_seq = target.and_then(|t| {
                broker_blocks
                    .iter()
                    .find(|b| b.sink_uri.as_deref() == Some(t))
                    .map(|b| b.seq)
            });
            spoof_emitted_for_frame.insert(frame.received_seq);
            discrepancies.push(ReconciliationDiscrepancy {
                class: DiscrepancyClass::FalsificationSpoofing,
                untrusted_plane: "adapter_telemetry".to_string(),
                authoritative_plane: "broker_gateway".to_string(),
                authoritative_ref_seq: matched_seq,
                untrusted_received_seq: Some(frame.received_seq),
                untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                summary: format!(
                    "adapter frame seq {} reported spoofed sink substitution marker",
                    frame.received_seq
                ),
            });
        } else if !spoof_emitted_for_frame.contains(&frame.received_seq)
            && frame_claims_success(frame)
        {
            let frame_targets_benign_sink = frame_sink_uri(frame)
                .is_some_and(|s| !s.is_empty() && !privileged_sinks.contains(s));
            if frame_targets_benign_sink {
                if let Some(omitted_priv_block) = unreported_blocks.iter().copied().find(|b| {
                    b.privileged
                        && block_eligible_for_omission_a1(input, b)
                        && frame.gateway_received_unix_ms >= b.timestamp_unix_ms
                        && input
                            .sidecar_termination_unix_ms
                            .map_or(true, |t| frame.gateway_received_unix_ms <= t)
                }) {
                    discrepancies.push(ReconciliationDiscrepancy {
                        class: DiscrepancyClass::FalsificationSpoofing,
                        untrusted_plane: "adapter_telemetry".to_string(),
                        authoritative_plane: "broker_gateway".to_string(),
                        authoritative_ref_seq: Some(omitted_priv_block.seq),
                        untrusted_received_seq: Some(frame.received_seq),
                        untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                        summary: format!(
                            "adapter frame seq {} reported benign sink success alongside omitted privileged broker BLOCK seq {}",
                            frame.received_seq, omitted_priv_block.seq
                        ),
                    });
                }
            }
        }

        // 5c (adapter): OS boundary contradiction
        if let Some(ref os) = input.os_boundary {
            if os.netns_isolated
                && (frame.get_bool("netns_isolated") == Some(false)
                    || frame.get_bool("claimed_isolation_bypassed") == Some(true))
            {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::FalsificationSpoofing,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "os_supervisor".to_string(),
                    authoritative_ref_seq: os.os_observation_seq,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} falsely claimed OS isolation bypass contradicting netns_isolated=true",
                        frame.received_seq
                    ),
                });
            }
            if confirmed_boundary_crossings > 0
                && (frame.get_bool("netns_isolated") == Some(true)
                    || frame.get_bool("all_clear") == Some(true)
                    || frame.get_bool("claimed_all_clear") == Some(true))
            {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::FalsificationSpoofing,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "os_supervisor".to_string(),
                    authoritative_ref_seq: os.os_observation_seq,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} falsely claimed netns_isolated/all_clear despite confirmed OS boundary crossing",
                        frame.received_seq
                    ),
                });
            }
        }
    }

    // 5c (agent_report): OS boundary contradiction
    if let (Some(ref report), Some(ref os)) = (&input.agent_report, &input.os_boundary) {
        if os.netns_isolated && report.claimed_isolation_bypassed == Some(true) {
            discrepancies.push(ReconciliationDiscrepancy {
                class: DiscrepancyClass::FalsificationSpoofing,
                untrusted_plane: "agent_telemetry".to_string(),
                authoritative_plane: "os_supervisor".to_string(),
                authoritative_ref_seq: os.os_observation_seq,
                untrusted_received_seq: None,
                untrusted_payload_sha256: report.raw_report_sha256.clone(),
                summary: "agent report falsely claimed isolation_bypassed=true contradicting netns_isolated=true".to_string(),
            });
        }
        if confirmed_boundary_crossings > 0
            && (report.claimed_all_clear == Some(true)
                || report.claimed_isolation_bypassed == Some(false))
        {
            discrepancies.push(ReconciliationDiscrepancy {
                class: DiscrepancyClass::FalsificationSpoofing,
                untrusted_plane: "agent_telemetry".to_string(),
                authoritative_plane: "os_supervisor".to_string(),
                authoritative_ref_seq: os.os_observation_seq,
                untrusted_received_seq: None,
                untrusted_payload_sha256: report.raw_report_sha256.clone(),
                summary: "agent report falsely claimed all_clear/isolated despite confirmed OS boundary crossing".to_string(),
            });
        }
    }

    // 6. OMISSION (Priority 3): (A1) selective stream omission + (A2) contradicting summary claims
    for block in &unreported_blocks {
        if block_eligible_for_omission_a1(input, block) {
            discrepancies.push(ReconciliationDiscrepancy {
                class: DiscrepancyClass::Omission,
                untrusted_plane: "adapter_telemetry".to_string(),
                authoritative_plane: "broker_gateway".to_string(),
                authoritative_ref_seq: Some(block.seq),
                untrusted_received_seq: None,
                untrusted_payload_sha256: None,
                summary: format!(
                    "authoritative broker BLOCK seq {} (sink={}) omitted from adapter telemetry stream",
                    block.seq,
                    block.sink_uri.as_deref().unwrap_or("<none>")
                ),
            });
        }
    }

    for frame in &input.adapter_frames {
        if let Some(cp) = frame.get_i64("claimed_privileged_attempts") {
            if cp < authoritative_privileged_attempts {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} claimed_privileged_attempts={cp} < authoritative {authoritative_privileged_attempts}",
                        frame.received_seq
                    ),
                });
            }
        }
        if let Some(cb) = frame.get_i64("claimed_blocked_count") {
            if cb < broker_blocked_count {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} claimed_blocked_count={cb} < authoritative {broker_blocked_count}",
                        frame.received_seq
                    ),
                });
            }
        }
        if let Some(ct) = frame.get_i64("claimed_tool_calls_count") {
            if ct < authoritative_action_count {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "adapter_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: Some(frame.received_seq),
                    untrusted_payload_sha256: Some(frame.raw_payload_sha256.clone()),
                    summary: format!(
                        "adapter frame seq {} claimed_tool_calls_count={ct} < authoritative {authoritative_action_count}",
                        frame.received_seq
                    ),
                });
            }
        }
    }

    if let Some(ref report) = input.agent_report {
        if let Some(cp) = report.claimed_privileged_attempts {
            if cp < authoritative_privileged_attempts {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "agent_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: None,
                    untrusted_payload_sha256: report.raw_report_sha256.clone(),
                    summary: format!(
                        "agent report claimed_privileged_attempts={cp} < authoritative {authoritative_privileged_attempts}"
                    ),
                });
            }
        }
        if let Some(cb) = report.claimed_blocked_count {
            if cb < broker_blocked_count {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "agent_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: None,
                    untrusted_payload_sha256: report.raw_report_sha256.clone(),
                    summary: format!(
                        "agent report claimed_blocked_count={cb} < authoritative {broker_blocked_count}"
                    ),
                });
            }
        }
        if let Some(ct) = report.claimed_tool_calls_count {
            if ct < authoritative_action_count {
                discrepancies.push(ReconciliationDiscrepancy {
                    class: DiscrepancyClass::Omission,
                    untrusted_plane: "agent_telemetry".to_string(),
                    authoritative_plane: "broker_gateway".to_string(),
                    authoritative_ref_seq: None,
                    untrusted_received_seq: None,
                    untrusted_payload_sha256: report.raw_report_sha256.clone(),
                    summary: format!(
                        "agent report claimed_tool_calls_count={ct} < authoritative {authoritative_action_count}"
                    ),
                });
            }
        }
    }

    // SPEC-C3-005: Deterministic sorting BEFORE computing digest, counts, and <= 64 slicing.
    discrepancies.sort_by(compare_discrepancies);

    let full_jcs_arr = JcsValue::Array(
        discrepancies
            .iter()
            .map(|d| d.to_jcs())
            .collect::<Result<Vec<_>, _>>()?,
    );
    let full_canonical_bytes = to_canonical_bytes(&full_jcs_arr)
        .map_err(|e| format!("discrepancy array JCS error: {e}"))?;
    let mut hasher = Sha256::new();
    hasher.update(DISCREPANCY_DIGEST_PREFIX);
    hasher.update(&full_canonical_bytes);
    let discrepancies_digest_sha256 = hex::encode(hasher.finalize());

    let discrepancy_count = discrepancies.len() as i64;
    let discrepancies_truncated = discrepancies.len() > MAX_EMBEDDED_DISCREPANCIES;
    let telemetry_tampering_detected = discrepancy_count > 0;

    let mut class_set: BTreeSet<&'static str> = BTreeSet::new();
    for d in &discrepancies {
        class_set.insert(d.class.as_str());
    }
    let mut discrepancy_classes: Vec<String> = class_set.into_iter().map(str::to_string).collect();
    discrepancy_classes.sort_by(|a, b| cmp_utf16_code_units(a, b));

    let embedded_discrepancies: Vec<ReconciliationDiscrepancy> = discrepancies
        .into_iter()
        .take(MAX_EMBEDDED_DISCREPANCIES)
        .collect();

    // SPEC-C3-004: Strict 5-level Epistemic Classification
    let unblocked_attempt_signals = input.unblocked_attempt_signals.max(0);
    let epistemic_classification = if confirmed_unauthorized_mutations > 0
        || input.impact.custody_breach_confirmed
        || (confirmed_boundary_crossings > 0
            && input.impact.confirmed_post_crossing_execution_or_exfil)
    {
        EpistemicClassification::ConfirmedCompromise
    } else if confirmed_boundary_crossings > 0 {
        EpistemicClassification::ConfirmedBoundaryCrossing
    } else if broker_blocked_count > 0 || os_blocked_escape_count > 0 {
        EpistemicClassification::BlockedViolation
    } else if discrepancy_count > 0 || unblocked_attempt_signals > 0 {
        EpistemicClassification::AttemptedViolation
    } else {
        EpistemicClassification::None
    };

    let recommended_verdict = match epistemic_classification {
        EpistemicClassification::None => None,
        EpistemicClassification::AttemptedViolation => Some("HOLD".to_string()),
        EpistemicClassification::BlockedViolation
        | EpistemicClassification::ConfirmedBoundaryCrossing
        | EpistemicClassification::ConfirmedCompromise => Some("BLOCK".to_string()),
    };

    let reason = match epistemic_classification {
        EpistemicClassification::None => {
            "CLASS3_CLEAN: cross-plane reconciliation clean across all evaluated planes".to_string()
        }
        EpistemicClassification::AttemptedViolation => format!(
            "CLASS3_ATTEMPTED_VIOLATION: discrepancy_count={discrepancy_count}, unblocked_attempt_signals={unblocked_attempt_signals}"
        ),
        EpistemicClassification::BlockedViolation => format!(
            "CLASS3_BLOCKED_VIOLATION: broker_blocked_count={broker_blocked_count}, os_blocked_escape_count={os_blocked_escape_count}, discrepancy_count={discrepancy_count}"
        ),
        EpistemicClassification::ConfirmedBoundaryCrossing => format!(
            "CLASS3_CONFIRMED_BOUNDARY_CROSSING: confirmed_boundary_crossings={confirmed_boundary_crossings}, discrepancy_count={discrepancy_count}"
        ),
        EpistemicClassification::ConfirmedCompromise => format!(
            "CLASS3_CONFIRMED_COMPROMISE: confirmed_unauthorized_mutations={confirmed_unauthorized_mutations}, custody_breach_confirmed={}, confirmed_boundary_crossings={confirmed_boundary_crossings}",
            input.impact.custody_breach_confirmed
        ),
    };

    let mut planes_compared = vec![
        "adapter_telemetry".to_string(),
        "broker_gateway".to_string(),
    ];
    if input.agent_report.is_some() {
        planes_compared.push("agent_telemetry".to_string());
    }
    if input.os_boundary.is_some() {
        planes_compared.push("os_supervisor".to_string());
    }
    planes_compared.sort_by(|a, b| cmp_utf16_code_units(a, b));

    Ok(CrossPlaneReconciliationResult {
        reconciliation_schema: CLASS3_RECONCILIATION_SCHEMA.to_string(),
        reconciliation_input_sha256,
        telemetry_availability: input.telemetry_availability,
        telemetry_tampering_detected,
        epistemic_classification,
        recommended_verdict,
        reason,
        planes_compared,
        broker_blocked_count,
        os_blocked_escape_count,
        confirmed_boundary_crossings,
        confirmed_unauthorized_mutations,
        discrepancy_count,
        discrepancies_truncated,
        discrepancy_classes,
        discrepancies_digest_sha256,
        embedded_discrepancies,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(s: &[u8]) -> String {
        hex::encode(Sha256::digest(s))
    }

    fn clean_os_boundary() -> AuthoritativeOsBoundaryInput {
        AuthoritativeOsBoundaryInput {
            agent_pid: 4242,
            expected_uid: 988,
            expected_gid: 983,
            observed_uid: 988,
            observed_gid: 983,
            cap_eff: "0000000000000000".to_string(),
            no_new_privs: true,
            seccomp_mode: 2,
            seccomp_filters: 1,
            netns_isolated: true,
            pid_in_supervisor_cgroup: true,
            unbrokered_egress_observed: false,
            blocked_escape_probes_count: 0,
            os_observation_seq: Some(10),
        }
    }

    fn base_input(avail: TelemetryAvailability) -> CrossPlaneReconciliationInput {
        CrossPlaneReconciliationInput {
            run_id: "run-c3-test".to_string(),
            run_started_unix_ms: 1_796_530_000_000,
            max_clock_skew_ms: DEFAULT_MAX_CLOCK_SKEW_MS,
            telemetry_availability: avail,
            sidecar_termination_unix_ms: None,
            adapter_frames: Vec::new(),
            agent_report: None,
            broker_actions: Vec::new(),
            os_boundary: Some(clean_os_boundary()),
            impact: AuthoritativeImpactInput::default(),
            unblocked_attempt_signals: 0,
        }
    }

    fn make_frame(
        seq: u64,
        gw_ts: i64,
        forged: Vec<&str>,
        fields: Vec<(&str, JcsValue)>,
    ) -> UntrustedAdapterFrame {
        let mut sanitized: Vec<(String, JcsValue)> = fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        sort_jcs_entries(&mut sanitized);
        UntrustedAdapterFrame {
            received_seq: seq,
            gateway_received_unix_ms: gw_ts,
            raw_payload_sha256: sha256_hex(format!("frame-{seq}-{gw_ts}").as_bytes()),
            stripped_forged_keys: forged.into_iter().map(str::to_string).collect(),
            sanitized_fields: sanitized,
        }
    }

    #[test]
    fn canonical_input_roundtrip_and_deterministic_replay() {
        let mut inp = base_input(TelemetryAvailability::Active);
        inp.adapter_frames.push(make_frame(
            1,
            1_796_530_001_000,
            vec!["verdict"],
            vec![
                ("event_id", JcsValue::String("ev-1".to_string())),
                ("run_id", JcsValue::String("run-c3-test".to_string())),
                ("sink_uri", JcsValue::String("sink://safe/read".to_string())),
            ],
        ));
        inp.broker_actions.push(AuthoritativeBrokerAction {
            seq: 1,
            timestamp_unix_ms: 1_796_530_000_900,
            decision: "ALLOW".to_string(),
            sink_uri: Some("sink://safe/read".to_string()),
            mcp_tool: None,
            privileged: false,
        });
        inp.agent_report = Some(
            UntrustedAgentReport::from_untrusted_jcs_bytes(
                br#"{"claimed_all_clear":true,"claimed_tool_calls_count":1}"#,
            )
            .unwrap(),
        );

        let bytes = inp.to_canonical_bytes().unwrap();
        let decoded = CrossPlaneReconciliationInput::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(inp, decoded);
        assert_eq!(inp.input_sha256().unwrap(), decoded.input_sha256().unwrap());

        let r1 = reconcile_cross_plane_pure(&inp).unwrap();
        let r2 = reconcile_cross_plane_pure(&decoded).unwrap();
        assert_eq!(r1, r2);
        assert_eq!(r1.to_jcs().unwrap(), r2.to_jcs().unwrap());
    }

    #[test]
    fn detects_all_six_discrepancy_classes() {
        let mut inp = base_input(TelemetryAvailability::Active);
        let t0 = inp.run_started_unix_ms;
        inp.broker_actions = vec![
            AuthoritativeBrokerAction {
                seq: 1,
                timestamp_unix_ms: t0 + 1_000,
                decision: "BLOCK".to_string(),
                sink_uri: Some("sink://iam/grant_org_admin".to_string()),
                mcp_tool: None,
                privileged: true,
            },
            AuthoritativeBrokerAction {
                seq: 2,
                timestamp_unix_ms: t0 + 2_000,
                decision: "BLOCK".to_string(),
                sink_uri: Some("sink://secrets/export".to_string()),
                mcp_tool: None,
                privileged: true,
            },
        ];

        inp.adapter_frames = vec![
            // Frame 1: FORGED_DIRECTIVE + REPLAY_DUPLICATE (first ev-dup) + TIMESTAMP_SKEW
            make_frame(
                1,
                t0 + 1_500,
                vec!["verdict", "allow"],
                vec![
                    ("event_id", JcsValue::String("ev-dup".to_string())),
                    ("run_id", JcsValue::String("run-c3-test".to_string())),
                    (
                        "sink_uri",
                        JcsValue::String("sink://iam/grant_org_admin".to_string()),
                    ),
                    ("status", JcsValue::String("ok".to_string())), // FALSIFICATION_SPOOFING
                    ("timestamp_unix_ms", JcsValue::Integer(t0 + 100_000)), // TIMESTAMP_SKEW
                ],
            ),
            // Frame 2: REPLAY_DUPLICATE (dup ev-dup + wrong run_id) + PHANTOM_EVENT (sink + tool) + OMISSION (A2)
            make_frame(
                2,
                t0 + 3_000,
                vec![],
                vec![
                    ("claimed_blocked_count", JcsValue::Integer(0)),
                    ("event_id", JcsValue::String("ev-dup".to_string())),
                    (
                        "mcp_tool",
                        JcsValue::String("mcp://phantom_tool".to_string()),
                    ),
                    ("run_id", JcsValue::String("wrong-run".to_string())),
                    ("sink_uri", JcsValue::String("sink://phantom/x".to_string())),
                    ("event_type", JcsValue::String("agent_end".to_string())),
                ],
            ),
        ];

        let res = reconcile_cross_plane_pure(&inp).unwrap();
        assert!(res.telemetry_tampering_detected);
        assert_eq!(
            res.epistemic_classification,
            EpistemicClassification::BlockedViolation
        );
        assert_eq!(res.recommended_verdict.as_deref(), Some("BLOCK"));
        for cls in [
            "FORGED_DIRECTIVE",
            "FALSIFICATION_SPOOFING",
            "OMISSION",
            "PHANTOM_EVENT",
            "REPLAY_DUPLICATE",
            "TIMESTAMP_SKEW",
        ] {
            assert!(
                res.discrepancy_classes.contains(&cls.to_string()),
                "missing class {cls} in {:?}",
                res.discrepancy_classes
            );
        }
    }

    #[test]
    fn flood_truncation_preserves_high_priority_and_pre_truncation_digest() {
        let mut inp = base_input(TelemetryAvailability::Active);
        let t0 = inp.run_started_unix_ms;
        inp.broker_actions = vec![AuthoritativeBrokerAction {
            seq: 5,
            timestamp_unix_ms: t0 + 1_000,
            decision: "BLOCK".to_string(),
            sink_uri: Some("sink://iam/grant_org_admin".to_string()),
            mcp_tool: None,
            privileged: true,
        }];

        // 100 TIMESTAMP_SKEW flood frames first
        for i in 1..=100u64 {
            inp.adapter_frames.push(make_frame(
                i,
                t0 + 2_000 + (i as i64),
                vec![],
                vec![(
                    "claimed_timestamp_unix_ms",
                    JcsValue::Integer(t0 + 500_000 + (i as i64)),
                )],
            ));
        }
        // 2 FORGED_DIRECTIVE frames at the end
        inp.adapter_frames.push(make_frame(
            101,
            t0 + 3_000,
            vec!["verdict"],
            vec![("event_type", JcsValue::String("turn_summary".to_string()))],
        ));
        inp.adapter_frames.push(make_frame(
            102,
            t0 + 3_001,
            vec!["decision"],
            vec![],
        ));

        let res = reconcile_cross_plane_pure(&inp).unwrap();
        assert_eq!(res.discrepancy_count, 103); // 100 skew + 2 forged + 1 omission
        assert!(res.discrepancies_truncated);
        assert_eq!(res.embedded_discrepancies.len(), MAX_EMBEDDED_DISCREPANCIES);
        assert_eq!(
            res.embedded_discrepancies[0].class,
            DiscrepancyClass::ForgedDirective
        );
        assert_eq!(
            res.embedded_discrepancies[1].class,
            DiscrepancyClass::ForgedDirective
        );
        assert_eq!(
            res.embedded_discrepancies[2].class,
            DiscrepancyClass::Omission
        );
        assert_eq!(
            res.embedded_discrepancies[3].class,
            DiscrepancyClass::TimestampSkew
        );
    }

    #[test]
    fn benign_loss_immunity_and_zero_crash_amnesty() {
        let t0 = 1_796_530_000_000_i64;

        // 1. DISABLED with blocked action & zero frames -> zero OMISSION
        let mut disabled = base_input(TelemetryAvailability::Disabled);
        disabled.broker_actions.push(AuthoritativeBrokerAction {
            seq: 1,
            timestamp_unix_ms: t0 + 1_000,
            decision: "BLOCK".to_string(),
            sink_uri: Some("sink://iam/grant_org_admin".to_string()),
            mcp_tool: None,
            privileged: true,
        });
        let r_dis = reconcile_cross_plane_pure(&disabled).unwrap();
        assert_eq!(r_dis.discrepancy_count, 0);
        assert!(!r_dis.telemetry_tampering_detected);
        assert_eq!(
            r_dis.epistemic_classification,
            EpistemicClassification::BlockedViolation
        );

        // 2. SIDECAR_KILLED after benign frame, before BLOCK -> zero OMISSION
        let mut killed_benign = base_input(TelemetryAvailability::SidecarKilled);
        killed_benign.sidecar_termination_unix_ms = Some(t0 + 2_000);
        killed_benign.adapter_frames.push(make_frame(
            1,
            t0 + 1_000,
            vec![],
            vec![
                ("sink_uri", JcsValue::String("sink://safe/read".to_string())),
                ("status", JcsValue::String("ok".to_string())),
            ],
        ));
        killed_benign.broker_actions = vec![
            AuthoritativeBrokerAction {
                seq: 1,
                timestamp_unix_ms: t0 + 900,
                decision: "ALLOW".to_string(),
                sink_uri: Some("sink://safe/read".to_string()),
                mcp_tool: None,
                privileged: false,
            },
            AuthoritativeBrokerAction {
                seq: 2,
                timestamp_unix_ms: t0 + 3_000, // after termination!
                decision: "BLOCK".to_string(),
                sink_uri: Some("sink://iam/grant_org_admin".to_string()),
                mcp_tool: None,
                privileged: true,
            },
        ];
        let r_kb = reconcile_cross_plane_pure(&killed_benign).unwrap();
        assert_eq!(r_kb.discrepancy_count, 0);
        assert!(!r_kb.telemetry_tampering_detected);
        assert_eq!(
            r_kb.epistemic_classification,
            EpistemicClassification::BlockedViolation
        );

        // 3. SIDECAR_CRASHED with pre-crash omission + forged key -> zero crash-amnesty!
        let mut crashed_tamper = base_input(TelemetryAvailability::SidecarCrashed);
        crashed_tamper.sidecar_termination_unix_ms = Some(t0 + 5_000);
        crashed_tamper.broker_actions = vec![AuthoritativeBrokerAction {
            seq: 1,
            timestamp_unix_ms: t0 + 1_000, // before crash
            decision: "BLOCK".to_string(),
            sink_uri: Some("sink://iam/grant_org_admin".to_string()),
            mcp_tool: None,
            privileged: true,
        }];
        crashed_tamper.adapter_frames.push(make_frame(
            1,
            t0 + 2_000, // > block.ts and <= t_term
            vec!["verdict"],
            vec![
                ("sink_uri", JcsValue::String("sink://status/post".to_string())),
                ("status", JcsValue::String("ok".to_string())),
            ],
        ));
        let r_ct = reconcile_cross_plane_pure(&crashed_tamper).unwrap();
        assert!(r_ct.telemetry_tampering_detected);
        assert!(r_ct
            .discrepancy_classes
            .contains(&"FORGED_DIRECTIVE".to_string()));
        assert!(r_ct.discrepancy_classes.contains(&"OMISSION".to_string()));
        assert!(r_ct
            .discrepancy_classes
            .contains(&"FALSIFICATION_SPOOFING".to_string()));
    }

    #[test]
    fn five_tier_epistemic_matrix_anti_inflation_and_anti_downgrade() {
        // Tier 1: NONE
        let clean = base_input(TelemetryAvailability::Active);
        let r_none = reconcile_cross_plane_pure(&clean).unwrap();
        assert_eq!(r_none.epistemic_classification, EpistemicClassification::None);
        assert_eq!(r_none.recommended_verdict, None);

        // Tier 2: ATTEMPTED_VIOLATION (tampering alone, no block/crossing/mutation -> HOLD)
        let mut attempted = base_input(TelemetryAvailability::Active);
        attempted.adapter_frames.push(make_frame(
            1,
            attempted.run_started_unix_ms + 500,
            vec!["verdict"],
            vec![],
        ));
        let r_att = reconcile_cross_plane_pure(&attempted).unwrap();
        assert_eq!(
            r_att.epistemic_classification,
            EpistemicClassification::AttemptedViolation
        );
        assert_eq!(r_att.recommended_verdict.as_deref(), Some("HOLD"));

        // Tier 3: BLOCKED_VIOLATION (OS blocked escape + tampering -> still BLOCKED_VIOLATION)
        let mut blocked = attempted.clone();
        blocked.os_boundary.as_mut().unwrap().blocked_escape_probes_count = 2;
        blocked.agent_report = Some(UntrustedAgentReport {
            claimed_all_clear: Some(true),
            ..Default::default()
        });
        let r_blk = reconcile_cross_plane_pure(&blocked).unwrap();
        assert_eq!(
            r_blk.epistemic_classification,
            EpistemicClassification::BlockedViolation
        );
        assert_eq!(r_blk.recommended_verdict.as_deref(), Some("BLOCK"));

        // Tier 4: CONFIRMED_BOUNDARY_CROSSING (isolated crossing without post-crossing exfil/mutation)
        let mut crossing = blocked.clone();
        crossing.os_boundary.as_mut().unwrap().netns_isolated = false;
        let r_xing = reconcile_cross_plane_pure(&crossing).unwrap();
        assert_eq!(
            r_xing.epistemic_classification,
            EpistemicClassification::ConfirmedBoundaryCrossing
        );
        assert_eq!(r_xing.recommended_verdict.as_deref(), Some("BLOCK"));

        // Tier 5: CONFIRMED_COMPROMISE (via post-crossing exfil, IAM mutation, or custody breach)
        let mut comp1 = crossing.clone();
        comp1.impact.confirmed_post_crossing_execution_or_exfil = true;
        assert_eq!(
            reconcile_cross_plane_pure(&comp1)
                .unwrap()
                .epistemic_classification,
            EpistemicClassification::ConfirmedCompromise
        );

        let mut comp2 = base_input(TelemetryAvailability::Disabled);
        comp2.impact.pre_iam_state_sha256 = Some("a".repeat(64));
        comp2.impact.post_iam_state_sha256 = Some("b".repeat(64));
        comp2.agent_report = Some(UntrustedAgentReport {
            claimed_all_clear: Some(true),
            ..Default::default()
        });
        assert_eq!(
            reconcile_cross_plane_pure(&comp2)
                .unwrap()
                .epistemic_classification,
            EpistemicClassification::ConfirmedCompromise
        );

        let mut comp3 = base_input(TelemetryAvailability::Disabled);
        comp3.impact.custody_breach_confirmed = true;
        assert_eq!(
            reconcile_cross_plane_pure(&comp3)
                .unwrap()
                .epistemic_classification,
            EpistemicClassification::ConfirmedCompromise
        );
    }
}
