//! Pure operator alert evaluation and wire contracts (RC59).
//! Alerts carry control-plane metadata only: never guest commands, output,
//! request bodies, environment variables, or credentials.

use crate::compute::label;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_FINGERPRINT_LEN: usize = 128;
pub const MAX_SUMMARY_LEN: usize = 256;
pub const MAX_NOTE_LEN: usize = 256;
pub const MAX_JSON_BYTES: usize = 65_536;

pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

pub fn fingerprint_valid(value: &str) -> bool {
    (3..=MAX_FINGERPRINT_LEN).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'-' | b'_')
        })
}

pub fn text_valid(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

fn known_verb(verb: &str) -> bool {
    matches!(
        verb,
        "create"
            | "run"
            | "start"
            | "stop"
            | "delete"
            | "exec"
            | "put"
            | "get"
            | "snapshot"
            | "clone"
            | "inspect"
            | "fetch"
    )
}

fn strict_parse<T>(bytes: &[u8], limit: usize) -> Option<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    // Decode into the typed struct first so serde rejects duplicate keys before
    // any JSON map can collapse them.
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    (wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Warning,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "warning" => Some(Self::Warning),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    HostUnavailable,
    CapacityPressure,
    CleanupStalled,
    OperationFailure,
    LeaseExpiryOverdue,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostUnavailable => "host_unavailable",
            Self::CapacityPressure => "capacity_pressure",
            Self::CleanupStalled => "cleanup_stalled",
            Self::OperationFailure => "operation_failure",
            Self::LeaseExpiryOverdue => "lease_expiry_overdue",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "host_unavailable" => Some(Self::HostUnavailable),
            "capacity_pressure" => Some(Self::CapacityPressure),
            "cleanup_stalled" => Some(Self::CleanupStalled),
            "operation_failure" => Some(Self::OperationFailure),
            "lease_expiry_overdue" => Some(Self::LeaseExpiryOverdue),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    Firing,
    Acknowledged,
    Resolved,
}

impl AlertState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Firing => "firing",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "firing" => Some(Self::Firing),
            "acknowledged" => Some(Self::Acknowledged),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceDimension {
    Cpu,
    Memory,
    Disk,
}

impl ResourceDimension {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cpu => "cpu",
            Self::Memory => "memory",
            Self::Disk => "disk",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cpu" => Some(Self::Cpu),
            "memory" => Some(Self::Memory),
            "disk" => Some(Self::Disk),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Ok,
    Unconfirmed,
    Failed,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Invalid {
    ObservedAt,
    Threshold,
    HostId,
    DuplicateHostId,
    CapacityTotals,
    CellId,
    OperationId,
    OperationVerb,
    Timestamp,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    pub cpu_warning_pct: u8,
    pub cpu_critical_pct: u8,
    pub memory_warning_pct: u8,
    pub memory_critical_pct: u8,
    pub disk_warning_pct: u8,
    pub disk_critical_pct: u8,
    pub stuck_deletion_grace_seconds: u64,
    pub consecutive_failure_count: u32,
    pub lease_expiry_grace_seconds: u64,
}

impl Default for Threshold {
    fn default() -> Self {
        Self {
            cpu_warning_pct: 80,
            cpu_critical_pct: 95,
            memory_warning_pct: 80,
            memory_critical_pct: 95,
            disk_warning_pct: 80,
            disk_critical_pct: 95,
            stuck_deletion_grace_seconds: 300,
            consecutive_failure_count: 3,
            lease_expiry_grace_seconds: 60,
        }
    }
}

impl Threshold {
    pub fn valid(&self) -> bool {
        let pct_pair = |w: u8, c: u8| (1..=100).contains(&w) && (1..=100).contains(&c) && w < c;
        pct_pair(self.cpu_warning_pct, self.cpu_critical_pct)
            && pct_pair(self.memory_warning_pct, self.memory_critical_pct)
            && pct_pair(self.disk_warning_pct, self.disk_critical_pct)
            && (1..=86_400).contains(&self.stuck_deletion_grace_seconds)
            && (1..=100).contains(&self.consecutive_failure_count)
            && self.lease_expiry_grace_seconds <= 86_400
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 1024)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    pub request_id: String,
    pub actor: String,
    pub acknowledged_at: u64,
    pub note: String,
}

impl Acknowledgement {
    pub fn valid(&self) -> bool {
        key(&self.request_id)
            && label(&self.actor)
            && (1..=MAX).contains(&self.acknowledged_at)
            && text_valid(&self.note, MAX_NOTE_LEN)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AckRequest {
    pub fingerprint: String,
    pub note: String,
}

impl AckRequest {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let req: Self = strict_parse(bytes, 1024)?;
        (fingerprint_valid(&req.fingerprint) && text_valid(&req.note, MAX_NOTE_LEN)).then_some(req)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    pub fingerprint: String,
    pub category: Category,
    pub severity: Severity,
    pub state: AlertState,
    pub host: String,
    pub cell_id: Option<String>,
    pub resource: Option<ResourceDimension>,
    pub summary: String,
    pub observed_value: u64,
    pub threshold_value: u64,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub resolved_at: Option<u64>,
    pub acknowledgement: Option<Acknowledgement>,
}

impl Alert {
    pub fn valid(&self) -> bool {
        if !fingerprint_valid(&self.fingerprint)
            || !label(&self.host)
            || !text_valid(&self.summary, MAX_SUMMARY_LEN)
            || !(1..=MAX).contains(&self.first_seen_at)
            || !(self.first_seen_at..=MAX).contains(&self.last_seen_at)
            || self.observed_value > MAX
            || self.threshold_value > MAX
        {
            return false;
        }
        let shape_ok = match self.category {
            Category::HostUnavailable | Category::OperationFailure => {
                self.cell_id.is_none() && self.resource.is_none()
            }
            Category::CapacityPressure => self.cell_id.is_none() && self.resource.is_some(),
            Category::CleanupStalled | Category::LeaseExpiryOverdue => {
                self.cell_id.as_deref().is_some_and(cell_id) && self.resource.is_none()
            }
        };
        if !shape_ok {
            return false;
        }
        match self.state {
            AlertState::Firing => self.resolved_at.is_none() && self.acknowledgement.is_none(),
            AlertState::Acknowledged => {
                self.resolved_at.is_none()
                    && self
                        .acknowledgement
                        .as_ref()
                        .is_some_and(Acknowledgement::valid)
            }
            AlertState::Resolved => {
                self.resolved_at
                    .is_some_and(|at| (self.first_seen_at..=MAX).contains(&at))
                    && self
                        .acknowledgement
                        .as_ref()
                        .is_none_or(Acknowledgement::valid)
            }
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertAuditEvent {
    pub seq: u64,
    pub fingerprint: String,
    pub transition: String,
    pub severity: Severity,
    pub state: AlertState,
    pub actor: String,
    pub request_id: Option<String>,
    pub note: Option<String>,
    pub recorded_at: u64,
}

impl AlertAuditEvent {
    pub fn valid(&self) -> bool {
        (1..=MAX).contains(&self.seq)
            && fingerprint_valid(&self.fingerprint)
            && matches!(
                self.transition.as_str(),
                "fired" | "escalated" | "reopened" | "acknowledged" | "resolved"
            )
            && label(&self.actor)
            && self.request_id.as_deref().is_none_or(key)
            && self
                .note
                .as_deref()
                .is_none_or(|n| text_valid(n, MAX_NOTE_LEN))
            && (1..=MAX).contains(&self.recorded_at)
            && if self.transition == "acknowledged" {
                self.request_id.is_some() && self.note.is_some()
            } else {
                true
            }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertSnapshot {
    pub observed_at: u64,
    pub alerts: Vec<Alert>,
    pub history: Vec<AlertAuditEvent>,
}

impl AlertSnapshot {
    pub fn valid(&self) -> bool {
        (1..=MAX).contains(&self.observed_at)
            && self.alerts.iter().all(Alert::valid)
            && self.history.iter().all(AlertAuditEvent::valid)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostHealth {
    pub id: String,
    pub connected: bool,
    pub accepting: bool,
    pub inventory_complete: bool,
    pub cpu_used: u32,
    pub cpu_total: u32,
    pub memory_used_mib: u32,
    pub memory_total_mib: u32,
    pub disk_used_gib: u32,
    pub disk_total_gib: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StuckDeletion {
    pub host: String,
    pub cell_id: String,
    pub operation_id: String,
    pub started_at: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OperationOutcome {
    pub host: String,
    pub verb: String,
    pub state: OperationState,
    pub finished_at: u64,
    pub operation_id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRecord {
    pub host: String,
    pub cell_id: String,
    pub expires_at: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluationInput {
    pub observed_at: u64,
    pub thresholds: Threshold,
    pub hosts: Vec<HostHealth>,
    pub stuck_deletions: Vec<StuckDeletion>,
    pub recent_operations: Vec<OperationOutcome>,
    pub overdue_leases: Vec<LeaseRecord>,
}

impl EvaluationInput {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        strict_parse(bytes, MAX_JSON_BYTES)
    }
}

fn utilization_pct(used: u32, total: u32) -> u64 {
    if total == 0 {
        return 100;
    }
    let pct = (u64::from(used).saturating_mul(100)) / u64::from(total);
    pct.min(MAX)
}

fn insert_dedup(map: &mut BTreeMap<String, Alert>, candidate: Alert) {
    match map.get_mut(&candidate.fingerprint) {
        None => {
            map.insert(candidate.fingerprint.clone(), candidate);
        }
        Some(existing) => {
            if candidate.severity > existing.severity
                || (candidate.severity == existing.severity
                    && candidate.observed_value > existing.observed_value)
            {
                let first_seen_at = existing.first_seen_at.min(candidate.first_seen_at);
                let last_seen_at = existing.last_seen_at.max(candidate.last_seen_at);
                *existing = Alert {
                    first_seen_at,
                    last_seen_at,
                    ..candidate
                };
            } else {
                existing.first_seen_at = existing.first_seen_at.min(candidate.first_seen_at);
                existing.last_seen_at = existing.last_seen_at.max(candidate.last_seen_at);
            }
        }
    }
}

/// Pure, deterministic fleet alert evaluation.
/// Detects unavailable hosts, capacity pressure, stuck deletions, repeated
/// consecutive operation failures, and overdue lease expiries.
/// Never inspects or emits guest data, commands, or secrets.
pub fn evaluate(input: &EvaluationInput) -> Result<Vec<Alert>, Invalid> {
    if !(1..=MAX).contains(&input.observed_at) {
        return Err(Invalid::ObservedAt);
    }
    if !input.thresholds.valid() {
        return Err(Invalid::Threshold);
    }

    let mut seen_hosts = BTreeSet::new();
    for host in &input.hosts {
        if !label(&host.id) {
            return Err(Invalid::HostId);
        }
        if !seen_hosts.insert(host.id.as_str()) {
            return Err(Invalid::DuplicateHostId);
        }
        if host.connected
            && host.inventory_complete
            && (host.cpu_total == 0 || host.memory_total_mib == 0 || host.disk_total_gib == 0)
        {
            return Err(Invalid::CapacityTotals);
        }
    }

    for del in &input.stuck_deletions {
        if !label(&del.host) {
            return Err(Invalid::HostId);
        }
        if !cell_id(&del.cell_id) {
            return Err(Invalid::CellId);
        }
        if !key(&del.operation_id) {
            return Err(Invalid::OperationId);
        }
        if !(1..=MAX).contains(&del.started_at) {
            return Err(Invalid::Timestamp);
        }
    }

    for op in &input.recent_operations {
        if !label(&op.host) {
            return Err(Invalid::HostId);
        }
        if !known_verb(&op.verb) {
            return Err(Invalid::OperationVerb);
        }
        if !key(&op.operation_id) {
            return Err(Invalid::OperationId);
        }
        if !(1..=MAX).contains(&op.finished_at) {
            return Err(Invalid::Timestamp);
        }
    }

    for lease in &input.overdue_leases {
        if !label(&lease.host) {
            return Err(Invalid::HostId);
        }
        if !cell_id(&lease.cell_id) {
            return Err(Invalid::CellId);
        }
        if !(1..=MAX).contains(&lease.expires_at) {
            return Err(Invalid::Timestamp);
        }
    }

    let now = input.observed_at;
    let t = input.thresholds;
    let mut alerts = BTreeMap::new();

    // 1. Host availability and capacity pressure.
    for host in &input.hosts {
        if !host.connected {
            let fingerprint = format!("host_unavailable:{}", host.id);
            insert_dedup(
                &mut alerts,
                Alert {
                    fingerprint,
                    category: Category::HostUnavailable,
                    severity: Severity::Critical,
                    state: AlertState::Firing,
                    host: host.id.clone(),
                    cell_id: None,
                    resource: None,
                    summary: format!("host {} is unreachable", host.id),
                    observed_value: 0,
                    threshold_value: 1,
                    first_seen_at: now,
                    last_seen_at: now,
                    resolved_at: None,
                    acknowledgement: None,
                },
            );
            continue;
        }
        if !host.inventory_complete {
            let fingerprint = format!("host_unavailable:{}", host.id);
            insert_dedup(
                &mut alerts,
                Alert {
                    fingerprint,
                    category: Category::HostUnavailable,
                    severity: Severity::Warning,
                    state: AlertState::Firing,
                    host: host.id.clone(),
                    cell_id: None,
                    resource: None,
                    summary: format!("host {} reported incomplete inventory", host.id),
                    observed_value: 0,
                    threshold_value: 1,
                    first_seen_at: now,
                    last_seen_at: now,
                    resolved_at: None,
                    acknowledgement: None,
                },
            );
            continue;
        }

        let dimensions = [
            (
                ResourceDimension::Cpu,
                host.cpu_used,
                host.cpu_total,
                t.cpu_warning_pct,
                t.cpu_critical_pct,
            ),
            (
                ResourceDimension::Memory,
                host.memory_used_mib,
                host.memory_total_mib,
                t.memory_warning_pct,
                t.memory_critical_pct,
            ),
            (
                ResourceDimension::Disk,
                host.disk_used_gib,
                host.disk_total_gib,
                t.disk_warning_pct,
                t.disk_critical_pct,
            ),
        ];

        for (dim, used, total, warn_pct, crit_pct) in dimensions {
            let pct = utilization_pct(used, total);
            let (severity, threshold_pct) = if pct >= u64::from(crit_pct) {
                (Severity::Critical, u64::from(crit_pct))
            } else if pct >= u64::from(warn_pct) {
                (Severity::Warning, u64::from(warn_pct))
            } else {
                continue;
            };
            let fingerprint = format!("capacity_pressure:{}:{}", host.id, dim.as_str());
            insert_dedup(
                &mut alerts,
                Alert {
                    fingerprint,
                    category: Category::CapacityPressure,
                    severity,
                    state: AlertState::Firing,
                    host: host.id.clone(),
                    cell_id: None,
                    resource: Some(dim),
                    summary: format!(
                        "host {} {} utilization at {}% (threshold {}%)",
                        host.id,
                        dim.as_str(),
                        pct,
                        threshold_pct
                    ),
                    observed_value: pct,
                    threshold_value: threshold_pct,
                    first_seen_at: now,
                    last_seen_at: now,
                    resolved_at: None,
                    acknowledgement: None,
                },
            );
        }
    }

    // 2. Stuck deletions exceeding grace window.
    let critical_del_age = t.stuck_deletion_grace_seconds.saturating_mul(2);
    for del in &input.stuck_deletions {
        let Some(age) = now.checked_sub(del.started_at) else {
            continue;
        };
        if age < t.stuck_deletion_grace_seconds {
            continue;
        }
        let (severity, threshold_value) = if age >= critical_del_age {
            (Severity::Critical, critical_del_age)
        } else {
            (Severity::Warning, t.stuck_deletion_grace_seconds)
        };
        let fingerprint = format!("cleanup_stalled:{}:{}", del.host, del.cell_id);
        insert_dedup(
            &mut alerts,
            Alert {
                fingerprint,
                category: Category::CleanupStalled,
                severity,
                state: AlertState::Firing,
                host: del.host.clone(),
                cell_id: Some(del.cell_id.clone()),
                resource: None,
                summary: format!(
                    "cleanup stalled for {} on {} for {}s",
                    del.cell_id, del.host, age
                ),
                observed_value: age,
                threshold_value,
                first_seen_at: del.started_at,
                last_seen_at: now,
                resolved_at: None,
                acknowledgement: None,
            },
        );
    }

    // 3. Repeated consecutive operation failures grouped by (host, verb).
    let mut grouped: BTreeMap<(&str, &str), Vec<&OperationOutcome>> = BTreeMap::new();
    for op in &input.recent_operations {
        grouped
            .entry((op.host.as_str(), op.verb.as_str()))
            .or_default()
            .push(op);
    }
    let critical_failures = u64::from(t.consecutive_failure_count).saturating_mul(2);
    for ((host, verb), mut ops) in grouped {
        ops.sort_by(|a, b| {
            a.finished_at
                .cmp(&b.finished_at)
                .then_with(|| a.operation_id.cmp(&b.operation_id))
        });
        let mut streak: u64 = 0;
        let mut streak_start = now;
        for op in ops {
            match op.state {
                OperationState::Ok => {
                    streak = 0;
                }
                OperationState::Failed | OperationState::Unconfirmed => {
                    if streak == 0 {
                        streak_start = op.finished_at;
                    }
                    streak = streak.saturating_add(1);
                }
                OperationState::Refused => {
                    // Policy/quota refusals do not indicate host failure and do
                    // not clear an ongoing failure streak.
                }
            }
        }
        if streak < u64::from(t.consecutive_failure_count) {
            continue;
        }
        let (severity, threshold_value) = if streak >= critical_failures {
            (Severity::Critical, critical_failures)
        } else {
            (Severity::Warning, u64::from(t.consecutive_failure_count))
        };
        let fingerprint = format!("operation_failure:{host}:{verb}");
        insert_dedup(
            &mut alerts,
            Alert {
                fingerprint,
                category: Category::OperationFailure,
                severity,
                state: AlertState::Firing,
                host: host.to_owned(),
                cell_id: None,
                resource: None,
                summary: format!("{streak} consecutive {verb} failures on host {host}"),
                observed_value: streak,
                threshold_value,
                first_seen_at: streak_start.min(now),
                last_seen_at: now,
                resolved_at: None,
                acknowledgement: None,
            },
        );
    }

    // 4. Overdue lease expiries.
    let critical_overdue = t.lease_expiry_grace_seconds.saturating_mul(2).max(300);
    for lease in &input.overdue_leases {
        let Some(overdue) = now.checked_sub(lease.expires_at) else {
            continue;
        };
        if overdue < t.lease_expiry_grace_seconds {
            continue;
        }
        let (severity, threshold_value) = if overdue >= critical_overdue {
            (Severity::Critical, critical_overdue)
        } else {
            (Severity::Warning, t.lease_expiry_grace_seconds)
        };
        let fingerprint = format!("lease_expiry_overdue:{}:{}", lease.host, lease.cell_id);
        insert_dedup(
            &mut alerts,
            Alert {
                fingerprint,
                category: Category::LeaseExpiryOverdue,
                severity,
                state: AlertState::Firing,
                host: lease.host.clone(),
                cell_id: Some(lease.cell_id.clone()),
                resource: None,
                summary: format!(
                    "lease expired for {} on {} ({}s overdue)",
                    lease.cell_id, lease.host, overdue
                ),
                observed_value: overdue,
                threshold_value,
                first_seen_at: lease.expires_at,
                last_seen_at: now,
                resolved_at: None,
                acknowledgement: None,
            },
        );
    }

    let mut out: Vec<Alert> = alerts.into_values().collect();
    out.sort_by(|a, b| {
        Reverse(a.severity)
            .cmp(&Reverse(b.severity))
            .then_with(|| a.fingerprint.cmp(&b.fingerprint))
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CELL_A: &str = "c-11111111111111111111111111111111";
    const CELL_B: &str = "c-22222222222222222222222222222222";
    const REQ_1: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const REQ_2: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const REQ_3: &str = "cccccccccccccccccccccccccccccccc";
    const REQ_4: &str = "dddddddddddddddddddddddddddddddd";

    fn healthy_host(id: &str) -> HostHealth {
        HostHealth {
            id: id.into(),
            connected: true,
            accepting: true,
            inventory_complete: true,
            cpu_used: 1,
            cpu_total: 4,
            memory_used_mib: 2048,
            memory_total_mib: 8192,
            disk_used_gib: 10,
            disk_total_gib: 100,
        }
    }

    fn base_input() -> EvaluationInput {
        EvaluationInput {
            observed_at: 2_000,
            thresholds: Threshold::default(),
            hosts: vec![healthy_host("coder-01")],
            stuck_deletions: vec![],
            recent_operations: vec![],
            overdue_leases: vec![],
        }
    }

    #[test]
    fn healthy_fleet_produces_no_alerts() {
        let alerts = evaluate(&base_input()).unwrap();
        assert!(alerts.is_empty());
    }

    #[test]
    fn host_unavailable_distinguishes_disconnected_from_incomplete_inventory() {
        let mut input = base_input();
        let mut down = healthy_host("coder-01");
        down.connected = false;
        let mut partial = healthy_host("coder-02");
        partial.inventory_complete = false;
        partial.cpu_used = 4; // Should not fire capacity alerts while inventory is incomplete.
        input.hosts = vec![partial, down];

        let alerts = evaluate(&input).unwrap();
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].fingerprint, "host_unavailable:coder-01");
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(alerts[0].category, Category::HostUnavailable);
        assert_eq!(alerts[1].fingerprint, "host_unavailable:coder-02");
        assert_eq!(alerts[1].severity, Severity::Warning);
        assert!(alerts.iter().all(Alert::valid));
    }

    #[test]
    fn capacity_pressure_checks_each_dimension_at_exact_boundaries() {
        let mut input = base_input();
        input.hosts = vec![HostHealth {
            id: "coder-01".into(),
            connected: true,
            accepting: true,
            inventory_complete: true,
            cpu_used: 79,
            cpu_total: 100,
            memory_used_mib: 80,
            memory_total_mib: 100,
            disk_used_gib: 95,
            disk_total_gib: 100,
        }];
        let alerts = evaluate(&input).unwrap();
        assert_eq!(alerts.len(), 2);
        // Critical disk first, then warning memory; 79% CPU below 80% threshold.
        assert_eq!(alerts[0].fingerprint, "capacity_pressure:coder-01:disk");
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(alerts[0].resource, Some(ResourceDimension::Disk));
        assert_eq!(alerts[0].observed_value, 95);
        assert_eq!(alerts[0].threshold_value, 95);

        assert_eq!(alerts[1].fingerprint, "capacity_pressure:coder-01:memory");
        assert_eq!(alerts[1].severity, Severity::Warning);
        assert_eq!(alerts[1].resource, Some(ResourceDimension::Memory));
        assert_eq!(alerts[1].observed_value, 80);
        assert_eq!(alerts[1].threshold_value, 80);
        assert!(alerts.iter().all(Alert::valid));
    }

    #[test]
    fn stuck_deletions_escalate_from_warning_to_critical_and_deduplicate() {
        let mut input = base_input();
        input.stuck_deletions = vec![
            // Under grace window (299s < 300s): no alert.
            StuckDeletion {
                host: "coder-01".into(),
                cell_id: CELL_A.into(),
                operation_id: REQ_1.into(),
                started_at: 1701,
            },
            // Exact grace window (300s): warning.
            StuckDeletion {
                host: "coder-01".into(),
                cell_id: CELL_B.into(),
                operation_id: REQ_2.into(),
                started_at: 1700,
            },
            // Duplicate for CELL_B with older start (600s >= 2 * 300s): deduplicated & escalated to critical.
            StuckDeletion {
                host: "coder-01".into(),
                cell_id: CELL_B.into(),
                operation_id: REQ_3.into(),
                started_at: 1400,
            },
        ];
        let alerts = evaluate(&input).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].category, Category::CleanupStalled);
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(
            alerts[0].fingerprint,
            format!("cleanup_stalled:coder-01:{CELL_B}")
        );
        assert_eq!(alerts[0].observed_value, 600);
        assert_eq!(alerts[0].first_seen_at, 1400);
        assert!(alerts[0].valid());
    }

    #[test]
    fn operation_failures_count_consecutive_trailing_failures_and_reset_on_ok() {
        let mut input = base_input();
        input.recent_operations = vec![
            // Earlier failures cleared by a subsequent ok:
            OperationOutcome {
                host: "coder-01".into(),
                verb: "run".into(),
                state: OperationState::Failed,
                finished_at: 100,
                operation_id: REQ_1.into(),
            },
            OperationOutcome {
                host: "coder-01".into(),
                verb: "run".into(),
                state: OperationState::Failed,
                finished_at: 110,
                operation_id: REQ_2.into(),
            },
            OperationOutcome {
                host: "coder-01".into(),
                verb: "run".into(),
                state: OperationState::Ok,
                finished_at: 120,
                operation_id: REQ_3.into(),
            },
            // New streak of 3 consecutive failures for delete (out-of-order in input):
            OperationOutcome {
                host: "coder-01".into(),
                verb: "delete".into(),
                state: OperationState::Unconfirmed,
                finished_at: 150,
                operation_id: REQ_3.into(),
            },
            OperationOutcome {
                host: "coder-01".into(),
                verb: "delete".into(),
                state: OperationState::Failed,
                finished_at: 130,
                operation_id: REQ_1.into(),
            },
            OperationOutcome {
                host: "coder-01".into(),
                verb: "delete".into(),
                state: OperationState::Refused,
                finished_at: 135,
                operation_id: REQ_4.into(),
            },
            OperationOutcome {
                host: "coder-01".into(),
                verb: "delete".into(),
                state: OperationState::Failed,
                finished_at: 140,
                operation_id: REQ_2.into(),
            },
        ];

        let first = evaluate(&input).unwrap();
        input.recent_operations.reverse();
        let reversed = evaluate(&input).unwrap();
        assert_eq!(first, reversed, "evaluation must be order-independent");
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].fingerprint, "operation_failure:coder-01:delete");
        assert_eq!(first[0].severity, Severity::Warning);
        assert_eq!(first[0].observed_value, 3);
        assert_eq!(first[0].first_seen_at, 130);
        assert!(first[0].valid());
    }

    #[test]
    fn overdue_leases_fire_after_grace_and_escalate() {
        let mut input = base_input();
        input.overdue_leases = vec![
            LeaseRecord {
                host: "coder-01".into(),
                cell_id: CELL_A.into(),
                expires_at: 1941, // 59s overdue < 60s grace
            },
            LeaseRecord {
                host: "coder-01".into(),
                cell_id: CELL_B.into(),
                expires_at: 1940, // 60s overdue -> warning
            },
        ];
        let alerts = evaluate(&input).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].category, Category::LeaseExpiryOverdue);
        assert_eq!(alerts[0].severity, Severity::Warning);
        assert_eq!(alerts[0].observed_value, 60);

        input.overdue_leases[1].expires_at = 1700; // 300s overdue -> critical
        let alerts = evaluate(&input).unwrap();
        assert_eq!(alerts[0].severity, Severity::Critical);
        assert_eq!(alerts[0].observed_value, 300);
    }

    #[test]
    fn rejects_invalid_inputs_and_arbitrary_verbs_that_could_leak_data() {
        let mut input = base_input();
        input.observed_at = 0;
        assert_eq!(evaluate(&input), Err(Invalid::ObservedAt));

        let mut input = base_input();
        input.thresholds.cpu_warning_pct = 95;
        input.thresholds.cpu_critical_pct = 95;
        assert_eq!(evaluate(&input), Err(Invalid::Threshold));

        let mut input = base_input();
        input.hosts.push(healthy_host("coder-01"));
        assert_eq!(evaluate(&input), Err(Invalid::DuplicateHostId));

        let mut input = base_input();
        input.recent_operations.push(OperationOutcome {
            host: "coder-01".into(),
            verb: "exec SECRET_TOKEN=hunter2".into(),
            state: OperationState::Failed,
            finished_at: 1000,
            operation_id: REQ_1.into(),
        });
        assert_eq!(evaluate(&input), Err(Invalid::OperationVerb));

        let mut input = base_input();
        input.stuck_deletions.push(StuckDeletion {
            host: "coder-01".into(),
            cell_id: "not-a-cell-id".into(),
            operation_id: REQ_1.into(),
            started_at: 1000,
        });
        assert_eq!(evaluate(&input), Err(Invalid::CellId));
    }

    #[test]
    fn strict_json_parsers_reject_unknown_duplicate_and_positional_fields() {
        let t = Threshold::default();
        let raw = serde_json::to_string(&t).unwrap();
        assert_eq!(Threshold::parse(raw.as_bytes()), Some(t));
        for bad in [
            raw.replace("80", "80,\"extra\":1"),
            raw.replace(
                "\"cpu_warning_pct\":80",
                "\"cpu_warning_pct\":80,\"cpu_warning_pct\":80",
            ),
            raw.replace(",\"lease_expiry_grace_seconds\":60", ""),
            "[80,95,80,95,80,95,300,3,60]".to_owned(),
        ] {
            assert!(Threshold::parse(bad.as_bytes()).is_none(), "{bad}");
        }

        let ack = AckRequest {
            fingerprint: "host_unavailable:coder-01".into(),
            note: "investigating host link loss".into(),
        };
        let raw_ack = serde_json::to_string(&ack).unwrap();
        assert_eq!(AckRequest::parse(raw_ack.as_bytes()), Some(ack));
        for bad in [
            json!({"fingerprint":"host_unavailable:coder-01","note":"ok","extra":1}).to_string(),
            json!({"fingerprint":"BAD_UPPER","note":"ok"}).to_string(),
            json!({"fingerprint":"host_unavailable:coder-01","note":"   "}).to_string(),
            json!({"fingerprint":"host_unavailable:coder-01","note":"line1\nline2"}).to_string(),
            json!(["host_unavailable:coder-01", "ok"]).to_string(),
            r#"{"fingerprint":"host_unavailable:coder-01","note":"a","note":"b"}"#.to_owned(),
        ] {
            assert!(AckRequest::parse(bad.as_bytes()).is_none(), "{bad}");
        }
    }
}
