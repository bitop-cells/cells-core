//! Long-running service specs, auto-restart reconciliation, and ingress route
//! contracts (RC78 & RC80).
//!
//! All wire types reject unknown fields and enforce canonical JSON object
//! encoding. Pure validation and reconciliation helpers carry no secrets,
//! host commands, or mutable global state.

use crate::compute::label;
use crate::valid_id;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_JSON_BYTES: usize = 16_384;
pub const MAX_SHARED_MOUNTS: usize = 16;
pub const MAX_ALLOWED_TEAMS: usize = 32;
pub const MAX_BACKOFF_SECONDS: u32 = 300;
pub const CRASH_LOOP_THRESHOLD: u32 = 5;

const FORBIDDEN_MOUNT_ROOTS: &[&str] = &["proc", "sys", "dev"];

pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

pub fn valid_resource_id(value: &str) -> bool {
    valid_id(value)
}

pub fn valid_image_id(value: &str) -> bool {
    (1..=256).contains(&value.len())
        && !value.contains("..")
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@')
        })
}

/// Absolute, clean POSIX mount path confined outside `/`, `/proc`, `/sys`, and `/dev`.
pub fn valid_mount_path(path: &str) -> bool {
    if !(2..=256).contains(&path.len())
        || !path.starts_with('/')
        || path.ends_with('/')
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'\\')
    {
        return false;
    }
    let mut segments = path[1..].split('/');
    let Some(first) = segments.next() else {
        return false;
    };
    if first.is_empty() || first == "." || first == ".." || FORBIDDEN_MOUNT_ROOTS.contains(&first) {
        return false;
    }
    segments.all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Clean HTTP probe path or ingress route path prefix: starts with `/`, no `..`,
/// no `//`, no whitespace/control chars, no query/fragment, and no trailing `/`
/// except for `"/"` itself.
pub fn valid_path_prefix(path: &str) -> bool {
    if !(1..=256).contains(&path.len())
        || !path.starts_with('/')
        || (path.len() > 1 && path.ends_with('/'))
        || path.contains("//")
        || path.contains("..")
        || !path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'\\' | b'?' | b'#'))
    {
        return false;
    }
    if path == "/" {
        return true;
    }
    path[1..]
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Strict lowercase DNS hostname: at least two labels, no wildcards, no scheme,
/// no port, no whitespace, no trailing dot, and not a bare numeric IPv4 literal.
pub fn valid_hostname(host: &str) -> bool {
    if !(3..=253).contains(&host.len())
        || host.starts_with('.')
        || host.ends_with('.')
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return false;
    }
    let mut labels = host.split('.');
    let mut count = 0usize;
    let mut last = "";
    for part in &mut labels {
        if !(1..=63).contains(&part.len()) || part.starts_with('-') || part.ends_with('-') {
            return false;
        }
        count += 1;
        last = part;
    }
    count >= 2 && last.bytes().any(|b| b.is_ascii_lowercase())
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
    (wire.is_object() && wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Always,
    OnFailure,
    Never,
}

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::OnFailure => "on_failure",
            Self::Never => "never",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "always" => Some(Self::Always),
            "on_failure" => Some(Self::OnFailure),
            "never" => Some(Self::Never),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceHealth {
    Starting,
    Healthy,
    Unhealthy,
    Stopped,
    CrashLoopBackoff,
}

impl ServiceHealth {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::Healthy => "healthy",
            Self::Unhealthy => "unhealthy",
            Self::Stopped => "stopped",
            Self::CrashLoopBackoff => "crash_loop_backoff",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "starting" => Some(Self::Starting),
            "healthy" => Some(Self::Healthy),
            "unhealthy" => Some(Self::Unhealthy),
            "stopped" => Some(Self::Stopped),
            "crash_loop_backoff" => Some(Self::CrashLoopBackoff),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HealthProbe {
    pub protocol: String,
    pub port: u16,
    pub path: Option<String>,
    pub interval_seconds: u32,
    pub timeout_seconds: u32,
    pub failure_threshold: u8,
}

impl HealthProbe {
    pub fn valid(&self) -> bool {
        let proto_ok = match self.protocol.as_str() {
            "http" => self.path.as_deref().is_some_and(valid_path_prefix),
            "tcp" => self.path.is_none(),
            _ => false,
        };
        proto_ok
            && self.port >= 1
            && (5..=300).contains(&self.interval_seconds)
            && (1..=30).contains(&self.timeout_seconds)
            && self.timeout_seconds <= self.interval_seconds
            && (1..=20).contains(&self.failure_threshold)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 1024)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SharedMount {
    pub volume_id: String,
    pub mount_path: String,
    pub read_only: bool,
    pub rwx_shared: bool,
}

impl SharedMount {
    pub fn valid(&self) -> bool {
        valid_resource_id(&self.volume_id) && valid_mount_path(&self.mount_path)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 1024)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LongRunningService {
    pub id: String,
    pub name: String,
    pub project_id: String,
    pub owner: String,
    pub team_id: Option<String>,
    pub runtime: String,
    pub image_id: String,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub restart_policy: RestartPolicy,
    pub desired_running: bool,
    pub auto_recover_on_reboot: bool,
    pub health_probe: Option<HealthProbe>,
    pub shared_mounts: Vec<SharedMount>,
    pub egress_gateway_cell: Option<String>,
    pub current_cell_id: Option<String>,
    pub host: Option<String>,
    pub health: ServiceHealth,
    pub restart_count: u32,
    pub backoff_seconds: u32,
    pub updated_at: u64,
}

impl LongRunningService {
    pub fn valid(&self) -> bool {
        if !valid_resource_id(&self.id)
            || !label(&self.name)
            || !valid_resource_id(&self.project_id)
            || !label(&self.owner)
            || !self.team_id.as_deref().is_none_or(label)
            || !matches!(self.runtime.as_str(), "microvm" | "container")
            || !valid_image_id(&self.image_id)
            || !(1..=64).contains(&self.vcpu)
            || !(128..=262_144).contains(&self.memory_mib)
            || !(1..=4096).contains(&self.disk_gib)
            || !self.health_probe.as_ref().is_none_or(HealthProbe::valid)
            || self.shared_mounts.len() > MAX_SHARED_MOUNTS
            || !self.egress_gateway_cell.as_deref().is_none_or(cell_id)
            || !self.current_cell_id.as_deref().is_none_or(cell_id)
            || !self.host.as_deref().is_none_or(label)
            || self.backoff_seconds > MAX_BACKOFF_SECONDS
            || !(1..=MAX).contains(&self.updated_at)
        {
            return false;
        }
        if let (Some(gw), Some(cur)) = (&self.egress_gateway_cell, &self.current_cell_id)
            && gw == cur
        {
            return false;
        }
        let mut seen_paths = BTreeSet::new();
        let mut seen_volumes = BTreeSet::new();
        for mount in &self.shared_mounts {
            if !mount.valid()
                || !seen_paths.insert(mount.mount_path.as_str())
                || !seen_volumes.insert(mount.volume_id.as_str())
            {
                return false;
            }
        }
        true
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressAuthMode {
    PortalOidc,
    TeamOnly,
    Public,
    Mtls,
}

impl IngressAuthMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PortalOidc => "portal_oidc",
            Self::TeamOnly => "team_only",
            Self::Public => "public",
            Self::Mtls => "mtls",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "portal_oidc" => Some(Self::PortalOidc),
            "team_only" => Some(Self::TeamOnly),
            "public" => Some(Self::Public),
            "mtls" => Some(Self::Mtls),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IngressTlsMode {
    AutoAcme,
    InternalCa,
    Passthrough,
}

impl IngressTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AutoAcme => "auto_acme",
            Self::InternalCa => "internal_ca",
            Self::Passthrough => "passthrough",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "auto_acme" => Some(Self::AutoAcme),
            "internal_ca" => Some(Self::InternalCa),
            "passthrough" => Some(Self::Passthrough),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRoute {
    pub id: String,
    pub hostname: String,
    pub path_prefix: String,
    pub project_id: String,
    pub owner: String,
    pub target_service_id: String,
    pub target_port: u16,
    pub websocket: bool,
    pub tls_mode: IngressTlsMode,
    pub auth_mode: IngressAuthMode,
    pub allowed_teams: Vec<String>,
    pub enabled: bool,
    pub updated_at: u64,
}

impl IngressRoute {
    pub fn valid(&self) -> bool {
        if !valid_resource_id(&self.id)
            || !valid_hostname(&self.hostname)
            || !valid_path_prefix(&self.path_prefix)
            || !valid_resource_id(&self.project_id)
            || !label(&self.owner)
            || !valid_resource_id(&self.target_service_id)
            || self.target_port == 0
            || self.allowed_teams.len() > MAX_ALLOWED_TEAMS
            || !(1..=MAX).contains(&self.updated_at)
        {
            return false;
        }
        match self.auth_mode {
            IngressAuthMode::TeamOnly if self.allowed_teams.is_empty() => return false,
            IngressAuthMode::Public if !self.allowed_teams.is_empty() => return false,
            _ => {}
        }
        let mut seen = BTreeSet::new();
        for team in &self.allowed_teams {
            if !label(team) || !seen.insert(team.as_str()) {
                return false;
            }
        }
        true
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcileAction {
    Noop,
    Start,
    Restart { backoff_seconds: u32 },
    Stop,
    MarkHealthy,
    MarkUnhealthy,
    MarkCrashLoop,
    AwaitHostRecovery,
}

/// Deterministic exponential backoff capped at 300 seconds:
/// 0 -> 5, 1 -> 10, 2 -> 20, 3 -> 40, 4 -> 80, 5 -> 160, >= 6 -> 300.
pub fn next_backoff_seconds(restart_count: u32) -> u32 {
    let shift = restart_count.min(6);
    (5u32 << shift).min(MAX_BACKOFF_SECONDS)
}

/// Pure reconciliation decision for a long-running service given current host
/// availability, observed runtime state, and optional latest health probe result.
pub fn plan_reconcile(
    service: &LongRunningService,
    host_online: bool,
    observed_running: bool,
    probe_healthy: Option<bool>,
) -> ReconcileAction {
    if !service.desired_running {
        return if observed_running {
            ReconcileAction::Stop
        } else {
            ReconcileAction::Noop
        };
    }

    if !host_online {
        return if service.auto_recover_on_reboot {
            ReconcileAction::AwaitHostRecovery
        } else if service.health != ServiceHealth::Unhealthy {
            ReconcileAction::MarkUnhealthy
        } else {
            ReconcileAction::Noop
        };
    }

    if !observed_running {
        if service.current_cell_id.is_none() && service.restart_count == 0 {
            return ReconcileAction::Start;
        }
        return match service.restart_policy {
            RestartPolicy::Never => {
                if service.auto_recover_on_reboot && service.health == ServiceHealth::Starting {
                    ReconcileAction::Start
                } else {
                    ReconcileAction::Noop
                }
            }
            RestartPolicy::OnFailure
                if service.health == ServiceHealth::Stopped && !service.auto_recover_on_reboot =>
            {
                ReconcileAction::Noop
            }
            RestartPolicy::Always | RestartPolicy::OnFailure => {
                if service.restart_count >= CRASH_LOOP_THRESHOLD
                    && service.health != ServiceHealth::CrashLoopBackoff
                {
                    ReconcileAction::MarkCrashLoop
                } else {
                    ReconcileAction::Restart {
                        backoff_seconds: next_backoff_seconds(service.restart_count),
                    }
                }
            }
        };
    }

    // Desired running, host online, and instance observed running.
    if service.health_probe.is_none() {
        return if service.health != ServiceHealth::Healthy {
            ReconcileAction::MarkHealthy
        } else {
            ReconcileAction::Noop
        };
    }

    match probe_healthy {
        Some(true) => {
            if service.health != ServiceHealth::Healthy {
                ReconcileAction::MarkHealthy
            } else {
                ReconcileAction::Noop
            }
        }
        Some(false) => match service.health {
            ServiceHealth::Unhealthy => match service.restart_policy {
                RestartPolicy::Never => ReconcileAction::Noop,
                RestartPolicy::Always | RestartPolicy::OnFailure => {
                    if service.restart_count >= CRASH_LOOP_THRESHOLD {
                        ReconcileAction::MarkCrashLoop
                    } else {
                        ReconcileAction::Restart {
                            backoff_seconds: next_backoff_seconds(service.restart_count),
                        }
                    }
                }
            },
            ServiceHealth::CrashLoopBackoff => match service.restart_policy {
                RestartPolicy::Never => ReconcileAction::Noop,
                RestartPolicy::Always | RestartPolicy::OnFailure => ReconcileAction::Restart {
                    backoff_seconds: next_backoff_seconds(service.restart_count),
                },
            },
            ServiceHealth::Starting | ServiceHealth::Healthy | ServiceHealth::Stopped => {
                ReconcileAction::MarkUnhealthy
            }
        },
        None => ReconcileAction::Noop,
    }
}

/// Ensures tenant ingress hostnames only bind strict subdomains under
/// operator-approved base domains (e.g., `*.cells.bitop.dev` or `home.arpa`).
/// Rejects apex binding, wildcards, suffix spoofing, and empty allowlists.
pub fn validate_route_hostname<S: AsRef<str>>(hostname: &str, allowed_base_domains: &[S]) -> bool {
    if !valid_hostname(hostname) || allowed_base_domains.is_empty() {
        return false;
    }
    allowed_base_domains.iter().any(|raw| {
        let entry = raw.as_ref();
        let base = entry.strip_prefix("*.").unwrap_or(entry);
        if !valid_hostname(base) || hostname.len() <= base.len() + 1 {
            return false;
        }
        hostname
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cell(ch: char) -> String {
        format!("c-{}", ch.to_string().repeat(32))
    }

    fn sample_probe() -> HealthProbe {
        HealthProbe {
            protocol: "http".into(),
            port: 8080,
            path: Some("/healthz".into()),
            interval_seconds: 15,
            timeout_seconds: 5,
            failure_threshold: 3,
        }
    }

    fn sample_service() -> LongRunningService {
        LongRunningService {
            id: "svc-api-01".into(),
            name: "api".into(),
            project_id: "proj-core".into(),
            owner: "alice".into(),
            team_id: Some("platform".into()),
            runtime: "microvm".into(),
            image_id: "ubuntu:24.04".into(),
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 16,
            restart_policy: RestartPolicy::Always,
            desired_running: true,
            auto_recover_on_reboot: true,
            health_probe: Some(sample_probe()),
            shared_mounts: vec![SharedMount {
                volume_id: "vol-data-01".into(),
                mount_path: "/var/lib/app".into(),
                read_only: false,
                rwx_shared: true,
            }],
            egress_gateway_cell: Some(sample_cell('a')),
            current_cell_id: Some(sample_cell('b')),
            host: Some("coder-01".into()),
            health: ServiceHealth::Healthy,
            restart_count: 0,
            backoff_seconds: 0,
            updated_at: 1_700_000_000,
        }
    }

    fn sample_route() -> IngressRoute {
        IngressRoute {
            id: "rt-api-01".into(),
            hostname: "api.cells.bitop.dev".into(),
            path_prefix: "/v1".into(),
            project_id: "proj-core".into(),
            owner: "alice".into(),
            target_service_id: "svc-api-01".into(),
            target_port: 8080,
            websocket: true,
            tls_mode: IngressTlsMode::AutoAcme,
            auth_mode: IngressAuthMode::TeamOnly,
            allowed_teams: vec!["platform".into()],
            enabled: true,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn canonical_json_roundtrip_and_strict_rejection() {
        let svc = sample_service();
        assert!(svc.valid());
        let bytes = serde_json::to_vec(&svc).unwrap();
        assert_eq!(LongRunningService::parse(&bytes), Some(svc.clone()));

        // Unknown field rejected.
        let mut with_extra: serde_json::Value = serde_json::to_value(&svc).unwrap();
        with_extra["extra"] = serde_json::json!(true);
        assert!(LongRunningService::parse(&serde_json::to_vec(&with_extra).unwrap()).is_none());

        // Duplicate key rejected.
        let raw = String::from_utf8(bytes).unwrap();
        let dup = raw.replacen(r#""vcpu":2"#, r#""vcpu":2,"vcpu":4"#, 1);
        assert!(LongRunningService::parse(dup.as_bytes()).is_none());

        // Non-object rejected.
        assert!(LongRunningService::parse(b"[]").is_none());

        // Ingress route canonical roundtrip and strict rejection.
        let route = sample_route();
        assert!(route.valid());
        let route_bytes = serde_json::to_vec(&route).unwrap();
        assert_eq!(IngressRoute::parse(&route_bytes), Some(route.clone()));
        let mut route_extra: serde_json::Value = serde_json::to_value(&route).unwrap();
        route_extra["injected"] = serde_json::json!(1);
        assert!(IngressRoute::parse(&serde_json::to_vec(&route_extra).unwrap()).is_none());
    }

    #[test]
    fn health_probe_validation_enforces_protocol_and_bounds() {
        let mut http = sample_probe();
        assert!(http.valid());
        http.path = None;
        assert!(!http.valid(), "http probe requires path");
        http.path = Some("healthz".into());
        assert!(!http.valid(), "http path must start with /");
        http.path = Some("/../etc/passwd".into());
        assert!(!http.valid(), "http path rejects traversal");
        http.path = Some("/healthz".into());

        let mut tcp = HealthProbe {
            protocol: "tcp".into(),
            port: 5432,
            path: None,
            interval_seconds: 10,
            timeout_seconds: 5,
            failure_threshold: 3,
        };
        assert!(tcp.valid());
        tcp.path = Some("/".into());
        assert!(!tcp.valid(), "tcp probe must have path: None");
        tcp.path = None;

        tcp.port = 0;
        assert!(!tcp.valid());
        tcp.port = 5432;

        tcp.interval_seconds = 4;
        assert!(!tcp.valid());
        tcp.interval_seconds = 301;
        assert!(!tcp.valid());
        tcp.interval_seconds = 10;

        tcp.timeout_seconds = 0;
        assert!(!tcp.valid());
        tcp.timeout_seconds = 11;
        assert!(!tcp.valid(), "timeout must be <= interval");
        tcp.timeout_seconds = 31;
        assert!(!tcp.valid());
        tcp.timeout_seconds = 5;

        tcp.failure_threshold = 0;
        assert!(!tcp.valid());
        tcp.failure_threshold = 21;
        assert!(!tcp.valid());
        tcp.failure_threshold = 3;

        tcp.protocol = "udp".into();
        assert!(!tcp.valid());
    }

    #[test]
    fn shared_mount_confinement_blocks_unsafe_paths_and_duplicates() {
        for good in ["/data", "/var/lib/postgres", "/mnt/shared-rwx"] {
            let m = SharedMount {
                volume_id: "vol-01".into(),
                mount_path: good.into(),
                read_only: false,
                rwx_shared: true,
            };
            assert!(m.valid(), "expected valid mount path {good}");
        }

        for bad in [
            "/",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/null",
            "relative/path",
            "/data/",
            "/data//sub",
            "/data/..",
            "/data/../etc",
            "/data/./sub",
            "/data with space",
            "/data\nline",
            "/data\\win",
            "",
        ] {
            let m = SharedMount {
                volume_id: "vol-01".into(),
                mount_path: bad.into(),
                read_only: true,
                rwx_shared: false,
            };
            assert!(!m.valid(), "expected mount path to be rejected: {bad:?}");
        }

        // Duplicate mount paths or duplicate volume IDs rejected on service.
        let mut svc = sample_service();
        svc.shared_mounts.push(SharedMount {
            volume_id: "vol-data-02".into(),
            mount_path: "/var/lib/app".into(),
            read_only: true,
            rwx_shared: false,
        });
        assert!(!svc.valid(), "duplicate mount_path must fail");

        svc.shared_mounts[1].mount_path = "/var/lib/other".into();
        svc.shared_mounts[1].volume_id = "vol-data-01".into();
        assert!(!svc.valid(), "duplicate volume_id must fail");

        // Self-referential egress gateway cell rejected.
        let mut self_gw = sample_service();
        self_gw.egress_gateway_cell = self_gw.current_cell_id.clone();
        assert!(!self_gw.valid());
    }

    #[test]
    fn exponential_capped_backoff_progression() {
        assert_eq!(next_backoff_seconds(0), 5);
        assert_eq!(next_backoff_seconds(1), 10);
        assert_eq!(next_backoff_seconds(2), 20);
        assert_eq!(next_backoff_seconds(3), 40);
        assert_eq!(next_backoff_seconds(4), 80);
        assert_eq!(next_backoff_seconds(5), 160);
        assert_eq!(next_backoff_seconds(6), 300);
        assert_eq!(next_backoff_seconds(100), 300);
        assert_eq!(next_backoff_seconds(u32::MAX), 300);
    }

    #[test]
    fn reconcile_covers_start_stop_reboot_probes_and_crash_loop() {
        let mut svc = sample_service();

        // Desired stopped: stop running cell, noop when already stopped.
        svc.desired_running = false;
        assert_eq!(
            plan_reconcile(&svc, true, true, None),
            ReconcileAction::Stop
        );
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::Noop
        );

        // Fresh initial launch -> Start.
        svc.desired_running = true;
        svc.current_cell_id = None;
        svc.restart_count = 0;
        svc.health = ServiceHealth::Starting;
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::Start
        );

        // Host offline during reboot: AwaitHostRecovery when auto_recover_on_reboot=true.
        svc.current_cell_id = Some(sample_cell('b'));
        svc.health = ServiceHealth::Healthy;
        svc.auto_recover_on_reboot = true;
        assert_eq!(
            plan_reconcile(&svc, false, false, None),
            ReconcileAction::AwaitHostRecovery
        );
        // Host offline with auto_recover_on_reboot=false -> MarkUnhealthy, then Noop.
        svc.auto_recover_on_reboot = false;
        assert_eq!(
            plan_reconcile(&svc, false, false, None),
            ReconcileAction::MarkUnhealthy
        );
        svc.health = ServiceHealth::Unhealthy;
        assert_eq!(
            plan_reconcile(&svc, false, false, None),
            ReconcileAction::Noop
        );

        // Host comes back online after reboot -> Restart with backoff 5s.
        svc.auto_recover_on_reboot = true;
        svc.health = ServiceHealth::Healthy;
        svc.restart_count = 0;
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::Restart { backoff_seconds: 5 }
        );

        // Crash loop threshold triggers MarkCrashLoop, then retries with capped backoff.
        svc.restart_count = CRASH_LOOP_THRESHOLD;
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::MarkCrashLoop
        );
        svc.health = ServiceHealth::CrashLoopBackoff;
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::Restart {
                backoff_seconds: 160
            }
        );

        // RestartPolicy::Never does not restart exited cell.
        svc.restart_policy = RestartPolicy::Never;
        svc.health = ServiceHealth::Unhealthy;
        assert_eq!(
            plan_reconcile(&svc, true, false, None),
            ReconcileAction::Noop
        );

        // Running with health probe transitions.
        svc.restart_policy = RestartPolicy::OnFailure;
        svc.restart_count = 1;
        svc.health = ServiceHealth::Starting;
        assert_eq!(
            plan_reconcile(&svc, true, true, None),
            ReconcileAction::Noop
        );
        assert_eq!(
            plan_reconcile(&svc, true, true, Some(true)),
            ReconcileAction::MarkHealthy
        );
        svc.health = ServiceHealth::Healthy;
        assert_eq!(
            plan_reconcile(&svc, true, true, Some(true)),
            ReconcileAction::Noop
        );
        assert_eq!(
            plan_reconcile(&svc, true, true, Some(false)),
            ReconcileAction::MarkUnhealthy
        );
        svc.health = ServiceHealth::Unhealthy;
        assert_eq!(
            plan_reconcile(&svc, true, true, Some(false)),
            ReconcileAction::Restart {
                backoff_seconds: 10
            }
        );
    }

    #[test]
    fn hostname_and_domain_policy_enforcement() {
        let allowed = ["*.cells.bitop.dev", "home.arpa"];

        // Valid subdomains under allowed bases.
        assert!(validate_route_hostname("app.cells.bitop.dev", &allowed));
        assert!(validate_route_hostname(
            "api.team-a.cells.bitop.dev",
            &allowed
        ));
        assert!(validate_route_hostname("dash.home.arpa", &allowed));

        // Rejected: apex binding, wildcards, suffix spoofing, wrong base,
        // uppercase, scheme, port, whitespace, IP literal, empty allowlist.
        for bad in [
            "cells.bitop.dev",
            "home.arpa",
            "*.cells.bitop.dev",
            "evil-cells.bitop.dev",
            "app.other.dev",
            "App.cells.bitop.dev",
            "https://app.cells.bitop.dev",
            "app.cells.bitop.dev:443",
            "app .cells.bitop.dev",
            "app.cells.bitop.dev.",
            ".app.cells.bitop.dev",
            "-app.cells.bitop.dev",
            "app-.cells.bitop.dev",
            "127.0.0.1",
            "localhost",
        ] {
            assert!(
                !validate_route_hostname(bad, &allowed),
                "expected hostname rejected: {bad}"
            );
        }
        assert!(!validate_route_hostname::<&str>("app.cells.bitop.dev", &[]));

        // Route auth_mode / allowed_teams invariants.
        let mut route = sample_route();
        route.auth_mode = IngressAuthMode::TeamOnly;
        route.allowed_teams.clear();
        assert!(!route.valid(), "team_only requires non-empty allowed_teams");

        route.auth_mode = IngressAuthMode::Public;
        route.allowed_teams = vec!["platform".into()];
        assert!(!route.valid(), "public must not list allowed_teams");
        route.allowed_teams.clear();
        assert!(route.valid());
    }
}
