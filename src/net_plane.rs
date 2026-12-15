//! Unified networking policies, WireGuard topologies, project meshes,
//! alert rule thresholds, and backup status contracts (RC65).
//! Control-plane metadata only: never guest commands, traffic payloads, or secrets.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX_ID_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_DESC_LEN: usize = 512;
pub const MAX_DOMAINS: usize = 256;
pub const MAX_CIDRS: usize = 128;
pub const MAX_PORTS: usize = 64;
pub const MAX_ALLOWED_IPS: usize = 64;
pub const MAX_MEMBER_CELLS: usize = 256;
pub const MAX_MESH_RULES: usize = 512;

fn default_allowed_ports() -> Vec<u16> {
    vec![443]
}

const fn default_block_private_cidrs() -> bool {
    true
}

/// Canonical identifier for policies, hosts, projects, teams, rules, and backups.
/// 1..=64 ASCII lowercase alphanumeric, `-`, or `_`; must start and end with `[a-z0-9]`.
pub fn valid_net_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

pub fn valid_optional_text(value: &str, max_len: usize) -> bool {
    value.len() <= max_len && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

pub fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn valid_fqdn(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.starts_with('.') || host.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    if !labels.iter().all(|l| valid_dns_label(l)) {
        return false;
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().any(|b| b.is_ascii_lowercase())
}

/// Validates a canonical DNS hostname (`api.example.com`) or leftmost wildcard
/// (`*.example.com`). Rejects bare `*`, single-label wildcards (`*.com`),
/// uppercase, whitespace, control characters, schemes, paths, and ports.
pub fn valid_domain_pattern(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 255 {
        return false;
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        if rest.contains('*') {
            return false;
        }
        valid_fqdn(rest)
    } else if pattern.contains('*') {
        false
    } else {
        valid_fqdn(pattern)
    }
}

/// Parses a strict canonical IPv4 or IPv6 CIDR string (e.g. `198.51.100.0/24`, `2001:db8::/32`).
pub fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    if prefix_str.contains('/') || ip_str.is_empty() || prefix_str.is_empty() {
        return None;
    }
    let ip: IpAddr = ip_str.parse().ok()?;
    if ip.to_string() != ip_str {
        return None;
    }
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix.to_string() != prefix_str {
        return None;
    }
    let max_prefix = match ip {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    (prefix <= max_prefix).then_some((ip, prefix))
}

pub fn valid_cidr(cidr: &str) -> bool {
    parse_cidr(cidr).is_some()
}

pub fn valid_ip(value: &str) -> bool {
    value
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.to_string() == value)
}

fn b64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Validates a canonical 44-character standard base64 Curve25519 WireGuard
/// public key (32 bytes encoded as 43 base64 characters + `=`, with zero
/// trailing padding bits).
pub fn valid_wg_public_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return false;
    }
    for &b in &bytes[..42] {
        if b64_value(b).is_none() {
            return false;
        }
    }
    // 32 bytes = 256 bits = 42 * 6 + 4 bits; the low 2 bits of char 42 must be 0.
    b64_value(bytes[42]).is_some_and(|v| v & 0b11 == 0)
}

/// Validates a WireGuard endpoint in `host:port`, `ipv4:port`, or `[ipv6]:port` form.
pub fn valid_endpoint(endpoint: &str) -> bool {
    if endpoint.is_empty() || endpoint.len() > 260 {
        return false;
    }
    let (host, port_str) = if let Some(rest) = endpoint.strip_prefix('[') {
        let Some((v6, port_part)) = rest.split_once("]:") else {
            return false;
        };
        let Ok(ip) = v6.parse::<Ipv6Addr>() else {
            return false;
        };
        if ip.to_string() != v6 {
            return false;
        }
        (v6, port_part)
    } else {
        let Some((h, port_part)) = endpoint.rsplit_once(':') else {
            return false;
        };
        let is_v4 = h.parse::<Ipv4Addr>().is_ok_and(|ip| ip.to_string() == h);
        if !is_v4 && !valid_fqdn(h) {
            return false;
        }
        (h, port_part)
    };
    if host.is_empty() {
        return false;
    }
    port_str
        .parse::<u16>()
        .ok()
        .is_some_and(|p| p > 0 && p.to_string() == port_str)
}

fn valid_mesh_protocol(protocol: &str) -> bool {
    matches!(protocol, "tcp" | "udp" | "http" | "https")
}

fn no_duplicates<T: Ord>(items: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    items.iter().all(|item| seen.insert(item))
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
    // Decode into the typed struct first so serde rejects unknown fields and
    // duplicate keys before serde_json::Value could collapse them.
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let canonical = serde_json::to_value(&parsed).ok()?;
    let (Some(wire_map), Some(canon_map)) = (wire.as_object(), canonical.as_object()) else {
        return None;
    };
    wire_map
        .iter()
        .all(|(k, v)| canon_map.get(k).is_some_and(|cv| cv == v))
        .then_some(parsed)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressMode {
    DenyAll,
    Allowlist,
    ProxyOnly,
}

impl EgressMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DenyAll => "deny_all",
            Self::Allowlist => "allowlist",
            Self::ProxyOnly => "proxy_only",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "deny_all" => Some(Self::DenyAll),
            "allowlist" => Some(Self::Allowlist),
            "proxy_only" => Some(Self::ProxyOnly),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EgressPolicy {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mode: EgressMode,
    pub allowed_domains: Vec<String>,
    pub allowed_cidrs: Vec<String>,
    #[serde(default = "default_allowed_ports")]
    pub allowed_ports: Vec<u16>,
    #[serde(default = "default_block_private_cidrs")]
    pub block_private_cidrs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub updated_at: u64,
}

impl EgressPolicy {
    pub fn valid(&self) -> bool {
        valid_net_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_optional_text(&self.description, MAX_DESC_LEN)
            && self.allowed_domains.len() <= MAX_DOMAINS
            && self.allowed_domains.iter().all(|d| valid_domain_pattern(d))
            && no_duplicates(&self.allowed_domains)
            && self.allowed_cidrs.len() <= MAX_CIDRS
            && self.allowed_cidrs.iter().all(|c| valid_cidr(c))
            && no_duplicates(&self.allowed_cidrs)
            && self.allowed_ports.len() <= MAX_PORTS
            && self.allowed_ports.iter().all(|&p| p > 0)
            && no_duplicates(&self.allowed_ports)
            && self.proxy_profile.as_deref().is_none_or(valid_net_id)
            && self.team_id.as_deref().is_none_or(valid_net_id)
            && self.updated_at <= MAX
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WgPeerStatus {
    Healthy,
    Degraded,
    Pending,
    Offline,
}

impl WgPeerStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Pending => "pending",
            Self::Offline => "offline",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "healthy" => Some(Self::Healthy),
            "degraded" => Some(Self::Degraded),
            "pending" => Some(Self::Pending),
            "offline" => Some(Self::Offline),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WgPeer {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    pub mesh_ip: String,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_handshake_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
    pub direct_routing_enabled: bool,
    pub status: WgPeerStatus,
    pub updated_at: u64,
}

impl WgPeer {
    pub fn valid(&self) -> bool {
        valid_net_id(&self.host)
            && valid_net_id(&self.region)
            && valid_net_id(&self.zone)
            && valid_net_id(&self.pool)
            && valid_wg_public_key(&self.public_key)
            && self.endpoint.as_deref().is_none_or(valid_endpoint)
            && valid_ip(&self.mesh_ip)
            && self.allowed_ips.len() <= MAX_ALLOWED_IPS
            && self.allowed_ips.iter().all(|c| valid_cidr(c))
            && no_duplicates(&self.allowed_ips)
            && self.last_handshake_at.is_none_or(|t| t <= MAX)
            && self.updated_at <= MAX
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MeshTransport {
    Local,
    Wireguard,
    ControllerRelay,
}

impl MeshTransport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Wireguard => "wireguard",
            Self::ControllerRelay => "controller_relay",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "wireguard" => Some(Self::Wireguard),
            "controller_relay" => Some(Self::ControllerRelay),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectMeshRule {
    pub from_cell: String,
    pub to_cell: String,
    pub port: u16,
    pub protocol: String,
    pub active_streams: u32,
    pub transport: MeshTransport,
}

impl ProjectMeshRule {
    pub fn valid(&self) -> bool {
        valid_net_id(&self.from_cell)
            && valid_net_id(&self.to_cell)
            && self.from_cell != self.to_cell
            && self.port > 0
            && valid_mesh_protocol(&self.protocol)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectMeshSummary {
    pub project_id: String,
    pub name: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub member_cells: Vec<String>,
    pub rules: Vec<ProjectMeshRule>,
    pub total_streams: u64,
    pub updated_at: u64,
}

impl ProjectMeshSummary {
    pub fn valid(&self) -> bool {
        valid_net_id(&self.project_id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_net_id(&self.owner)
            && self.team_id.as_deref().is_none_or(valid_net_id)
            && self.member_cells.len() <= MAX_MEMBER_CELLS
            && self.member_cells.iter().all(|c| valid_net_id(c))
            && no_duplicates(&self.member_cells)
            && self.rules.len() <= MAX_MESH_RULES
            && self.rules.iter().all(ProjectMeshRule::valid)
            && self.total_streams <= MAX
            && self.updated_at <= MAX
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AlertRuleConfig {
    pub id: String,
    pub category: String,
    pub warn_percent: u8,
    pub critical_percent: u8,
    pub enabled: bool,
    pub updated_at: u64,
}

impl AlertRuleConfig {
    pub fn valid(&self) -> bool {
        valid_net_id(&self.id)
            && valid_net_id(&self.category)
            && self.warn_percent > 0
            && self.warn_percent < self.critical_percent
            && self.critical_percent <= 100
            && self.updated_at <= MAX
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum BackupTarget {
    #[serde(rename = "local")]
    Local,
    #[serde(rename = "offsite-s3")]
    OffsiteS3,
    #[serde(rename = "offsite-fs")]
    OffsiteFs,
}

impl BackupTarget {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::OffsiteS3 => "offsite-s3",
            Self::OffsiteFs => "offsite-fs",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local" => Some(Self::Local),
            "offsite-s3" => Some(Self::OffsiteS3),
            "offsite-fs" => Some(Self::OffsiteFs),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupState {
    Verified,
    Failed,
    Running,
}

impl BackupState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::Running => "running",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "verified" => Some(Self::Verified),
            "failed" => Some(Self::Failed),
            "running" => Some(Self::Running),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BackupStatusRecord {
    pub backup_id: String,
    pub target: BackupTarget,
    pub state: BackupState,
    pub size_bytes: u64,
    pub operations_count: u64,
    pub completed_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<u64>,
    pub manifest_sha256: String,
}

impl BackupStatusRecord {
    pub fn valid(&self) -> bool {
        let verified_matches = (self.state == BackupState::Verified) == self.verified_at.is_some();
        valid_net_id(&self.backup_id)
            && self.size_bytes <= MAX
            && self.operations_count <= MAX
            && self.completed_at <= MAX
            && self.verified_at.is_none_or(|t| t <= MAX)
            && verified_matches
            && valid_sha256(&self.manifest_sha256)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EgressDecision {
    Allow,
    DenyInvalidPolicy,
    DenyInvalidDestination,
    DenyModeDenyAll,
    DenyProxyRequired,
    DenyPrivateCidr,
    DenyPortNotAllowed,
    DenyNotInAllowlist,
}

impl EgressDecision {
    pub fn is_allowed(self) -> bool {
        self == Self::Allow
    }
}

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        // RFC 6598 shared address space (100.64.0.0/10)
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // "This network" (0.0.0.0/8) and reserved (240.0.0.0/4)
        || octets[0] == 0
        || octets[0] >= 240
}

/// Returns true for RFC1918, loopback, link-local (including cloud IMDS),
/// CGNAT, unspecified, multicast, IPv6 ULA (`fc00::/7`), IPv6 link-local
/// (`fe80::/10`), and IPv4-mapped IPv6 addresses pointing at private IPv4 space.
pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_ipv4(mapped);
            }
            let segments = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // ULA fc00::/7
                || (segments[0] & 0xfe00) == 0xfc00
                // Link-local fe80::/10
                || (segments[0] & 0xffc0) == 0xfe80
        }
    }
}

fn ip_in_cidr(ip: IpAddr, network: IpAddr, prefix: u8) -> bool {
    match (ip, network) {
        (IpAddr::V4(ip4), IpAddr::V4(net4)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - u32::from(prefix));
            (u32::from(ip4) & mask) == (u32::from(net4) & mask)
        }
        (IpAddr::V6(ip6), IpAddr::V6(net6)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - u32::from(prefix));
            (u128::from(ip6) & mask) == (u128::from(net6) & mask)
        }
        _ => false,
    }
}

fn domain_matches(pattern: &str, host_lower: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix('*') {
        // suffix starts with '.', e.g. ".github.com".
        // Matches subdomains (api.github.com, a.b.github.com) but not apex (github.com)
        // or unrelated suffixes (evil-github.com).
        host_lower
            .strip_suffix(suffix)
            .is_some_and(|prefix| !prefix.is_empty())
    } else {
        pattern == host_lower
    }
}

/// Pure, fail-closed egress destination evaluator.
///
/// Enforces:
/// 1. Valid policy and non-zero port / well-formed host or IP.
/// 2. Mode gate (`deny_all` always denies; `proxy_only` denies direct egress).
/// 3. Overriding private-CIDR / loopback / link-local / ULA / localhost block
///    whenever `policy.block_private_cidrs` is true.
/// 4. Strict port allowlist check.
/// 5. Exact CIDR match for IP literals, or exact/wildcard domain match for DNS hostnames.
pub fn evaluate_egress_destination(
    policy: &EgressPolicy,
    host_or_ip: &str,
    port: u16,
) -> EgressDecision {
    if !policy.valid() {
        return EgressDecision::DenyInvalidPolicy;
    }
    if port == 0
        || host_or_ip.is_empty()
        || host_or_ip.len() > 253
        || host_or_ip
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@'))
    {
        return EgressDecision::DenyInvalidDestination;
    }

    match policy.mode {
        EgressMode::DenyAll => return EgressDecision::DenyModeDenyAll,
        EgressMode::ProxyOnly => return EgressDecision::DenyProxyRequired,
        EgressMode::Allowlist => {}
    }

    if let Ok(ip) = host_or_ip.parse::<IpAddr>() {
        if policy.block_private_cidrs && is_private_ip(ip) {
            return EgressDecision::DenyPrivateCidr;
        }
        if !policy.allowed_ports.contains(&port) {
            return EgressDecision::DenyPortNotAllowed;
        }
        for cidr in &policy.allowed_cidrs {
            if let Some((net, prefix)) = parse_cidr(cidr)
                && ip_in_cidr(ip, net, prefix)
            {
                return EgressDecision::Allow;
            }
        }
        return EgressDecision::DenyNotInAllowlist;
    }

    let host_lower = host_or_ip.to_ascii_lowercase();
    if policy.block_private_cidrs
        && (host_lower == "localhost" || host_lower.ends_with(".localhost"))
    {
        return EgressDecision::DenyPrivateCidr;
    }
    if !valid_fqdn(&host_lower) {
        return EgressDecision::DenyInvalidDestination;
    }
    if !policy.allowed_ports.contains(&port) {
        return EgressDecision::DenyPortNotAllowed;
    }
    if policy
        .allowed_domains
        .iter()
        .any(|pat| domain_matches(pat, &host_lower))
    {
        EgressDecision::Allow
    } else {
        EgressDecision::DenyNotInAllowlist
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> EgressPolicy {
        EgressPolicy {
            id: "egress-default".into(),
            name: "Default Allowlist".into(),
            description: "Standard HTTPS egress for build cells".into(),
            mode: EgressMode::Allowlist,
            allowed_domains: vec!["github.com".into(), "*.npmjs.org".into()],
            allowed_cidrs: vec!["198.51.100.0/24".into(), "2001:db8::/32".into()],
            allowed_ports: vec![443],
            block_private_cidrs: true,
            proxy_profile: None,
            team_id: Some("team-alpha".into()),
            updated_at: 1_700_000_000,
        }
    }

    fn sample_wg_key() -> String {
        // 42 'A's + 'A' (val 0, low 2 bits = 0) + '=' -> valid 32-byte base64
        format!("{}=", "A".repeat(43))
    }

    fn sample_wg_peer() -> WgPeer {
        WgPeer {
            host: "coder-01".into(),
            region: "us-east".into(),
            zone: "us-east-1a".into(),
            pool: "general".into(),
            public_key: sample_wg_key(),
            endpoint: Some("203.0.113.10:51820".into()),
            mesh_ip: "10.100.0.1".into(),
            allowed_ips: vec!["10.100.0.1/32".into(), "fd00:10::/64".into()],
            last_handshake_at: Some(1_700_000_000),
            rtt_ms: Some(12),
            direct_routing_enabled: true,
            status: WgPeerStatus::Healthy,
            updated_at: 1_700_000_000,
        }
    }

    #[test]
    fn egress_policy_defaults_and_strict_json_parsing() {
        let minimal = br#"{
            "id": "p-default",
            "name": "Minimal",
            "description": "",
            "mode": "allowlist",
            "allowed_domains": ["github.com"],
            "allowed_cidrs": [],
            "updated_at": 100
        }"#;
        let parsed = EgressPolicy::parse(minimal).expect("valid policy with defaults");
        assert_eq!(parsed.allowed_ports, vec![443]);
        assert!(parsed.block_private_cidrs);
        assert_eq!(parsed.proxy_profile, None);
        assert_eq!(parsed.team_id, None);

        // Full canonical round-trip succeeds.
        let encoded = serde_json::to_vec(&parsed).unwrap();
        assert_eq!(EgressPolicy::parse(&encoded), Some(parsed));

        // Unknown field rejected.
        let unknown = br#"{
            "id": "p-default",
            "name": "Minimal",
            "description": "",
            "mode": "allowlist",
            "allowed_domains": [],
            "allowed_cidrs": [],
            "updated_at": 100,
            "extra": true
        }"#;
        assert!(EgressPolicy::parse(unknown).is_none());

        // Duplicate key rejected.
        let dup = br#"{
            "id": "p-default",
            "name": "A",
            "name": "B",
            "description": "",
            "mode": "deny_all",
            "allowed_domains": [],
            "allowed_cidrs": [],
            "updated_at": 100
        }"#;
        assert!(EgressPolicy::parse(dup).is_none());

        // Explicit null for skipped Option rejected.
        let explicit_null = br#"{
            "id": "p-default",
            "name": "Minimal",
            "description": "",
            "mode": "deny_all",
            "allowed_domains": [],
            "allowed_cidrs": [],
            "team_id": null,
            "updated_at": 100
        }"#;
        assert!(EgressPolicy::parse(explicit_null).is_none());
    }

    #[test]
    fn domain_pattern_validation_is_strict() {
        for ok in [
            "github.com",
            "api.github.com",
            "*.github.com",
            "*.sub.example.co.uk",
            "a-1.b-2.io",
        ] {
            assert!(valid_domain_pattern(ok), "expected valid: {ok}");
        }
        for bad in [
            "",
            "*",
            "*.",
            "*.com",
            "*.*.github.com",
            "foo*.github.com",
            "https://github.com",
            "http://github.com/path",
            "github.com:443",
            " github.com",
            "github.com\n",
            "github.com\t",
            "GITHUB.COM",
            "localhost",
            "127.0.0.1",
            "-bad.com",
            "bad-.com",
            "a..b.com",
            ".github.com",
            "github.com.",
        ] {
            assert!(!valid_domain_pattern(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn cidr_and_port_validation() {
        for ok in [
            "0.0.0.0/0",
            "198.51.100.0/24",
            "203.0.113.5/32",
            "2001:db8::/32",
            "::1/128",
        ] {
            assert!(valid_cidr(ok), "expected valid CIDR: {ok}");
        }
        for bad in [
            "",
            "198.51.100.0",
            "198.51.100.0/33",
            "198.51.100.0/-1",
            "198.51.100.0/024",
            "198.51.100.0/24/8",
            " 198.51.100.0/24",
            "2001:db8::/129",
            "not-an-ip/24",
        ] {
            assert!(!valid_cidr(bad), "expected invalid CIDR: {bad}");
        }

        let mut p = sample_policy();
        p.allowed_ports = vec![0];
        assert!(!p.valid());
        p.allowed_ports = vec![443, 443];
        assert!(!p.valid());
    }

    #[test]
    fn evaluate_egress_enforces_deny_by_default_private_blocking_wildcards_and_ports() {
        let mut policy = sample_policy();

        // Exact domain match & case-insensitive query
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "GitHub.COM", 443),
            EgressDecision::Allow
        );

        // Wildcard matches subdomains, NOT apex and NOT suffix-spoofed domain
        assert_eq!(
            evaluate_egress_destination(&policy, "registry.npmjs.org", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "a.b.npmjs.org", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "npmjs.org", 443),
            EgressDecision::DenyNotInAllowlist
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "evilnpmjs.org", 443),
            EgressDecision::DenyNotInAllowlist
        );

        // Unlisted domain denied
        assert_eq!(
            evaluate_egress_destination(&policy, "example.com", 443),
            EgressDecision::DenyNotInAllowlist
        );

        // Port enforcement
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 80),
            EgressDecision::DenyPortNotAllowed
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 0),
            EgressDecision::DenyInvalidDestination
        );

        // Public CIDR allowlist works for IPv4 and IPv6
        assert_eq!(
            evaluate_egress_destination(&policy, "198.51.100.42", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "2001:db8::abcd", 443),
            EgressDecision::Allow
        );
        assert_eq!(
            evaluate_egress_destination(&policy, "198.51.101.1", 443),
            EgressDecision::DenyNotInAllowlist
        );

        // Private / link-local / loopback / ULA / IMDS / IPv4-mapped IPv6 blocked even if 0.0.0.0/0 is allowlisted!
        policy.allowed_cidrs = vec!["0.0.0.0/0".into(), "::/0".into()];
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.10",
            "127.0.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "localhost",
            "foo.localhost",
        ] {
            assert_eq!(
                evaluate_egress_destination(&policy, private, 443),
                EgressDecision::DenyPrivateCidr,
                "expected private block for {private}"
            );
        }

        // Disabling block_private_cidrs explicitly allows allowlisted private CIDR
        policy.block_private_cidrs = false;
        assert_eq!(
            evaluate_egress_destination(&policy, "10.0.0.1", 443),
            EgressDecision::Allow
        );

        // DenyAll denies everything
        policy.mode = EgressMode::DenyAll;
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 443),
            EgressDecision::DenyModeDenyAll
        );

        // ProxyOnly denies direct egress
        policy.mode = EgressMode::ProxyOnly;
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 443),
            EgressDecision::DenyProxyRequired
        );

        // Invalid policy fails closed
        policy.mode = EgressMode::Allowlist;
        policy.allowed_domains.push("*".into());
        assert_eq!(
            evaluate_egress_destination(&policy, "github.com", 443),
            EgressDecision::DenyInvalidPolicy
        );
    }

    #[test]
    fn wg_peer_validates_pubkey_endpoint_and_mesh_ip() {
        let peer = sample_wg_peer();
        assert!(peer.valid());
        let encoded = serde_json::to_vec(&peer).unwrap();
        assert_eq!(WgPeer::parse(&encoded), Some(peer.clone()));

        // Non-canonical / wrong-length / bad-padding WireGuard keys rejected
        for bad_key in [
            "".to_string(),
            "A".repeat(44),                  // missing '='
            format!("{}=", "A".repeat(42)),  // 43 chars
            format!("{}=", "A".repeat(44)),  // 45 chars
            format!("{}b=", "A".repeat(42)), // low 2 bits non-zero ('b' = 27)
            format!("{}!=", "A".repeat(42)), // invalid base64 char
        ] {
            let mut p = peer.clone();
            p.public_key = bad_key.clone();
            assert!(!p.valid(), "expected invalid pubkey: {bad_key}");
        }

        // IPv6 bracketed and hostname endpoints accepted, malformed rejected
        for ok_ep in ["[2001:db8::1]:51820", "wg.example.com:51820"] {
            let mut p = peer.clone();
            p.endpoint = Some(ok_ep.into());
            assert!(p.valid(), "expected valid endpoint: {ok_ep}");
        }
        for bad_ep in [
            "203.0.113.10",
            "203.0.113.10:0",
            "https://wg.example.com:443",
        ] {
            let mut p = peer.clone();
            p.endpoint = Some(bad_ep.into());
            assert!(!p.valid(), "expected invalid endpoint: {bad_ep}");
        }

        let mut bad_ip = peer;
        bad_ip.mesh_ip = "not-an-ip".into();
        assert!(!bad_ip.valid());
    }

    #[test]
    fn mesh_alert_rule_and_backup_records_validate_strictly() {
        let mesh = ProjectMeshSummary {
            project_id: "proj-alpha".into(),
            name: "Alpha Mesh".into(),
            owner: "alice".into(),
            team_id: Some("team-alpha".into()),
            member_cells: vec!["cell-web".into(), "cell-db".into()],
            rules: vec![ProjectMeshRule {
                from_cell: "cell-web".into(),
                to_cell: "cell-db".into(),
                port: 5432,
                protocol: "tcp".into(),
                active_streams: 3,
                transport: MeshTransport::Wireguard,
            }],
            total_streams: 3,
            updated_at: 1_700_000_000,
        };
        assert!(mesh.valid());
        let mesh_bytes = serde_json::to_vec(&mesh).unwrap();
        assert_eq!(ProjectMeshSummary::parse(&mesh_bytes), Some(mesh.clone()));

        // Self-loop rule rejected
        let mut bad_mesh = mesh;
        bad_mesh.rules[0].to_cell = "cell-web".into();
        assert!(!bad_mesh.valid());

        // Alert rule threshold invariants: 0 < warn < critical <= 100
        let rule = AlertRuleConfig {
            id: "cpu-rule".into(),
            category: "capacity_pressure".into(),
            warn_percent: 80,
            critical_percent: 95,
            enabled: true,
            updated_at: 1_700_000_000,
        };
        assert!(rule.valid());
        let rule_bytes = serde_json::to_vec(&rule).unwrap();
        assert_eq!(AlertRuleConfig::parse(&rule_bytes), Some(rule.clone()));

        for (w, c) in [(0, 50), (80, 80), (90, 80), (80, 101)] {
            let mut r = rule.clone();
            r.warn_percent = w;
            r.critical_percent = c;
            assert!(!r.valid(), "expected invalid thresholds ({w}, {c})");
        }

        // Backup status record invariants
        let backup = BackupStatusRecord {
            backup_id: "bkp-20261215".into(),
            target: BackupTarget::OffsiteS3,
            state: BackupState::Verified,
            size_bytes: 1_048_576,
            operations_count: 42,
            completed_at: 1_700_000_000,
            verified_at: Some(1_700_000_010),
            manifest_sha256: "a".repeat(64),
        };
        assert!(backup.valid());
        let backup_bytes = serde_json::to_vec(&backup).unwrap();
        assert!(
            String::from_utf8_lossy(&backup_bytes).contains("\"offsite-s3\""),
            "target must serialize as offsite-s3"
        );
        assert_eq!(
            BackupStatusRecord::parse(&backup_bytes),
            Some(backup.clone())
        );

        // Verified without verified_at rejected; failed with verified_at rejected; bad sha256 rejected
        let mut bad_bkp = backup.clone();
        bad_bkp.verified_at = None;
        assert!(!bad_bkp.valid());

        let mut bad_bkp2 = backup.clone();
        bad_bkp2.state = BackupState::Failed;
        assert!(!bad_bkp2.valid());
        bad_bkp2.verified_at = None;
        assert!(bad_bkp2.valid());

        let mut bad_sha = backup;
        bad_sha.manifest_sha256 = "A".repeat(64);
        assert!(!bad_sha.valid());
    }
}
