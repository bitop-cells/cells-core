//! User & project Software-Defined Networks (RC95) and internal project DNS
//! (`*.cells.internal`, RC96) contracts, IPAM, nftables planner, and scoped DNS resolver.
//!
//! Pure deterministic control-plane logic: zero unsafe code, zero I/O, never secrets.

use crate::Isolation;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX_ID_LEN: usize = 64;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_RULES: usize = 512;
pub const MAX_MEMBERS_PER_HOST: usize = 253;
pub const MIN_SUBNET_SLOT: u16 = 1;
pub const MAX_SUBNET_SLOT: u16 = 4094;
pub const RESERVED_PROXY_PORT: u16 = 3128;
pub const DEFAULT_DNS_TTL_SECS: u32 = 5;
pub const MIN_DNS_TTL_SECS: u32 = 5;
pub const MAX_DNS_TTL_SECS: u32 = 15;
pub const SDN_OVERLAY_CIDR: &str = "10.96.0.0/12";
pub const DNS_ZONE_SUFFIX: &str = ".cells.internal";

const OVERLAY_BASE_U32: u32 = u32::from_be_bytes([10, 96, 0, 0]);
const OVERLAY_MASK_U32: u32 = u32::MAX << (32 - 12);

const fn default_enabled() -> bool {
    true
}

/// Canonical identifier for SDNs, owners, teams, hosts, policies, and gateway references.
/// 1..=64 ASCII lowercase alphanumeric, `-`, or `_`; must start and end with `[a-z0-9]`.
pub fn valid_sdn_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Canonical DNS-safe member or service label (`[a-z0-9]`, internal `-`, 1..=63 chars).
pub fn valid_member_name(value: &str) -> bool {
    let bytes = value.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Canonical managed Cell ID (`c-` followed by 32 lowercase hex characters).
pub fn valid_cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

/// Printable non-empty single-line text up to `max_len` bytes.
pub fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

/// Validates a strictly scoped internal DNS zone of the form `<project>.cells.internal`.
pub fn valid_dns_zone(zone: &str) -> bool {
    let Some(project) = zone.strip_suffix(DNS_ZONE_SUFFIX) else {
        return false;
    };
    !project.contains('.') && valid_member_name(project)
}

/// Validates a canonical IPv4 CIDR strictly within `10.96.0.0/12` with prefix length `/20..=/24`
/// and zeroed host bits.
pub fn valid_sdn_cidr(cidr: &str) -> bool {
    parse_ipv4_cidr(cidr).is_some_and(|(ip, prefix)| {
        if !(20..=24).contains(&prefix) {
            return false;
        }
        let raw = u32::from(ip);
        let mask = u32::MAX << (32 - u32::from(prefix));
        (raw & mask) == raw && (raw & OVERLAY_MASK_U32) == OVERLAY_BASE_U32
    })
}

/// Returns true iff `ip` lies within the `10.96.0.0/12` Cell SDN overlay.
pub fn ip_in_sdn_overlay(ip: Ipv4Addr) -> bool {
    (u32::from(ip) & OVERLAY_MASK_U32) == OVERLAY_BASE_U32
}

/// Parses a strict canonical IPv4 CIDR string (`a.b.c.d/p`).
pub fn parse_ipv4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_str, prefix_str) = cidr.split_once('/')?;
    if prefix_str.contains('/') || ip_str.is_empty() || prefix_str.is_empty() {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    if ip.to_string() != ip_str {
        return None;
    }
    let prefix: u8 = prefix_str.parse().ok()?;
    if prefix.to_string() != prefix_str || prefix > 32 {
        return None;
    }
    Some((ip, prefix))
}

fn valid_interface_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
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

/// Isolation policy for an SDN.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SdnIsolationMode {
    /// Default-deny; only explicit directed TCP/UDP rules are permitted.
    ZeroTrustDirected,
    /// Opt-in intra-SDN peer-to-peer mesh within the same SDN, still strictly
    /// isolated from other SDNs, host LAN, loopback, and cloud IMDS.
    PrivateLan,
}

impl SdnIsolationMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZeroTrustDirected => "zero_trust_directed",
            Self::PrivateLan => "private_lan",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "zero_trust_directed" => Some(Self::ZeroTrustDirected),
            "private_lan" => Some(Self::PrivateLan),
            _ => None,
        }
    }
}

/// Directed L4 allow rule between two named SDN members.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SdnRule {
    pub from_member: String,
    pub to_member: String,
    pub protocol: String,
    pub port_start: u16,
    pub port_end: u16,
}

impl SdnRule {
    pub fn valid(&self) -> bool {
        valid_member_name(&self.from_member)
            && valid_member_name(&self.to_member)
            && self.from_member != self.to_member
            && matches!(self.protocol.as_str(), "tcp" | "udp")
            && self.port_start >= 1
            && self.port_start <= self.port_end
            && !(self.port_start <= RESERVED_PROXY_PORT && RESERVED_PROXY_PORT <= self.port_end)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Software-Defined Network definition owned by a user/project.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SdnNetwork {
    pub id: String,
    pub name: String,
    pub owner: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team: Option<String>,
    pub mode: SdnIsolationMode,
    pub cidr_base: String,
    pub dns_zone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_gateway_cell: Option<String>,
    #[serde(default)]
    pub rules: Vec<SdnRule>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
}

impl SdnNetwork {
    pub fn valid(&self) -> bool {
        valid_sdn_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_sdn_id(&self.owner)
            && self.team.as_deref().is_none_or(valid_sdn_id)
            && valid_sdn_cidr(&self.cidr_base)
            && valid_dns_zone(&self.dns_zone)
            && self.egress_policy_id.as_deref().is_none_or(valid_sdn_id)
            && self.vpn_gateway_cell.as_deref().is_none_or(valid_sdn_id)
            && self.rules.len() <= MAX_RULES
            && self.rules.iter().all(SdnRule::valid)
            && no_duplicates(&self.rules)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Deterministic per-host `/24` Cell subnet under `10.96.0.0/12`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostSubnet {
    pub host: String,
    pub subnet_slot: u16,
    pub cidr: String,
    pub gateway_ip: String,
}

impl HostSubnet {
    pub fn valid(&self) -> bool {
        if !valid_sdn_id(&self.host) {
            return false;
        }
        let Some((_, expected_cidr, expected_gw)) = slot_to_subnet(self.subnet_slot) else {
            return false;
        };
        self.cidr == expected_cidr && self.gateway_ip == expected_gw.to_string()
    }

    pub fn contains_cell_ip(&self, ip: Ipv4Addr) -> bool {
        let Some((net, _, _)) = slot_to_subnet(self.subnet_slot) else {
            return false;
        };
        let net_octets = net.octets();
        let ip_octets = ip.octets();
        ip_octets[0] == net_octets[0]
            && ip_octets[1] == net_octets[1]
            && ip_octets[2] == net_octets[2]
            && (2..=254).contains(&ip_octets[3])
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Maps a slot in `1..=4094` to its non-overlapping `/24` subnet inside `10.96.0.0/12`
/// and reserved `.1` host TAP/veth gateway + DNS stub address.
pub fn slot_to_subnet(slot: u16) -> Option<(Ipv4Addr, String, Ipv4Addr)> {
    if !(MIN_SUBNET_SLOT..=MAX_SUBNET_SLOT).contains(&slot) {
        return None;
    }
    let second = 96u8.checked_add((slot / 256) as u8)?;
    let third = (slot % 256) as u8;
    let network = Ipv4Addr::new(10, second, third, 0);
    let gateway = Ipv4Addr::new(10, second, third, 1);
    Some((network, format!("10.{second}.{third}.0/24"), gateway))
}

/// Deterministically allocates the lowest unused `/24` host subnet slot in `1..=4094`
/// under `10.96.0.0/12` (e.g., `10.96.<slot>.0/24` with gateway `10.96.<slot>.1`).
pub fn allocate_host_subnet(host: &str, used_slots: &BTreeSet<u16>) -> Option<HostSubnet> {
    if !valid_sdn_id(host) {
        return None;
    }
    let slot = (MIN_SUBNET_SLOT..=MAX_SUBNET_SLOT).find(|s| !used_slots.contains(s))?;
    let (_, cidr, gateway) = slot_to_subnet(slot)?;
    Some(HostSubnet {
        host: host.to_owned(),
        subnet_slot: slot,
        cidr,
        gateway_ip: gateway.to_string(),
    })
}

/// Deterministically allocates the next free Cell IP in `.2..=.254` within `subnet_slot`,
/// reserving `.0` (network), `.1` (host gateway + DNS stub), and `.255` (broadcast).
pub fn allocate_cell_ip(subnet_slot: u16, used_ips: &BTreeSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    let (net, _, _) = slot_to_subnet(subnet_slot)?;
    let [a, b, c, _] = net.octets();
    (2u8..=254u8)
        .map(|host_octet| Ipv4Addr::new(a, b, c, host_octet))
        .find(|ip| !used_ips.contains(ip))
}

/// Builds WireGuard `AllowedIPs` entries combining the node overlay IP (`/32` or `/128`)
/// and its allocated host Cell CIDR (`10.96.<slot>.0/24`).
pub fn wg_allowed_ips_for_host(
    node_overlay_ip: &str,
    host_subnet: &HostSubnet,
) -> Option<Vec<String>> {
    if !host_subnet.valid() {
        return None;
    }
    let ip: IpAddr = node_overlay_ip.parse().ok()?;
    if ip.to_string() != node_overlay_ip {
        return None;
    }
    let overlay_host_cidr = match ip {
        IpAddr::V4(v4) => format!("{v4}/32"),
        IpAddr::V6(v6) => format!("{v6}/128"),
    };
    Some(vec![overlay_host_cidr, host_subnet.cidr.clone()])
}

/// An attached SDN member endpoint (either a Firecracker microVM TAP or containerd veth).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SdnMemberEndpoint {
    pub sdn_id: String,
    pub cell_id: String,
    pub member_name: String,
    pub host: String,
    pub cell_ip: String,
    pub isolation: Isolation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface_name: Option<String>,
}

impl SdnMemberEndpoint {
    pub fn valid(&self) -> bool {
        let ip_ok = self.cell_ip.parse::<Ipv4Addr>().is_ok_and(|ip| {
            ip.to_string() == self.cell_ip
                && ip_in_sdn_overlay(ip)
                && (2..=254).contains(&ip.octets()[3])
        });
        valid_sdn_id(&self.sdn_id)
            && valid_cell_id(&self.cell_id)
            && valid_member_name(&self.member_name)
            && valid_sdn_id(&self.host)
            && ip_ok
            && self
                .interface_name
                .as_deref()
                .is_none_or(valid_interface_name)
    }

    pub fn resolved_interface_name(&self) -> String {
        if let Some(name) = &self.interface_name {
            return name.clone();
        }
        let suffix = self
            .cell_id
            .strip_prefix("c-")
            .map(|h| &h[..h.len().min(8)])
            .unwrap_or("cell");
        match self.isolation {
            Isolation::Microvm => format!("tap-{suffix}"),
            Isolation::Container => format!("veth-{suffix}"),
        }
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Validation / planning error for SDN nftables and DNS zone planners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SdnPlanError {
    InvalidHostSubnet,
    InvalidNetwork(String),
    DuplicateNetworkId(String),
    DuplicateDnsZone(String),
    InvalidMember(String),
    UnknownNetwork(String),
    DuplicateCellIp(String),
    LocalIpOutsideHostSubnet(String),
    InvalidDnsTtl(u32),
}

impl fmt::Display for SdnPlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHostSubnet => write!(f, "invalid host subnet"),
            Self::InvalidNetwork(id) => write!(f, "invalid SDN network: {id}"),
            Self::DuplicateNetworkId(id) => write!(f, "duplicate SDN network id: {id}"),
            Self::DuplicateDnsZone(z) => write!(f, "duplicate SDN dns_zone: {z}"),
            Self::InvalidMember(id) => write!(f, "invalid SDN member: {id}"),
            Self::UnknownNetwork(id) => write!(f, "member references unknown SDN: {id}"),
            Self::DuplicateCellIp(ip) => write!(f, "duplicate Cell IP: {ip}"),
            Self::LocalIpOutsideHostSubnet(ip) => {
                write!(f, "local Cell IP outside host subnet: {ip}")
            }
            Self::InvalidDnsTtl(ttl) => write!(f, "invalid DNS TTL: {ttl}"),
        }
    }
}

impl std::error::Error for SdnPlanError {}

fn nft_set_ident(sdn_id: &str) -> String {
    let sanitized: String = sdn_id
        .bytes()
        .map(|b| if b == b'-' { '_' } else { b as char })
        .collect();
    format!("sdn_{sanitized}_v4")
}

fn validate_networks_and_members<'a>(
    networks: &'a [SdnNetwork],
    members: &'a [SdnMemberEndpoint],
    host_subnet: Option<&HostSubnet>,
) -> Result<
    (
        BTreeMap<&'a str, &'a SdnNetwork>,
        Vec<&'a SdnMemberEndpoint>,
    ),
    SdnPlanError,
> {
    if let Some(subnet) = host_subnet
        && !subnet.valid()
    {
        return Err(SdnPlanError::InvalidHostSubnet);
    }
    let mut net_map: BTreeMap<&str, &SdnNetwork> = BTreeMap::new();
    let mut seen_zones: BTreeSet<&str> = BTreeSet::new();
    for net in networks {
        if !net.valid() {
            return Err(SdnPlanError::InvalidNetwork(net.id.clone()));
        }
        if net_map.insert(net.id.as_str(), net).is_some() {
            return Err(SdnPlanError::DuplicateNetworkId(net.id.clone()));
        }
        if !seen_zones.insert(net.dns_zone.as_str()) {
            return Err(SdnPlanError::DuplicateDnsZone(net.dns_zone.clone()));
        }
    }

    let mut seen_ips: BTreeSet<Ipv4Addr> = BTreeSet::new();
    let mut sorted_members: Vec<&SdnMemberEndpoint> = Vec::with_capacity(members.len());
    for m in members {
        if !m.valid() {
            return Err(SdnPlanError::InvalidMember(m.cell_id.clone()));
        }
        if !net_map.contains_key(m.sdn_id.as_str()) {
            return Err(SdnPlanError::UnknownNetwork(m.sdn_id.clone()));
        }
        let ip: Ipv4Addr = m
            .cell_ip
            .parse()
            .map_err(|_| SdnPlanError::InvalidMember(m.cell_id.clone()))?;
        if !seen_ips.insert(ip) {
            return Err(SdnPlanError::DuplicateCellIp(m.cell_ip.clone()));
        }
        if let Some(subnet) = host_subnet
            && m.host == subnet.host
            && !subnet.contains_cell_ip(ip)
        {
            return Err(SdnPlanError::LocalIpOutsideHostSubnet(m.cell_ip.clone()));
        }
        sorted_members.push(m);
    }
    sorted_members.sort_by(|a, b| {
        a.sdn_id
            .cmp(&b.sdn_id)
            .then_with(|| a.member_name.cmp(&b.member_name))
            .then_with(|| a.cell_id.cmp(&b.cell_id))
            .then_with(|| a.cell_ip.cmp(&b.cell_ip))
    });
    Ok((net_map, sorted_members))
}

/// Emits a deterministic, default-deny `nftables` ruleset for a host's Cells across both
/// Firecracker TAP (`microvm`) and containerd veth (`container`) interfaces.
pub fn render_sdn_nftables(
    host_subnet: &HostSubnet,
    networks: &[SdnNetwork],
    members: &[SdnMemberEndpoint],
) -> Result<String, SdnPlanError> {
    let (net_map, sorted_members) =
        validate_networks_and_members(networks, members, Some(host_subnet))?;

    let mut members_by_sdn: BTreeMap<&str, Vec<&SdnMemberEndpoint>> = BTreeMap::new();
    let mut local_members: Vec<&SdnMemberEndpoint> = Vec::new();
    for m in &sorted_members {
        members_by_sdn.entry(m.sdn_id.as_str()).or_default().push(m);
        if m.host == host_subnet.host {
            local_members.push(m);
        }
    }

    let mut out = String::new();
    out.push_str("# Managed by bitop-cells SDN planner (RC95/RC96)\n");
    out.push_str(&format!(
        "# host={} subnet={} gateway_dns={}\n",
        host_subnet.host, host_subnet.cidr, host_subnet.gateway_ip
    ));
    out.push_str("table inet cells_sdn {\n");

    // Per-SDN IPv4 member sets for deterministic cross-SDN isolation and PrivateLan rules.
    let mut enabled_nonempty_sdns: Vec<(&str, String)> = Vec::new();
    for (sdn_id, net) in &net_map {
        if !net.enabled {
            continue;
        }
        if let Some(sdn_members) = members_by_sdn.get(sdn_id)
            && !sdn_members.is_empty()
        {
            let set_name = nft_set_ident(sdn_id);
            let ips: Vec<&str> = sdn_members.iter().map(|m| m.cell_ip.as_str()).collect();
            out.push_str(&format!("    set {set_name} {{\n"));
            out.push_str("        type ipv4_addr\n");
            out.push_str(&format!("        elements = {{ {} }}\n", ips.join(", ")));
            out.push_str("    }\n");
            enabled_nonempty_sdns.push((sdn_id, set_name));
        }
    }

    // Host input chain: restrict local Cells to gateway DNS stub only.
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority 0; policy accept;\n");
    out.push_str(&format!(
        "        ip saddr {} ct state established,related accept\n",
        host_subnet.cidr
    ));
    out.push_str(&format!(
        "        ip saddr {} ip daddr {} udp dport 53 accept\n",
        host_subnet.cidr, host_subnet.gateway_ip
    ));
    out.push_str(&format!(
        "        ip saddr {} ip daddr {} tcp dport 53 accept\n",
        host_subnet.cidr, host_subnet.gateway_ip
    ));
    out.push_str(&format!("        ip saddr {} drop\n", host_subnet.cidr));
    out.push_str("    }\n");

    // Default-deny forward chain covering Firecracker TAP & containerd veth interfaces.
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority 0; policy drop;\n");
    out.push_str("        ct state invalid drop\n");

    // Anti-spoofing on local Firecracker TAP and containerd veth interfaces.
    for m in &local_members {
        let iface = m.resolved_interface_name();
        let kind = match m.isolation {
            Isolation::Microvm => "microvm-tap",
            Isolation::Container => "container-veth",
        };
        out.push_str(&format!(
            "        # local member={} cell={} kind={} iface={}\n",
            m.member_name, m.cell_id, kind, iface
        ));
        out.push_str(&format!(
            "        iifname \"{iface}\" ip saddr != {} drop\n",
            m.cell_ip
        ));
    }

    // Explicit anti-SSRF / anti-IMDS / anti-host-LAN drops before any allow rules.
    out.push_str("        ip daddr 169.254.0.0/16 drop\n");
    out.push_str("        ip6 daddr fe80::/10 drop\n");
    out.push_str("        ip daddr 127.0.0.0/8 drop\n");
    out.push_str("        ip6 daddr ::1/128 drop\n");
    out.push_str(&format!(
        "        ip daddr 10.0.0.0/8 ip daddr != {SDN_OVERLAY_CIDR} drop\n"
    ));
    out.push_str("        ip daddr 172.16.0.0/12 drop\n");
    out.push_str("        ip daddr 192.168.0.0/16 drop\n");
    out.push_str("        ip daddr 100.64.0.0/10 drop\n");
    out.push_str("        ip6 daddr fc00::/7 drop\n");

    // Explicit cross-SDN isolation drops between every distinct SDN pair.
    for (idx_a, (id_a, set_a)) in enabled_nonempty_sdns.iter().enumerate() {
        for (id_b, set_b) in &enabled_nonempty_sdns[(idx_a + 1)..] {
            out.push_str(&format!("        # isolate sdn {id_a} <-> {id_b}\n"));
            out.push_str(&format!(
                "        ip saddr @{set_a} ip daddr @{set_b} drop\n"
            ));
            out.push_str(&format!(
                "        ip saddr @{set_b} ip daddr @{set_a} drop\n"
            ));
        }
    }

    // Allow DNS strictly to host gateway DNS stub and drop DNS to any other destination.
    out.push_str(&format!(
        "        ip saddr {} ip daddr {} udp dport 53 accept\n",
        host_subnet.cidr, host_subnet.gateway_ip
    ));
    out.push_str(&format!(
        "        ip saddr {} ip daddr {} tcp dport 53 accept\n",
        host_subnet.cidr, host_subnet.gateway_ip
    ));
    out.push_str(&format!(
        "        ip saddr {SDN_OVERLAY_CIDR} udp dport 53 ip daddr != {} drop\n",
        host_subnet.gateway_ip
    ));
    out.push_str(&format!(
        "        ip saddr {SDN_OVERLAY_CIDR} tcp dport 53 ip daddr != {} drop\n",
        host_subnet.gateway_ip
    ));

    // Allow established/related return traffic for permitted flows.
    out.push_str("        ct state established,related accept\n");

    // Per-SDN isolation mode and VPN gateway kill-switch rules.
    for (sdn_id, net) in &net_map {
        if !net.enabled {
            out.push_str(&format!("        # sdn {sdn_id} disabled\n"));
            continue;
        }
        let Some(sdn_members) = members_by_sdn.get(sdn_id) else {
            continue;
        };
        if sdn_members.is_empty() {
            continue;
        }
        let set_name = nft_set_ident(sdn_id);
        out.push_str(&format!(
            "        # sdn={sdn_id} mode={} zone={}\n",
            net.mode.as_str(),
            net.dns_zone
        ));

        match net.mode {
            SdnIsolationMode::ZeroTrustDirected => {
                let mut sorted_rules: Vec<&SdnRule> = net.rules.iter().collect();
                sorted_rules.sort();
                for rule in sorted_rules {
                    let srcs: Vec<&str> = sdn_members
                        .iter()
                        .filter(|m| m.member_name == rule.from_member)
                        .map(|m| m.cell_ip.as_str())
                        .collect();
                    let dsts: Vec<&str> = sdn_members
                        .iter()
                        .filter(|m| m.member_name == rule.to_member)
                        .map(|m| m.cell_ip.as_str())
                        .collect();
                    let port_expr = if rule.port_start == rule.port_end {
                        format!("{}", rule.port_start)
                    } else {
                        format!("{}-{}", rule.port_start, rule.port_end)
                    };
                    for src_ip in &srcs {
                        for dst_ip in &dsts {
                            out.push_str(&format!(
                                "        ip saddr {src_ip} ip daddr {dst_ip} {} dport {port_expr} accept\n",
                                rule.protocol
                            ));
                        }
                    }
                }
            }
            SdnIsolationMode::PrivateLan => {
                out.push_str(&format!(
                    "        ip saddr @{set_name} ip daddr @{set_name} accept\n"
                ));
            }
        }

        // VPN gateway kill-switch: force non-SDN egress solely to the gateway Cell IP.
        if let Some(gw_ref) = net.vpn_gateway_cell.as_deref() {
            let gateway = sdn_members
                .iter()
                .find(|m| m.member_name == gw_ref || m.cell_id == gw_ref);
            match gateway {
                Some(gw) => {
                    out.push_str(&format!(
                        "        # vpn_gateway_cell={} ({}) kill-switch active\n",
                        gw.member_name, gw.cell_ip
                    ));
                    for m in sdn_members {
                        if m.cell_ip != gw.cell_ip {
                            out.push_str(&format!(
                                "        ip saddr {} ip daddr {} accept\n",
                                m.cell_ip, gw.cell_ip
                            ));
                            out.push_str(&format!(
                                "        ip saddr {} ip daddr != @{set_name} drop\n",
                                m.cell_ip
                            ));
                        }
                    }
                }
                None => {
                    out.push_str(&format!(
                        "        # vpn_gateway_cell={gw_ref} offline: fail-closed kill-switch\n"
                    ));
                    out.push_str(&format!(
                        "        ip saddr @{set_name} ip daddr != @{set_name} drop\n"
                    ));
                }
            }
        }
    }

    out.push_str("    }\n");
    out.push_str("}\n");
    Ok(out)
}

/// An internal DNS A-record set for `<member>.<project>.cells.internal`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsRecord {
    pub sdn_id: String,
    pub fqdn: String,
    pub member_name: String,
    pub ips: Vec<String>,
    pub ttl_secs: u32,
}

impl DnsRecord {
    pub fn valid(&self) -> bool {
        let fqdn_ok = self.fqdn.split_once('.').is_some_and(|(label, zone)| {
            label == self.member_name && valid_member_name(label) && valid_dns_zone(zone)
        });
        let ips_ok = !self.ips.is_empty()
            && self.ips.iter().all(|s| {
                s.parse::<Ipv4Addr>()
                    .is_ok_and(|ip| ip.to_string() == *s && ip_in_sdn_overlay(ip))
            })
            && no_duplicates(&self.ips);
        valid_sdn_id(&self.sdn_id)
            && valid_member_name(&self.member_name)
            && fqdn_ok
            && ips_ok
            && (MIN_DNS_TTL_SECS..=MAX_DNS_TTL_SECS).contains(&self.ttl_secs)
    }
}

/// Caller identity mapping a Cell's source IP to its SDN and logical member name.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsCaller {
    pub cell_ip: String,
    pub sdn_id: String,
    pub member_name: String,
}

impl DnsCaller {
    pub fn valid(&self) -> bool {
        let ip_ok = self
            .cell_ip
            .parse::<Ipv4Addr>()
            .is_ok_and(|ip| ip.to_string() == self.cell_ip && ip_in_sdn_overlay(ip));
        ip_ok && valid_sdn_id(&self.sdn_id) && valid_member_name(&self.member_name)
    }
}

/// Deterministic, self-contained internal DNS snapshot pushed to worker hosts.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsZoneSnapshot {
    pub version: u64,
    pub ttl_secs: u32,
    pub networks: Vec<SdnNetwork>,
    pub callers: Vec<DnsCaller>,
    pub records: Vec<DnsRecord>,
}

impl DnsZoneSnapshot {
    pub fn valid(&self) -> bool {
        self.version <= MAX
            && (MIN_DNS_TTL_SECS..=MAX_DNS_TTL_SECS).contains(&self.ttl_secs)
            && self.networks.iter().all(SdnNetwork::valid)
            && self.callers.iter().all(DnsCaller::valid)
            && self.records.iter().all(DnsRecord::valid)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Builds a deterministic `DnsZoneSnapshot` from SDN definitions and current member attachments.
///
/// Multi-replica services with the same `(sdn_id, member_name)` coalesce into a single sorted
/// multi-A `DnsRecord`; restarted or migrated services immediately receive their updated IP.
pub fn build_dns_zone_snapshot(
    version: u64,
    ttl_secs: u32,
    networks: &[SdnNetwork],
    members: &[SdnMemberEndpoint],
) -> Result<DnsZoneSnapshot, SdnPlanError> {
    if !(MIN_DNS_TTL_SECS..=MAX_DNS_TTL_SECS).contains(&ttl_secs) {
        return Err(SdnPlanError::InvalidDnsTtl(ttl_secs));
    }
    let (net_map, sorted_members) = validate_networks_and_members(networks, members, None)?;

    let mut grouped: BTreeMap<(&str, &str), BTreeSet<String>> = BTreeMap::new();
    let mut callers: Vec<DnsCaller> = Vec::with_capacity(sorted_members.len());

    for m in &sorted_members {
        let Some(net) = net_map.get(m.sdn_id.as_str()) else {
            continue;
        };
        if !net.enabled {
            continue;
        }
        grouped
            .entry((m.sdn_id.as_str(), m.member_name.as_str()))
            .or_default()
            .insert(m.cell_ip.clone());
        callers.push(DnsCaller {
            cell_ip: m.cell_ip.clone(),
            sdn_id: m.sdn_id.clone(),
            member_name: m.member_name.clone(),
        });
    }
    callers.sort();

    let mut records = Vec::with_capacity(grouped.len());
    for ((sdn_id, member_name), ips_set) in grouped {
        let net = net_map[sdn_id];
        records.push(DnsRecord {
            sdn_id: sdn_id.to_owned(),
            fqdn: format!("{member_name}.{}", net.dns_zone),
            member_name: member_name.to_owned(),
            ips: ips_set.into_iter().collect(),
            ttl_secs,
        });
    }
    records.sort();

    let mut sorted_networks: Vec<SdnNetwork> = net_map.values().map(|n| (*n).clone()).collect();
    sorted_networks.sort_by(|a, b| a.id.cmp(&b.id));

    Ok(DnsZoneSnapshot {
        version: version.min(MAX),
        ttl_secs,
        networks: sorted_networks,
        callers,
        records,
    })
}

/// Scoped resolution outcome for an internal `*.cells.internal` DNS query.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsResolution {
    Resolved {
        fqdn: String,
        ips: Vec<Ipv4Addr>,
        ttl_secs: u32,
    },
    NxDomain,
    Refused,
}

/// Resolves an internal DNS query while strictly enforcing tenant/SDN scoping and
/// `ZeroTrustDirected` peer authorization.
///
/// Security invariants:
/// - Caller IP must belong to `caller_sdn_id` in `snapshot.callers`; otherwise `Refused`.
/// - External (non-`.cells.internal`) and cross-SDN queries return `Refused`.
/// - In `ZeroTrustDirected` mode, a Cell may resolve only itself, peers explicitly permitted
///   by a directed `SdnRule { from_member: caller, to_member: target, .. }`, or its SDN's
///   configured `vpn_gateway_cell`; unauthorized peers return `NxDomain`.
/// - In `PrivateLan` mode, a Cell may resolve any member within its own SDN only.
pub fn resolve_scoped_query(
    caller_ip: Ipv4Addr,
    caller_sdn_id: &str,
    qname: &str,
    snapshot: &DnsZoneSnapshot,
) -> DnsResolution {
    if !snapshot.valid() || !valid_sdn_id(caller_sdn_id) {
        return DnsResolution::Refused;
    }
    let caller_ip_str = caller_ip.to_string();
    let Some(caller) = snapshot
        .callers
        .iter()
        .find(|c| c.cell_ip == caller_ip_str && c.sdn_id == caller_sdn_id)
    else {
        return DnsResolution::Refused;
    };
    let Some(network) = snapshot
        .networks
        .iter()
        .find(|n| n.id == caller_sdn_id && n.enabled)
    else {
        return DnsResolution::Refused;
    };

    let normalized = qname
        .strip_suffix('.')
        .unwrap_or(qname)
        .to_ascii_lowercase();
    if normalized.is_empty() || !normalized.ends_with(DNS_ZONE_SUFFIX) {
        return DnsResolution::Refused;
    }

    let zone_suffix = format!(".{}", network.dns_zone);
    let Some(target_member) = normalized.strip_suffix(&zone_suffix) else {
        // Query targets a different project zone or apex: strictly refused.
        return DnsResolution::Refused;
    };
    if target_member.contains('.') || !valid_member_name(target_member) {
        return DnsResolution::NxDomain;
    }

    let authorized = match network.mode {
        SdnIsolationMode::PrivateLan => true,
        SdnIsolationMode::ZeroTrustDirected => {
            target_member == caller.member_name
                || network.vpn_gateway_cell.as_deref() == Some(target_member)
                || network
                    .rules
                    .iter()
                    .any(|r| r.from_member == caller.member_name && r.to_member == target_member)
        }
    };
    if !authorized {
        return DnsResolution::NxDomain;
    }

    let Some(record) = snapshot
        .records
        .iter()
        .find(|r| r.sdn_id == caller_sdn_id && r.fqdn == normalized)
    else {
        return DnsResolution::NxDomain;
    };
    let ips: Vec<Ipv4Addr> = record
        .ips
        .iter()
        .filter_map(|s| s.parse::<Ipv4Addr>().ok())
        .collect();
    if ips.is_empty() {
        return DnsResolution::NxDomain;
    }
    DnsResolution::Resolved {
        fqdn: record.fqdn.clone(),
        ips,
        ttl_secs: record.ttl_secs,
    }
}

/// Convenience wrapper that derives `caller_sdn_id` from `caller_ip` in `snapshot.callers`
/// before delegating to `resolve_scoped_query`.
pub fn resolve_for_source_ip(
    caller_ip: Ipv4Addr,
    qname: &str,
    snapshot: &DnsZoneSnapshot,
) -> DnsResolution {
    let ip_str = caller_ip.to_string();
    let Some(caller) = snapshot.callers.iter().find(|c| c.cell_ip == ip_str) else {
        return DnsResolution::Refused;
    };
    resolve_scoped_query(caller_ip, &caller.sdn_id, qname, snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sdn_zero_trust() -> SdnNetwork {
        SdnNetwork {
            id: "sdn-alpha".into(),
            name: "Alpha Project SDN".into(),
            owner: "alice".into(),
            team: Some("team-alpha".into()),
            mode: SdnIsolationMode::ZeroTrustDirected,
            cidr_base: "10.96.1.0/24".into(),
            dns_zone: "alpha.cells.internal".into(),
            egress_policy_id: Some("egress-default".into()),
            vpn_gateway_cell: None,
            rules: vec![SdnRule {
                from_member: "web".into(),
                to_member: "api".into(),
                protocol: "tcp".into(),
                port_start: 8080,
                port_end: 8081,
            }],
            enabled: true,
        }
    }

    fn sample_sdn_private_lan() -> SdnNetwork {
        SdnNetwork {
            id: "sdn-beta".into(),
            name: "Beta Private LAN".into(),
            owner: "bob".into(),
            team: None,
            mode: SdnIsolationMode::PrivateLan,
            cidr_base: "10.96.16.0/20".into(),
            dns_zone: "beta.cells.internal".into(),
            egress_policy_id: None,
            vpn_gateway_cell: None,
            rules: vec![],
            enabled: true,
        }
    }

    fn cell_id(n: u8) -> String {
        format!("c-{n:032x}")
    }

    #[test]
    fn ipam_allocates_non_overlapping_host_subnets_and_cell_ips() {
        let mut used_slots = BTreeSet::new();
        let h1 = allocate_host_subnet("coder-01", &used_slots).unwrap();
        assert_eq!(h1.subnet_slot, 1);
        assert_eq!(h1.cidr, "10.96.1.0/24");
        assert_eq!(h1.gateway_ip, "10.96.1.1");
        used_slots.insert(h1.subnet_slot);

        let h2 = allocate_host_subnet("coder-02", &used_slots).unwrap();
        assert_eq!(h2.subnet_slot, 2);
        assert_eq!(h2.cidr, "10.96.2.0/24");
        assert_eq!(h2.gateway_ip, "10.96.2.1");

        // Slot 256 rolls cleanly into 10.97.0.0/24; slot 4094 is 10.111.254.0/24.
        assert_eq!(slot_to_subnet(256).unwrap().1, "10.97.0.0/24");
        assert_eq!(slot_to_subnet(4094).unwrap().1, "10.111.254.0/24");
        assert!(slot_to_subnet(0).is_none());
        assert!(slot_to_subnet(4095).is_none());

        // Cell IP allocation skips .0 and .1 (reserved for host gateway + DNS stub).
        let mut used_ips = BTreeSet::new();
        let ip1 = allocate_cell_ip(1, &used_ips).unwrap();
        assert_eq!(ip1, Ipv4Addr::new(10, 96, 1, 2));
        used_ips.insert(ip1);
        let ip2 = allocate_cell_ip(1, &used_ips).unwrap();
        assert_eq!(ip2, Ipv4Addr::new(10, 96, 1, 3));

        // Exhausting .2..=.254 returns None (never hands out .1 or .255).
        for last in 2u8..=254u8 {
            used_ips.insert(Ipv4Addr::new(10, 96, 1, last));
        }
        assert!(allocate_cell_ip(1, &used_ips).is_none());

        // WireGuard AllowedIPs combine node overlay /32 and host Cell /24.
        let allowed = wg_allowed_ips_for_host("10.90.0.1", &h1).unwrap();
        assert_eq!(allowed, vec!["10.90.0.1/32", "10.96.1.0/24"]);
    }

    #[test]
    fn validates_canonical_json_and_rejects_bad_rules_cidrs_and_zones() {
        let sdn = sample_sdn_zero_trust();
        let encoded = serde_json::to_vec(&sdn).unwrap();
        assert_eq!(SdnNetwork::parse(&encoded), Some(sdn.clone()));

        // Reject unknown fields.
        let unknown = br#"{"id":"s1","name":"S","owner":"alice","mode":"private_lan","cidr_base":"10.96.1.0/24","dns_zone":"s.cells.internal","extra":1}"#;
        assert!(SdnNetwork::parse(unknown).is_none());

        // Reject reserved proxy port 3128 (exact and range).
        let mut bad_proxy = sdn.clone();
        bad_proxy.rules[0].port_start = 3128;
        bad_proxy.rules[0].port_end = 3128;
        assert!(!bad_proxy.valid());
        bad_proxy.rules[0].port_start = 3000;
        bad_proxy.rules[0].port_end = 4000;
        assert!(!bad_proxy.valid());

        // Reject self-rule, port 0, inverted range, invalid protocol.
        let mut self_rule = sdn.clone();
        self_rule.rules[0].to_member = "web".into();
        assert!(!self_rule.valid());

        let mut port_zero = sdn.clone();
        port_zero.rules[0].port_start = 0;
        assert!(!port_zero.valid());

        let mut bad_proto = sdn.clone();
        bad_proto.rules[0].protocol = "icmp".into();
        assert!(!bad_proto.valid());

        // Reject CIDRs outside 10.96.0.0/12 or outside /20../24 or with host bits set.
        assert!(valid_sdn_cidr("10.96.0.0/20"));
        assert!(valid_sdn_cidr("10.111.255.0/24"));
        assert!(!valid_sdn_cidr("10.95.255.0/24"));
        assert!(!valid_sdn_cidr("10.112.0.0/24"));
        assert!(!valid_sdn_cidr("192.168.1.0/24"));
        assert!(!valid_sdn_cidr("10.96.1.0/25"));
        assert!(!valid_sdn_cidr("10.96.1.0/19"));
        assert!(!valid_sdn_cidr("10.96.1.1/24"));

        // Reject non-<project>.cells.internal DNS zones.
        assert!(valid_dns_zone("alpha.cells.internal"));
        assert!(!valid_dns_zone("sub.alpha.cells.internal"));
        assert!(!valid_dns_zone(".cells.internal"));
        assert!(!valid_dns_zone("alpha.example.com"));
        assert!(!valid_dns_zone("Alpha.cells.internal"));
    }

    #[test]
    fn renders_default_deny_nftables_with_imds_cross_sdn_drop_and_vpn_killswitch() {
        let host_subnet = allocate_host_subnet("coder-01", &BTreeSet::new()).unwrap();
        let mut sdn_a = sample_sdn_zero_trust();
        sdn_a.vpn_gateway_cell = Some("vpn-gw".into());
        let sdn_b = sample_sdn_private_lan();

        let members = vec![
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(1),
                member_name: "web".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.2".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(2),
                member_name: "api".into(),
                host: "coder-02".into(),
                cell_ip: "10.96.2.2".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(3),
                member_name: "vpn-gw".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.3".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-beta".into(),
                cell_id: cell_id(4),
                member_name: "db".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.4".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
        ];

        let nft = render_sdn_nftables(&host_subnet, &[sdn_a, sdn_b], &members).unwrap();
        // Default drop forward policy.
        assert!(nft.contains("type filter hook forward priority 0; policy drop;"));
        // IMDS, loopback, host LAN outside 10.96.0.0/12 explicitly dropped.
        assert!(nft.contains("ip daddr 169.254.0.0/16 drop"));
        assert!(nft.contains("ip daddr 127.0.0.0/8 drop"));
        assert!(nft.contains("ip daddr 10.0.0.0/8 ip daddr != 10.96.0.0/12 drop"));
        assert!(nft.contains("ip daddr 172.16.0.0/12 drop"));
        assert!(nft.contains("ip daddr 192.168.0.0/16 drop"));
        // Cross-SDN explicitly dropped in both directions.
        assert!(nft.contains("ip saddr @sdn_sdn_alpha_v4 ip daddr @sdn_sdn_beta_v4 drop"));
        assert!(nft.contains("ip saddr @sdn_sdn_beta_v4 ip daddr @sdn_sdn_alpha_v4 drop"));
        // DNS allowed ONLY to host gateway stub 10.96.1.1.
        assert!(nft.contains("ip saddr 10.96.1.0/24 ip daddr 10.96.1.1 udp dport 53 accept"));
        assert!(nft.contains("ip saddr 10.96.1.0/24 ip daddr 10.96.1.1 tcp dport 53 accept"));
        assert!(nft.contains("udp dport 53 ip daddr != 10.96.1.1 drop"));
        // Anti-spoofing covers both Firecracker TAP and containerd veth.
        assert!(nft.contains("iifname \"tap-00000000\" ip saddr != 10.96.1.2 drop"));
        assert!(nft.contains("iifname \"veth-00000000\" ip saddr != 10.96.1.4 drop"));
        // ZeroTrustDirected exact tuple allowed for web -> api.
        assert!(nft.contains("ip saddr 10.96.1.2 ip daddr 10.96.2.2 tcp dport 8080-8081 accept"));
        // PrivateLan intra-SDN rule for sdn-beta.
        assert!(nft.contains("ip saddr @sdn_sdn_beta_v4 ip daddr @sdn_sdn_beta_v4 accept"));
        // VPN gateway kill-switch forces web non-SDN egress to 10.96.1.3 and drops bypass.
        assert!(nft.contains("ip saddr 10.96.1.2 ip daddr 10.96.1.3 accept"));
        assert!(nft.contains("ip saddr 10.96.1.2 ip daddr != @sdn_sdn_alpha_v4 drop"));

        // Deterministic rendering regardless of input order.
        let mut rev_members = members.clone();
        rev_members.reverse();
        let nft2 = render_sdn_nftables(
            &host_subnet,
            &[sample_sdn_private_lan(), {
                let mut s = sample_sdn_zero_trust();
                s.vpn_gateway_cell = Some("vpn-gw".into());
                s
            }],
            &rev_members,
        )
        .unwrap();
        assert_eq!(nft, nft2);
    }

    #[test]
    fn scoped_dns_enforces_cross_tenant_zero_trust_and_restart_ip_updates() {
        let sdn_a = sample_sdn_zero_trust(); // web -> api allowed; api -> db NOT allowed
        let sdn_b = sample_sdn_private_lan();

        let members = vec![
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(1),
                member_name: "web".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.2".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(2),
                member_name: "api".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.3".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-alpha".into(),
                cell_id: cell_id(3),
                member_name: "secret-db".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.4".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-beta".into(),
                cell_id: cell_id(4),
                member_name: "billing".into(),
                host: "coder-01".into(),
                cell_ip: "10.96.1.5".into(),
                isolation: Isolation::Container,
                interface_name: None,
            },
            SdnMemberEndpoint {
                sdn_id: "sdn-beta".into(),
                cell_id: cell_id(5),
                member_name: "worker".into(),
                host: "coder-02".into(),
                cell_ip: "10.96.2.2".into(),
                isolation: Isolation::Microvm,
                interface_name: None,
            },
        ];

        let snap =
            build_dns_zone_snapshot(1, 5, &[sdn_a.clone(), sdn_b.clone()], &members).unwrap();

        // Authorized ZeroTrustDirected peer resolution: web -> api.alpha.cells.internal.
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 2),
                "sdn-alpha",
                "api.alpha.cells.internal.",
                &snap
            ),
            DnsResolution::Resolved {
                fqdn: "api.alpha.cells.internal".into(),
                ips: vec![Ipv4Addr::new(10, 96, 1, 3)],
                ttl_secs: 5,
            }
        );

        // Unauthorized peer in same ZeroTrustDirected SDN: web -> secret-db returns NxDomain.
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 2),
                "sdn-alpha",
                "secret-db.alpha.cells.internal",
                &snap
            ),
            DnsResolution::NxDomain
        );

        // Cross-SDN query from sdn-alpha to sdn-beta is strictly Refused.
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 2),
                "sdn-alpha",
                "billing.beta.cells.internal",
                &snap
            ),
            DnsResolution::Refused
        );

        // External domain query is strictly Refused.
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 2),
                "sdn-alpha",
                "example.com",
                &snap
            ),
            DnsResolution::Refused
        );

        // PrivateLan mode allows intra-SDN resolution across hosts (billing -> worker).
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 5),
                "sdn-beta",
                "worker.beta.cells.internal",
                &snap
            ),
            DnsResolution::Resolved {
                fqdn: "worker.beta.cells.internal".into(),
                ips: vec![Ipv4Addr::new(10, 96, 2, 2)],
                ttl_secs: 5,
            }
        );

        // Service restart / cross-host migration updates IP immediately in new snapshot.
        let mut migrated = members;
        migrated[1].cell_id = cell_id(99);
        migrated[1].host = "coder-02".into();
        migrated[1].cell_ip = "10.96.2.10".into();
        let snap2 = build_dns_zone_snapshot(2, 5, &[sdn_a, sdn_b], &migrated).unwrap();
        assert_eq!(
            resolve_scoped_query(
                Ipv4Addr::new(10, 96, 1, 2),
                "sdn-alpha",
                "api.alpha.cells.internal",
                &snap2
            ),
            DnsResolution::Resolved {
                fqdn: "api.alpha.cells.internal".into(),
                ips: vec![Ipv4Addr::new(10, 96, 2, 10)],
                ttl_secs: 5,
            }
        );
    }
}
