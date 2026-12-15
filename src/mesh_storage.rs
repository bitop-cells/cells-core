//! WireGuard multi-region node mesh, region/zone placement, direct project
//! routing (RC76), and portable S3/RustFS encrypted snapshot manifests (RC77).
//!
//! All planners and validators in this module are pure and deterministic:
//! - Placement enforces required region/zone/pool and capacity headroom,
//!   prefers peer co-location, then lowest-RTT same-region host, then
//!   lowest-RTT cross-region host, with deterministic tie-breaking by host ID.
//! - Direct project routing lifts fixed member/rule limits and selects
//!   `LocalLoopback`, `DirectWireGuard`, or `ControllerRelayFallback` per
//!   directed rule so NAT-blocked peers never lose connectivity.
//! - WireGuard peer rendering emits sanitized `[Peer]` stanzas only and never
//!   emits private keys.
//! - Portable snapshot manifests strictly bind content-addressed object keys,
//!   forbid raw key material, and refuse silent arch/runtime mismatches or
//!   insufficient disk space on cross-host restore.

use crate::valid_id;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

pub const MAX_JSON_BYTES: usize = 65_536;
pub const MANIFEST_VERSION: u8 = 1;
pub const REQUIRED_CIPHER: &str = "aes-256-gcm";
pub const WG_PERSISTENT_KEEPALIVE: u16 = 25;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
const GIB: u64 = 1024 * 1024 * 1024;
const RESERVED_PROXY_PORT: u16 = 3128;

/// Errors returned by mesh placement, project routing, WireGuard rendering,
/// and portable snapshot validation/restore planning.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MeshError {
    EmptyMesh,
    InvalidJson,
    InvalidHost {
        host: String,
    },
    DuplicateHost {
        host: String,
    },
    InvalidRegion {
        host: String,
        region: String,
    },
    InvalidZone {
        host: String,
        zone: String,
    },
    InvalidPool {
        host: String,
        pool: String,
    },
    InvalidMeshIp {
        host: String,
        mesh_ip: String,
    },
    DuplicateMeshIp {
        mesh_ip: String,
    },
    InvalidWireGuardPubkey {
        host: String,
    },
    DuplicateWireGuardPubkey {
        pubkey: String,
    },
    InvalidWireGuardEndpoint {
        host: String,
        endpoint: String,
    },
    InvalidRttRegion {
        host: String,
        region: String,
    },
    InvalidPreference {
        reason: String,
    },
    NoEligibleHost {
        reason: String,
    },
    InvalidProjectId {
        project_id: String,
    },
    InvalidCellId {
        cell_id: String,
    },
    UnknownMemberCell {
        cell_id: String,
    },
    UnknownHost {
        host: String,
    },
    SelfRoute {
        cell_id: String,
    },
    InvalidPort {
        port: u16,
    },
    DuplicateRule {
        from_cell: String,
        to_cell: String,
        port: u16,
    },
    InvalidBucketName {
        bucket: String,
    },
    InvalidPrefix {
        prefix: String,
    },
    InvalidEndpointUrl {
        endpoint_url: String,
    },
    InvalidTargetRegion {
        region: String,
    },
    InvalidManifestVersion {
        version: u8,
    },
    InvalidSnapshotId {
        snapshot_id: String,
    },
    InvalidOwner {
        owner: String,
    },
    InvalidArch {
        arch: String,
    },
    InvalidRuntime {
        runtime: String,
    },
    InvalidSize {
        field: String,
    },
    InvalidSha256 {
        field: String,
    },
    IdenticalPlaintextAndCiphertextHash,
    InvalidCipher {
        cipher: String,
    },
    InvalidKeyId {
        key_id: String,
    },
    InvalidTimestamp {
        created_at: u64,
    },
    InvalidSignature,
    ObjectKeyMismatch {
        expected: String,
        actual: String,
    },
    ArchMismatch {
        source: String,
        target: String,
    },
    RuntimeMismatch {
        source: String,
        target: String,
    },
    InsufficientDiskSpace {
        required_gib: u64,
        available_gib: u32,
    },
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyMesh => write!(f, "mesh node list is empty"),
            Self::InvalidJson => write!(f, "invalid or non-canonical JSON payload"),
            Self::InvalidHost { host } => write!(f, "invalid host identifier: {host}"),
            Self::DuplicateHost { host } => write!(f, "duplicate mesh host: {host}"),
            Self::InvalidRegion { host, region } => {
                write!(f, "invalid region '{region}' on host '{host}'")
            }
            Self::InvalidZone { host, zone } => {
                write!(f, "invalid zone '{zone}' on host '{host}'")
            }
            Self::InvalidPool { host, pool } => {
                write!(f, "invalid pool '{pool}' on host '{host}'")
            }
            Self::InvalidMeshIp { host, mesh_ip } => {
                write!(f, "invalid mesh IP '{mesh_ip}' on host '{host}'")
            }
            Self::DuplicateMeshIp { mesh_ip } => write!(f, "duplicate mesh IP: {mesh_ip}"),
            Self::InvalidWireGuardPubkey { host } => {
                write!(f, "invalid WireGuard public key on host '{host}'")
            }
            Self::DuplicateWireGuardPubkey { pubkey } => {
                write!(f, "duplicate WireGuard public key: {pubkey}")
            }
            Self::InvalidWireGuardEndpoint { host, endpoint } => {
                write!(
                    f,
                    "invalid WireGuard endpoint '{endpoint}' on host '{host}'"
                )
            }
            Self::InvalidRttRegion { host, region } => {
                write!(f, "invalid RTT region '{region}' on host '{host}'")
            }
            Self::InvalidPreference { reason } => {
                write!(f, "invalid placement preference: {reason}")
            }
            Self::NoEligibleHost { reason } => write!(f, "no eligible mesh host: {reason}"),
            Self::InvalidProjectId { project_id } => {
                write!(f, "invalid project identifier: {project_id}")
            }
            Self::InvalidCellId { cell_id } => write!(f, "invalid cell identifier: {cell_id}"),
            Self::UnknownMemberCell { cell_id } => {
                write!(f, "rule references unknown project member cell: {cell_id}")
            }
            Self::UnknownHost { host } => write!(f, "unknown mesh host: {host}"),
            Self::SelfRoute { cell_id } => {
                write!(f, "self-routing rule is not allowed for cell: {cell_id}")
            }
            Self::InvalidPort { port } => write!(f, "invalid project routing port: {port}"),
            Self::DuplicateRule {
                from_cell,
                to_cell,
                port,
            } => write!(f, "duplicate routing rule: {from_cell} -> {to_cell}:{port}"),
            Self::InvalidBucketName { bucket } => write!(f, "invalid S3 bucket name: {bucket}"),
            Self::InvalidPrefix { prefix } => write!(f, "invalid object store prefix: {prefix}"),
            Self::InvalidEndpointUrl { endpoint_url } => {
                write!(f, "invalid HTTPS object store endpoint: {endpoint_url}")
            }
            Self::InvalidTargetRegion { region } => {
                write!(f, "invalid object store region: {region}")
            }
            Self::InvalidManifestVersion { version } => {
                write!(f, "unsupported snapshot manifest version: {version}")
            }
            Self::InvalidSnapshotId { snapshot_id } => {
                write!(f, "invalid snapshot identifier: {snapshot_id}")
            }
            Self::InvalidOwner { owner } => write!(f, "invalid snapshot owner: {owner}"),
            Self::InvalidArch { arch } => write!(f, "unsupported architecture: {arch}"),
            Self::InvalidRuntime { runtime } => write!(f, "unsupported runtime: {runtime}"),
            Self::InvalidSize { field } => write!(f, "invalid byte size for field: {field}"),
            Self::InvalidSha256 { field } => write!(f, "invalid SHA-256 hex for field: {field}"),
            Self::IdenticalPlaintextAndCiphertextHash => {
                write!(f, "plaintext and ciphertext SHA-256 digests must differ")
            }
            Self::InvalidCipher { cipher } => write!(f, "unsupported snapshot cipher: {cipher}"),
            Self::InvalidKeyId { key_id } => {
                write!(f, "invalid or unsafe snapshot key_id: {key_id}")
            }
            Self::InvalidTimestamp { created_at } => {
                write!(f, "invalid snapshot timestamp: {created_at}")
            }
            Self::InvalidSignature => write!(f, "invalid Ed25519 manifest signature"),
            Self::ObjectKeyMismatch { expected, actual } => write!(
                f,
                "snapshot object_key mismatch: expected '{expected}', got '{actual}'"
            ),
            Self::ArchMismatch { source, target } => write!(
                f,
                "snapshot architecture mismatch: snapshot is '{source}', target is '{target}'"
            ),
            Self::RuntimeMismatch { source, target } => write!(
                f,
                "snapshot runtime mismatch: snapshot is '{source}', target is '{target}'"
            ),
            Self::InsufficientDiskSpace {
                required_gib,
                available_gib,
            } => write!(
                f,
                "insufficient target disk space: need {required_gib} GiB, have {available_gib} GiB"
            ),
        }
    }
}

impl std::error::Error for MeshError {}

fn strict_parse_json<T: DeserializeOwned + Serialize>(raw: &[u8]) -> Result<T, MeshError> {
    if raw.is_empty() || raw.len() > MAX_JSON_BYTES {
        return Err(MeshError::InvalidJson);
    }
    let first = raw
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .copied()
        .ok_or(MeshError::InvalidJson)?;
    if first != b'{' {
        return Err(MeshError::InvalidJson);
    }
    let parsed: T = serde_json::from_slice(raw).map_err(|_| MeshError::InvalidJson)?;
    let wire: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| MeshError::InvalidJson)?;
    let canonical = serde_json::to_value(&parsed).map_err(|_| MeshError::InvalidJson)?;
    if wire == canonical {
        Ok(parsed)
    } else {
        Err(MeshError::InvalidJson)
    }
}

fn is_lower_hex(value: &str, expected_len: usize) -> bool {
    value.len() == expected_len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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

/// Strict validation of a 32-byte Curve25519 WireGuard public key in canonical
/// standard base64 (44 characters ending in `=`, with zeroed trailing padding bits).
pub fn is_valid_wg_pubkey(pubkey: &str) -> bool {
    let bytes = pubkey.as_bytes();
    if bytes.len() != 44 || bytes[43] != b'=' {
        return false;
    }
    for &b in &bytes[..42] {
        if b64_value(b).is_none() {
            return false;
        }
    }
    match b64_value(bytes[42]) {
        Some(v) => (v & 0b11) == 0,
        None => false,
    }
}

fn parse_mesh_ip(mesh_ip: &str) -> Option<IpAddr> {
    let ip: IpAddr = mesh_ip.parse().ok()?;
    if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
        return None;
    }
    Some(ip)
}

fn is_valid_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut has_alpha = false;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        if label.bytes().any(|b| b.is_ascii_alphabetic()) {
            has_alpha = true;
        }
    }
    has_alpha
}

fn parse_nonzero_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || !port_str.bytes().all(|b| b.is_ascii_digit())
        || (port_str.len() > 1 && port_str.starts_with('0'))
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    (port >= 1).then_some(port)
}

/// Validates a WireGuard endpoint in `host:port`, `ipv4:port`, or `[ipv6]:port` form.
pub fn is_valid_wg_endpoint(endpoint: &str) -> bool {
    if endpoint.is_empty()
        || endpoint.len() > 260
        || endpoint
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    if let Ok(sock) = endpoint.parse::<SocketAddr>() {
        return sock.port() >= 1 && !sock.ip().is_unspecified() && !sock.ip().is_multicast();
    }
    let Some((host, port_str)) = endpoint.rsplit_once(':') else {
        return false;
    };
    if host.contains(':') || parse_nonzero_port(port_str).is_none() {
        return false;
    }
    is_valid_dns_hostname(host)
}

fn is_valid_arch(arch: &str) -> bool {
    matches!(arch, "amd64" | "arm64")
}

fn is_valid_runtime(runtime: &str) -> bool {
    matches!(runtime, "microvm" | "container")
}

/// Validates an S3-compatible bucket name (3..=63 chars, lowercase DNS-safe,
/// not an IPv4 literal, no adjacent dots).
pub fn is_valid_bucket_name(bucket: &str) -> bool {
    if !(3..=63).contains(&bucket.len()) {
        return false;
    }
    let bytes = bucket.as_bytes();
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'.')
    {
        return false;
    }
    if bucket.contains("..") || bucket.contains(".-") || bucket.contains("-.") {
        return false;
    }
    if bucket.parse::<Ipv4Addr>().is_ok() {
        return false;
    }
    if bucket.starts_with("xn--")
        || bucket.starts_with("sthree-")
        || bucket.ends_with("-s3alias")
        || bucket.ends_with("--ol-s3")
    {
        return false;
    }
    true
}

/// Validates a non-empty object-store prefix: no leading/trailing `/`, no `..`
/// or `.` segments, no `//`, and only safe path characters.
pub fn is_valid_prefix(prefix: &str) -> bool {
    if prefix.is_empty()
        || prefix.len() > 256
        || prefix.starts_with('/')
        || prefix.ends_with('/')
        || prefix.contains("//")
    {
        return false;
    }
    if !prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
    {
        return false;
    }
    prefix
        .split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Validates an HTTPS object store endpoint URL (`https://...`), rejecting
/// cleartext HTTP, embedded credentials (`@`), query/fragment, and traversal.
pub fn is_valid_https_endpoint(url: &str) -> bool {
    if url.len() > 512
        || url
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return false;
    };
    if rest.is_empty()
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('\\')
    {
        return false;
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], Some(&rest[idx..])),
        None => (rest, None),
    };
    if authority.is_empty() {
        return false;
    }
    let host_valid = if let Some(after_open) = authority.strip_prefix('[') {
        match after_open.find(']') {
            Some(close_idx) => {
                let ip_part = &after_open[..close_idx];
                let trailing = &after_open[close_idx + 1..];
                let ip_ok = ip_part
                    .parse::<Ipv6Addr>()
                    .is_ok_and(|ip| !ip.is_unspecified() && !ip.is_multicast());
                let port_ok = trailing.is_empty()
                    || trailing
                        .strip_prefix(':')
                        .is_some_and(|p| parse_nonzero_port(p).is_some());
                ip_ok && port_ok
            }
            None => false,
        }
    } else {
        let (host, port_ok) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, !h.contains(':') && parse_nonzero_port(p).is_some()),
            None => (authority, true),
        };
        if !port_ok || host.is_empty() {
            false
        } else if let Ok(v4) = host.parse::<Ipv4Addr>() {
            !v4.is_unspecified() && !v4.is_multicast()
        } else {
            is_valid_dns_hostname(host)
        }
    };
    if !host_valid {
        return false;
    }
    if let Some(p) = path {
        if p.contains("//") {
            return false;
        }
        let trimmed = p.trim_start_matches('/');
        if !trimmed.is_empty() {
            if !trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/'))
            {
                return false;
            }
            if trimmed.split('/').any(|seg| seg == "." || seg == "..") {
                return false;
            }
        }
    }
    true
}

/// Validates a KMS / key-alias identifier, explicitly rejecting raw key
/// material (hex keys, base64 keys, PEM blocks, and raw-secret prefixes).
pub fn is_valid_key_id(key_id: &str) -> bool {
    if key_id.is_empty() || key_id.len() > 128 || key_id.contains("..") {
        return false;
    }
    // Rejects whitespace, `=`, `+`, control chars, and non-identifier punctuation.
    if !key_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'/' | b'.'))
    {
        return false;
    }
    let lower = key_id.to_ascii_lowercase();
    for forbidden_prefix in [
        "raw:",
        "hex:",
        "base64:",
        "b64:",
        "secret:",
        "keymaterial:",
        "private:",
        "0x",
    ] {
        if lower.starts_with(forbidden_prefix) {
            return false;
        }
    }
    if lower.contains("private") || lower.contains("begin") {
        return false;
    }
    // Reject bare raw hex keys (e.g. 128/256/512-bit keys passed directly).
    if key_id.len() >= 32 && key_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return false;
    }
    // Reject any embedded 64+ char raw hex key segment.
    let mut hex_run = 0usize;
    for b in key_id.bytes() {
        if b.is_ascii_hexdigit() {
            hex_run += 1;
            if hex_run >= 64 {
                return false;
            }
        } else {
            hex_run = 0;
        }
    }
    true
}

// ============================================================================
// Part A — WireGuard Multi-Region Mesh & Direct Project Routing (RC76)
// ============================================================================

/// A compute host participating in the multi-region WireGuard overlay mesh.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshNode {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub mesh_ip: String,
    pub wg_pubkey: String,
    pub wg_endpoint: Option<String>,
    pub direct_udp_reachable: bool,
    pub accepting: bool,
    pub available_vcpu: u32,
    pub available_memory_mib: u32,
    pub available_disk_gib: u32,
    pub rtt_by_region: BTreeMap<String, u32>,
}

impl MeshNode {
    pub fn parse_json(raw: &[u8]) -> Result<Self, MeshError> {
        let node: Self = strict_parse_json(raw)?;
        node.validate()?;
        Ok(node)
    }

    pub fn validate(&self) -> Result<(), MeshError> {
        if !valid_id(&self.host) {
            return Err(MeshError::InvalidHost {
                host: self.host.clone(),
            });
        }
        if !valid_id(&self.region) {
            return Err(MeshError::InvalidRegion {
                host: self.host.clone(),
                region: self.region.clone(),
            });
        }
        if !valid_id(&self.zone) {
            return Err(MeshError::InvalidZone {
                host: self.host.clone(),
                zone: self.zone.clone(),
            });
        }
        if !valid_id(&self.pool) {
            return Err(MeshError::InvalidPool {
                host: self.host.clone(),
                pool: self.pool.clone(),
            });
        }
        if parse_mesh_ip(&self.mesh_ip).is_none() {
            return Err(MeshError::InvalidMeshIp {
                host: self.host.clone(),
                mesh_ip: self.mesh_ip.clone(),
            });
        }
        if !is_valid_wg_pubkey(&self.wg_pubkey) {
            return Err(MeshError::InvalidWireGuardPubkey {
                host: self.host.clone(),
            });
        }
        if let Some(ep) = &self.wg_endpoint
            && !is_valid_wg_endpoint(ep)
        {
            return Err(MeshError::InvalidWireGuardEndpoint {
                host: self.host.clone(),
                endpoint: ep.clone(),
            });
        }
        for region in self.rtt_by_region.keys() {
            if !valid_id(region) {
                return Err(MeshError::InvalidRttRegion {
                    host: self.host.clone(),
                    region: region.clone(),
                });
            }
        }
        Ok(())
    }
}

/// Validates a mesh node inventory for individual correctness and global
/// uniqueness of host IDs, mesh overlay IPs, and WireGuard public keys.
pub fn validate_mesh_nodes(nodes: &[MeshNode]) -> Result<(), MeshError> {
    let mut hosts = BTreeSet::new();
    let mut ips = BTreeSet::new();
    let mut pubkeys = BTreeSet::new();
    for node in nodes {
        node.validate()?;
        if !hosts.insert(node.host.as_str()) {
            return Err(MeshError::DuplicateHost {
                host: node.host.clone(),
            });
        }
        let parsed_ip = parse_mesh_ip(&node.mesh_ip).ok_or_else(|| MeshError::InvalidMeshIp {
            host: node.host.clone(),
            mesh_ip: node.mesh_ip.clone(),
        })?;
        if !ips.insert(parsed_ip) {
            return Err(MeshError::DuplicateMeshIp {
                mesh_ip: node.mesh_ip.clone(),
            });
        }
        if !pubkeys.insert(node.wg_pubkey.as_str()) {
            return Err(MeshError::DuplicateWireGuardPubkey {
                pubkey: node.wg_pubkey.clone(),
            });
        }
    }
    Ok(())
}

/// Region, zone, pool, peer co-location, and minimum resource preferences for
/// selecting a mesh host.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementPreference {
    pub required_region: Option<String>,
    pub required_zone: Option<String>,
    pub required_pool: Option<String>,
    pub co_locate_with_host: Option<String>,
    pub prefer_same_region: bool,
    pub min_vcpu: u32,
    pub min_memory_mib: u32,
    pub min_disk_gib: u32,
}

impl PlacementPreference {
    pub fn parse_json(raw: &[u8]) -> Result<Self, MeshError> {
        let pref: Self = strict_parse_json(raw)?;
        pref.validate()?;
        Ok(pref)
    }

    pub fn validate(&self) -> Result<(), MeshError> {
        if self.min_vcpu == 0 || self.min_memory_mib == 0 || self.min_disk_gib == 0 {
            return Err(MeshError::InvalidPreference {
                reason: "min_vcpu, min_memory_mib, and min_disk_gib must all be > 0".into(),
            });
        }
        if let Some(region) = &self.required_region
            && !valid_id(region)
        {
            return Err(MeshError::InvalidPreference {
                reason: format!("invalid required_region: {region}"),
            });
        }
        if let Some(zone) = &self.required_zone
            && !valid_id(zone)
        {
            return Err(MeshError::InvalidPreference {
                reason: format!("invalid required_zone: {zone}"),
            });
        }
        if let Some(pool) = &self.required_pool
            && !valid_id(pool)
        {
            return Err(MeshError::InvalidPreference {
                reason: format!("invalid required_pool: {pool}"),
            });
        }
        if let Some(host) = &self.co_locate_with_host
            && !valid_id(host)
        {
            return Err(MeshError::InvalidPreference {
                reason: format!("invalid co_locate_with_host: {host}"),
            });
        }
        Ok(())
    }
}

/// Affinity tier chosen by `select_mesh_host`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlacementTier {
    CoLocated,
    SameRegion,
    CrossRegion,
    DirectMatch,
}

/// Deterministic placement output from `select_mesh_host`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshPlacementDecision {
    pub host: String,
    pub region: String,
    pub zone: String,
    pub pool: String,
    pub mesh_ip: String,
    pub tier: PlacementTier,
    pub estimated_rtt_ms: Option<u32>,
}

fn estimate_rtt_ms(
    candidate: &MeshNode,
    anchor_host: Option<&MeshNode>,
    anchor_region: Option<&str>,
) -> Option<u32> {
    if let Some(peer) = anchor_host
        && candidate.host == peer.host
    {
        return Some(0);
    }
    if let Some(region) = anchor_region {
        if let Some(&rtt) = candidate.rtt_by_region.get(region) {
            return Some(rtt);
        }
        if let Some(peer) = anchor_host
            && let Some(&rtt) = peer.rtt_by_region.get(&candidate.region)
        {
            return Some(rtt);
        }
    }
    None
}

/// Deterministically selects the best eligible mesh host for a workload.
///
/// Hard constraints enforced unconditionally:
/// - `accepting == true`
/// - `available_vcpu >= min_vcpu`, `available_memory_mib >= min_memory_mib`,
///   `available_disk_gib >= min_disk_gib`
/// - `required_region`, `required_zone`, and `required_pool` (when set)
///
/// Ranking among eligible hosts:
/// 1. Co-located with `co_locate_with_host` (when eligible)
/// 2. Same-region host (when `prefer_same_region` and an anchor region exists),
///    ordered by lowest RTT then host ID
/// 3. Cross-region (or direct match) host, ordered by lowest RTT then host ID
pub fn select_mesh_host(
    nodes: &[MeshNode],
    pref: &PlacementPreference,
) -> Result<MeshPlacementDecision, MeshError> {
    pref.validate()?;
    if nodes.is_empty() {
        return Err(MeshError::EmptyMesh);
    }
    validate_mesh_nodes(nodes)?;

    let anchor_host = pref
        .co_locate_with_host
        .as_deref()
        .and_then(|peer| nodes.iter().find(|n| n.host == peer));
    let anchor_region = anchor_host
        .map(|n| n.region.as_str())
        .or(pref.required_region.as_deref());

    let mut eligible: Vec<&MeshNode> = Vec::new();
    let mut matched_region = false;
    let mut matched_zone = false;
    let mut matched_pool = false;
    let mut any_accepting = false;

    for node in nodes {
        if let Some(req_region) = &pref.required_region
            && node.region != *req_region
        {
            continue;
        }
        matched_region = true;

        if let Some(req_zone) = &pref.required_zone
            && node.zone != *req_zone
        {
            continue;
        }
        matched_zone = true;

        if let Some(req_pool) = &pref.required_pool
            && node.pool != *req_pool
        {
            continue;
        }
        matched_pool = true;

        if !node.accepting {
            continue;
        }
        any_accepting = true;

        if node.available_vcpu < pref.min_vcpu
            || node.available_memory_mib < pref.min_memory_mib
            || node.available_disk_gib < pref.min_disk_gib
        {
            continue;
        }
        eligible.push(node);
    }

    if eligible.is_empty() {
        let reason = if !matched_region {
            format!(
                "no host matched required region '{}'",
                pref.required_region.as_deref().unwrap_or("")
            )
        } else if !matched_zone {
            format!(
                "no host matched required zone '{}'",
                pref.required_zone.as_deref().unwrap_or("")
            )
        } else if !matched_pool {
            format!(
                "no host matched required pool '{}'",
                pref.required_pool.as_deref().unwrap_or("")
            )
        } else if !any_accepting {
            "no matching host is currently accepting placements".into()
        } else {
            format!(
                "no accepting host has required headroom ({} vCPU, {} MiB RAM, {} GiB disk)",
                pref.min_vcpu, pref.min_memory_mib, pref.min_disk_gib
            )
        };
        return Err(MeshError::NoEligibleHost { reason });
    }

    struct RankedCandidate<'a> {
        tier_rank: u8,
        sort_rtt: u32,
        tier: PlacementTier,
        estimated_rtt_ms: Option<u32>,
        node: &'a MeshNode,
    }

    let mut ranked: Vec<RankedCandidate<'_>> = eligible
        .into_iter()
        .map(|node| {
            let is_colocated = pref.co_locate_with_host.as_deref() == Some(node.host.as_str());
            let rtt = estimate_rtt_ms(node, anchor_host, anchor_region);
            let (tier_rank, tier) = if is_colocated {
                (0u8, PlacementTier::CoLocated)
            } else if let Some(region) = anchor_region {
                if node.region == region {
                    let rank = if pref.prefer_same_region { 1 } else { 2 };
                    (rank, PlacementTier::SameRegion)
                } else {
                    (2, PlacementTier::CrossRegion)
                }
            } else {
                (2, PlacementTier::DirectMatch)
            };
            RankedCandidate {
                tier_rank,
                sort_rtt: rtt.unwrap_or(u32::MAX),
                tier,
                estimated_rtt_ms: rtt,
                node,
            }
        })
        .collect();

    ranked.sort_by(|a, b| {
        (a.tier_rank, a.sort_rtt, a.node.host.as_str()).cmp(&(
            b.tier_rank,
            b.sort_rtt,
            b.node.host.as_str(),
        ))
    });
    let best = &ranked[0];
    let chosen = best.node;

    Ok(MeshPlacementDecision {
        host: chosen.host.clone(),
        region: chosen.region.clone(),
        zone: chosen.zone.clone(),
        pool: chosen.pool.clone(),
        mesh_ip: chosen.mesh_ip.clone(),
        tier: best.tier,
        estimated_rtt_ms: best.estimated_rtt_ms,
    })
}

/// Directed TCP rule from one project member cell to another on a given port.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectedRule {
    pub from_cell: String,
    pub to_cell: String,
    pub port: u16,
}

/// Multi-service project routing specification supporting unlimited members and
/// directed rules across hosts and regions.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRouteSpec {
    pub project_id: String,
    pub member_hosts: BTreeMap<String, String>,
    pub rules: Vec<DirectedRule>,
}

impl ProjectRouteSpec {
    pub fn parse_json(raw: &[u8]) -> Result<Self, MeshError> {
        strict_parse_json(raw)
    }
}

/// Transport selected for a single directed project rule.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RouteTransport {
    LocalLoopback,
    DirectWireGuard {
        src_mesh_ip: String,
        dst_mesh_ip: String,
        dst_pubkey: String,
        dst_endpoint: String,
    },
    ControllerRelayFallback {
        reason: String,
    },
}

/// Concrete transport decision for a single directed project rule.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedRoute {
    pub project_id: String,
    pub from_cell: String,
    pub to_cell: String,
    pub port: u16,
    pub from_host: String,
    pub to_host: String,
    pub transport: RouteTransport,
}

/// Deterministically plans per-rule transport for a multi-member project.
///
/// - Same host -> `RouteTransport::LocalLoopback`
/// - Cross-host with both peers UDP-reachable and configured with endpoints ->
///   `RouteTransport::DirectWireGuard`
/// - Cross-host where either peer is NAT-blocked or missing an endpoint ->
///   `RouteTransport::ControllerRelayFallback`
pub fn plan_project_routing(
    nodes: &[MeshNode],
    spec: &ProjectRouteSpec,
) -> Result<Vec<PlannedRoute>, MeshError> {
    if nodes.is_empty() {
        return Err(MeshError::EmptyMesh);
    }
    validate_mesh_nodes(nodes)?;

    if !valid_id(&spec.project_id) {
        return Err(MeshError::InvalidProjectId {
            project_id: spec.project_id.clone(),
        });
    }

    let node_by_host: BTreeMap<&str, &MeshNode> =
        nodes.iter().map(|n| (n.host.as_str(), n)).collect();

    for (cell_id, host) in &spec.member_hosts {
        if !valid_id(cell_id) {
            return Err(MeshError::InvalidCellId {
                cell_id: cell_id.clone(),
            });
        }
        if !valid_id(host) {
            return Err(MeshError::InvalidHost { host: host.clone() });
        }
        if !node_by_host.contains_key(host.as_str()) {
            return Err(MeshError::UnknownHost { host: host.clone() });
        }
    }

    let mut seen_rules: BTreeSet<(&str, &str, u16)> = BTreeSet::new();
    let mut ordered_rules: Vec<&DirectedRule> = Vec::with_capacity(spec.rules.len());
    for rule in &spec.rules {
        if !valid_id(&rule.from_cell) {
            return Err(MeshError::InvalidCellId {
                cell_id: rule.from_cell.clone(),
            });
        }
        if !valid_id(&rule.to_cell) {
            return Err(MeshError::InvalidCellId {
                cell_id: rule.to_cell.clone(),
            });
        }
        if rule.from_cell == rule.to_cell {
            return Err(MeshError::SelfRoute {
                cell_id: rule.from_cell.clone(),
            });
        }
        if rule.port == 0 || rule.port == RESERVED_PROXY_PORT {
            return Err(MeshError::InvalidPort { port: rule.port });
        }
        if !spec.member_hosts.contains_key(&rule.from_cell) {
            return Err(MeshError::UnknownMemberCell {
                cell_id: rule.from_cell.clone(),
            });
        }
        if !spec.member_hosts.contains_key(&rule.to_cell) {
            return Err(MeshError::UnknownMemberCell {
                cell_id: rule.to_cell.clone(),
            });
        }
        if !seen_rules.insert((rule.from_cell.as_str(), rule.to_cell.as_str(), rule.port)) {
            return Err(MeshError::DuplicateRule {
                from_cell: rule.from_cell.clone(),
                to_cell: rule.to_cell.clone(),
                port: rule.port,
            });
        }
        ordered_rules.push(rule);
    }

    ordered_rules.sort();

    let mut planned = Vec::with_capacity(ordered_rules.len());
    for rule in ordered_rules {
        let from_host = &spec.member_hosts[&rule.from_cell];
        let to_host = &spec.member_hosts[&rule.to_cell];
        let from_node = node_by_host[from_host.as_str()];
        let to_node = node_by_host[to_host.as_str()];

        let transport = if from_host == to_host {
            RouteTransport::LocalLoopback
        } else {
            match (
                from_node.direct_udp_reachable,
                from_node.wg_endpoint.as_deref(),
                to_node.direct_udp_reachable,
                to_node.wg_endpoint.as_deref(),
            ) {
                (true, Some(_), true, Some(dst_ep)) => RouteTransport::DirectWireGuard {
                    src_mesh_ip: from_node.mesh_ip.clone(),
                    dst_mesh_ip: to_node.mesh_ip.clone(),
                    dst_pubkey: to_node.wg_pubkey.clone(),
                    dst_endpoint: dst_ep.to_string(),
                },
                (false, _, _, _) => RouteTransport::ControllerRelayFallback {
                    reason: format!(
                        "source host '{}' is NAT-blocked (direct UDP unreachable)",
                        from_node.host
                    ),
                },
                (_, None, _, _) => RouteTransport::ControllerRelayFallback {
                    reason: format!(
                        "source host '{}' is missing a WireGuard endpoint",
                        from_node.host
                    ),
                },
                (_, _, false, _) => RouteTransport::ControllerRelayFallback {
                    reason: format!(
                        "destination host '{}' is NAT-blocked (direct UDP unreachable)",
                        to_node.host
                    ),
                },
                (_, _, _, None) => RouteTransport::ControllerRelayFallback {
                    reason: format!(
                        "destination host '{}' is missing a WireGuard endpoint",
                        to_node.host
                    ),
                },
            }
        };

        planned.push(PlannedRoute {
            project_id: spec.project_id.clone(),
            from_cell: rule.from_cell.clone(),
            to_cell: rule.to_cell.clone(),
            port: rule.port,
            from_host: from_host.clone(),
            to_host: to_host.clone(),
            transport,
        });
    }

    Ok(planned)
}

/// Renders sanitized WireGuard `[Peer]` stanzas for `local_host`.
///
/// Guarantees:
/// - Excludes `local_host` itself.
/// - Deterministic peer ordering by host ID.
/// - Exact `/32` (IPv4) or `/128` (IPv6) `AllowedIPs` from parsed `IpAddr`.
/// - Emits `Endpoint` only when the peer is directly UDP-reachable with a valid endpoint.
/// - Always emits `PersistentKeepalive = 25`.
/// - Never emits `[Interface]`, `PrivateKey`, or any secret key material.
pub fn render_wg_peer_config(local_host: &str, peers: &[MeshNode]) -> Result<String, MeshError> {
    if !valid_id(local_host) {
        return Err(MeshError::InvalidHost {
            host: local_host.to_string(),
        });
    }
    validate_mesh_nodes(peers)?;

    let mut remote_peers: Vec<&MeshNode> = peers
        .iter()
        .filter(|peer| peer.host != local_host)
        .collect();
    remote_peers.sort_by(|a, b| a.host.cmp(&b.host));

    let mut stanzas = Vec::with_capacity(remote_peers.len());
    for peer in remote_peers {
        let ip = parse_mesh_ip(&peer.mesh_ip).ok_or_else(|| MeshError::InvalidMeshIp {
            host: peer.host.clone(),
            mesh_ip: peer.mesh_ip.clone(),
        })?;
        let allowed_ip = match ip {
            IpAddr::V4(v4) => format!("{v4}/32"),
            IpAddr::V6(v6) => format!("{v6}/128"),
        };

        let mut stanza = String::new();
        stanza.push_str(&format!(
            "# peer: {} ({}/{})\n",
            peer.host, peer.region, peer.zone
        ));
        stanza.push_str("[Peer]\n");
        stanza.push_str(&format!("PublicKey = {}\n", peer.wg_pubkey));
        stanza.push_str(&format!("AllowedIPs = {allowed_ip}\n"));
        if peer.direct_udp_reachable
            && let Some(endpoint) = &peer.wg_endpoint
        {
            stanza.push_str(&format!("Endpoint = {endpoint}\n"));
        }
        stanza.push_str(&format!("PersistentKeepalive = {WG_PERSISTENT_KEEPALIVE}"));
        stanzas.push(stanza);
    }

    if stanzas.is_empty() {
        Ok(String::new())
    } else {
        let mut out = stanzas.join("\n\n");
        out.push('\n');
        Ok(out)
    }
}

// ============================================================================
// Part B — Portable S3/RustFS Encrypted Snapshot Manifests (RC77)
// ============================================================================

/// S3 / RustFS object storage target for portable encrypted snapshots.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObjectStoreTarget {
    pub bucket: String,
    pub prefix: String,
    pub endpoint_url: String,
    pub region: String,
    pub path_style: bool,
}

impl ObjectStoreTarget {
    pub fn parse_json(raw: &[u8]) -> Result<Self, MeshError> {
        let target: Self = strict_parse_json(raw)?;
        target.validate()?;
        Ok(target)
    }

    pub fn validate(&self) -> Result<(), MeshError> {
        if !is_valid_bucket_name(&self.bucket) {
            return Err(MeshError::InvalidBucketName {
                bucket: self.bucket.clone(),
            });
        }
        if !is_valid_prefix(&self.prefix) {
            return Err(MeshError::InvalidPrefix {
                prefix: self.prefix.clone(),
            });
        }
        if !is_valid_https_endpoint(&self.endpoint_url) {
            return Err(MeshError::InvalidEndpointUrl {
                endpoint_url: self.endpoint_url.clone(),
            });
        }
        if !valid_id(&self.region) {
            return Err(MeshError::InvalidTargetRegion {
                region: self.region.clone(),
            });
        }
        Ok(())
    }

    /// Computes the canonical content-addressed object key
    /// `<prefix>/<snapshot_id>/<ciphertext_sha256>.enc`.
    pub fn object_key_for(
        &self,
        snapshot_id: &str,
        ciphertext_sha256: &str,
    ) -> Result<String, MeshError> {
        self.validate()?;
        if !valid_id(snapshot_id) {
            return Err(MeshError::InvalidSnapshotId {
                snapshot_id: snapshot_id.to_string(),
            });
        }
        if !is_lower_hex(ciphertext_sha256, 64) {
            return Err(MeshError::InvalidSha256 {
                field: "ciphertext_sha256".into(),
            });
        }
        Ok(format!(
            "{}/{}/{}.enc",
            self.prefix, snapshot_id, ciphertext_sha256
        ))
    }

    /// Validates both this target and a manifest, verifying exact object key binding.
    pub fn validate_manifest(&self, manifest: &PortableSnapshotManifest) -> Result<(), MeshError> {
        self.validate()?;
        manifest.validate()?;
        let expected = self.object_key_for(&manifest.snapshot_id, &manifest.ciphertext_sha256)?;
        if manifest.object_key != expected {
            return Err(MeshError::ObjectKeyMismatch {
                expected,
                actual: manifest.object_key.clone(),
            });
        }
        Ok(())
    }
}

/// Signed metadata manifest describing an encrypted snapshot artifact stored in
/// S3/RustFS for portable cross-host and cross-region restore.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortableSnapshotManifest {
    pub version: u8,
    pub snapshot_id: String,
    pub owner: String,
    pub source_host: String,
    pub source_region: String,
    pub arch: String,
    pub runtime: String,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub plaintext_sha256: String,
    pub ciphertext_sha256: String,
    pub cipher: String,
    pub key_id: String,
    pub object_key: String,
    pub created_at: u64,
    pub signature_ed25519: String,
}

impl PortableSnapshotManifest {
    pub fn parse_json(raw: &[u8]) -> Result<Self, MeshError> {
        let manifest: Self = strict_parse_json(raw)?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), MeshError> {
        if self.version != MANIFEST_VERSION {
            return Err(MeshError::InvalidManifestVersion {
                version: self.version,
            });
        }
        if !valid_id(&self.snapshot_id) {
            return Err(MeshError::InvalidSnapshotId {
                snapshot_id: self.snapshot_id.clone(),
            });
        }
        if !valid_id(&self.owner) {
            return Err(MeshError::InvalidOwner {
                owner: self.owner.clone(),
            });
        }
        if !valid_id(&self.source_host) {
            return Err(MeshError::InvalidHost {
                host: self.source_host.clone(),
            });
        }
        if !valid_id(&self.source_region) {
            return Err(MeshError::InvalidRegion {
                host: self.source_host.clone(),
                region: self.source_region.clone(),
            });
        }
        if !is_valid_arch(&self.arch) {
            return Err(MeshError::InvalidArch {
                arch: self.arch.clone(),
            });
        }
        if !is_valid_runtime(&self.runtime) {
            return Err(MeshError::InvalidRuntime {
                runtime: self.runtime.clone(),
            });
        }
        if self.plaintext_bytes == 0 {
            return Err(MeshError::InvalidSize {
                field: "plaintext_bytes".into(),
            });
        }
        // AES-256-GCM artifacts carry at least a 16-byte authentication tag.
        if self.ciphertext_bytes <= 16 {
            return Err(MeshError::InvalidSize {
                field: "ciphertext_bytes".into(),
            });
        }
        if !is_lower_hex(&self.plaintext_sha256, 64) {
            return Err(MeshError::InvalidSha256 {
                field: "plaintext_sha256".into(),
            });
        }
        if !is_lower_hex(&self.ciphertext_sha256, 64) {
            return Err(MeshError::InvalidSha256 {
                field: "ciphertext_sha256".into(),
            });
        }
        if self.plaintext_sha256 == self.ciphertext_sha256 {
            return Err(MeshError::IdenticalPlaintextAndCiphertextHash);
        }
        if self.cipher != REQUIRED_CIPHER {
            return Err(MeshError::InvalidCipher {
                cipher: self.cipher.clone(),
            });
        }
        if !is_valid_key_id(&self.key_id) {
            return Err(MeshError::InvalidKeyId {
                key_id: self.key_id.clone(),
            });
        }

        // Verify exact content-addressed object_key: <prefix>/<snapshot_id>/<ciphertext_sha256>.enc
        let expected_suffix = format!("/{}/{}.enc", self.snapshot_id, self.ciphertext_sha256);
        let Some(prefix) = self.object_key.strip_suffix(&expected_suffix) else {
            return Err(MeshError::ObjectKeyMismatch {
                expected: format!("<prefix>{expected_suffix}"),
                actual: self.object_key.clone(),
            });
        };
        if !is_valid_prefix(prefix) {
            return Err(MeshError::InvalidPrefix {
                prefix: prefix.to_string(),
            });
        }

        if self.created_at == 0 || self.created_at > MAX_SAFE_INTEGER {
            return Err(MeshError::InvalidTimestamp {
                created_at: self.created_at,
            });
        }
        if !is_lower_hex(&self.signature_ed25519, 128)
            || self.signature_ed25519.bytes().all(|b| b == b'0')
        {
            return Err(MeshError::InvalidSignature);
        }

        Ok(())
    }

    /// Returns the minimum whole GiB of free target disk space required to
    /// verify and restore this snapshot.
    pub fn required_disk_gib(&self) -> u64 {
        self.plaintext_bytes
            .max(self.ciphertext_bytes)
            .div_ceil(GIB)
    }
}

/// Verified plan for restoring a portable encrypted snapshot onto a target host.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrossHostRestorePlan {
    pub snapshot_id: String,
    pub source_host: String,
    pub source_region: String,
    pub target_host: String,
    pub arch: String,
    pub runtime: String,
    pub object_key: String,
    pub key_id: String,
    pub expected_ciphertext_sha256: String,
    pub expected_plaintext_sha256: String,
    pub required_disk_gib: u64,
    pub cross_host: bool,
}

/// Verifies manifest integrity, architecture and runtime compatibility, exact
/// content-addressed object key binding, and target disk headroom before
/// returning a deterministic restore plan.
pub fn plan_cross_host_restore(
    manifest: &PortableSnapshotManifest,
    target_host: &str,
    target_arch: &str,
    target_runtime: &str,
    target_free_gib: u32,
) -> Result<CrossHostRestorePlan, MeshError> {
    manifest.validate()?;

    if !valid_id(target_host) {
        return Err(MeshError::InvalidHost {
            host: target_host.to_string(),
        });
    }
    if !is_valid_arch(target_arch) {
        return Err(MeshError::InvalidArch {
            arch: target_arch.to_string(),
        });
    }
    if !is_valid_runtime(target_runtime) {
        return Err(MeshError::InvalidRuntime {
            runtime: target_runtime.to_string(),
        });
    }
    if manifest.arch != target_arch {
        return Err(MeshError::ArchMismatch {
            source: manifest.arch.clone(),
            target: target_arch.to_string(),
        });
    }
    if manifest.runtime != target_runtime {
        return Err(MeshError::RuntimeMismatch {
            source: manifest.runtime.clone(),
            target: target_runtime.to_string(),
        });
    }

    let required_disk_gib = manifest.required_disk_gib();
    if u64::from(target_free_gib) < required_disk_gib {
        return Err(MeshError::InsufficientDiskSpace {
            required_gib: required_disk_gib,
            available_gib: target_free_gib,
        });
    }

    Ok(CrossHostRestorePlan {
        snapshot_id: manifest.snapshot_id.clone(),
        source_host: manifest.source_host.clone(),
        source_region: manifest.source_region.clone(),
        target_host: target_host.to_string(),
        arch: manifest.arch.clone(),
        runtime: manifest.runtime.clone(),
        object_key: manifest.object_key.clone(),
        key_id: manifest.key_id.clone(),
        expected_ciphertext_sha256: manifest.ciphertext_sha256.clone(),
        expected_plaintext_sha256: manifest.plaintext_sha256.clone(),
        required_disk_gib,
        cross_host: manifest.source_host != target_host,
    })
}

/// Validates both an `ObjectStoreTarget` and a `PortableSnapshotManifest`
/// (including exact target-prefix object-key binding), then plans the restore.
pub fn plan_cross_host_restore_from_target(
    target: &ObjectStoreTarget,
    manifest: &PortableSnapshotManifest,
    target_host: &str,
    target_arch: &str,
    target_runtime: &str,
    target_free_gib: u32,
) -> Result<CrossHostRestorePlan, MeshError> {
    target.validate_manifest(manifest)?;
    plan_cross_host_restore(
        manifest,
        target_host,
        target_arch,
        target_runtime,
        target_free_gib,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wg_key(seed: char) -> String {
        // 42 seed chars + 'A' (value 0 -> canonical zeroed trailing bits) + '='
        let mut s = String::with_capacity(44);
        for _ in 0..42 {
            s.push(seed);
        }
        s.push('A');
        s.push('=');
        s
    }

    fn sample_node(host: &str, region: &str, zone: &str, ip: &str, key_seed: char) -> MeshNode {
        MeshNode {
            host: host.into(),
            region: region.into(),
            zone: zone.into(),
            pool: "general".into(),
            mesh_ip: ip.into(),
            wg_pubkey: wg_key(key_seed),
            wg_endpoint: Some(format!("{ip}:51820")),
            direct_udp_reachable: true,
            accepting: true,
            available_vcpu: 8,
            available_memory_mib: 16384,
            available_disk_gib: 100,
            rtt_by_region: BTreeMap::from([
                ("us-east-1".into(), 2),
                ("eu-west-1".into(), 82),
                ("ap-south-1".into(), 190),
            ]),
        }
    }

    fn sample_manifest() -> PortableSnapshotManifest {
        let plain = "a".repeat(64);
        let cipher = "b".repeat(64);
        PortableSnapshotManifest {
            version: 1,
            snapshot_id: "snap-media-01".into(),
            owner: "alice".into(),
            source_host: "us-east-node-1".into(),
            source_region: "us-east-1".into(),
            arch: "amd64".into(),
            runtime: "microvm".into(),
            plaintext_bytes: 4 * GIB,
            ciphertext_bytes: 2 * GIB,
            plaintext_sha256: plain,
            ciphertext_sha256: cipher.clone(),
            cipher: "aes-256-gcm".into(),
            key_id: "kms:cells/prod/snap-kek-v1".into(),
            object_key: format!("prod/snapshots/snap-media-01/{cipher}.enc"),
            created_at: 1_765_000_000,
            signature_ed25519: "c".repeat(128),
        }
    }

    #[test]
    fn wg_pubkey_strict_validation() {
        assert!(is_valid_wg_pubkey(&wg_key('Q')));
        assert!(is_valid_wg_pubkey(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        // Wrong length
        assert!(!is_valid_wg_pubkey("AAAA="));
        // Missing '='
        assert!(!is_valid_wg_pubkey(&"A".repeat(44)));
        // Double '=='
        assert!(!is_valid_wg_pubkey(&format!("{}===", "A".repeat(41))));
        assert!(!is_valid_wg_pubkey(&format!("{}==", "A".repeat(42))));
        // Non-canonical trailing bits ('B' = 1 -> bottom 2 bits != 0)
        assert!(!is_valid_wg_pubkey(&format!("{}B=", "A".repeat(42))));
        // URL-safe base64 rejected
        assert!(!is_valid_wg_pubkey(&format!("-{}A=", "A".repeat(41))));
        // Whitespace/newline rejected
        assert!(!is_valid_wg_pubkey(&format!("{}A=\n", "A".repeat(42))));
    }

    #[test]
    fn wg_endpoint_validation() {
        assert!(is_valid_wg_endpoint("203.0.113.10:51820"));
        assert!(is_valid_wg_endpoint("[2001:db8::1]:51820"));
        assert!(is_valid_wg_endpoint("wg-us1.cells.example.com:51820"));
        assert!(!is_valid_wg_endpoint("203.0.113.10:0"));
        assert!(!is_valid_wg_endpoint("0.0.0.0:51820"));
        assert!(!is_valid_wg_endpoint("203.0.113.10"));
        assert!(!is_valid_wg_endpoint("203.0.113.10:51820\nPrivateKey=x"));
        assert!(!is_valid_wg_endpoint("host with space:51820"));
    }

    #[test]
    fn node_uniqueness_rejects_duplicate_host_ip_and_key() {
        let a = sample_node("node-a", "us-east-1", "us-east-1a", "10.200.0.1", 'a');
        let mut dup_host = sample_node("node-a", "us-east-1", "us-east-1b", "10.200.0.2", 'b');
        assert_eq!(
            validate_mesh_nodes(&[a.clone(), dup_host.clone()]).unwrap_err(),
            MeshError::DuplicateHost {
                host: "node-a".into()
            }
        );

        dup_host.host = "node-b".into();
        dup_host.mesh_ip = "10.200.0.1".into();
        assert_eq!(
            validate_mesh_nodes(&[a.clone(), dup_host.clone()]).unwrap_err(),
            MeshError::DuplicateMeshIp {
                mesh_ip: "10.200.0.1".into()
            }
        );

        dup_host.mesh_ip = "10.200.0.2".into();
        dup_host.wg_pubkey = a.wg_pubkey.clone();
        assert_eq!(
            validate_mesh_nodes(&[a, dup_host]).unwrap_err(),
            MeshError::DuplicateWireGuardPubkey {
                pubkey: wg_key('a')
            }
        );
    }

    #[test]
    fn bucket_prefix_endpoint_and_key_id_validation() {
        assert!(is_valid_bucket_name("cells-snapshots-prod"));
        assert!(is_valid_bucket_name("rustfs.bucket.01"));
        assert!(!is_valid_bucket_name("ab"));
        assert!(!is_valid_bucket_name("UpperCase"));
        assert!(!is_valid_bucket_name("192.168.1.1"));
        assert!(!is_valid_bucket_name("bad..dots"));
        assert!(!is_valid_bucket_name("-leading-dash"));

        assert!(is_valid_prefix("prod/snapshots"));
        assert!(is_valid_prefix("v1.0/team_a"));
        assert!(!is_valid_prefix(""));
        assert!(!is_valid_prefix("/leading/slash"));
        assert!(!is_valid_prefix("trailing/slash/"));
        assert!(!is_valid_prefix("prod/../escape"));
        assert!(!is_valid_prefix("../escape"));
        assert!(!is_valid_prefix("prod//double"));

        assert!(is_valid_https_endpoint(
            "https://s3.us-east-1.amazonaws.com"
        ));
        assert!(is_valid_https_endpoint("https://rustfs.internal:9000"));
        assert!(is_valid_https_endpoint("https://[fd00::1]:9000/s3"));
        assert!(!is_valid_https_endpoint("http://rustfs.internal:9000"));
        assert!(!is_valid_https_endpoint(
            "https://user:pass@rustfs.internal:9000"
        ));
        assert!(!is_valid_https_endpoint(
            "https://rustfs.internal:9000/../etc"
        ));

        assert!(is_valid_key_id("kms:cells/prod/snap-kek-v1"));
        assert!(is_valid_key_id(
            "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab"
        ));
        assert!(!is_valid_key_id(&"a".repeat(64)));
        assert!(!is_valid_key_id(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        ));
        assert!(!is_valid_key_id("-----BEGIN PRIVATE KEY-----"));
        assert!(!is_valid_key_id("raw:deadbeef"));
        assert!(!is_valid_key_id("hex:012345"));
    }

    #[test]
    fn manifest_json_roundtrip_and_strictness() {
        let m = sample_manifest();
        let bytes = serde_json::to_vec(&m).unwrap();
        assert_eq!(PortableSnapshotManifest::parse_json(&bytes).unwrap(), m);

        let mut val = serde_json::to_value(&m).unwrap();
        val["unexpected"] = serde_json::json!(true);
        let bad = serde_json::to_vec(&val).unwrap();
        assert_eq!(
            PortableSnapshotManifest::parse_json(&bad).unwrap_err(),
            MeshError::InvalidJson
        );
    }

    #[test]
    fn render_wg_config_excludes_self_and_never_emits_private_keys() {
        let mut n1 = sample_node("node-a", "us-east-1", "us-east-1a", "10.200.0.1", 'a');
        let mut n2 = sample_node("node-b", "eu-west-1", "eu-west-1a", "fd00:200::2", 'b');
        let mut n3 = sample_node("node-c", "us-east-1", "us-east-1b", "10.200.0.3", 'c');
        n2.wg_endpoint = Some("[2001:db8::2]:51820".into());
        n3.direct_udp_reachable = false;
        n3.wg_endpoint = None;
        n1.wg_endpoint = Some("203.0.113.1:51820".into());

        let rendered = render_wg_peer_config("node-a", &[n3, n2, n1]).unwrap();
        assert!(!rendered.contains("PrivateKey"));
        assert!(!rendered.contains("[Interface]"));
        assert!(!rendered.contains("node-a"));
        assert!(rendered.contains("AllowedIPs = fd00:200::2/128\n"));
        assert!(rendered.contains("Endpoint = [2001:db8::2]:51820\n"));
        assert!(rendered.contains("AllowedIPs = 10.200.0.3/32\n"));
        assert!(rendered.contains("PersistentKeepalive = 25"));
        // Deterministic ordering: node-b appears before node-c
        let idx_b = rendered.find("node-b").unwrap();
        let idx_c = rendered.find("node-c").unwrap();
        assert!(idx_b < idx_c);
    }
}
