//! Pure validation contracts for multi-Cell shared volumes (RC79) and
//! flexible egress, VPN gateway Cells, and service stack blueprints (RC81).
//!
//! All checks in this module are pure, deterministic, and fail-closed:
//! - Shared volume exports are strictly confined under `/srv/cells/shared/` or
//!   `/var/lib/cells/shared/` with no traversal segments.
//! - Mount paths inside Cells reject root (`/`) and sensitive pseudo-filesystems
//!   (`/proc`, `/sys`, `/dev`).
//! - `ReadWriteOnce` volumes refuse multi-Cell attachment; `ReadOnlyMany` volumes
//!   refuse writable attachments; `ReadWriteMany` volumes enforce consistent
//!   project/owner/UID/GID mapping and verify atomic hardlink/move compatibility.
//! - VPN gateway Cells require `kill_switch == true`, bounded egress rules, and
//!   explicit per-service authorization for every routed client Cell.
//! - Every service image must carry a pinned `sha256:<64hex>` digest, and all
//!   ingress hostnames must be unique and within `allowed_domains`.

use crate::valid_id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const MAX_JSON_BYTES: usize = 262_144;
pub const MIN_QUOTA_GIB: u32 = 1;
pub const MAX_QUOTA_GIB: u32 = 65_536;
pub const MIN_ATTACHMENTS: u16 = 1;
pub const MAX_ATTACHMENTS: u16 = 64;
pub const MIN_GPU_COUNT: u8 = 1;
pub const MAX_GPU_COUNT: u8 = 8;

const ALLOWED_EXPORT_PREFIXES: [&str; 2] = ["/srv/cells/shared/", "/var/lib/cells/shared/"];
const FORBIDDEN_MOUNT_PREFIXES: [&str; 3] = ["/proc", "/sys", "/dev"];

fn default_true() -> bool {
    true
}

fn strict_parse<T>(bytes: &[u8], limit: usize) -> Option<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    let first = *bytes.iter().find(|b| !b.is_ascii_whitespace())?;
    if first != b'{' {
        return None;
    }
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    (wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

// ---------------------------------------------------------------------------
// Part A: Shared Multi-Cell RWX Volumes (RC79)
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum VolumeAccessMode {
    #[serde(rename = "rwo")]
    ReadWriteOnce,
    #[serde(rename = "rwx")]
    ReadWriteMany,
    #[serde(rename = "rox")]
    ReadOnlyMany,
}

impl VolumeAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadWriteOnce => "rwo",
            Self::ReadWriteMany => "rwx",
            Self::ReadOnlyMany => "rox",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SharedStorageBackend {
    #[serde(rename = "host_bind")]
    HostBind,
    #[serde(rename = "virtiofs")]
    VirtioFs,
    #[serde(rename = "nfs")]
    Nfs,
    #[serde(rename = "smb")]
    Smb,
}

impl SharedStorageBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostBind => "host_bind",
            Self::VirtioFs => "virtiofs",
            Self::Nfs => "nfs",
            Self::Smb => "smb",
        }
    }

    /// POSIX-compatible shared storage backends guarantee atomic `rename(2)` and
    /// hardlink (`link(2)`) semantics within a single mounted volume.
    pub fn supports_posix_hardlinks(self) -> bool {
        matches!(self, Self::HostBind | Self::VirtioFs | Self::Nfs)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedVolumeSpec {
    pub id: String,
    pub name: String,
    pub project_id: String,
    pub owner: String,
    pub backend: SharedStorageBackend,
    pub access_mode: VolumeAccessMode,
    pub host_export_path: String,
    pub quota_gib: u32,
    pub uid: u32,
    pub gid: u32,
    pub max_attachments: u16,
}

impl SharedVolumeSpec {
    pub fn parse_json(bytes: &[u8]) -> Option<Self> {
        strict_parse(bytes, MAX_JSON_BYTES)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeAttachment {
    pub volume_id: String,
    pub cell_id: String,
    pub service_name: String,
    pub mount_path: String,
    pub read_only: bool,
    pub same_filesystem_group: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedAttachment {
    pub cell_id: String,
    pub service_name: String,
    pub mount_path: String,
    pub read_only: bool,
    pub uid: u32,
    pub gid: u32,
    pub same_filesystem_group: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemGroupStatus {
    pub group: String,
    pub volume_id: String,
    pub services: Vec<String>,
    pub common_mount_root: Option<String>,
    pub atomic_moves_guaranteed: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedAttachmentPlan {
    pub volume_id: String,
    pub volume_name: String,
    pub project_id: String,
    pub owner: String,
    pub backend: SharedStorageBackend,
    pub access_mode: VolumeAccessMode,
    pub host_export_path: String,
    pub quota_gib: u32,
    pub uid: u32,
    pub gid: u32,
    pub writer_count: usize,
    pub reader_count: usize,
    pub attachments: Vec<ResolvedAttachment>,
    pub common_mount_root: Option<String>,
    pub atomic_hardlinks_guaranteed: bool,
    pub filesystem_groups: Vec<FilesystemGroupStatus>,
}

// ---------------------------------------------------------------------------
// Part B: Flexible Egress, VPN Gateway Cells & Stack Blueprint (RC81)
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PortProtocol {
    Tcp,
    Udp,
}

impl PortProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRule {
    pub protocol: PortProtocol,
    pub port_start: u16,
    pub port_end: u16,
    pub destinations: Vec<String>,
    #[serde(default = "default_true")]
    pub block_private_cidrs: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VpnProtocol {
    Wireguard,
    Openvpn,
}

impl VpnProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wireguard => "wireguard",
            Self::Openvpn => "openvpn",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnGatewaySpec {
    pub cell_name: String,
    pub provider_protocol: VpnProtocol,
    pub kill_switch: bool,
    pub allowed_client_services: Vec<String>,
    pub egress_rules: Vec<EgressRule>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GpuVendor {
    Intel,
    Nvidia,
    Amd,
}

impl GpuVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Intel => "intel",
            Self::Nvidia => "nvidia",
            Self::Amd => "amd",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GpuDeviceClass {
    IgpuRender,
    DiscreteGpu,
}

impl GpuDeviceClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::IgpuRender => "igpu_render",
            Self::DiscreteGpu => "discrete_gpu",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuPassthroughRequest {
    pub vendor: GpuVendor,
    pub device_class: GpuDeviceClass,
    pub count: u8,
    pub exclusive: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServiceRuntime {
    Container,
    Microvm,
}

impl ServiceRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Container => "container",
            Self::Microvm => "microvm",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RestartPolicy {
    Always,
    UnlessStopped,
    OnFailure,
    Never,
}

impl RestartPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::UnlessStopped => "unless_stopped",
            Self::OnFailure => "on_failure",
            Self::Never => "never",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackService {
    pub name: String,
    pub runtime: ServiceRuntime,
    pub image_ref: String,
    pub digest: String,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub restart_policy: RestartPolicy,
    pub mounts: Vec<VolumeAttachment>,
    pub vpn_gateway: Option<String>,
    pub exposed_port: Option<u16>,
    pub ingress_hostname: Option<String>,
    pub gpu: Option<GpuPassthroughRequest>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStackBlueprint {
    pub project_name: String,
    pub owner: String,
    pub shared_volumes: Vec<SharedVolumeSpec>,
    pub vpn_gateways: Vec<VpnGatewaySpec>,
    pub services: Vec<StackService>,
}

impl ServiceStackBlueprint {
    pub fn parse_json(bytes: &[u8]) -> Option<Self> {
        strict_parse(bytes, MAX_JSON_BYTES)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VpnRouteReport {
    pub client_service: String,
    pub gateway: String,
    pub provider_protocol: VpnProtocol,
    pub kill_switch_enforced: bool,
    pub egress_rule_count: usize,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngressRouteReport {
    pub hostname: String,
    pub service_name: String,
    pub exposed_port: u16,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuAllocationSummary {
    pub service_name: String,
    pub vendor: GpuVendor,
    pub device_class: GpuDeviceClass,
    pub count: u8,
    pub exclusive: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackFootprint {
    pub total_vcpu: u64,
    pub total_memory_mib: u64,
    pub total_disk_gib: u64,
    pub total_shared_volume_quota_gib: u64,
    pub total_gpu_count: u32,
    pub gpu_by_vendor: BTreeMap<GpuVendor, u32>,
    pub gpu_allocations: Vec<GpuAllocationSummary>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackValidationReport {
    pub project_name: String,
    pub owner: String,
    pub service_count: usize,
    pub volume_plans: Vec<SharedAttachmentPlan>,
    pub atomic_hardlink_groups: Vec<FilesystemGroupStatus>,
    pub vpn_routes: Vec<VpnRouteReport>,
    pub ingress_routes: Vec<IngressRouteReport>,
    pub footprint: StackFootprint,
}

impl StackValidationReport {
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

// ---------------------------------------------------------------------------
// Error Type
// ---------------------------------------------------------------------------

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum StackError {
    InvalidIdentifier {
        field: String,
        value: String,
    },
    EmptyStack,
    DuplicateVolumeId {
        volume_id: String,
    },
    DuplicateVolumeName {
        name: String,
    },
    DuplicateServiceName {
        service: String,
    },
    DuplicateVpnGateway {
        gateway: String,
    },
    DuplicateCellId {
        cell_id: String,
    },
    InvalidHostExportPath {
        path: String,
        reason: String,
    },
    InvalidQuotaGib {
        quota_gib: u32,
    },
    InvalidMaxAttachments {
        max_attachments: u16,
    },
    VolumeProjectMismatch {
        volume_id: String,
        expected_project: String,
        actual_project: String,
    },
    VolumeOwnerMismatch {
        volume_id: String,
        expected_owner: String,
        actual_owner: String,
    },
    UnknownVolume {
        service: String,
        volume_id: String,
    },
    AttachmentVolumeMismatch {
        expected: String,
        actual: String,
    },
    AttachmentServiceMismatch {
        expected: String,
        actual: String,
    },
    InvalidMountPath {
        path: String,
        reason: String,
    },
    DuplicateMountPath {
        service: String,
        mount_path: String,
    },
    DuplicateVolumeAttachment {
        volume_id: String,
        cell_id: String,
    },
    InconsistentCellId {
        service: String,
        first: String,
        second: String,
    },
    MaxAttachmentsExceeded {
        volume_id: String,
        max: u16,
        actual: usize,
    },
    ReadWriteOnceConflict {
        volume_id: String,
        attachments: usize,
    },
    ReadOnlyVolumeWriteRequested {
        volume_id: String,
        service: String,
        cell_id: String,
    },
    FilesystemGroupSpansMultipleVolumes {
        group: String,
        first_volume: String,
        second_volume: String,
    },
    IncompatibleFilesystemGroup {
        group: String,
        volume_id: String,
        reason: String,
    },
    EmptyEgressRules {
        gateway: String,
    },
    InvalidPortRange {
        port_start: u16,
        port_end: u16,
    },
    EmptyEgressDestinations,
    InvalidEgressDestination {
        destination: String,
        reason: String,
    },
    BlockedPrivateDestination {
        destination: String,
    },
    VpnKillSwitchDisabled {
        gateway: String,
    },
    UnknownVpnGateway {
        service: String,
        gateway: String,
    },
    UnknownVpnGatewayService {
        gateway: String,
    },
    UnknownVpnClientService {
        gateway: String,
        client_service: String,
    },
    DuplicateVpnClientService {
        gateway: String,
        client_service: String,
    },
    VpnGatewaySelfRouting {
        gateway: String,
    },
    UnauthorizedVpnClient {
        service: String,
        gateway: String,
    },
    InvalidImageRef {
        service: String,
        image_ref: String,
    },
    UnpinnedImageDigest {
        service: String,
        digest: String,
    },
    InvalidResources {
        service: String,
        reason: String,
    },
    InvalidExposedPort {
        service: String,
        port: u16,
    },
    IngressWithoutExposedPort {
        service: String,
        hostname: String,
    },
    InvalidIngressHostname {
        service: String,
        hostname: String,
    },
    InvalidAllowedDomain {
        domain: String,
    },
    IngressDomainNotAllowed {
        service: String,
        hostname: String,
    },
    DuplicateIngressHostname {
        hostname: String,
        first_service: String,
        second_service: String,
    },
    InvalidGpuRequest {
        service: String,
        count: u8,
    },
    ResourceOverflow {
        field: String,
    },
}

impl fmt::Display for StackError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field, value } => {
                write!(f, "invalid identifier for {field}: {value:?}")
            }
            Self::EmptyStack => write!(
                f,
                "service stack blueprint must contain at least one service"
            ),
            Self::DuplicateVolumeId { volume_id } => {
                write!(f, "duplicate shared volume id: {volume_id}")
            }
            Self::DuplicateVolumeName { name } => {
                write!(f, "duplicate shared volume name: {name}")
            }
            Self::DuplicateServiceName { service } => {
                write!(f, "duplicate service name: {service}")
            }
            Self::DuplicateVpnGateway { gateway } => {
                write!(f, "duplicate vpn gateway: {gateway}")
            }
            Self::DuplicateCellId { cell_id } => {
                write!(f, "cell_id {cell_id} is referenced by multiple services")
            }
            Self::InvalidHostExportPath { path, reason } => {
                write!(f, "invalid host export path {path:?}: {reason}")
            }
            Self::InvalidQuotaGib { quota_gib } => {
                write!(
                    f,
                    "quota_gib {quota_gib} out of range ({MIN_QUOTA_GIB}..={MAX_QUOTA_GIB})"
                )
            }
            Self::InvalidMaxAttachments { max_attachments } => {
                write!(
                    f,
                    "max_attachments {max_attachments} out of range ({MIN_ATTACHMENTS}..={MAX_ATTACHMENTS})"
                )
            }
            Self::VolumeProjectMismatch {
                volume_id,
                expected_project,
                actual_project,
            } => write!(
                f,
                "volume {volume_id} belongs to project {actual_project}, expected {expected_project}"
            ),
            Self::VolumeOwnerMismatch {
                volume_id,
                expected_owner,
                actual_owner,
            } => write!(
                f,
                "volume {volume_id} belongs to owner {actual_owner}, expected {expected_owner}"
            ),
            Self::UnknownVolume { service, volume_id } => {
                write!(f, "service {service} references unknown volume {volume_id}")
            }
            Self::AttachmentVolumeMismatch { expected, actual } => {
                write!(
                    f,
                    "attachment volume_id {actual} does not match target volume {expected}"
                )
            }
            Self::AttachmentServiceMismatch { expected, actual } => {
                write!(
                    f,
                    "attachment service_name {actual} does not match service {expected}"
                )
            }
            Self::InvalidMountPath { path, reason } => {
                write!(f, "invalid mount path {path:?}: {reason}")
            }
            Self::DuplicateMountPath {
                service,
                mount_path,
            } => {
                write!(f, "service {service} has duplicate mount path {mount_path}")
            }
            Self::DuplicateVolumeAttachment { volume_id, cell_id } => {
                write!(
                    f,
                    "cell {cell_id} attaches volume {volume_id} more than once"
                )
            }
            Self::InconsistentCellId {
                service,
                first,
                second,
            } => write!(
                f,
                "service {service} mounts reference inconsistent cell_ids ({first} vs {second})"
            ),
            Self::MaxAttachmentsExceeded {
                volume_id,
                max,
                actual,
            } => write!(
                f,
                "volume {volume_id} allows at most {max} attachments, got {actual}"
            ),
            Self::ReadWriteOnceConflict {
                volume_id,
                attachments,
            } => write!(
                f,
                "rwo volume {volume_id} permits at most 1 attachment, got {attachments}"
            ),
            Self::ReadOnlyVolumeWriteRequested {
                volume_id,
                service,
                cell_id,
            } => write!(
                f,
                "rox volume {volume_id} refuses writable attachment for service {service} ({cell_id})"
            ),
            Self::FilesystemGroupSpansMultipleVolumes {
                group,
                first_volume,
                second_volume,
            } => write!(
                f,
                "same_filesystem_group {group} spans multiple volumes ({first_volume}, {second_volume})"
            ),
            Self::IncompatibleFilesystemGroup {
                group,
                volume_id,
                reason,
            } => write!(
                f,
                "same_filesystem_group {group} on volume {volume_id} cannot guarantee atomic hardlinks: {reason}"
            ),
            Self::EmptyEgressRules { gateway } => {
                write!(
                    f,
                    "vpn gateway {gateway} must define at least one egress rule"
                )
            }
            Self::InvalidPortRange {
                port_start,
                port_end,
            } => write!(
                f,
                "invalid egress port range {port_start}..={port_end} (expected 1..=65535 with port_start <= port_end)"
            ),
            Self::EmptyEgressDestinations => {
                write!(f, "egress rule must contain at least one destination")
            }
            Self::InvalidEgressDestination {
                destination,
                reason,
            } => write!(f, "invalid egress destination {destination:?}: {reason}"),
            Self::BlockedPrivateDestination { destination } => {
                write!(
                    f,
                    "egress destination {destination:?} targets a private, link-local, or IMDS address"
                )
            }
            Self::VpnKillSwitchDisabled { gateway } => {
                write!(f, "vpn gateway {gateway} must enable kill_switch")
            }
            Self::UnknownVpnGateway { service, gateway } => {
                write!(
                    f,
                    "service {service} references unknown vpn gateway {gateway}"
                )
            }
            Self::UnknownVpnGatewayService { gateway } => {
                write!(
                    f,
                    "vpn gateway {gateway} does not match any service in the stack"
                )
            }
            Self::UnknownVpnClientService {
                gateway,
                client_service,
            } => write!(
                f,
                "vpn gateway {gateway} allows unknown client service {client_service}"
            ),
            Self::DuplicateVpnClientService {
                gateway,
                client_service,
            } => write!(
                f,
                "vpn gateway {gateway} lists duplicate client service {client_service}"
            ),
            Self::VpnGatewaySelfRouting { gateway } => {
                write!(
                    f,
                    "vpn gateway {gateway} cannot route traffic through itself"
                )
            }
            Self::UnauthorizedVpnClient { service, gateway } => write!(
                f,
                "service {service} is not in vpn gateway {gateway}'s allowed_client_services"
            ),
            Self::InvalidImageRef { service, image_ref } => {
                write!(f, "service {service} has invalid image_ref {image_ref:?}")
            }
            Self::UnpinnedImageDigest { service, digest } => write!(
                f,
                "service {service} image digest {digest:?} must be a pinned sha256:<64hex>"
            ),
            Self::InvalidResources { service, reason } => {
                write!(f, "service {service} has invalid resources: {reason}")
            }
            Self::InvalidExposedPort { service, port } => {
                write!(f, "service {service} has invalid exposed_port {port}")
            }
            Self::IngressWithoutExposedPort { service, hostname } => write!(
                f,
                "service {service} sets ingress_hostname {hostname} without exposed_port"
            ),
            Self::InvalidIngressHostname { service, hostname } => {
                write!(
                    f,
                    "service {service} has invalid ingress_hostname {hostname:?}"
                )
            }
            Self::InvalidAllowedDomain { domain } => {
                write!(f, "invalid allowed_domains entry {domain:?}")
            }
            Self::IngressDomainNotAllowed { service, hostname } => write!(
                f,
                "service {service} ingress_hostname {hostname} is outside allowed_domains"
            ),
            Self::DuplicateIngressHostname {
                hostname,
                first_service,
                second_service,
            } => write!(
                f,
                "duplicate ingress_hostname {hostname} used by {first_service} and {second_service}"
            ),
            Self::InvalidGpuRequest { service, count } => write!(
                f,
                "service {service} GPU count {count} out of range ({MIN_GPU_COUNT}..={MAX_GPU_COUNT})"
            ),
            Self::ResourceOverflow { field } => {
                write!(f, "resource footprint overflow computing {field}")
            }
        }
    }
}

impl std::error::Error for StackError {}

// ---------------------------------------------------------------------------
// Path, Identifier, Digest, Domain & CIDR Validators
// ---------------------------------------------------------------------------

fn check_id(field: &str, value: &str) -> Result<(), StackError> {
    if valid_id(value) {
        Ok(())
    } else {
        Err(StackError::InvalidIdentifier {
            field: field.into(),
            value: value.into(),
        })
    }
}

fn valid_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_clean_subpath(rest: &str) -> Result<(), &'static str> {
    if rest.is_empty() {
        return Err("path must specify a concrete subdirectory or file");
    }
    if rest.ends_with('/') {
        return Err("path must not have a trailing slash");
    }
    if rest.contains('\\')
        || rest
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err("path contains forbidden characters");
    }
    for segment in rest.split('/') {
        if segment == ".." || segment == "." {
            return Err("path must not contain traversal segments");
        }
        if segment.is_empty() {
            return Err("path must not contain empty segments");
        }
        if !valid_path_segment(segment) {
            return Err("path segment contains unsupported characters");
        }
    }
    Ok(())
}

/// Validates that `host_export_path` is strictly confined beneath
/// `/srv/cells/shared/` or `/var/lib/cells/shared/` without traversal.
pub fn validate_host_export_path(path: &str) -> Result<(), StackError> {
    let rest = ALLOWED_EXPORT_PREFIXES
        .iter()
        .find_map(|prefix| path.strip_prefix(prefix))
        .ok_or_else(|| StackError::InvalidHostExportPath {
            path: path.into(),
            reason: "must be confined under /srv/cells/shared/ or /var/lib/cells/shared/".into(),
        })?;
    validate_clean_subpath(rest).map_err(|reason| StackError::InvalidHostExportPath {
        path: path.into(),
        reason: reason.into(),
    })
}

/// Validates that a Cell `mount_path` is a clean absolute path, not `/`, and
/// not `/proc`, `/sys`, `/dev` (or anything mounted underneath them).
pub fn validate_mount_path(path: &str) -> Result<(), StackError> {
    let rest = path
        .strip_prefix('/')
        .ok_or_else(|| StackError::InvalidMountPath {
            path: path.into(),
            reason: "must be an absolute path starting with '/'".into(),
        })?;
    if rest.is_empty() {
        return Err(StackError::InvalidMountPath {
            path: path.into(),
            reason: "cannot mount at filesystem root '/'".into(),
        });
    }
    validate_clean_subpath(rest).map_err(|reason| StackError::InvalidMountPath {
        path: path.into(),
        reason: reason.into(),
    })?;
    for forbidden in FORBIDDEN_MOUNT_PREFIXES {
        if path == forbidden
            || path
                .strip_prefix(forbidden)
                .is_some_and(|suffix| suffix.starts_with('/'))
        {
            return Err(StackError::InvalidMountPath {
                path: path.into(),
                reason: format!("mount path under {forbidden} is forbidden"),
            });
        }
    }
    Ok(())
}

fn common_parent_mount_root(paths: &[&str]) -> Option<String> {
    let first = *paths.first()?;
    let mut common: Vec<&str> = first.trim_start_matches('/').split('/').collect();
    for path in &paths[1..] {
        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let match_len = common
            .iter()
            .zip(segs.iter())
            .take_while(|(a, b)| a == b)
            .count();
        common.truncate(match_len);
        if common.is_empty() {
            return None;
        }
    }
    if common.is_empty() {
        None
    } else {
        Some(format!("/{}", common.join("/")))
    }
}

fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a strict pinned `sha256:<64 lowercase hex>` image digest.
pub fn is_valid_sha256_digest(digest: &str) -> bool {
    digest
        .strip_prefix("sha256:")
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

fn validate_image_ref(service: &str, image_ref: &str) -> Result<(), StackError> {
    let invalid = || StackError::InvalidImageRef {
        service: service.into(),
        image_ref: image_ref.into(),
    };
    if image_ref.is_empty()
        || image_ref.len() > 255
        || image_ref.starts_with('/')
        || image_ref.ends_with('/')
        || image_ref.contains("..")
        || image_ref.contains('@')
        || image_ref
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(invalid());
    }
    // Check the final path component for mutable floating tags like `:latest`.
    let last_segment = image_ref.rsplit('/').next().unwrap_or(image_ref);
    if last_segment.is_empty() {
        return Err(invalid());
    }
    if let Some((repo_part, tag_part)) = last_segment.split_once(':')
        && (repo_part.is_empty()
            || tag_part.is_empty()
            || tag_part.contains(':')
            || matches!(
                tag_part.to_ascii_lowercase().as_str(),
                "latest" | "edge" | "nightly" | "unstable" | "main" | "master"
            ))
    {
        return Err(invalid());
    }
    if !image_ref.bytes().all(|b| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || matches!(b, b'.' | b'-' | b'_' | b'/' | b':')
    }) {
        return Err(invalid());
    }
    Ok(())
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates a lowercase DNS FQDN (at least 2 labels, no wildcards, no trailing dot).
fn is_valid_fqdn(host: &str) -> bool {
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
    // Reject all-numeric TLDs (prevents IPv4 literals from masquerading as hostnames).
    let tld = labels[labels.len() - 1];
    !tld.bytes().all(|b| b.is_ascii_digit())
}

/// Validates an egress domain (FQDN or single leading wildcard `*.domain.tld`).
fn is_valid_egress_domain(dest: &str) -> bool {
    if let Some(rest) = dest.strip_prefix("*.") {
        is_valid_fqdn(rest)
    } else {
        is_valid_fqdn(dest)
    }
}

fn is_private_or_internal_domain(dest: &str) -> bool {
    let bare = dest.strip_prefix("*.").unwrap_or(dest);
    bare == "localhost"
        || bare.ends_with(".localhost")
        || bare.ends_with(".local")
        || bare.ends_with(".internal")
        || bare.ends_with(".home.arpa")
}

fn ipv4_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len)
    }
}

fn ipv4_cidrs_overlap(a_ip: Ipv4Addr, a_len: u8, b_ip: Ipv4Addr, b_len: u8) -> bool {
    let mask = ipv4_mask(a_len.min(b_len));
    (u32::from(a_ip) & mask) == (u32::from(b_ip) & mask)
}

fn ipv4_cidr_is_private_or_imds(ip: Ipv4Addr, prefix_len: u8) -> bool {
    const BLOCKED_V4: [(Ipv4Addr, u8); 9] = [
        (Ipv4Addr::new(0, 0, 0, 0), 8),      // RFC 1122 "this network"
        (Ipv4Addr::new(10, 0, 0, 0), 8),     // RFC 1918 private
        (Ipv4Addr::new(100, 64, 0, 0), 10),  // RFC 6598 CGNAT / Tailscale
        (Ipv4Addr::new(127, 0, 0, 0), 8),    // Loopback
        (Ipv4Addr::new(169, 254, 0, 0), 16), // Link-local & cloud IMDS (169.254.169.254)
        (Ipv4Addr::new(172, 16, 0, 0), 12),  // RFC 1918 private
        (Ipv4Addr::new(192, 168, 0, 0), 16), // RFC 1918 private
        (Ipv4Addr::new(224, 0, 0, 0), 4),    // Multicast
        (Ipv4Addr::new(240, 0, 0, 0), 4),    // Reserved / broadcast
    ];
    BLOCKED_V4
        .iter()
        .any(|&(net, len)| ipv4_cidrs_overlap(ip, prefix_len, net, len))
}

fn ipv6_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (128 - prefix_len)
    }
}

fn ipv6_cidrs_overlap(a_ip: Ipv6Addr, a_len: u8, b_ip: Ipv6Addr, b_len: u8) -> bool {
    let mask = ipv6_mask(a_len.min(b_len));
    (u128::from(a_ip) & mask) == (u128::from(b_ip) & mask)
}

fn ipv6_cidr_is_private_or_imds(ip: Ipv6Addr, prefix_len: u8) -> bool {
    const BLOCKED_V6: [(Ipv6Addr, u8); 6] = [
        (Ipv6Addr::UNSPECIFIED, 128),                     // ::/128
        (Ipv6Addr::LOCALHOST, 128),                       // ::1/128
        (Ipv6Addr::new(0x0100, 0, 0, 0, 0, 0, 0, 0), 64), // 100::/64 discard
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),  // fc00::/7 ULA (incl. AWS fd00:ec2::254)
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10), // fe80::/10 link-local
        (Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8),  // ff00::/8 multicast
    ];
    if BLOCKED_V6
        .iter()
        .any(|&(net, len)| ipv6_cidrs_overlap(ip, prefix_len, net, len))
    {
        return true;
    }
    // Check IPv4-mapped IPv6 (`::ffff:0:0/96`) and NAT64 (`64:ff9b::/96`).
    let embedded_prefixes = [
        Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0),
        Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0),
    ];
    for prefix in embedded_prefixes {
        if ipv6_cidrs_overlap(ip, prefix_len, prefix, 96) {
            if prefix_len < 96 {
                // Covers the entire embedded IPv4 space, including private/IMDS ranges.
                return true;
            }
            let v4 = Ipv4Addr::from(u128::from(ip) as u32);
            if ipv4_cidr_is_private_or_imds(v4, prefix_len - 96) {
                return true;
            }
        }
    }
    false
}

/// Validates a single egress rule (port bounds, destination syntax, and
/// private/IMDS CIDR blocking when `block_private_cidrs` is true).
pub fn validate_egress_rule(rule: &EgressRule) -> Result<(), StackError> {
    if rule.port_start == 0 || rule.port_start > rule.port_end {
        return Err(StackError::InvalidPortRange {
            port_start: rule.port_start,
            port_end: rule.port_end,
        });
    }
    if rule.destinations.is_empty() {
        return Err(StackError::EmptyEgressDestinations);
    }
    for dest in &rule.destinations {
        if dest.is_empty()
            || dest
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(StackError::InvalidEgressDestination {
                destination: dest.clone(),
                reason: "destination must be a non-empty domain or CIDR".into(),
            });
        }
        if let Some((ip_str, prefix_str)) = dest.split_once('/') {
            let ip: IpAddr = ip_str
                .parse()
                .map_err(|_| StackError::InvalidEgressDestination {
                    destination: dest.clone(),
                    reason: "invalid IP address in CIDR".into(),
                })?;
            let prefix_len: u8 =
                prefix_str
                    .parse()
                    .map_err(|_| StackError::InvalidEgressDestination {
                        destination: dest.clone(),
                        reason: "invalid prefix length in CIDR".into(),
                    })?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix_len > 32 {
                        return Err(StackError::InvalidEgressDestination {
                            destination: dest.clone(),
                            reason: "IPv4 CIDR prefix length must be 0..=32".into(),
                        });
                    }
                    if rule.block_private_cidrs && ipv4_cidr_is_private_or_imds(v4, prefix_len) {
                        return Err(StackError::BlockedPrivateDestination {
                            destination: dest.clone(),
                        });
                    }
                }
                IpAddr::V6(v6) => {
                    if prefix_len > 128 {
                        return Err(StackError::InvalidEgressDestination {
                            destination: dest.clone(),
                            reason: "IPv6 CIDR prefix length must be 0..=128".into(),
                        });
                    }
                    if rule.block_private_cidrs && ipv6_cidr_is_private_or_imds(v6, prefix_len) {
                        return Err(StackError::BlockedPrivateDestination {
                            destination: dest.clone(),
                        });
                    }
                }
            }
        } else {
            // Bare IP addresses without `/prefix` are rejected so callers must
            // always supply explicit CIDRs or valid DNS domains.
            if dest.parse::<IpAddr>().is_ok() {
                return Err(StackError::InvalidEgressDestination {
                    destination: dest.clone(),
                    reason: "IP destinations must use explicit CIDR notation (e.g. /32)".into(),
                });
            }
            if !is_valid_egress_domain(dest) {
                return Err(StackError::InvalidEgressDestination {
                    destination: dest.clone(),
                    reason: "must be a valid lowercase DNS domain or CIDR".into(),
                });
            }
            if rule.block_private_cidrs && is_private_or_internal_domain(dest) {
                return Err(StackError::BlockedPrivateDestination {
                    destination: dest.clone(),
                });
            }
        }
    }
    Ok(())
}

fn validate_allowed_domain(domain: &str) -> Result<(), StackError> {
    let candidate = domain.strip_prefix("*.").unwrap_or(domain);
    if is_valid_fqdn(candidate) {
        Ok(())
    } else {
        Err(StackError::InvalidAllowedDomain {
            domain: domain.into(),
        })
    }
}

fn hostname_matches_allowed_domain(hostname: &str, allowed: &str) -> bool {
    if let Some(base) = allowed.strip_prefix("*.") {
        // Wildcard matches strict subdomains under `.base` (not bare `base`).
        hostname
            .strip_suffix(base)
            .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    } else {
        hostname == allowed
            || hostname
                .strip_suffix(allowed)
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
    }
}

// ---------------------------------------------------------------------------
// Core Pure Validation Functions
// ---------------------------------------------------------------------------

/// Validates a `SharedVolumeSpec` on its own.
pub fn validate_shared_volume_spec(volume: &SharedVolumeSpec) -> Result<(), StackError> {
    check_id("volume.id", &volume.id)?;
    check_id("volume.name", &volume.name)?;
    check_id("volume.project_id", &volume.project_id)?;
    check_id("volume.owner", &volume.owner)?;
    validate_host_export_path(&volume.host_export_path)?;
    if !(MIN_QUOTA_GIB..=MAX_QUOTA_GIB).contains(&volume.quota_gib) {
        return Err(StackError::InvalidQuotaGib {
            quota_gib: volume.quota_gib,
        });
    }
    if !(MIN_ATTACHMENTS..=MAX_ATTACHMENTS).contains(&volume.max_attachments) {
        return Err(StackError::InvalidMaxAttachments {
            max_attachments: volume.max_attachments,
        });
    }
    Ok(())
}

/// Pure, deterministic validation of multi-Cell attachments against a single
/// `SharedVolumeSpec` (RC79).
///
/// Enforces:
/// - `ReadWriteOnce` refuses multiple attachments (at most 1 Cell).
/// - `ReadWriteMany` allows up to `max_attachments` concurrent Cells with
///   consistent project/owner/UID/GID mapping.
/// - `ReadOnlyMany` refuses any attachment with `read_only == false`.
/// - Confirms atomic hardlink / rename compatibility when multiple services
///   mount the same underlying volume at a common non-root parent mount path
///   (e.g. `/data`) on a POSIX-capable backend.
pub fn validate_shared_attachments(
    volume: &SharedVolumeSpec,
    attachments: &[VolumeAttachment],
) -> Result<SharedAttachmentPlan, StackError> {
    validate_shared_volume_spec(volume)?;

    let mut seen_cells = BTreeSet::new();
    let mut resolved = Vec::with_capacity(attachments.len());

    for att in attachments {
        if att.volume_id != volume.id {
            return Err(StackError::AttachmentVolumeMismatch {
                expected: volume.id.clone(),
                actual: att.volume_id.clone(),
            });
        }
        check_id("attachment.cell_id", &att.cell_id)?;
        check_id("attachment.service_name", &att.service_name)?;
        validate_mount_path(&att.mount_path)?;
        if let Some(group) = &att.same_filesystem_group {
            check_id("attachment.same_filesystem_group", group)?;
        }
        if !seen_cells.insert(att.cell_id.as_str()) {
            return Err(StackError::DuplicateVolumeAttachment {
                volume_id: volume.id.clone(),
                cell_id: att.cell_id.clone(),
            });
        }

        if volume.access_mode == VolumeAccessMode::ReadOnlyMany && !att.read_only {
            return Err(StackError::ReadOnlyVolumeWriteRequested {
                volume_id: volume.id.clone(),
                service: att.service_name.clone(),
                cell_id: att.cell_id.clone(),
            });
        }

        resolved.push(ResolvedAttachment {
            cell_id: att.cell_id.clone(),
            service_name: att.service_name.clone(),
            mount_path: att.mount_path.clone(),
            read_only: att.read_only,
            uid: volume.uid,
            gid: volume.gid,
            same_filesystem_group: att.same_filesystem_group.clone(),
        });
    }

    if volume.access_mode == VolumeAccessMode::ReadWriteOnce && resolved.len() > 1 {
        return Err(StackError::ReadWriteOnceConflict {
            volume_id: volume.id.clone(),
            attachments: resolved.len(),
        });
    }

    if resolved.len() > usize::from(volume.max_attachments) {
        return Err(StackError::MaxAttachmentsExceeded {
            volume_id: volume.id.clone(),
            max: volume.max_attachments,
            actual: resolved.len(),
        });
    }

    // Sort deterministically so the resulting plan is independent of input order.
    resolved.sort_by(|a, b| {
        a.service_name
            .cmp(&b.service_name)
            .then_with(|| a.cell_id.cmp(&b.cell_id))
            .then_with(|| a.mount_path.cmp(&b.mount_path))
    });

    let writer_count = resolved.iter().filter(|a| !a.read_only).count();
    let reader_count = resolved.len() - writer_count;

    let all_paths: Vec<&str> = resolved.iter().map(|a| a.mount_path.as_str()).collect();
    let common_mount_root = common_parent_mount_root(&all_paths);
    let atomic_hardlinks_guaranteed = resolved.len() >= 2
        && common_mount_root.is_some()
        && volume.backend.supports_posix_hardlinks();

    // Evaluate explicit `same_filesystem_group` declarations.
    let mut grouped: BTreeMap<&str, Vec<&ResolvedAttachment>> = BTreeMap::new();
    for att in &resolved {
        if let Some(group) = att.same_filesystem_group.as_deref() {
            grouped.entry(group).or_default().push(att);
        }
    }

    let mut filesystem_groups = Vec::with_capacity(grouped.len());
    for (group, members) in grouped {
        let group_paths: Vec<&str> = members.iter().map(|m| m.mount_path.as_str()).collect();
        let group_root = common_parent_mount_root(&group_paths);
        let posix_ok = volume.backend.supports_posix_hardlinks();

        if members.len() >= 2 {
            if !posix_ok {
                return Err(StackError::IncompatibleFilesystemGroup {
                    group: group.into(),
                    volume_id: volume.id.clone(),
                    reason: format!(
                        "storage backend {} does not guarantee POSIX hardlinks/atomic rename",
                        volume.backend.as_str()
                    ),
                });
            }
            if group_root.is_none() {
                return Err(StackError::IncompatibleFilesystemGroup {
                    group: group.into(),
                    volume_id: volume.id.clone(),
                    reason: "services do not share a common non-root parent mount path".into(),
                });
            }
        }

        let services: Vec<String> = members.iter().map(|m| m.service_name.clone()).collect();
        let atomic_moves_guaranteed = members.len() >= 2 && posix_ok && group_root.is_some();

        filesystem_groups.push(FilesystemGroupStatus {
            group: group.into(),
            volume_id: volume.id.clone(),
            services,
            common_mount_root: group_root,
            atomic_moves_guaranteed,
        });
    }

    Ok(SharedAttachmentPlan {
        volume_id: volume.id.clone(),
        volume_name: volume.name.clone(),
        project_id: volume.project_id.clone(),
        owner: volume.owner.clone(),
        backend: volume.backend,
        access_mode: volume.access_mode,
        host_export_path: volume.host_export_path.clone(),
        quota_gib: volume.quota_gib,
        uid: volume.uid,
        gid: volume.gid,
        writer_count,
        reader_count,
        attachments: resolved,
        common_mount_root,
        atomic_hardlinks_guaranteed,
        filesystem_groups,
    })
}

/// Pure, deterministic validation of an entire `ServiceStackBlueprint` against
/// `allowed_domains` (RC79 + RC81).
///
/// Verifies:
/// - All shared volumes belong to the blueprint's project & owner, satisfy
///   RWX/ROX/RWO attachment constraints, and confirm atomic hardlink/move
///   compatibility across participating services.
/// - Every VPN gateway has `kill_switch == true`, valid bounded egress rules,
///   and references real stack services; every service referencing a
///   `vpn_gateway` is explicitly authorized in `allowed_client_services`.
/// - All ingress hostnames are unique and within `allowed_domains`.
/// - All service images carry pinned `sha256:<64hex>` digests.
/// - Computes the deterministic total CPU, RAM, disk, shared-storage, and GPU
///   footprint of the stack.
pub fn validate_stack_blueprint<S: AsRef<str>>(
    blueprint: &ServiceStackBlueprint,
    allowed_domains: &[S],
) -> Result<StackValidationReport, StackError> {
    check_id("blueprint.project_name", &blueprint.project_name)?;
    check_id("blueprint.owner", &blueprint.owner)?;
    if blueprint.services.is_empty() {
        return Err(StackError::EmptyStack);
    }

    let mut normalized_domains = Vec::with_capacity(allowed_domains.len());
    for domain in allowed_domains {
        let d = domain.as_ref();
        validate_allowed_domain(d)?;
        normalized_domains.push(d);
    }

    // 1. Validate shared volume declarations and index by id.
    let mut volumes_by_id: BTreeMap<&str, &SharedVolumeSpec> = BTreeMap::new();
    let mut volume_names = BTreeSet::new();
    let mut total_shared_volume_quota_gib: u64 = 0;

    for vol in &blueprint.shared_volumes {
        validate_shared_volume_spec(vol)?;
        if vol.project_id != blueprint.project_name {
            return Err(StackError::VolumeProjectMismatch {
                volume_id: vol.id.clone(),
                expected_project: blueprint.project_name.clone(),
                actual_project: vol.project_id.clone(),
            });
        }
        if vol.owner != blueprint.owner {
            return Err(StackError::VolumeOwnerMismatch {
                volume_id: vol.id.clone(),
                expected_owner: blueprint.owner.clone(),
                actual_owner: vol.owner.clone(),
            });
        }
        if volumes_by_id.insert(vol.id.as_str(), vol).is_some() {
            return Err(StackError::DuplicateVolumeId {
                volume_id: vol.id.clone(),
            });
        }
        if !volume_names.insert(vol.name.as_str()) {
            return Err(StackError::DuplicateVolumeName {
                name: vol.name.clone(),
            });
        }
        total_shared_volume_quota_gib = total_shared_volume_quota_gib
            .checked_add(u64::from(vol.quota_gib))
            .ok_or_else(|| StackError::ResourceOverflow {
                field: "total_shared_volume_quota_gib".into(),
            })?;
    }

    // 2. Index services by name (and check basic service uniqueness first).
    let mut services_by_name: BTreeMap<&str, &StackService> = BTreeMap::new();
    for svc in &blueprint.services {
        check_id("service.name", &svc.name)?;
        if services_by_name.insert(svc.name.as_str(), svc).is_some() {
            return Err(StackError::DuplicateServiceName {
                service: svc.name.clone(),
            });
        }
    }

    // 3. Validate VPN gateways (kill-switch mandatory, valid egress rules, valid members).
    let mut gateways_by_name: BTreeMap<&str, (&VpnGatewaySpec, BTreeSet<&str>)> = BTreeMap::new();
    for gw in &blueprint.vpn_gateways {
        check_id("vpn_gateway.cell_name", &gw.cell_name)?;
        if !services_by_name.contains_key(gw.cell_name.as_str()) {
            return Err(StackError::UnknownVpnGatewayService {
                gateway: gw.cell_name.clone(),
            });
        }
        if !gw.kill_switch {
            return Err(StackError::VpnKillSwitchDisabled {
                gateway: gw.cell_name.clone(),
            });
        }
        if gw.egress_rules.is_empty() {
            return Err(StackError::EmptyEgressRules {
                gateway: gw.cell_name.clone(),
            });
        }
        for rule in &gw.egress_rules {
            validate_egress_rule(rule)?;
        }

        let mut allowed_clients = BTreeSet::new();
        for client in &gw.allowed_client_services {
            check_id("vpn_gateway.allowed_client_services", client)?;
            if client == &gw.cell_name {
                return Err(StackError::VpnGatewaySelfRouting {
                    gateway: gw.cell_name.clone(),
                });
            }
            if !services_by_name.contains_key(client.as_str()) {
                return Err(StackError::UnknownVpnClientService {
                    gateway: gw.cell_name.clone(),
                    client_service: client.clone(),
                });
            }
            if !allowed_clients.insert(client.as_str()) {
                return Err(StackError::DuplicateVpnClientService {
                    gateway: gw.cell_name.clone(),
                    client_service: client.clone(),
                });
            }
        }

        if gateways_by_name
            .insert(gw.cell_name.as_str(), (gw, allowed_clients))
            .is_some()
        {
            return Err(StackError::DuplicateVpnGateway {
                gateway: gw.cell_name.clone(),
            });
        }
    }

    // 4. Validate each service: image digest, resources, mounts, VPN authorization,
    //    ingress uniqueness & domain confinement, GPU requests, and footprint.
    let mut attachments_by_volume: BTreeMap<&str, Vec<VolumeAttachment>> = BTreeMap::new();
    let mut fs_group_volume: BTreeMap<&str, &str> = BTreeMap::new();
    let mut cell_id_to_service: BTreeMap<&str, &str> = BTreeMap::new();
    let mut ingress_by_host: BTreeMap<&str, &str> = BTreeMap::new();

    let mut vpn_routes = Vec::new();
    let mut ingress_routes = Vec::new();
    let mut gpu_allocations = Vec::new();
    let mut gpu_by_vendor: BTreeMap<GpuVendor, u32> = BTreeMap::new();

    let mut total_vcpu: u64 = 0;
    let mut total_memory_mib: u64 = 0;
    let mut total_disk_gib: u64 = 0;
    let mut total_gpu_count: u32 = 0;

    // Iterate in deterministic service-name order via BTreeMap.
    for svc in services_by_name.values() {
        validate_image_ref(&svc.name, &svc.image_ref)?;
        if !is_valid_sha256_digest(&svc.digest) {
            return Err(StackError::UnpinnedImageDigest {
                service: svc.name.clone(),
                digest: svc.digest.clone(),
            });
        }

        if svc.vcpu == 0 {
            return Err(StackError::InvalidResources {
                service: svc.name.clone(),
                reason: "vcpu must be >= 1".into(),
            });
        }
        if svc.memory_mib < 64 {
            return Err(StackError::InvalidResources {
                service: svc.name.clone(),
                reason: "memory_mib must be >= 64".into(),
            });
        }
        if svc.disk_gib == 0 {
            return Err(StackError::InvalidResources {
                service: svc.name.clone(),
                reason: "disk_gib must be >= 1".into(),
            });
        }

        total_vcpu = total_vcpu.checked_add(u64::from(svc.vcpu)).ok_or_else(|| {
            StackError::ResourceOverflow {
                field: "total_vcpu".into(),
            }
        })?;
        total_memory_mib = total_memory_mib
            .checked_add(u64::from(svc.memory_mib))
            .ok_or_else(|| StackError::ResourceOverflow {
                field: "total_memory_mib".into(),
            })?;
        total_disk_gib = total_disk_gib
            .checked_add(u64::from(svc.disk_gib))
            .ok_or_else(|| StackError::ResourceOverflow {
                field: "total_disk_gib".into(),
            })?;

        // Mounts for this service.
        let mut service_mount_paths = BTreeSet::new();
        let mut service_cell_id: Option<&str> = None;

        for mount in &svc.mounts {
            if mount.service_name != svc.name {
                return Err(StackError::AttachmentServiceMismatch {
                    expected: svc.name.clone(),
                    actual: mount.service_name.clone(),
                });
            }
            if !volumes_by_id.contains_key(mount.volume_id.as_str()) {
                return Err(StackError::UnknownVolume {
                    service: svc.name.clone(),
                    volume_id: mount.volume_id.clone(),
                });
            }
            check_id("attachment.cell_id", &mount.cell_id)?;
            validate_mount_path(&mount.mount_path)?;

            if let Some(prev_cell) = service_cell_id {
                if prev_cell != mount.cell_id {
                    return Err(StackError::InconsistentCellId {
                        service: svc.name.clone(),
                        first: prev_cell.into(),
                        second: mount.cell_id.clone(),
                    });
                }
            } else {
                service_cell_id = Some(mount.cell_id.as_str());
                if let Some(other_svc) =
                    cell_id_to_service.insert(mount.cell_id.as_str(), &svc.name)
                    && other_svc != svc.name
                {
                    return Err(StackError::DuplicateCellId {
                        cell_id: mount.cell_id.clone(),
                    });
                }
            }

            if !service_mount_paths.insert(mount.mount_path.as_str()) {
                return Err(StackError::DuplicateMountPath {
                    service: svc.name.clone(),
                    mount_path: mount.mount_path.clone(),
                });
            }

            if let Some(group) = mount.same_filesystem_group.as_deref() {
                check_id("attachment.same_filesystem_group", group)?;
                if let Some(&first_vol) = fs_group_volume.get(group) {
                    if first_vol != mount.volume_id {
                        return Err(StackError::FilesystemGroupSpansMultipleVolumes {
                            group: group.into(),
                            first_volume: first_vol.into(),
                            second_volume: mount.volume_id.clone(),
                        });
                    }
                } else {
                    fs_group_volume.insert(group, mount.volume_id.as_str());
                }
            }

            attachments_by_volume
                .entry(mount.volume_id.as_str())
                .or_default()
                .push(mount.clone());
        }

        // VPN gateway routing authorization.
        if let Some(gw_name) = svc.vpn_gateway.as_deref() {
            if gw_name == svc.name {
                return Err(StackError::VpnGatewaySelfRouting {
                    gateway: gw_name.into(),
                });
            }
            let (gw_spec, allowed_clients) =
                gateways_by_name
                    .get(gw_name)
                    .ok_or_else(|| StackError::UnknownVpnGateway {
                        service: svc.name.clone(),
                        gateway: gw_name.into(),
                    })?;
            if !gw_spec.kill_switch {
                return Err(StackError::VpnKillSwitchDisabled {
                    gateway: gw_spec.cell_name.clone(),
                });
            }
            if !allowed_clients.contains(svc.name.as_str()) {
                return Err(StackError::UnauthorizedVpnClient {
                    service: svc.name.clone(),
                    gateway: gw_spec.cell_name.clone(),
                });
            }
            vpn_routes.push(VpnRouteReport {
                client_service: svc.name.clone(),
                gateway: gw_spec.cell_name.clone(),
                provider_protocol: gw_spec.provider_protocol,
                kill_switch_enforced: gw_spec.kill_switch,
                egress_rule_count: gw_spec.egress_rules.len(),
            });
        }

        // Exposed port & ingress hostname validation.
        if svc.exposed_port == Some(0) {
            return Err(StackError::InvalidExposedPort {
                service: svc.name.clone(),
                port: 0,
            });
        }

        if let Some(hostname) = svc.ingress_hostname.as_deref() {
            if !is_valid_fqdn(hostname) {
                return Err(StackError::InvalidIngressHostname {
                    service: svc.name.clone(),
                    hostname: hostname.into(),
                });
            }
            let port = svc
                .exposed_port
                .ok_or_else(|| StackError::IngressWithoutExposedPort {
                    service: svc.name.clone(),
                    hostname: hostname.into(),
                })?;
            if !normalized_domains
                .iter()
                .any(|allowed| hostname_matches_allowed_domain(hostname, allowed))
            {
                return Err(StackError::IngressDomainNotAllowed {
                    service: svc.name.clone(),
                    hostname: hostname.into(),
                });
            }
            if let Some(first_service) = ingress_by_host.insert(hostname, &svc.name) {
                return Err(StackError::DuplicateIngressHostname {
                    hostname: hostname.into(),
                    first_service: first_service.into(),
                    second_service: svc.name.clone(),
                });
            }
            ingress_routes.push(IngressRouteReport {
                hostname: hostname.into(),
                service_name: svc.name.clone(),
                exposed_port: port,
            });
        }

        // GPU passthrough validation & accounting.
        if let Some(gpu) = &svc.gpu {
            if !(MIN_GPU_COUNT..=MAX_GPU_COUNT).contains(&gpu.count) {
                return Err(StackError::InvalidGpuRequest {
                    service: svc.name.clone(),
                    count: gpu.count,
                });
            }
            total_gpu_count = total_gpu_count
                .checked_add(u32::from(gpu.count))
                .ok_or_else(|| StackError::ResourceOverflow {
                    field: "total_gpu_count".into(),
                })?;
            let entry = gpu_by_vendor.entry(gpu.vendor).or_insert(0);
            *entry = entry.checked_add(u32::from(gpu.count)).ok_or_else(|| {
                StackError::ResourceOverflow {
                    field: "gpu_by_vendor".into(),
                }
            })?;
            gpu_allocations.push(GpuAllocationSummary {
                service_name: svc.name.clone(),
                vendor: gpu.vendor,
                device_class: gpu.device_class,
                count: gpu.count,
                exclusive: gpu.exclusive,
            });
        }
    }

    // 5. Validate shared volume attachment plans in deterministic volume_id order.
    let mut volume_plans = Vec::with_capacity(volumes_by_id.len());
    let mut atomic_hardlink_groups = Vec::new();
    for (vol_id, vol_spec) in &volumes_by_id {
        let vol_attachments = attachments_by_volume
            .get(vol_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let plan = validate_shared_attachments(vol_spec, vol_attachments)?;
        atomic_hardlink_groups.extend(plan.filesystem_groups.iter().cloned());
        volume_plans.push(plan);
    }

    // Sort all report collections deterministically.
    atomic_hardlink_groups.sort_by(|a, b| a.group.cmp(&b.group));
    vpn_routes.sort_by(|a, b| {
        a.gateway
            .cmp(&b.gateway)
            .then_with(|| a.client_service.cmp(&b.client_service))
    });
    ingress_routes.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    gpu_allocations.sort_by(|a, b| a.service_name.cmp(&b.service_name));

    Ok(StackValidationReport {
        project_name: blueprint.project_name.clone(),
        owner: blueprint.owner.clone(),
        service_count: blueprint.services.len(),
        volume_plans,
        atomic_hardlink_groups,
        vpn_routes,
        ingress_routes,
        footprint: StackFootprint {
            total_vcpu,
            total_memory_mib,
            total_disk_gib,
            total_shared_volume_quota_gib,
            total_gpu_count,
            gpu_by_vendor,
            gpu_allocations,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rwx_volume() -> SharedVolumeSpec {
        SharedVolumeSpec {
            id: "vol-media-data".into(),
            name: "media-data".into(),
            project_id: "home-media".into(),
            owner: "nick".into(),
            backend: SharedStorageBackend::VirtioFs,
            access_mode: VolumeAccessMode::ReadWriteMany,
            host_export_path: "/srv/cells/shared/home-media/data".into(),
            quota_gib: 4096,
            uid: 1000,
            gid: 1000,
            max_attachments: 8,
        }
    }

    fn sample_attachment(
        volume_id: &str,
        cell_id: &str,
        service_name: &str,
        mount_path: &str,
        read_only: bool,
        group: Option<&str>,
    ) -> VolumeAttachment {
        VolumeAttachment {
            volume_id: volume_id.into(),
            cell_id: cell_id.into(),
            service_name: service_name.into(),
            mount_path: mount_path.into(),
            read_only,
            same_filesystem_group: group.map(str::to_owned),
        }
    }

    #[test]
    fn serde_wire_names_match_spec() {
        assert_eq!(
            serde_json::to_string(&VolumeAccessMode::ReadWriteOnce).unwrap(),
            r#""rwo""#
        );
        assert_eq!(
            serde_json::to_string(&VolumeAccessMode::ReadWriteMany).unwrap(),
            r#""rwx""#
        );
        assert_eq!(
            serde_json::to_string(&VolumeAccessMode::ReadOnlyMany).unwrap(),
            r#""rox""#
        );
        assert_eq!(
            serde_json::to_string(&SharedStorageBackend::HostBind).unwrap(),
            r#""host_bind""#
        );
        assert_eq!(
            serde_json::to_string(&SharedStorageBackend::VirtioFs).unwrap(),
            r#""virtiofs""#
        );
        assert_eq!(
            serde_json::to_string(&SharedStorageBackend::Nfs).unwrap(),
            r#""nfs""#
        );
        assert_eq!(
            serde_json::to_string(&SharedStorageBackend::Smb).unwrap(),
            r#""smb""#
        );
        assert_eq!(
            serde_json::to_string(&PortProtocol::Tcp).unwrap(),
            r#""tcp""#
        );
        assert_eq!(
            serde_json::to_string(&PortProtocol::Udp).unwrap(),
            r#""udp""#
        );
        assert_eq!(
            serde_json::to_string(&VpnProtocol::Wireguard).unwrap(),
            r#""wireguard""#
        );
        assert_eq!(
            serde_json::to_string(&VpnProtocol::Openvpn).unwrap(),
            r#""openvpn""#
        );
        assert_eq!(
            serde_json::to_string(&GpuVendor::Intel).unwrap(),
            r#""intel""#
        );
        assert_eq!(
            serde_json::to_string(&GpuDeviceClass::IgpuRender).unwrap(),
            r#""igpu_render""#
        );
        assert_eq!(
            serde_json::to_string(&GpuDeviceClass::DiscreteGpu).unwrap(),
            r#""discrete_gpu""#
        );
    }

    #[test]
    fn rwx_multi_cell_atomic_hardlinks_and_order_determinism() {
        let vol = sample_rwx_volume();
        let mut atts = vec![
            sample_attachment(
                "vol-media-data",
                "c-sonarr",
                "sonarr",
                "/data",
                false,
                Some("media"),
            ),
            sample_attachment(
                "vol-media-data",
                "c-qbit",
                "qbittorrent",
                "/data",
                false,
                Some("media"),
            ),
            sample_attachment(
                "vol-media-data",
                "c-jellyfin",
                "jellyfin",
                "/data",
                true,
                Some("media"),
            ),
        ];

        let plan_a = validate_shared_attachments(&vol, &atts).unwrap();
        atts.reverse();
        let plan_b = validate_shared_attachments(&vol, &atts).unwrap();

        assert_eq!(plan_a, plan_b);
        assert_eq!(plan_a.writer_count, 2);
        assert_eq!(plan_a.reader_count, 1);
        assert_eq!(plan_a.uid, 1000);
        assert_eq!(plan_a.gid, 1000);
        assert_eq!(plan_a.common_mount_root.as_deref(), Some("/data"));
        assert!(plan_a.atomic_hardlinks_guaranteed);
        assert_eq!(plan_a.filesystem_groups.len(), 1);
        assert!(plan_a.filesystem_groups[0].atomic_moves_guaranteed);
        assert_eq!(
            plan_a.filesystem_groups[0].services,
            vec!["jellyfin", "qbittorrent", "sonarr"]
        );
    }

    #[test]
    fn rwo_allows_single_writer_and_refuses_multi_attach() {
        let mut vol = sample_rwx_volume();
        vol.access_mode = VolumeAccessMode::ReadWriteOnce;

        let single = vec![sample_attachment(
            "vol-media-data",
            "c-db",
            "postgres",
            "/var/lib/postgresql",
            false,
            None,
        )];
        let plan = validate_shared_attachments(&vol, &single).unwrap();
        assert_eq!(plan.writer_count, 1);
        assert!(!plan.atomic_hardlinks_guaranteed);

        let double = vec![
            sample_attachment("vol-media-data", "c-db-1", "db-1", "/data", false, None),
            sample_attachment("vol-media-data", "c-db-2", "db-2", "/data", true, None),
        ];
        assert_eq!(
            validate_shared_attachments(&vol, &double).unwrap_err(),
            StackError::ReadWriteOnceConflict {
                volume_id: "vol-media-data".into(),
                attachments: 2,
            }
        );
    }

    #[test]
    fn rox_allows_multiple_readers_and_refuses_writer() {
        let mut vol = sample_rwx_volume();
        vol.access_mode = VolumeAccessMode::ReadOnlyMany;

        let readers = vec![
            sample_attachment("vol-media-data", "c-1", "app-1", "/models", true, None),
            sample_attachment("vol-media-data", "c-2", "app-2", "/models", true, None),
        ];
        let plan = validate_shared_attachments(&vol, &readers).unwrap();
        assert_eq!(plan.writer_count, 0);
        assert_eq!(plan.reader_count, 2);

        let with_writer = vec![
            sample_attachment("vol-media-data", "c-1", "app-1", "/models", true, None),
            sample_attachment("vol-media-data", "c-2", "app-2", "/models", false, None),
        ];
        assert_eq!(
            validate_shared_attachments(&vol, &with_writer).unwrap_err(),
            StackError::ReadOnlyVolumeWriteRequested {
                volume_id: "vol-media-data".into(),
                service: "app-2".into(),
                cell_id: "c-2".into(),
            }
        );
    }

    #[test]
    fn host_export_path_confinement_and_traversal_checks() {
        assert!(validate_host_export_path("/srv/cells/shared/media/data").is_ok());
        assert!(validate_host_export_path("/var/lib/cells/shared/proj-1/vol").is_ok());

        for bad in [
            "/srv/cells/shared/",
            "/var/lib/cells/shared/",
            "/srv/cells/shared/../etc/passwd",
            "/var/lib/cells/shared/a/../../secret",
            "/srv/cells/shared/a/./b",
            "/srv/cells/shared/a//b",
            "/srv/cells/shared/a/",
            "/etc/shadow",
            "/tmp/shared/data",
            "srv/cells/shared/data",
        ] {
            assert!(
                validate_host_export_path(bad).is_err(),
                "expected invalid host_export_path: {bad}"
            );
        }
    }

    #[test]
    fn mount_path_rejects_root_traversal_and_pseudo_fs() {
        assert!(validate_mount_path("/data").is_ok());
        assert!(validate_mount_path("/mnt/media/tv").is_ok());
        assert!(validate_mount_path("/developer").is_ok());
        assert!(validate_mount_path("/system").is_ok());

        for bad in [
            "/",
            "/proc",
            "/proc/self",
            "/sys",
            "/sys/fs/cgroup",
            "/dev",
            "/dev/dri",
            "/data/../etc",
            "/data/./sub",
            "/data/",
            "/data//sub",
            "data",
            "",
        ] {
            assert!(
                validate_mount_path(bad).is_err(),
                "expected invalid mount_path: {bad}"
            );
        }
    }

    #[test]
    fn smb_or_disjoint_mount_roots_cannot_guarantee_atomic_hardlinks() {
        let mut smb_vol = sample_rwx_volume();
        smb_vol.backend = SharedStorageBackend::Smb;
        let grouped = vec![
            sample_attachment(
                "vol-media-data",
                "c-1",
                "qbit",
                "/data",
                false,
                Some("media"),
            ),
            sample_attachment(
                "vol-media-data",
                "c-2",
                "sonarr",
                "/data",
                false,
                Some("media"),
            ),
        ];
        assert!(matches!(
            validate_shared_attachments(&smb_vol, &grouped),
            Err(StackError::IncompatibleFilesystemGroup { .. })
        ));

        // Without explicit same_filesystem_group, disjoint mount roots succeed
        // but report `atomic_hardlinks_guaranteed == false`.
        let rwx_vol = sample_rwx_volume();
        let disjoint_ungrouped = vec![
            sample_attachment("vol-media-data", "c-1", "qbit", "/downloads", false, None),
            sample_attachment("vol-media-data", "c-2", "sonarr", "/tv", false, None),
        ];
        let plan = validate_shared_attachments(&rwx_vol, &disjoint_ungrouped).unwrap();
        assert_eq!(plan.common_mount_root, None);
        assert!(!plan.atomic_hardlinks_guaranteed);

        // With explicit same_filesystem_group, disjoint mount roots fail closed.
        let disjoint_grouped = vec![
            sample_attachment(
                "vol-media-data",
                "c-1",
                "qbit",
                "/downloads",
                false,
                Some("media"),
            ),
            sample_attachment(
                "vol-media-data",
                "c-2",
                "sonarr",
                "/tv",
                false,
                Some("media"),
            ),
        ];
        assert!(matches!(
            validate_shared_attachments(&rwx_vol, &disjoint_grouped),
            Err(StackError::IncompatibleFilesystemGroup { .. })
        ));
    }

    #[test]
    fn egress_rule_blocks_private_and_imds_cidrs_and_validates_ports() {
        let valid = EgressRule {
            protocol: PortProtocol::Udp,
            port_start: 51820,
            port_end: 51820,
            destinations: vec![
                "198.51.100.10/32".into(),
                "wg.mullvad.net".into(),
                "*.protonvpn.net".into(),
                "2606:4700:4700::1111/128".into(),
            ],
            block_private_cidrs: true,
        };
        assert!(validate_egress_rule(&valid).is_ok());

        for blocked in [
            "169.254.169.254/32",
            "169.254.0.0/16",
            "169.0.0.0/8",
            "0.0.0.0/0",
            "10.0.0.0/8",
            "172.16.0.1/32",
            "192.168.1.0/24",
            "127.0.0.1/32",
            "100.64.0.1/32",
            "::1/128",
            "fd00:ec2::254/128",
            "fe80::1/128",
            "::ffff:169.254.169.254/128",
            "::ffff:10.0.0.1/128",
            "metadata.google.internal",
            "router.local",
        ] {
            let rule = EgressRule {
                protocol: PortProtocol::Tcp,
                port_start: 80,
                port_end: 443,
                destinations: vec![blocked.into()],
                block_private_cidrs: true,
            };
            assert_eq!(
                validate_egress_rule(&rule).unwrap_err(),
                StackError::BlockedPrivateDestination {
                    destination: blocked.into(),
                },
                "expected blocked private destination: {blocked}"
            );
        }

        // Explicitly opting out of private CIDR blocking permits RFC1918 destinations.
        let lan_rule = EgressRule {
            protocol: PortProtocol::Tcp,
            port_start: 445,
            port_end: 445,
            destinations: vec!["10.0.10.5/32".into()],
            block_private_cidrs: false,
        };
        assert!(validate_egress_rule(&lan_rule).is_ok());

        // Port bounds checks.
        let zero_port = EgressRule {
            protocol: PortProtocol::Tcp,
            port_start: 0,
            port_end: 80,
            destinations: vec!["1.1.1.1/32".into()],
            block_private_cidrs: true,
        };
        assert!(matches!(
            validate_egress_rule(&zero_port),
            Err(StackError::InvalidPortRange { .. })
        ));

        let inverted = EgressRule {
            protocol: PortProtocol::Udp,
            port_start: 5000,
            port_end: 4000,
            destinations: vec!["1.1.1.1/32".into()],
            block_private_cidrs: true,
        };
        assert!(matches!(
            validate_egress_rule(&inverted),
            Err(StackError::InvalidPortRange { .. })
        ));

        // Bare IP without CIDR prefix is rejected.
        let bare_ip = EgressRule {
            protocol: PortProtocol::Tcp,
            port_start: 443,
            port_end: 443,
            destinations: vec!["1.1.1.1".into()],
            block_private_cidrs: true,
        };
        assert!(matches!(
            validate_egress_rule(&bare_ip),
            Err(StackError::InvalidEgressDestination { .. })
        ));
    }

    #[test]
    fn quota_and_max_attachments_bounds() {
        let mut vol = sample_rwx_volume();
        vol.quota_gib = 0;
        assert!(matches!(
            validate_shared_volume_spec(&vol),
            Err(StackError::InvalidQuotaGib { quota_gib: 0 })
        ));
        vol.quota_gib = 65_537;
        assert!(matches!(
            validate_shared_volume_spec(&vol),
            Err(StackError::InvalidQuotaGib { quota_gib: 65_537 })
        ));

        vol.quota_gib = 100;
        vol.max_attachments = 0;
        assert!(matches!(
            validate_shared_volume_spec(&vol),
            Err(StackError::InvalidMaxAttachments { max_attachments: 0 })
        ));
        vol.max_attachments = 65;
        assert!(matches!(
            validate_shared_volume_spec(&vol),
            Err(StackError::InvalidMaxAttachments {
                max_attachments: 65
            })
        ));
    }

    #[test]
    fn allowed_domain_matching_prevents_suffix_spoofing() {
        assert!(hostname_matches_allowed_domain(
            "sonarr.home.bitop.dev",
            "*.home.bitop.dev"
        ));
        assert!(!hostname_matches_allowed_domain(
            "home.bitop.dev",
            "*.home.bitop.dev"
        ));
        assert!(!hostname_matches_allowed_domain(
            "sonarr.evilhome.bitop.dev",
            "*.home.bitop.dev"
        ));
        assert!(hostname_matches_allowed_domain(
            "home.bitop.dev",
            "home.bitop.dev"
        ));
        assert!(hostname_matches_allowed_domain(
            "sonarr.home.bitop.dev",
            "home.bitop.dev"
        ));
        assert!(!hostname_matches_allowed_domain(
            "evilhome.bitop.dev",
            "home.bitop.dev"
        ));
    }

    #[test]
    fn blueprint_enforces_volume_ownership_gpu_bounds_ingress_port_and_openvpn() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let mut bp = ServiceStackBlueprint {
            project_name: "home-media".into(),
            owner: "nick".into(),
            shared_volumes: vec![sample_rwx_volume()],
            vpn_gateways: vec![VpnGatewaySpec {
                cell_name: "ovpn-gw".into(),
                provider_protocol: VpnProtocol::Openvpn,
                kill_switch: true,
                allowed_client_services: vec!["downloader".into()],
                egress_rules: vec![EgressRule {
                    protocol: PortProtocol::Udp,
                    port_start: 1194,
                    port_end: 1194,
                    destinations: vec!["ovpn.example.net".into()],
                    block_private_cidrs: true,
                }],
            }],
            services: vec![
                StackService {
                    name: "ovpn-gw".into(),
                    runtime: ServiceRuntime::Microvm,
                    image_ref: "ghcr.io/qdm12/gluetun:v3.40.0".into(),
                    digest: digest.clone(),
                    vcpu: 1,
                    memory_mib: 512,
                    disk_gib: 4,
                    restart_policy: RestartPolicy::Always,
                    mounts: vec![],
                    vpn_gateway: None,
                    exposed_port: None,
                    ingress_hostname: None,
                    gpu: None,
                },
                StackService {
                    name: "downloader".into(),
                    runtime: ServiceRuntime::Container,
                    image_ref: "lscr.io/linuxserver/qbittorrent:5.0.3".into(),
                    digest,
                    vcpu: 2,
                    memory_mib: 1024,
                    disk_gib: 10,
                    restart_policy: RestartPolicy::UnlessStopped,
                    mounts: vec![sample_attachment(
                        "vol-media-data",
                        "c-dl-1",
                        "downloader",
                        "/data",
                        false,
                        None,
                    )],
                    vpn_gateway: Some("ovpn-gw".into()),
                    exposed_port: Some(8080),
                    ingress_hostname: Some("dl.home.bitop.dev".into()),
                    gpu: Some(GpuPassthroughRequest {
                        vendor: GpuVendor::Nvidia,
                        device_class: GpuDeviceClass::DiscreteGpu,
                        count: 1,
                        exclusive: true,
                    }),
                },
            ],
        };

        let ok = validate_stack_blueprint(&bp, &["home.bitop.dev"]).unwrap();
        assert_eq!(ok.vpn_routes[0].provider_protocol, VpnProtocol::Openvpn);
        assert_eq!(ok.footprint.total_gpu_count, 1);

        // Cross-project shared volume rejected
        let mut wrong_project = bp.clone();
        wrong_project.shared_volumes[0].project_id = "other-project".into();
        assert!(matches!(
            validate_stack_blueprint(&wrong_project, &["home.bitop.dev"]),
            Err(StackError::VolumeProjectMismatch { .. })
        ));

        // Cross-owner shared volume rejected
        let mut wrong_owner = bp.clone();
        wrong_owner.shared_volumes[0].owner = "mallory".into();
        assert!(matches!(
            validate_stack_blueprint(&wrong_owner, &["home.bitop.dev"]),
            Err(StackError::VolumeOwnerMismatch { .. })
        ));

        // Ingress without exposed_port rejected
        let mut no_port = bp.clone();
        no_port.services[1].exposed_port = None;
        assert!(matches!(
            validate_stack_blueprint(&no_port, &["home.bitop.dev"]),
            Err(StackError::IngressWithoutExposedPort { .. })
        ));

        // GPU count out of range rejected
        let mut bad_gpu = bp.clone();
        bad_gpu.services[1].gpu.as_mut().unwrap().count = 9;
        assert!(matches!(
            validate_stack_blueprint(&bad_gpu, &["home.bitop.dev"]),
            Err(StackError::InvalidGpuRequest { count: 9, .. })
        ));

        // VPN gateway self-routing rejected
        bp.services[0].vpn_gateway = Some("ovpn-gw".into());
        assert!(matches!(
            validate_stack_blueprint(&bp, &["home.bitop.dev"]),
            Err(StackError::VpnGatewaySelfRouting { .. })
        ));
    }
}
