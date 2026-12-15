//! Pure dynamic storage catalog and disk reclamation wire contracts (RC63).
//! Stores control-plane metadata only: never guest payloads, secrets, or arbitrary host paths.

use crate::compute::label;
use serde::{Deserialize, Serialize};

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_NAME_LEN: usize = 64;
pub const MAX_NOTE_LEN: usize = 256;
pub const MAX_MOUNT_PATH_LEN: usize = 256;
pub const MAX_ORPHAN_PATH_LEN: usize = 512;
pub const MAX_JSON_BYTES: usize = 65_536;
pub const DEFAULT_OWNER_QUOTA_GIB: u64 = 512;

fn hex_len(value: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn key(value: &str) -> bool {
    hex_len(value, 32, 32)
}

pub fn cell_id(value: &str) -> bool {
    value.strip_prefix("c-").is_some_and(key)
}

pub fn sha256_valid(value: &str) -> bool {
    hex_len(value, 64, 64)
}

pub fn slug(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && !value.ends_with('-')
        && !value.ends_with('_')
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

pub fn volume_id(value: &str) -> bool {
    value
        .strip_prefix("vol-")
        .is_some_and(|rest| hex_len(rest, 16, 32))
        || slug(value)
}

pub fn text_valid(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

pub fn mount_path_valid(path: &str) -> bool {
    if !(2..=MAX_MOUNT_PATH_LEN).contains(&path.len()) {
        return false;
    }
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.ends_with('/') || path.contains("..") || path.contains("//") {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'))
    {
        return false;
    }
    rest.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Orphan disk paths are strictly constrained under `/var/lib/cells/` or
/// `/srv/cells/` with no traversal segments (`..` or `.`), no empty segments,
/// and no control or shell-metacharacter bytes.
pub fn orphan_disk_path(path: &str) -> bool {
    if path.is_empty() || path.len() > MAX_ORPHAN_PATH_LEN {
        return false;
    }
    let rest = if let Some(r) = path.strip_prefix("/var/lib/cells/") {
        r
    } else if let Some(r) = path.strip_prefix("/srv/cells/") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.ends_with('/') || path.contains("..") || path.contains("//") {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b':'))
    {
        return false;
    }
    rest.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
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
    // Decode into the typed struct first so serde rejects duplicate and unknown keys
    // before comparing the canonicalized JSON representation.
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    (wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum StorageBackend {
    LocalExt4,
    Zfs,
    S3Object,
}

impl StorageBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LocalExt4 => "local-ext4",
            Self::Zfs => "zfs",
            Self::S3Object => "s3-object",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local-ext4" => Some(Self::LocalExt4),
            "zfs" => Some(Self::Zfs),
            "s3-object" => Some(Self::S3Object),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PoolStatus {
    Healthy,
    Degraded,
    Draining,
}

impl PoolStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Draining => "draining",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "healthy" => Some(Self::Healthy),
            "degraded" => Some(Self::Degraded),
            "draining" => Some(Self::Draining),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeState {
    Available,
    Attached,
    Deleting,
    Quarantined,
}

impl VolumeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Attached => "attached",
            Self::Deleting => "deleting",
            Self::Quarantined => "quarantined",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "available" => Some(Self::Available),
            "attached" => Some(Self::Attached),
            "deleting" => Some(Self::Deleting),
            "quarantined" => Some(Self::Quarantined),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotState {
    Ready,
    Uploading,
    Deleting,
}

impl SnapshotState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Uploading => "uploading",
            Self::Deleting => "deleting",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ready" => Some(Self::Ready),
            "uploading" => Some(Self::Uploading),
            "deleting" => Some(Self::Deleting),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheEcosystem {
    Cargo,
    Npm,
    Pip,
    Go,
    Apt,
    Generic,
}

impl CacheEcosystem {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cargo => "cargo",
            Self::Npm => "npm",
            Self::Pip => "pip",
            Self::Go => "go",
            Self::Apt => "apt",
            Self::Generic => "generic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "cargo" => Some(Self::Cargo),
            "npm" => Some(Self::Npm),
            "pip" => Some(Self::Pip),
            "go" => Some(Self::Go),
            "apt" => Some(Self::Apt),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OrphanReason {
    Unreferenced,
    Quarantined,
    IncompleteDelete,
}

impl OrphanReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unreferenced => "unreferenced",
            Self::Quarantined => "quarantined",
            Self::IncompleteDelete => "incomplete_delete",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "unreferenced" => Some(Self::Unreferenced),
            "quarantined" => Some(Self::Quarantined),
            "incomplete_delete" => Some(Self::IncompleteDelete),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePool {
    pub id: String,
    pub name: String,
    pub region: String,
    pub zone: String,
    pub backend: StorageBackend,
    pub total_gib: u64,
    pub used_gib: u64,
    pub reserved_gib: u64,
    pub status: PoolStatus,
    pub updated_at: u64,
}

impl StoragePool {
    pub fn allocated_gib(&self) -> Option<u64> {
        self.used_gib.checked_add(self.reserved_gib)
    }

    pub fn free_gib(&self) -> Option<u64> {
        self.total_gib.checked_sub(self.allocated_gib()?)
    }

    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && slug(&self.region)
            && slug(&self.zone)
            && (1..=MAX).contains(&self.total_gib)
            && self.used_gib <= self.total_gib
            && self.reserved_gib <= self.total_gib
            && self
                .allocated_gib()
                .is_some_and(|sum| sum <= self.total_gib)
            && (1..=MAX).contains(&self.updated_at)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VolumeItem {
    pub id: String,
    pub name: String,
    pub pool_id: String,
    pub owner: String,
    pub team_id: Option<String>,
    pub size_gib: u64,
    pub state: VolumeState,
    pub attached_cell_id: Option<String>,
    pub mount_path: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl VolumeItem {
    pub fn valid(&self) -> bool {
        if !volume_id(&self.id)
            || !text_valid(&self.name, MAX_NAME_LEN)
            || !slug(&self.pool_id)
            || !label(&self.owner)
            || !self.team_id.as_deref().is_none_or(slug)
            || !(1..=MAX).contains(&self.size_gib)
            || !(1..=MAX).contains(&self.created_at)
            || !(self.created_at..=MAX).contains(&self.updated_at)
        {
            return false;
        }
        match self.state {
            VolumeState::Attached => {
                self.attached_cell_id.as_deref().is_some_and(cell_id)
                    && self.mount_path.as_deref().is_none_or(mount_path_valid)
            }
            VolumeState::Available | VolumeState::Deleting | VolumeState::Quarantined => {
                self.attached_cell_id.is_none() && self.mount_path.is_none()
            }
        }
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotItem {
    pub id: String,
    pub name: String,
    pub source_volume_id: Option<String>,
    pub source_cell_id: Option<String>,
    pub pool_id: String,
    pub owner: String,
    pub team_id: Option<String>,
    pub size_gib: u64,
    pub sha256: Option<String>,
    pub state: SnapshotState,
    pub created_at: u64,
}

impl SnapshotItem {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && self.source_volume_id.as_deref().is_none_or(volume_id)
            && self.source_cell_id.as_deref().is_none_or(cell_id)
            && slug(&self.pool_id)
            && label(&self.owner)
            && self.team_id.as_deref().is_none_or(slug)
            && (1..=MAX).contains(&self.size_gib)
            && self.sha256.as_deref().is_none_or(sha256_valid)
            && (1..=MAX).contains(&self.created_at)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheItem {
    pub id: String,
    pub name: String,
    pub ecosystem: CacheEcosystem,
    pub pool_id: String,
    pub owner: String,
    pub team_id: Option<String>,
    pub size_mib: u64,
    pub hit_count: u64,
    pub last_used_at: u64,
    pub created_at: u64,
}

impl CacheItem {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && slug(&self.pool_id)
            && label(&self.owner)
            && self.team_id.as_deref().is_none_or(slug)
            && (1..=MAX).contains(&self.size_mib)
            && self.hit_count <= MAX
            && (1..=MAX).contains(&self.created_at)
            && (self.created_at..=MAX).contains(&self.last_used_at)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OrphanDisk {
    pub id: String,
    pub host: String,
    pub pool_id: String,
    pub path: String,
    pub size_mib: u64,
    pub reason: OrphanReason,
    pub detected_at: u64,
    pub reclaimed_at: Option<u64>,
    pub reclaimed_by: Option<String>,
}

impl OrphanDisk {
    pub fn valid(&self) -> bool {
        if !slug(&self.id)
            || !label(&self.host)
            || !slug(&self.pool_id)
            || !orphan_disk_path(&self.path)
            || !(1..=MAX).contains(&self.size_mib)
            || !(1..=MAX).contains(&self.detected_at)
        {
            return false;
        }
        match (self.reclaimed_at, self.reclaimed_by.as_deref()) {
            (None, None) => true,
            (Some(at), Some(by)) => (self.detected_at..=MAX).contains(&at) && label(by),
            _ => false,
        }
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertStoragePool {
    pub id: String,
    pub name: String,
    pub region: String,
    pub zone: String,
    pub backend: StorageBackend,
    pub total_gib: u64,
    pub used_gib: u64,
    pub reserved_gib: u64,
    pub status: PoolStatus,
}

impl UpsertStoragePool {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && slug(&self.region)
            && slug(&self.zone)
            && (1..=MAX).contains(&self.total_gib)
            && self.used_gib <= self.total_gib
            && self.reserved_gib <= self.total_gib
            && self
                .used_gib
                .checked_add(self.reserved_gib)
                .is_some_and(|sum| sum <= self.total_gib)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 4096)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateVolume {
    pub id: String,
    pub name: String,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub size_gib: u64,
}

impl CreateVolume {
    pub fn valid(&self) -> bool {
        volume_id(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && slug(&self.pool_id)
            && self.owner.as_deref().is_none_or(label)
            && self.team_id.as_deref().is_none_or(slug)
            && (1..=MAX).contains(&self.size_gib)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 4096)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttachVolume {
    pub cell_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
}

impl AttachVolume {
    pub fn valid(&self) -> bool {
        cell_id(&self.cell_id) && self.mount_path.as_deref().is_none_or(mount_path_valid)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 2048)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshot {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_volume_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_cell_id: Option<String>,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub size_gib: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<SnapshotState>,
}

impl CreateSnapshot {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && self.source_volume_id.as_deref().is_none_or(volume_id)
            && self.source_cell_id.as_deref().is_none_or(cell_id)
            && slug(&self.pool_id)
            && self.owner.as_deref().is_none_or(label)
            && self.team_id.as_deref().is_none_or(slug)
            && (1..=MAX).contains(&self.size_gib)
            && self.sha256.as_deref().is_none_or(sha256_valid)
            && self
                .state
                .is_none_or(|s| matches!(s, SnapshotState::Ready | SnapshotState::Uploading))
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 4096)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCache {
    pub id: String,
    pub name: String,
    pub ecosystem: CacheEcosystem,
    pub pool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    pub size_mib: u64,
}

impl CreateCache {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && text_valid(&self.name, MAX_NAME_LEN)
            && slug(&self.pool_id)
            && self.owner.as_deref().is_none_or(label)
            && self.team_id.as_deref().is_none_or(slug)
            && (1..=MAX).contains(&self.size_mib)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 4096)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordOrphanDisk {
    pub id: String,
    pub host: String,
    pub pool_id: String,
    pub path: String,
    pub size_mib: u64,
    pub reason: OrphanReason,
}

impl RecordOrphanDisk {
    pub fn valid(&self) -> bool {
        slug(&self.id)
            && label(&self.host)
            && slug(&self.pool_id)
            && orphan_disk_path(&self.path)
            && (1..=MAX).contains(&self.size_mib)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 4096)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReclaimOrphan {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_path: Option<String>,
}

impl ReclaimOrphan {
    pub fn valid(&self) -> bool {
        self.note
            .as_deref()
            .is_none_or(|n| text_valid(n, MAX_NOTE_LEN))
            && self.expected_path.as_deref().is_none_or(orphan_disk_path)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, 2048)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageSummary {
    pub observed_at: u64,
    pub total_pools: u64,
    pub total_capacity_gib: u64,
    pub used_capacity_gib: u64,
    pub reserved_capacity_gib: u64,
    pub free_capacity_gib: u64,
    pub volume_count: u64,
    pub volume_gib: u64,
    pub snapshot_count: u64,
    pub snapshot_gib: u64,
    pub cache_count: u64,
    pub cache_mib: u64,
    pub orphan_count: u64,
    pub reclaimable_orphan_mib: u64,
    pub reclaimed_orphan_count: u64,
    pub pools: Vec<StoragePool>,
}

impl StorageSummary {
    pub fn valid(&self) -> bool {
        (1..=MAX).contains(&self.observed_at)
            && self.total_pools == self.pools.len() as u64
            && self.total_capacity_gib <= MAX
            && self.used_capacity_gib <= self.total_capacity_gib
            && self.reserved_capacity_gib <= self.total_capacity_gib
            && self
                .used_capacity_gib
                .checked_add(self.reserved_capacity_gib)
                .and_then(|used| used.checked_add(self.free_capacity_gib))
                == Some(self.total_capacity_gib)
            && self.volume_count <= MAX
            && self.volume_gib <= MAX
            && self.snapshot_count <= MAX
            && self.snapshot_gib <= MAX
            && self.cache_count <= MAX
            && self.cache_mib <= MAX
            && self.orphan_count <= MAX
            && self.reclaimable_orphan_mib <= MAX
            && self.reclaimed_orphan_count <= MAX
            && self.pools.iter().all(StoragePool::valid)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

/// Verify whether adding `requested_gib` to an owner's `current_gib` remains
/// within `max_gib` without overflow.
pub fn check_quota(current_gib: u64, requested_gib: u64, max_gib: u64) -> bool {
    (1..=MAX).contains(&requested_gib)
        && max_gib <= MAX
        && current_gib <= MAX
        && current_gib
            .checked_add(requested_gib)
            .is_some_and(|total| total <= max_gib)
}

/// Verify whether a storage pool can accept a new allocation of `requested_gib`.
/// Draining pools always refuse new allocations.
pub fn check_pool_capacity(pool: &StoragePool, requested_gib: u64) -> bool {
    pool.valid()
        && pool.status != PoolStatus::Draining
        && (1..=MAX).contains(&requested_gib)
        && pool.free_gib().is_some_and(|free| requested_gib <= free)
}

/// Compute a validated `StorageSummary` from catalog slices using checked math.
pub fn summarize(
    observed_at: u64,
    pools: Vec<StoragePool>,
    volumes: &[VolumeItem],
    snapshots: &[SnapshotItem],
    caches: &[CacheItem],
    orphans: &[OrphanDisk],
) -> Option<StorageSummary> {
    if !(1..=MAX).contains(&observed_at) {
        return None;
    }
    let mut total_capacity_gib = 0u64;
    let mut used_capacity_gib = 0u64;
    let mut reserved_capacity_gib = 0u64;
    let mut free_capacity_gib = 0u64;
    for pool in &pools {
        if !pool.valid() {
            return None;
        }
        total_capacity_gib = total_capacity_gib.checked_add(pool.total_gib)?;
        used_capacity_gib = used_capacity_gib.checked_add(pool.used_gib)?;
        reserved_capacity_gib = reserved_capacity_gib.checked_add(pool.reserved_gib)?;
        free_capacity_gib = free_capacity_gib.checked_add(pool.free_gib()?)?;
    }
    let mut volume_gib = 0u64;
    for vol in volumes {
        if !vol.valid() {
            return None;
        }
        volume_gib = volume_gib.checked_add(vol.size_gib)?;
    }
    let mut snapshot_gib = 0u64;
    for snap in snapshots {
        if !snap.valid() {
            return None;
        }
        snapshot_gib = snapshot_gib.checked_add(snap.size_gib)?;
    }
    let mut cache_mib = 0u64;
    for cache in caches {
        if !cache.valid() {
            return None;
        }
        cache_mib = cache_mib.checked_add(cache.size_mib)?;
    }
    let mut orphan_count = 0u64;
    let mut reclaimable_orphan_mib = 0u64;
    let mut reclaimed_orphan_count = 0u64;
    for orphan in orphans {
        if !orphan.valid() {
            return None;
        }
        if orphan.reclaimed_at.is_some() {
            reclaimed_orphan_count = reclaimed_orphan_count.checked_add(1)?;
        } else {
            orphan_count = orphan_count.checked_add(1)?;
            reclaimable_orphan_mib = reclaimable_orphan_mib.checked_add(orphan.size_mib)?;
        }
    }
    let summary = StorageSummary {
        observed_at,
        total_pools: pools.len() as u64,
        total_capacity_gib,
        used_capacity_gib,
        reserved_capacity_gib,
        free_capacity_gib,
        volume_count: volumes.len() as u64,
        volume_gib,
        snapshot_count: snapshots.len() as u64,
        snapshot_gib,
        cache_count: caches.len() as u64,
        cache_mib,
        orphan_count,
        reclaimable_orphan_mib,
        reclaimed_orphan_count,
        pools,
    };
    summary.valid().then_some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pool() -> StoragePool {
        StoragePool {
            id: "pool-us-east-1a".into(),
            name: "Primary NVMe Pool".into(),
            region: "us-east-1".into(),
            zone: "us-east-1a".into(),
            backend: StorageBackend::Zfs,
            total_gib: 1000,
            used_gib: 200,
            reserved_gib: 150,
            status: PoolStatus::Healthy,
            updated_at: 1_700_000_000,
        }
    }

    fn sample_volume() -> VolumeItem {
        VolumeItem {
            id: format!("vol-{}", "a1b2c3d4".repeat(2)),
            name: "Workspace Data".into(),
            pool_id: "pool-us-east-1a".into(),
            owner: "alice".into(),
            team_id: Some("platform".into()),
            size_gib: 50,
            state: VolumeState::Available,
            attached_cell_id: None,
            mount_path: None,
            created_at: 1_700_000_010,
            updated_at: 1_700_000_010,
        }
    }

    #[test]
    fn validates_ids_and_rejects_path_traversal() {
        assert!(volume_id("vol-0123456789abcdef"));
        assert!(volume_id(&format!("vol-{}", "a".repeat(32))));
        assert!(volume_id("workspace_data-01"));
        assert!(!volume_id(""));
        assert!(!volume_id("VOL-0123456789abcdef"));
        assert!(!volume_id("-bad"));
        assert!(!volume_id("bad-"));
        assert!(!volume_id("../escape"));

        assert!(orphan_disk_path(
            "/var/lib/cells/volumes/vol-0123456789abcdef.img"
        ));
        assert!(orphan_disk_path("/srv/cells/orphans/disk-1.raw"));
        assert!(orphan_disk_path("/var/lib/cells/host:1/a_b-c.qcow2"));

        for bad in [
            "",
            "/var/lib/cells",
            "/var/lib/cells/",
            "/srv/cells",
            "/srv/cells/",
            "/var/lib/cells_evil/disk.img",
            "/srv/cells_other/disk.img",
            "/var/lib/cells/../etc/passwd",
            "/var/lib/cells/volumes/../../etc/shadow",
            "/srv/cells/a/b/..c/disk.img",
            "/var/lib/cells/./disk.img",
            "/var/lib/cells//disk.img",
            "/var/lib/cells/disk.img/",
            "/tmp/cells/disk.img",
            "/etc/passwd",
            "var/lib/cells/disk.img",
            "/var/lib/cells/bad path.img",
            "/var/lib/cells/bad\0path.img",
            "/var/lib/cells/bad;rm.img",
        ] {
            assert!(!orphan_disk_path(bad), "expected rejection for {bad:?}");
        }

        assert!(mount_path_valid("/mnt/data"));
        assert!(mount_path_valid("/workspace/cache_1"));
        for bad in [
            "",
            "/",
            "mnt/data",
            "/mnt/../etc",
            "/mnt//data",
            "/mnt/./data",
            "/mnt/data/",
            "/mnt/bad path",
        ] {
            assert!(!mount_path_valid(bad), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn enforces_pool_and_volume_state_invariants() {
        let mut pool = sample_pool();
        assert!(pool.valid());
        assert_eq!(pool.free_gib(), Some(650));

        // used + reserved > total is rejected
        pool.reserved_gib = 801;
        assert!(!pool.valid());
        assert_eq!(pool.free_gib(), None);

        // Available volume cannot carry attached_cell_id or mount_path
        let mut vol = sample_volume();
        assert!(vol.valid());
        vol.attached_cell_id = Some(format!("c-{}", "a".repeat(32)));
        assert!(!vol.valid());

        // Attached volume requires valid cell_id
        vol.state = VolumeState::Attached;
        vol.mount_path = Some("/mnt/work".into());
        assert!(vol.valid());
        vol.attached_cell_id = None;
        assert!(!vol.valid());

        // OrphanDisk requires reclaimed_at and reclaimed_by together
        let mut orphan = OrphanDisk {
            id: "orphan-01".into(),
            host: "coder-01".into(),
            pool_id: "pool-us-east-1a".into(),
            path: "/var/lib/cells/orphans/disk-01.raw".into(),
            size_mib: 2048,
            reason: OrphanReason::Unreferenced,
            detected_at: 1000,
            reclaimed_at: None,
            reclaimed_by: None,
        };
        assert!(orphan.valid());
        orphan.reclaimed_at = Some(1010);
        assert!(!orphan.valid());
        orphan.reclaimed_by = Some("operator".into());
        assert!(orphan.valid());
        orphan.reclaimed_at = Some(999);
        assert!(!orphan.valid());
    }

    #[test]
    fn quota_and_pool_capacity_math_is_overflow_safe() {
        let mut pool = sample_pool();
        assert!(check_pool_capacity(&pool, 650));
        assert!(!check_pool_capacity(&pool, 651));
        assert!(!check_pool_capacity(&pool, 0));

        // Draining pool rejects new allocations even with free space.
        pool.status = PoolStatus::Draining;
        assert!(!check_pool_capacity(&pool, 1));

        // Degraded pool still tracks remaining capacity when valid.
        pool.status = PoolStatus::Degraded;
        assert!(check_pool_capacity(&pool, 100));

        // Quota math checks exact fit, overage, zero, and overflow.
        assert!(check_quota(0, 100, 100));
        assert!(check_quota(40, 60, 100));
        assert!(!check_quota(40, 61, 100));
        assert!(!check_quota(0, 0, 100));
        assert!(!check_quota(u64::MAX, 1, MAX));
        assert!(!check_quota(MAX, 1, MAX));
    }

    #[test]
    fn strict_json_parsing_rejects_unknown_duplicate_and_non_canonical_fields() {
        let req_bytes = br#"{"id":"pool-a","name":"Pool A","region":"us-east","zone":"us-east-1a","backend":"local-ext4","total_gib":500,"used_gib":100,"reserved_gib":50,"status":"healthy"}"#;
        let parsed = UpsertStoragePool::parse(req_bytes).unwrap();
        assert_eq!(parsed.backend, StorageBackend::LocalExt4);

        // Unknown field rejected
        assert!(
            UpsertStoragePool::parse(
                br#"{"id":"pool-a","name":"Pool A","region":"us-east","zone":"us-east-1a","backend":"local-ext4","total_gib":500,"used_gib":100,"reserved_gib":50,"status":"healthy","extra":true}"#
            )
            .is_none()
        );

        // Duplicate key rejected
        assert!(
            UpsertStoragePool::parse(
                br#"{"id":"pool-a","id":"pool-b","name":"Pool A","region":"us-east","zone":"us-east-1a","backend":"local-ext4","total_gib":500,"used_gib":100,"reserved_gib":50,"status":"healthy"}"#
            )
            .is_none()
        );

        // Explicit null for omitted optional field rejected by strict canonical comparison
        assert!(
            CreateVolume::parse(
                br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","team_id":null,"size_gib":10}"#
            )
            .is_none()
        );
        assert!(
            CreateVolume::parse(
                br#"{"id":"vol-0123456789abcdef","name":"Data","pool_id":"pool-a","size_gib":10}"#
            )
            .is_some()
        );

        // Deleting state rejected on CreateSnapshot
        assert!(
            CreateSnapshot::parse(
                br#"{"id":"snap-1","name":"Snap 1","pool_id":"pool-a","size_gib":10,"state":"deleting"}"#
            )
            .is_none()
        );
        assert!(
            CreateSnapshot::parse(
                br#"{"id":"snap-1","name":"Snap 1","pool_id":"pool-a","size_gib":10,"state":"uploading"}"#
            )
            .is_some()
        );

        // Non-object JSON rejected
        assert!(ReclaimOrphan::parse(b"[]").is_none());
        assert!(ReclaimOrphan::parse(b"{}").is_some());
        assert!(
            ReclaimOrphan::parse(
                br#"{"note":"cleaned","expected_path":"/var/lib/cells/../etc/passwd"}"#
            )
            .is_none()
        );
        assert!(
            ReclaimOrphan::parse(
                br#"{"note":"cleaned","expected_path":"/var/lib/cells/orphans/disk-1.raw"}"#
            )
            .is_some()
        );
    }

    #[test]
    fn summary_aggregates_catalog_and_separates_reclaimed_orphans() {
        let pool = sample_pool();
        let vol = sample_volume();
        let snap = SnapshotItem {
            id: "snap-01".into(),
            name: "Daily Snapshot".into(),
            source_volume_id: Some(vol.id.clone()),
            source_cell_id: None,
            pool_id: pool.id.clone(),
            owner: "alice".into(),
            team_id: Some("platform".into()),
            size_gib: 20,
            sha256: Some("b".repeat(64)),
            state: SnapshotState::Ready,
            created_at: 1_700_000_020,
        };
        let cache = CacheItem {
            id: "cargo-cache-01".into(),
            name: "Cargo Registry".into(),
            ecosystem: CacheEcosystem::Cargo,
            pool_id: pool.id.clone(),
            owner: "alice".into(),
            team_id: None,
            size_mib: 4096,
            hit_count: 12,
            last_used_at: 1_700_000_030,
            created_at: 1_700_000_015,
        };
        let orphans = vec![
            OrphanDisk {
                id: "orphan-open".into(),
                host: "coder-01".into(),
                pool_id: pool.id.clone(),
                path: "/var/lib/cells/orphans/open.raw".into(),
                size_mib: 1024,
                reason: OrphanReason::IncompleteDelete,
                detected_at: 1_700_000_040,
                reclaimed_at: None,
                reclaimed_by: None,
            },
            OrphanDisk {
                id: "orphan-done".into(),
                host: "coder-01".into(),
                pool_id: pool.id.clone(),
                path: "/srv/cells/orphans/done.raw".into(),
                size_mib: 2048,
                reason: OrphanReason::Quarantined,
                detected_at: 1_700_000_040,
                reclaimed_at: Some(1_700_000_050),
                reclaimed_by: Some("operator".into()),
            },
        ];

        let summary = summarize(
            1_700_000_100,
            vec![pool],
            &[vol],
            &[snap],
            &[cache],
            &orphans,
        )
        .unwrap();
        assert_eq!(summary.total_pools, 1);
        assert_eq!(summary.total_capacity_gib, 1000);
        assert_eq!(summary.used_capacity_gib, 200);
        assert_eq!(summary.reserved_capacity_gib, 150);
        assert_eq!(summary.free_capacity_gib, 650);
        assert_eq!(summary.volume_count, 1);
        assert_eq!(summary.volume_gib, 50);
        assert_eq!(summary.snapshot_count, 1);
        assert_eq!(summary.snapshot_gib, 20);
        assert_eq!(summary.cache_count, 1);
        assert_eq!(summary.cache_mib, 4096);
        assert_eq!(summary.orphan_count, 1);
        assert_eq!(summary.reclaimable_orphan_mib, 1024);
        assert_eq!(summary.reclaimed_orphan_count, 1);

        let encoded = serde_json::to_vec(&summary).unwrap();
        assert_eq!(StorageSummary::parse(&encoded), Some(summary));
    }
}
