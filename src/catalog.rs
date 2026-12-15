//! Images and launch templates catalog contracts and deterministic launch resolution (RC64).
//!
//! Catalog metadata is strictly pinned and secret-free: images require lowercase
//! `sha256:<64hex>` digests, and templates carry environment variable key names
//! only (never secret values or key=value assignments).

use crate::compute::label;
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::marker::PhantomData;

pub const MAX: u64 = (1 << 53) - 1;
pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX_NAME_LEN: usize = 128;
pub const MAX_DESCRIPTION_LEN: usize = 512;
pub const MAX_REFERENCE_LEN: usize = 512;
pub const MAX_IMAGE_SIZE_MIB: u32 = 1_048_576;

pub const MIN_VCPU: u32 = 1;
pub const MAX_VCPU: u32 = 32;
pub const MIN_MEMORY_MIB: u32 = 256;
pub const MAX_MEMORY_MIB: u32 = 131_072;
pub const MIN_DISK_GIB: u32 = 1;
pub const MAX_DISK_GIB: u32 = 1_024;
pub const MIN_LEASE_SECONDS: u64 = 60;
pub const MAX_LEASE_SECONDS: u64 = 86_400;
pub const MAX_RENEWALS: u32 = 64;
pub const MIN_IDLE_SUSPEND_SECONDS: u64 = 60;
pub const MAX_IDLE_SUSPEND_SECONDS: u64 = 86_400;
pub const MAX_VOLUME_IDS: usize = 16;
pub const MAX_ENV_KEYS: usize = 64;
pub const MAX_ENV_KEY_LEN: usize = 64;

/// Validate a 32-character lowercase hex idempotency/request key.
pub fn key(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Validate a catalog identifier (image id, template id, or volume id):
/// `^[a-z][a-z0-9_-]{2,63}$`.
pub fn valid_catalog_id(value: &str) -> bool {
    (3..=64).contains(&value.len())
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// Validate a pinned SHA-256 content digest: `^sha256:[a-f0-9]{64}$`.
pub fn valid_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    })
}

/// Validate an image reference (rootfs path/URI or OCI image ref).
/// Rejects empty strings, whitespace, control characters, path traversal (`..`),
/// and mutable `:latest` tags.
pub fn valid_reference(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_REFERENCE_LEN {
        return false;
    }
    if !value.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return false;
    }
    if value.contains("..") {
        return false;
    }
    let without_digest = value.split('@').next().unwrap_or(value);
    !without_digest.ends_with(":latest")
}

/// Validate required single-line printable display text.
pub fn valid_text(value: &str, max_len: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_len
        && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

/// Validate optional single-line printable description text (may be empty).
pub fn valid_description(value: &str) -> bool {
    value.len() <= MAX_DESCRIPTION_LEN && value.bytes().all(|b| b >= 0x20 && b != 0x7f)
}

/// Validate an environment variable key name ONLY (never a `KEY=VALUE` pair or secret).
/// Strictly `^[A-Z_][A-Z0-9_]{0,63}$`.
pub fn valid_env_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_ENV_KEY_LEN).contains(&bytes.len())
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Validate a deduplicated slice of environment key names.
pub fn valid_env_keys(keys: &[String]) -> bool {
    if keys.len() > MAX_ENV_KEYS {
        return false;
    }
    let mut seen = BTreeSet::new();
    keys.iter()
        .all(|k| valid_env_key(k) && seen.insert(k.as_str()))
}

/// Validate a deduplicated slice of volume identifiers.
pub fn valid_volume_ids(volumes: &[String]) -> bool {
    if volumes.len() > MAX_VOLUME_IDS {
        return false;
    }
    let mut seen = BTreeSet::new();
    volumes
        .iter()
        .all(|v| valid_catalog_id(v) && seen.insert(v.as_str()))
}

// Derived structs also accept positional JSON arrays. Require a JSON map
// directly so serde's struct visitor enforces both deny_unknown_fields and
// duplicate-key rejection while refusing positional arrays.
fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<T, D::Error> {
    struct ObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    de.deserialize_map(ObjectVisitor(PhantomData))
}

fn deserialize_optional_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    de: D,
) -> Result<Option<T>, D::Error> {
    struct OptObjectVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for OptObjectVisitor<T> {
        type Value = Option<T>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object or null")
        }

        fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(self, de: D2) -> Result<Self::Value, D2::Error> {
            deserialize_object(de).map(Some)
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map)).map(Some)
        }
    }

    de.deserialize_option(OptObjectVisitor(PhantomData))
}

fn strict_parse_object<T: serde::de::DeserializeOwned>(bytes: &[u8], limit: usize) -> Option<T> {
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    if *bytes.iter().find(|b| !b.is_ascii_whitespace())? != b'{' {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value: T = deserialize_object(&mut de).ok()?;
    de.end().ok()?;
    Some(value)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageRuntime {
    Microvm,
    Container,
}

impl ImageRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Microvm => "microvm",
            Self::Container => "container",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "microvm" => Some(Self::Microvm),
            "container" => Some(Self::Container),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageKind {
    Base,
    Dev,
}

impl ImageKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Base => "base",
            Self::Dev => "dev",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "base" => Some(Self::Base),
            "dev" => Some(Self::Dev),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageArch {
    Amd64,
    Arm64,
}

impl ImageArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Amd64 => "amd64",
            Self::Arm64 => "arm64",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "amd64" => Some(Self::Amd64),
            "arm64" => Some(Self::Arm64),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageVisibility {
    Global,
    Team,
}

impl ImageVisibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Team => "team",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "global" => Some(Self::Global),
            "team" => Some(Self::Team),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TemplateScope {
    Global,
    Team,
    User,
}

impl TemplateScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Team => "team",
            Self::User => "user",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "global" => Some(Self::Global),
            "team" => Some(Self::Team),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkProfile {
    None,
    Internet,
    Project,
}

impl NetworkProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Internet => "internet",
            Self::Project => "project",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "none" => Some(Self::None),
            "internet" => Some(Self::Internet),
            "project" => Some(Self::Project),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogImage {
    pub id: String,
    pub name: String,
    pub runtime: ImageRuntime,
    pub kind: ImageKind,
    pub arch: ImageArch,
    pub reference: String,
    pub digest: String,
    pub size_mib: u32,
    pub default_vcpu: u32,
    pub default_memory_mib: u32,
    pub default_disk_gib: u32,
    pub visibility: ImageVisibility,
    pub team_id: Option<String>,
    pub enabled: bool,
    pub description: String,
    pub created_at: u64,
    pub updated_at: u64,
}

impl CatalogImage {
    pub fn valid(&self) -> bool {
        let team_ok = match self.visibility {
            ImageVisibility::Global => self.team_id.is_none(),
            ImageVisibility::Team => self.team_id.as_deref().is_some_and(label),
        };
        valid_catalog_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_reference(&self.reference)
            && valid_digest(&self.digest)
            && (1..=MAX_IMAGE_SIZE_MIB).contains(&self.size_mib)
            && (MIN_VCPU..=MAX_VCPU).contains(&self.default_vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.default_memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.default_disk_gib)
            && team_ok
            && valid_description(&self.description)
            && (1..=MAX).contains(&self.created_at)
            && (self.created_at..=MAX).contains(&self.updated_at)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_object(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchTemplate {
    pub id: String,
    pub name: String,
    pub description: String,
    pub scope: TemplateScope,
    pub owner: String,
    pub team_id: Option<String>,
    pub image_id: String,
    pub runtime: ImageRuntime,
    pub arch: ImageArch,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub network_profile: NetworkProfile,
    pub volume_ids: Vec<String>,
    pub lease_seconds: u64,
    pub max_renewals: u32,
    pub idle_suspend_seconds: Option<u64>,
    pub env_keys: Vec<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl LaunchTemplate {
    pub fn valid(&self) -> bool {
        let scope_ok = match self.scope {
            TemplateScope::Global | TemplateScope::User => self.team_id.is_none(),
            TemplateScope::Team => self.team_id.as_deref().is_some_and(label),
        };
        valid_catalog_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_description(&self.description)
            && label(&self.owner)
            && scope_ok
            && valid_catalog_id(&self.image_id)
            && (MIN_VCPU..=MAX_VCPU).contains(&self.vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.disk_gib)
            && valid_volume_ids(&self.volume_ids)
            && (MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.lease_seconds)
            && self.max_renewals <= MAX_RENEWALS
            && self
                .idle_suspend_seconds
                .is_none_or(|s| (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&s))
            && valid_env_keys(&self.env_keys)
            && (1..=MAX).contains(&self.created_at)
            && (self.created_at..=MAX).contains(&self.updated_at)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_object(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertImage {
    pub id: String,
    pub name: String,
    pub runtime: ImageRuntime,
    pub kind: ImageKind,
    pub arch: ImageArch,
    pub reference: String,
    pub digest: String,
    pub size_mib: u32,
    pub default_vcpu: u32,
    pub default_memory_mib: u32,
    pub default_disk_gib: u32,
    pub visibility: ImageVisibility,
    #[serde(default)]
    pub team_id: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
}

impl UpsertImage {
    pub fn valid(&self) -> bool {
        let team_ok = match self.visibility {
            ImageVisibility::Global => self.team_id.is_none(),
            ImageVisibility::Team => self.team_id.as_deref().is_some_and(label),
        };
        valid_catalog_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_reference(&self.reference)
            && valid_digest(&self.digest)
            && (1..=MAX_IMAGE_SIZE_MIB).contains(&self.size_mib)
            && (MIN_VCPU..=MAX_VCPU).contains(&self.default_vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.default_memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.default_disk_gib)
            && team_ok
            && valid_description(&self.description)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_object(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertTemplate {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub scope: TemplateScope,
    pub owner: String,
    #[serde(default)]
    pub team_id: Option<String>,
    pub image_id: String,
    pub runtime: ImageRuntime,
    pub arch: ImageArch,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub network_profile: NetworkProfile,
    #[serde(default)]
    pub volume_ids: Vec<String>,
    pub lease_seconds: u64,
    #[serde(default)]
    pub max_renewals: u32,
    #[serde(default)]
    pub idle_suspend_seconds: Option<u64>,
    #[serde(default)]
    pub env_keys: Vec<String>,
}

impl UpsertTemplate {
    pub fn valid(&self) -> bool {
        let scope_ok = match self.scope {
            TemplateScope::Global | TemplateScope::User => self.team_id.is_none(),
            TemplateScope::Team => self.team_id.as_deref().is_some_and(label),
        };
        valid_catalog_id(&self.id)
            && valid_text(&self.name, MAX_NAME_LEN)
            && valid_description(&self.description)
            && label(&self.owner)
            && scope_ok
            && valid_catalog_id(&self.image_id)
            && (MIN_VCPU..=MAX_VCPU).contains(&self.vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.disk_gib)
            && valid_volume_ids(&self.volume_ids)
            && (MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.lease_seconds)
            && self.max_renewals <= MAX_RENEWALS
            && self
                .idle_suspend_seconds
                .is_none_or(|s| (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&s))
            && valid_env_keys(&self.env_keys)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_object(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveTemplateRequest {
    #[serde(default)]
    pub vcpu: Option<u32>,
    #[serde(default)]
    pub memory_mib: Option<u32>,
    #[serde(default)]
    pub disk_gib: Option<u32>,
    #[serde(default)]
    pub network_profile: Option<NetworkProfile>,
    #[serde(default)]
    pub lease_seconds: Option<u64>,
    #[serde(default)]
    pub max_renewals: Option<u32>,
    #[serde(default)]
    pub idle_suspend_seconds: Option<u64>,
    #[serde(default)]
    pub volume_ids: Option<Vec<String>>,
    #[serde(default)]
    pub env_keys: Option<Vec<String>>,
}

impl ResolveTemplateRequest {
    pub fn valid(&self) -> bool {
        self.vcpu.is_none_or(|v| (MIN_VCPU..=MAX_VCPU).contains(&v))
            && self
                .memory_mib
                .is_none_or(|m| (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&m))
            && self
                .disk_gib
                .is_none_or(|d| (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&d))
            && self
                .lease_seconds
                .is_none_or(|l| (MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&l))
            && self.max_renewals.is_none_or(|r| r <= MAX_RENEWALS)
            && self
                .idle_suspend_seconds
                .is_none_or(|s| (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&s))
            && self.volume_ids.as_deref().is_none_or(valid_volume_ids)
            && self.env_keys.as_deref().is_none_or(valid_env_keys)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let parsed: Self = strict_parse_object(bytes, MAX_JSON_BYTES)?;
        parsed.valid().then_some(parsed)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolCapabilities {
    pub supported_runtimes: Vec<ImageRuntime>,
    pub supported_arches: Vec<ImageArch>,
    pub max_vcpu: u32,
    pub max_memory_mib: u32,
    pub max_disk_gib: u32,
    pub allowed_networks: Vec<NetworkProfile>,
}

impl Default for PoolCapabilities {
    fn default() -> Self {
        Self {
            supported_runtimes: vec![ImageRuntime::Microvm, ImageRuntime::Container],
            supported_arches: vec![ImageArch::Amd64, ImageArch::Arm64],
            max_vcpu: MAX_VCPU,
            max_memory_mib: MAX_MEMORY_MIB,
            max_disk_gib: MAX_DISK_GIB,
            allowed_networks: vec![NetworkProfile::None],
        }
    }
}

impl PoolCapabilities {
    pub fn valid(&self) -> bool {
        !self.supported_runtimes.is_empty()
            && !self.supported_arches.is_empty()
            && (MIN_VCPU..=MAX_VCPU).contains(&self.max_vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.max_memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.max_disk_gib)
            && !self.allowed_networks.is_empty()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyLimits {
    pub max_vcpu: u32,
    pub max_memory_mib: u32,
    pub max_disk_gib: u32,
    pub max_lease_seconds: u64,
    pub max_renewals: u32,
    #[serde(default)]
    pub min_idle_suspend_seconds: Option<u64>,
    #[serde(default)]
    pub max_idle_suspend_seconds: Option<u64>,
    pub allowed_networks: Vec<NetworkProfile>,
}

impl Default for PolicyLimits {
    fn default() -> Self {
        Self {
            max_vcpu: MAX_VCPU,
            max_memory_mib: MAX_MEMORY_MIB,
            max_disk_gib: MAX_DISK_GIB,
            max_lease_seconds: MAX_LEASE_SECONDS,
            max_renewals: MAX_RENEWALS,
            min_idle_suspend_seconds: None,
            max_idle_suspend_seconds: None,
            allowed_networks: vec![NetworkProfile::None],
        }
    }
}

impl PolicyLimits {
    pub fn valid(&self) -> bool {
        let idle_bounds_ok = match (self.min_idle_suspend_seconds, self.max_idle_suspend_seconds) {
            (Some(min), Some(max)) => {
                (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&min)
                    && (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&max)
                    && min <= max
            }
            (Some(min), None) => {
                (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&min)
            }
            (None, Some(max)) => {
                (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&max)
            }
            (None, None) => true,
        };
        (MIN_VCPU..=MAX_VCPU).contains(&self.max_vcpu)
            && (MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&self.max_memory_mib)
            && (MIN_DISK_GIB..=MAX_DISK_GIB).contains(&self.max_disk_gib)
            && (MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.max_lease_seconds)
            && self.max_renewals <= MAX_RENEWALS
            && idle_bounds_ok
            && !self.allowed_networks.is_empty()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateResolutionInput {
    #[serde(deserialize_with = "deserialize_object")]
    pub template: LaunchTemplate,
    #[serde(default, deserialize_with = "deserialize_optional_object")]
    pub image: Option<CatalogImage>,
    #[serde(default, deserialize_with = "deserialize_object")]
    pub overrides: ResolveTemplateRequest,
    #[serde(default, deserialize_with = "deserialize_object")]
    pub pool: PoolCapabilities,
    #[serde(default, deserialize_with = "deserialize_object")]
    pub policy: PolicyLimits,
    #[serde(default)]
    pub caller_team_id: Option<String>,
}

impl TemplateResolutionInput {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        strict_parse_object(bytes, MAX_JSON_BYTES)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedLaunchSpec {
    pub template_id: String,
    pub image_id: String,
    pub image_reference: String,
    pub image_digest: String,
    pub runtime: ImageRuntime,
    pub arch: ImageArch,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub network_profile: NetworkProfile,
    pub volume_ids: Vec<String>,
    pub lease_seconds: u64,
    pub max_renewals: u32,
    pub idle_suspend_seconds: Option<u64>,
    pub env_keys: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogError {
    InvalidImage,
    InvalidTemplate,
    InvalidOverrides,
    InvalidPool,
    InvalidPolicy,
    ImageNotFound,
    ImageDisabled,
    ImageIdMismatch,
    ImageVisibilityMismatch,
    RuntimeMismatch,
    ArchMismatch,
    PoolUnsupportedRuntime,
    PoolUnsupportedArch,
    PoolCapacityExceeded,
    PolicyCpuExceeded,
    PolicyMemoryExceeded,
    PolicyDiskExceeded,
    PolicyLeaseExceeded,
    PolicyRenewalsExceeded,
    PolicyIdleSuspendOutOfBounds,
    NetworkNotAllowed,
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::InvalidImage => "invalid catalog image",
            Self::InvalidTemplate => "invalid launch template",
            Self::InvalidOverrides => "invalid resolution overrides",
            Self::InvalidPool => "invalid pool capabilities",
            Self::InvalidPolicy => "invalid policy limits",
            Self::ImageNotFound => "referenced image does not exist",
            Self::ImageDisabled => "referenced image is disabled",
            Self::ImageIdMismatch => "image id does not match template image_id",
            Self::ImageVisibilityMismatch => "image visibility does not permit template scope",
            Self::RuntimeMismatch => "template runtime does not match image runtime",
            Self::ArchMismatch => "template arch does not match image arch",
            Self::PoolUnsupportedRuntime => "pool does not support required runtime",
            Self::PoolUnsupportedArch => "pool does not support required architecture",
            Self::PoolCapacityExceeded => "requested resources exceed pool capacity",
            Self::PolicyCpuExceeded => "requested vcpu exceeds policy limit",
            Self::PolicyMemoryExceeded => "requested memory exceeds policy limit",
            Self::PolicyDiskExceeded => "requested disk exceeds policy limit",
            Self::PolicyLeaseExceeded => "requested lease_seconds exceeds policy limit",
            Self::PolicyRenewalsExceeded => "requested max_renewals exceeds policy limit",
            Self::PolicyIdleSuspendOutOfBounds => "idle_suspend_seconds violates policy bounds",
            Self::NetworkNotAllowed => "requested network_profile is not allowed",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CatalogError {}

/// Pure, deterministic launch template resolution.
///
/// Validates the template, referenced image, caller overrides, pool
/// capabilities, and policy limits without any external state or side effects.
pub fn resolve_template_launch(
    input: &TemplateResolutionInput,
) -> Result<ResolvedLaunchSpec, CatalogError> {
    if !input.template.valid() {
        return Err(CatalogError::InvalidTemplate);
    }
    if !input.overrides.valid() {
        return Err(CatalogError::InvalidOverrides);
    }
    if !input.pool.valid() {
        return Err(CatalogError::InvalidPool);
    }
    if !input.policy.valid() {
        return Err(CatalogError::InvalidPolicy);
    }
    if input.caller_team_id.as_deref().is_some_and(|t| !label(t)) {
        return Err(CatalogError::InvalidOverrides);
    }

    let Some(image) = input.image.as_ref() else {
        return Err(CatalogError::ImageNotFound);
    };
    if !image.valid() {
        return Err(CatalogError::InvalidImage);
    }
    if image.id != input.template.image_id {
        return Err(CatalogError::ImageIdMismatch);
    }
    if !image.enabled {
        return Err(CatalogError::ImageDisabled);
    }

    if image.visibility == ImageVisibility::Team {
        let visibility_ok = match input.template.scope {
            TemplateScope::Global => false,
            TemplateScope::Team => input.template.team_id == image.team_id,
            TemplateScope::User => input.caller_team_id == image.team_id,
        };
        if !visibility_ok {
            return Err(CatalogError::ImageVisibilityMismatch);
        }
    }

    if image.runtime != input.template.runtime {
        return Err(CatalogError::RuntimeMismatch);
    }
    if image.arch != input.template.arch {
        return Err(CatalogError::ArchMismatch);
    }

    if !input.pool.supported_runtimes.contains(&image.runtime) {
        return Err(CatalogError::PoolUnsupportedRuntime);
    }
    if !input.pool.supported_arches.contains(&image.arch) {
        return Err(CatalogError::PoolUnsupportedArch);
    }

    let vcpu = input.overrides.vcpu.unwrap_or(input.template.vcpu);
    let memory_mib = input
        .overrides
        .memory_mib
        .unwrap_or(input.template.memory_mib);
    let disk_gib = input.overrides.disk_gib.unwrap_or(input.template.disk_gib);
    let network_profile = input
        .overrides
        .network_profile
        .unwrap_or(input.template.network_profile);
    let lease_seconds = input
        .overrides
        .lease_seconds
        .unwrap_or(input.template.lease_seconds);
    let max_renewals = input
        .overrides
        .max_renewals
        .unwrap_or(input.template.max_renewals);
    let idle_suspend_seconds = input
        .overrides
        .idle_suspend_seconds
        .or(input.template.idle_suspend_seconds);
    let volume_ids = input
        .overrides
        .volume_ids
        .clone()
        .unwrap_or_else(|| input.template.volume_ids.clone());
    let env_keys = input
        .overrides
        .env_keys
        .clone()
        .unwrap_or_else(|| input.template.env_keys.clone());

    if vcpu > input.policy.max_vcpu {
        return Err(CatalogError::PolicyCpuExceeded);
    }
    if memory_mib > input.policy.max_memory_mib {
        return Err(CatalogError::PolicyMemoryExceeded);
    }
    if disk_gib > input.policy.max_disk_gib {
        return Err(CatalogError::PolicyDiskExceeded);
    }
    if vcpu > input.pool.max_vcpu
        || memory_mib > input.pool.max_memory_mib
        || disk_gib > input.pool.max_disk_gib
    {
        return Err(CatalogError::PoolCapacityExceeded);
    }
    if lease_seconds > input.policy.max_lease_seconds {
        return Err(CatalogError::PolicyLeaseExceeded);
    }
    if max_renewals > input.policy.max_renewals {
        return Err(CatalogError::PolicyRenewalsExceeded);
    }
    if let Some(idle) = idle_suspend_seconds
        && (input
            .policy
            .min_idle_suspend_seconds
            .is_some_and(|min| idle < min)
            || input
                .policy
                .max_idle_suspend_seconds
                .is_some_and(|max| idle > max))
    {
        return Err(CatalogError::PolicyIdleSuspendOutOfBounds);
    }
    if !input.policy.allowed_networks.contains(&network_profile)
        || !input.pool.allowed_networks.contains(&network_profile)
    {
        return Err(CatalogError::NetworkNotAllowed);
    }

    Ok(ResolvedLaunchSpec {
        template_id: input.template.id.clone(),
        image_id: image.id.clone(),
        image_reference: image.reference.clone(),
        image_digest: image.digest.clone(),
        runtime: image.runtime,
        arch: image.arch,
        vcpu,
        memory_mib,
        disk_gib,
        network_profile,
        volume_ids,
        lease_seconds,
        max_renewals,
        idle_suspend_seconds,
        env_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pinned_digest(ch: char) -> String {
        format!("sha256:{}", ch.to_string().repeat(64))
    }

    fn sample_image() -> CatalogImage {
        CatalogImage {
            id: "ubuntu-24-dev-amd64".into(),
            name: "Ubuntu 24.04 Dev".into(),
            runtime: ImageRuntime::Microvm,
            kind: ImageKind::Dev,
            arch: ImageArch::Amd64,
            reference: "ghcr.io/bitop-cells/ubuntu-24-dev@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            digest: pinned_digest('a'),
            size_mib: 2048,
            default_vcpu: 2,
            default_memory_mib: 2048,
            default_disk_gib: 20,
            visibility: ImageVisibility::Global,
            team_id: None,
            enabled: true,
            description: "Pinned Ubuntu 24.04 microVM rootfs".into(),
            created_at: 1_700_000_000,
            updated_at: 1_700_000_000,
        }
    }

    fn sample_template() -> LaunchTemplate {
        LaunchTemplate {
            id: "dev-microvm-default".into(),
            name: "Default Dev MicroVM".into(),
            description: "Standard developer workspace".into(),
            scope: TemplateScope::Global,
            owner: "operator".into(),
            team_id: None,
            image_id: "ubuntu-24-dev-amd64".into(),
            runtime: ImageRuntime::Microvm,
            arch: ImageArch::Amd64,
            vcpu: 4,
            memory_mib: 4096,
            disk_gib: 32,
            network_profile: NetworkProfile::None,
            volume_ids: vec!["vol-workspace-01".into()],
            lease_seconds: 3600,
            max_renewals: 4,
            idle_suspend_seconds: Some(900),
            env_keys: vec!["RUST_LOG".into(), "API_TOKEN_NAME".into()],
            created_at: 1_700_000_100,
            updated_at: 1_700_000_100,
        }
    }

    fn sample_input() -> TemplateResolutionInput {
        TemplateResolutionInput {
            template: sample_template(),
            image: Some(sample_image()),
            overrides: ResolveTemplateRequest::default(),
            pool: PoolCapabilities::default(),
            policy: PolicyLimits::default(),
            caller_team_id: None,
        }
    }

    #[test]
    fn digest_enforcement_requires_pinned_lowercase_sha256() {
        assert!(valid_digest(&pinned_digest('0')));
        assert!(valid_digest(&pinned_digest('f')));
        for bad in [
            "",
            "latest",
            "sha256:",
            "sha256:abc",
            &format!("sha256:{}", "A".repeat(64)),
            &format!("sha256:{}", "g".repeat(64)),
            &format!("sha256:{}", "a".repeat(63)),
            &format!("sha256:{}", "a".repeat(65)),
            &format!("sha512:{}", "a".repeat(64)),
            &"a".repeat(64),
        ] {
            assert!(!valid_digest(bad), "expected digest rejection for {bad:?}");
            let mut img = sample_image();
            img.digest = bad.to_owned();
            assert!(!img.valid(), "image should reject digest {bad:?}");
        }

        // Mutable :latest tags and traversal in references are rejected too.
        for bad_ref in [
            "",
            "ubuntu:latest",
            "ghcr.io/bitop-cells/dev:latest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "/var/lib/cells/../etc/passwd",
            "ghcr.io/bitop cells/dev:24.04",
            "ubuntu\n24.04",
        ] {
            assert!(
                !valid_reference(bad_ref),
                "expected reference rejection for {bad_ref:?}"
            );
        }
    }

    #[test]
    fn env_keys_reject_secret_values_and_duplicates() {
        assert!(valid_env_key("RUST_LOG"));
        assert!(valid_env_key("_PRIVATE_KEY_REF"));
        assert!(valid_env_key("AWS_REGION_2"));
        for bad in [
            "",
            "API_KEY=supersecret",
            "TOKEN:secret",
            "lowercase",
            "1STARTS_WITH_DIGIT",
            "HAS SPACE",
            "HAS-DASH",
            "NEW\nLINE",
            &"A".repeat(65),
        ] {
            assert!(
                !valid_env_key(bad),
                "expected env key rejection for {bad:?}"
            );
        }

        let mut tpl = sample_template();
        tpl.env_keys = vec!["API_KEY=hunter2".into()];
        assert!(!tpl.valid());

        tpl.env_keys = vec!["RUST_LOG".into(), "RUST_LOG".into()];
        assert!(!tpl.valid());

        let mut input = sample_input();
        input.overrides.env_keys = Some(vec!["SECRET=leaked".into()]);
        assert_eq!(
            resolve_template_launch(&input),
            Err(CatalogError::InvalidOverrides)
        );
    }

    #[test]
    fn resolves_valid_template_with_and_without_overrides() {
        let input = sample_input();
        let spec = resolve_template_launch(&input).unwrap();
        assert_eq!(spec.template_id, "dev-microvm-default");
        assert_eq!(spec.image_id, "ubuntu-24-dev-amd64");
        assert_eq!(spec.image_digest, pinned_digest('a'));
        assert_eq!(spec.runtime, ImageRuntime::Microvm);
        assert_eq!(spec.arch, ImageArch::Amd64);
        assert_eq!(spec.vcpu, 4);
        assert_eq!(spec.memory_mib, 4096);
        assert_eq!(spec.disk_gib, 32);
        assert_eq!(spec.network_profile, NetworkProfile::None);
        assert_eq!(spec.lease_seconds, 3600);
        assert_eq!(spec.max_renewals, 4);
        assert_eq!(spec.idle_suspend_seconds, Some(900));
        assert_eq!(spec.env_keys, vec!["RUST_LOG", "API_TOKEN_NAME"]);

        let mut overridden = sample_input();
        overridden.policy.allowed_networks = vec![NetworkProfile::None, NetworkProfile::Project];
        overridden.pool.allowed_networks = vec![NetworkProfile::None, NetworkProfile::Project];
        overridden.overrides = ResolveTemplateRequest {
            vcpu: Some(8),
            memory_mib: Some(8192),
            disk_gib: Some(64),
            network_profile: Some(NetworkProfile::Project),
            lease_seconds: Some(7200),
            max_renewals: Some(8),
            idle_suspend_seconds: Some(1800),
            volume_ids: Some(vec!["vol-extra-01".into()]),
            env_keys: Some(vec!["ONLY_KEY".into()]),
        };
        let spec2 = resolve_template_launch(&overridden).unwrap();
        assert_eq!(spec2.vcpu, 8);
        assert_eq!(spec2.memory_mib, 8192);
        assert_eq!(spec2.disk_gib, 64);
        assert_eq!(spec2.network_profile, NetworkProfile::Project);
        assert_eq!(spec2.lease_seconds, 7200);
        assert_eq!(spec2.max_renewals, 8);
        assert_eq!(spec2.idle_suspend_seconds, Some(1800));
        assert_eq!(spec2.volume_ids, vec!["vol-extra-01"]);
        assert_eq!(spec2.env_keys, vec!["ONLY_KEY"]);
    }

    #[test]
    fn rejects_missing_disabled_and_mismatched_images_and_runtimes() {
        let mut missing = sample_input();
        missing.image = None;
        assert_eq!(
            resolve_template_launch(&missing),
            Err(CatalogError::ImageNotFound)
        );

        let mut disabled = sample_input();
        disabled.image.as_mut().unwrap().enabled = false;
        assert_eq!(
            resolve_template_launch(&disabled),
            Err(CatalogError::ImageDisabled)
        );

        let mut wrong_id = sample_input();
        wrong_id.image.as_mut().unwrap().id = "other-image".into();
        assert_eq!(
            resolve_template_launch(&wrong_id),
            Err(CatalogError::ImageIdMismatch)
        );

        let mut runtime_mismatch = sample_input();
        runtime_mismatch.image.as_mut().unwrap().runtime = ImageRuntime::Container;
        assert_eq!(
            resolve_template_launch(&runtime_mismatch),
            Err(CatalogError::RuntimeMismatch)
        );

        let mut arch_mismatch = sample_input();
        arch_mismatch.image.as_mut().unwrap().arch = ImageArch::Arm64;
        assert_eq!(
            resolve_template_launch(&arch_mismatch),
            Err(CatalogError::ArchMismatch)
        );

        let mut pool_no_runtime = sample_input();
        pool_no_runtime.pool.supported_runtimes = vec![ImageRuntime::Container];
        assert_eq!(
            resolve_template_launch(&pool_no_runtime),
            Err(CatalogError::PoolUnsupportedRuntime)
        );

        let mut pool_no_arch = sample_input();
        pool_no_arch.pool.supported_arches = vec![ImageArch::Arm64];
        assert_eq!(
            resolve_template_launch(&pool_no_arch),
            Err(CatalogError::PoolUnsupportedArch)
        );

        // Team-scoped image visibility invariants.
        let mut team_img_global_tpl = sample_input();
        team_img_global_tpl.image.as_mut().unwrap().visibility = ImageVisibility::Team;
        team_img_global_tpl.image.as_mut().unwrap().team_id = Some("alpha".into());
        assert_eq!(
            resolve_template_launch(&team_img_global_tpl),
            Err(CatalogError::ImageVisibilityMismatch)
        );

        let mut team_img_matching_user = team_img_global_tpl;
        team_img_matching_user.template.scope = TemplateScope::User;
        team_img_matching_user.template.owner = "alice".into();
        assert_eq!(
            resolve_template_launch(&team_img_matching_user),
            Err(CatalogError::ImageVisibilityMismatch)
        );
        team_img_matching_user.caller_team_id = Some("alpha".into());
        assert!(resolve_template_launch(&team_img_matching_user).is_ok());
    }

    #[test]
    fn enforces_policy_caps_pool_capacity_and_network_allowlist() {
        let mut cpu_cap = sample_input();
        cpu_cap.policy.max_vcpu = 2;
        assert_eq!(
            resolve_template_launch(&cpu_cap),
            Err(CatalogError::PolicyCpuExceeded)
        );

        let mut mem_cap = sample_input();
        mem_cap.policy.max_memory_mib = 2048;
        assert_eq!(
            resolve_template_launch(&mem_cap),
            Err(CatalogError::PolicyMemoryExceeded)
        );

        let mut disk_cap = sample_input();
        disk_cap.policy.max_disk_gib = 16;
        assert_eq!(
            resolve_template_launch(&disk_cap),
            Err(CatalogError::PolicyDiskExceeded)
        );

        let mut pool_cap = sample_input();
        pool_cap.pool.max_vcpu = 2;
        assert_eq!(
            resolve_template_launch(&pool_cap),
            Err(CatalogError::PoolCapacityExceeded)
        );

        let mut lease_cap = sample_input();
        lease_cap.policy.max_lease_seconds = 1800;
        assert_eq!(
            resolve_template_launch(&lease_cap),
            Err(CatalogError::PolicyLeaseExceeded)
        );

        let mut renewals_cap = sample_input();
        renewals_cap.policy.max_renewals = 2;
        assert_eq!(
            resolve_template_launch(&renewals_cap),
            Err(CatalogError::PolicyRenewalsExceeded)
        );

        let mut idle_low = sample_input();
        idle_low.policy.min_idle_suspend_seconds = Some(1200);
        assert_eq!(
            resolve_template_launch(&idle_low),
            Err(CatalogError::PolicyIdleSuspendOutOfBounds)
        );

        let mut idle_high = sample_input();
        idle_high.policy.max_idle_suspend_seconds = Some(600);
        assert_eq!(
            resolve_template_launch(&idle_high),
            Err(CatalogError::PolicyIdleSuspendOutOfBounds)
        );

        let mut net_blocked = sample_input();
        net_blocked.overrides.network_profile = Some(NetworkProfile::Internet);
        assert_eq!(
            resolve_template_launch(&net_blocked),
            Err(CatalogError::NetworkNotAllowed)
        );

        // Policy allows internet, but pool still forbids it.
        net_blocked.policy.allowed_networks = vec![NetworkProfile::None, NetworkProfile::Internet];
        assert_eq!(
            resolve_template_launch(&net_blocked),
            Err(CatalogError::NetworkNotAllowed)
        );
    }

    #[test]
    fn strict_json_parsing_rejects_unknown_duplicate_and_positional_payloads() {
        let valid_upsert_img = format!(
            r#"{{
                "id": "ubuntu-24-base",
                "name": "Ubuntu 24.04 Base",
                "runtime": "microvm",
                "kind": "base",
                "arch": "amd64",
                "reference": "/var/lib/cells/ubuntu-24.ext4",
                "digest": "{}",
                "size_mib": 1024,
                "default_vcpu": 2,
                "default_memory_mib": 2048,
                "default_disk_gib": 16,
                "visibility": "global",
                "enabled": true,
                "description": "Pinned base image"
            }}"#,
            pinned_digest('b')
        );
        let parsed = UpsertImage::parse(valid_upsert_img.as_bytes()).unwrap();
        assert_eq!(parsed.id, "ubuntu-24-base");
        assert!(parsed.team_id.is_none());

        // Unknown field rejected.
        let unknown_field = valid_upsert_img.replace(
            r#""enabled": true,"#,
            r#""enabled": true, "extra_field": 1,"#,
        );
        assert!(UpsertImage::parse(unknown_field.as_bytes()).is_none());

        // Duplicate key rejected.
        let duplicate_key = valid_upsert_img.replace(
            r#""enabled": true,"#,
            r#""enabled": true, "enabled": false,"#,
        );
        assert!(UpsertImage::parse(duplicate_key.as_bytes()).is_none());

        // Positional JSON array rejected.
        let positional = format!(
            r#"["ubuntu-24-base","Ubuntu","microvm","base","amd64","/img","{}",1024,2,2048,16,"global",null,true,""]"#,
            pinned_digest('b')
        );
        assert!(UpsertImage::parse(positional.as_bytes()).is_none());

        // Trailing garbage rejected.
        let trailing = format!("{valid_upsert_img} {{}}");
        assert!(UpsertImage::parse(trailing.as_bytes()).is_none());

        // Team visibility requires team_id; global forbids team_id.
        let bad_global_team = valid_upsert_img.replace(
            r#""visibility": "global","#,
            r#""visibility": "global", "team_id": "alpha","#,
        );
        assert!(UpsertImage::parse(bad_global_team.as_bytes()).is_none());
        let bad_team_missing =
            valid_upsert_img.replace(r#""visibility": "global","#, r#""visibility": "team","#);
        assert!(UpsertImage::parse(bad_team_missing.as_bytes()).is_none());

        // Strict UpsertTemplate parsing.
        let valid_tpl = r#"{
            "id": "my-dev-tpl",
            "name": "My Dev Template",
            "scope": "user",
            "owner": "alice",
            "image_id": "ubuntu-24-base",
            "runtime": "microvm",
            "arch": "amd64",
            "vcpu": 2,
            "memory_mib": 1024,
            "disk_gib": 10,
            "network_profile": "none",
            "lease_seconds": 3600,
            "env_keys": ["RUST_LOG"]
        }"#;
        let parsed_tpl = UpsertTemplate::parse(valid_tpl.as_bytes()).unwrap();
        assert_eq!(parsed_tpl.id, "my-dev-tpl");
        assert_eq!(parsed_tpl.max_renewals, 0);

        // Out-of-range bounds rejected.
        let bad_cpu = valid_tpl.replace(r#""vcpu": 2,"#, r#""vcpu": 33,"#);
        assert!(UpsertTemplate::parse(bad_cpu.as_bytes()).is_none());
        let bad_mem = valid_tpl.replace(r#""memory_mib": 1024,"#, r#""memory_mib": 128,"#);
        assert!(UpsertTemplate::parse(bad_mem.as_bytes()).is_none());
        let bad_lease = valid_tpl.replace(r#""lease_seconds": 3600,"#, r#""lease_seconds": 30,"#);
        assert!(UpsertTemplate::parse(bad_lease.as_bytes()).is_none());

        // Empty object is valid ResolveTemplateRequest; unknown field rejected.
        assert_eq!(
            ResolveTemplateRequest::parse(b"{}"),
            Some(ResolveTemplateRequest::default())
        );
        assert!(ResolveTemplateRequest::parse(br#"{"vcpu":2,"secret":"x"}"#).is_none());
        assert!(ResolveTemplateRequest::parse(br#"{"vcpu":2,"vcpu":4}"#).is_none());
    }
}
