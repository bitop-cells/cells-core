//! Pure GPU placement and multi-provider capability evaluation (RC61).
//!
//! Per COMPUTE.md:
//! - Dedicated GPU devices are accounted as discrete 1:1 units, never forced
//!   into a CPU multiplier and never oversubscribed.
//! - Unknown or unverified capabilities fail closed.
//! - A microVM request never falls back to a container or unverified provider.
//! - A GPU request never lands on a CPU-only host.
//! - A CPU-only request never silently consumes a reserved GPU-only pool unless
//!   explicitly permitted by policy.
//! - Provider host-side overhead, cost accounting, and exact provider version
//!   are bound to the placement result.

use crate::{Isolation, Resources, compute::label};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_JSON_BYTES: usize = 65_536;
pub const MAX_LEASE_SECONDS: u32 = 86_400;

fn strict_parse<T>(bytes: &[u8], limit: usize, expect_array: bool) -> Option<T>
where
    T: serde::de::DeserializeOwned + Serialize,
{
    if bytes.is_empty() || bytes.len() > limit {
        return None;
    }
    let first = *bytes.iter().find(|b| !b.is_ascii_whitespace())?;
    let expected = if expect_array { b'[' } else { b'{' };
    if first != expected {
        return None;
    }
    // Decode typed value first so duplicate object keys fail before Value collapses them.
    let parsed: T = serde_json::from_slice(bytes).ok()?;
    let wire: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    (wire == serde_json::to_value(&parsed).ok()?).then_some(parsed)
}

/// Canonical numeric dot-separated version (2 or 3 components, e.g. `1.2.0` or `550.90.07`).
/// Leading zeros in multi-digit segments are rejected unless exact 2-digit patch? No —
/// accept ASCII digits with up to 3 dot-separated numeric parts and compare numerically,
/// rejecting empty/non-ASCII/suffix strings so unknown/unverified version strings fail closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    pub fn parse(raw: &str) -> Option<Self> {
        if raw.is_empty() || raw.len() > 32 {
            return None;
        }
        let parts: Vec<&str> = raw.split('.').collect();
        if !(2..=3).contains(&parts.len()) {
            return None;
        }
        let mut nums = [0u32; 3];
        for (idx, part) in parts.iter().enumerate() {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            nums[idx] = part.parse::<u32>().ok()?;
        }
        Some(Self(nums[0], nums[1], nums[2]))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AcceleratorVendor {
    Nvidia,
    Amd,
    Intel,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcceleratorKind {
    pub vendor: AcceleratorVendor,
    pub profile: String,
    pub vram_mib: u32,
}

impl AcceleratorKind {
    pub fn valid(&self) -> bool {
        label(&self.profile) && self.vram_mib > 0
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderClass {
    KvmMicrovm,
    OciContainer,
    GpuPassthrough,
    RemoteProvider,
}

impl ProviderClass {
    /// Enforce hard isolation invariants at the provider-class boundary:
    /// an OCI container provider can never satisfy a microVM request, even if
    /// misconfigured in host inventory.
    pub fn permits_isolation(self, isolation: Isolation) -> bool {
        match self {
            Self::KvmMicrovm | Self::GpuPassthrough => isolation == Isolation::Microvm,
            Self::OciContainer => isolation == Isolation::Container,
            Self::RemoteProvider => true,
        }
    }

    pub fn is_remote(self) -> bool {
        matches!(self, Self::RemoteProvider)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequirement {
    pub vendor: AcceleratorVendor,
    pub profile: Option<String>,
    pub count: u32,
    pub min_vram_mib: u32,
    pub min_driver_version: Option<String>,
    pub exclusive: bool,
}

impl DeviceRequirement {
    pub fn valid(&self) -> bool {
        self.count > 0
            && self.min_vram_mib > 0
            && self.profile.as_deref().is_none_or(label)
            && self
                .min_driver_version
                .as_deref()
                .is_none_or(|v| Version::parse(v).is_some())
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceInventory {
    pub kind: AcceleratorKind,
    pub total_units: u32,
    pub allocated_units: u32,
    pub driver_version: Option<String>,
    pub verified: bool,
    pub passthrough_ready: bool,
}

impl DeviceInventory {
    pub fn valid(&self) -> bool {
        self.kind.valid()
            && self.total_units > 0
            && self.allocated_units <= self.total_units
            && self
                .driver_version
                .as_deref()
                .is_none_or(|v| Version::parse(v).is_some())
    }

    /// Discrete unallocated GPU units (1:1 non-oversubscribed).
    pub fn free_units(&self) -> u32 {
        self.total_units.saturating_sub(self.allocated_units)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderCapability {
    pub provider_id: String,
    pub class: ProviderClass,
    pub version: String,
    pub supported_isolation: Vec<Isolation>,
    pub verified: bool,
    pub supports_devices: bool,
    pub overhead: Resources,
    pub cost_units_per_hour: u64,
    pub device_cost_units_per_hour: u64,
    pub max_lease_seconds: u32,
}

impl ProviderCapability {
    pub fn valid(&self) -> bool {
        label(&self.provider_id)
            && Version::parse(&self.version).is_some()
            && !self.supported_isolation.is_empty()
            && self.max_lease_seconds > 0
            && self.max_lease_seconds <= MAX_LEASE_SECONDS
    }

    pub fn effective_resources(&self, demand: Resources) -> Option<Resources> {
        Some(Resources {
            vcpu: demand.vcpu.checked_add(self.overhead.vcpu)?,
            memory_mib: demand.memory_mib.checked_add(self.overhead.memory_mib)?,
            scratch_gib: demand.scratch_gib.checked_add(self.overhead.scratch_gib)?,
        })
    }

    /// Ceiling integer cost estimate for the requested lease duration and discrete device count.
    pub fn estimate_cost_units(&self, lease_seconds: u32, device_units: u32) -> Option<u64> {
        let device_rate = self
            .device_cost_units_per_hour
            .checked_mul(u64::from(device_units))?;
        let hourly = self.cost_units_per_hour.checked_add(device_rate)?;
        let numerator = u128::from(hourly)
            .checked_mul(u128::from(lease_seconds))?
            .checked_add(3599)?;
        u64::try_from(numerator / 3600).ok()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PoolPolicy {
    pub allow_cpu_on_gpu_pool: bool,
    pub allow_remote_provider: bool,
    pub allowed_classes: Vec<ProviderClass>,
}

impl Default for PoolPolicy {
    fn default() -> Self {
        Self {
            allow_cpu_on_gpu_pool: false,
            allow_remote_provider: false,
            allowed_classes: vec![ProviderClass::KvmMicrovm, ProviderClass::GpuPassthrough],
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GpuCellSpec {
    pub name: String,
    pub isolation: Isolation,
    pub resources: Resources,
    pub lease_seconds: u32,
    pub device: Option<DeviceRequirement>,
    pub required_provider_class: Option<ProviderClass>,
    pub min_provider_version: Option<String>,
    pub policy: PoolPolicy,
}

impl GpuCellSpec {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        strict_parse(bytes, MAX_JSON_BYTES, false)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GpuHost {
    pub id: String,
    pub accepting: bool,
    pub available: Resources,
    pub gpu_pool_reserved: bool,
    pub providers: Vec<ProviderCapability>,
    pub devices: Vec<DeviceInventory>,
}

impl GpuHost {
    pub fn parse_fleet(bytes: &[u8]) -> Option<Vec<Self>> {
        strict_parse(bytes, MAX_JSON_BYTES, true)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReason {
    NotAccepting,
    GpuPoolReservedForAccelerators,
    NoMatchingProvider,
    UnverifiedProvider,
    ProviderClassDisallowed,
    RemoteProviderNotAllowed,
    ProviderIsolationMismatch,
    ProviderVersionUnsupported,
    ProviderCannotAttachDevices,
    LeaseExceedsProviderLimit,
    InsufficientCpuWithOverhead,
    InsufficientMemoryWithOverhead,
    InsufficientScratchWithOverhead,
    CostOverflow,
    GpuSharingUnsupported,
    NoGpuInventory,
    UnverifiedDevice,
    PassthroughUnavailable,
    UnsupportedAcceleratorVendor,
    UnsupportedAcceleratorProfile,
    InsufficientVram,
    DriverVersionUnsupported,
    InsufficientDeviceUnits,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementBinding {
    pub host: String,
    pub provider_id: String,
    pub provider_class: ProviderClass,
    pub provider_version: String,
    pub isolation: Isolation,
    pub effective_cost: Resources,
    pub reserved_devices: u32,
    pub accelerator: Option<AcceleratorKind>,
    pub driver_version: Option<String>,
    pub estimated_cost_units: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HostEvaluation {
    pub host: String,
    pub admitted: Option<PlacementBinding>,
    pub reasons: Vec<RejectionReason>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GpuPlan {
    pub cell: GpuCellSpec,
    pub selected: Option<PlacementBinding>,
    pub evaluations: Vec<HostEvaluation>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Invalid {
    CellName,
    LeaseSeconds,
    Resources,
    DeviceRequirement,
    ProviderVersion,
    HostId,
    DuplicateHostId,
    ProviderCapability,
    DuplicateProviderId,
    DeviceInventory,
}

fn validate_spec(cell: &GpuCellSpec) -> Result<(), Invalid> {
    if !label(&cell.name) {
        return Err(Invalid::CellName);
    }
    if cell.lease_seconds == 0 || cell.lease_seconds > MAX_LEASE_SECONDS {
        return Err(Invalid::LeaseSeconds);
    }
    if cell.resources.vcpu == 0 || cell.resources.memory_mib == 0 || cell.resources.scratch_gib == 0
    {
        return Err(Invalid::Resources);
    }
    if let Some(dev) = &cell.device
        && !dev.valid()
    {
        return Err(Invalid::DeviceRequirement);
    }
    if let Some(min_ver) = &cell.min_provider_version
        && Version::parse(min_ver).is_none()
    {
        return Err(Invalid::ProviderVersion);
    }
    Ok(())
}

fn validate_hosts(hosts: &[GpuHost]) -> Result<(), Invalid> {
    let mut host_ids = BTreeSet::new();
    for host in hosts {
        if !label(&host.id) {
            return Err(Invalid::HostId);
        }
        if !host_ids.insert(host.id.as_str()) {
            return Err(Invalid::DuplicateHostId);
        }
        let mut provider_ids = BTreeSet::new();
        for provider in &host.providers {
            if !provider.valid() {
                return Err(Invalid::ProviderCapability);
            }
            if !provider_ids.insert(provider.provider_id.as_str()) {
                return Err(Invalid::DuplicateProviderId);
            }
        }
        for device in &host.devices {
            if !device.valid() {
                return Err(Invalid::DeviceInventory);
            }
        }
    }
    Ok(())
}

fn evaluate_device_match(
    req: &DeviceRequirement,
    devices: &[DeviceInventory],
) -> Result<(AcceleratorKind, Option<String>), Vec<RejectionReason>> {
    if !req.exclusive {
        return Err(vec![RejectionReason::GpuSharingUnsupported]);
    }
    if devices.is_empty() {
        return Err(vec![RejectionReason::NoGpuInventory]);
    }

    let min_driver = req.min_driver_version.as_deref().and_then(Version::parse);

    let mut matching: Vec<&DeviceInventory> = Vec::new();
    let mut reasons = BTreeSet::new();

    for dev in devices {
        let mut dev_reasons = Vec::new();
        if !dev.verified {
            dev_reasons.push(RejectionReason::UnverifiedDevice);
        }
        if !dev.passthrough_ready {
            dev_reasons.push(RejectionReason::PassthroughUnavailable);
        }
        if dev.kind.vendor != req.vendor {
            dev_reasons.push(RejectionReason::UnsupportedAcceleratorVendor);
        }
        if let Some(profile) = &req.profile
            && &dev.kind.profile != profile
        {
            dev_reasons.push(RejectionReason::UnsupportedAcceleratorProfile);
        }
        if dev.kind.vram_mib < req.min_vram_mib {
            dev_reasons.push(RejectionReason::InsufficientVram);
        }
        if let Some(min_ver) = min_driver {
            let ok = dev
                .driver_version
                .as_deref()
                .and_then(Version::parse)
                .is_some_and(|v| v >= min_ver);
            if !ok {
                dev_reasons.push(RejectionReason::DriverVersionUnsupported);
            }
        }
        // Discrete 1:1 device accounting: never oversubscribe, never convert to CPU multipliers.
        if dev.free_units() < req.count {
            dev_reasons.push(RejectionReason::InsufficientDeviceUnits);
        }
        if dev_reasons.is_empty() {
            matching.push(dev);
        } else {
            reasons.extend(dev_reasons);
        }
    }

    // Deterministic tie-breaking: smallest sufficient VRAM, then canonical AcceleratorKind.
    matching.sort_by(|a, b| {
        a.kind
            .vram_mib
            .cmp(&b.kind.vram_mib)
            .then_with(|| a.kind.cmp(&b.kind))
    });
    if let Some(chosen) = matching.first() {
        Ok((chosen.kind.clone(), chosen.driver_version.clone()))
    } else {
        Err(reasons.into_iter().collect())
    }
}

fn evaluate_provider(
    cell: &GpuCellSpec,
    host: &GpuHost,
    provider: &ProviderCapability,
    device_choice: Option<&(AcceleratorKind, Option<String>)>,
) -> Result<PlacementBinding, Vec<RejectionReason>> {
    let mut reasons = Vec::new();

    if !provider.verified {
        reasons.push(RejectionReason::UnverifiedProvider);
    }
    if provider.class.is_remote() && !cell.policy.allow_remote_provider {
        reasons.push(RejectionReason::RemoteProviderNotAllowed);
    }
    if !cell.policy.allowed_classes.contains(&provider.class) {
        reasons.push(RejectionReason::ProviderClassDisallowed);
    }
    if let Some(required) = cell.required_provider_class
        && provider.class != required
    {
        reasons.push(RejectionReason::ProviderClassDisallowed);
    }
    if !provider.class.permits_isolation(cell.isolation)
        || !provider.supported_isolation.contains(&cell.isolation)
    {
        reasons.push(RejectionReason::ProviderIsolationMismatch);
    }
    if let Some(min_ver) = cell
        .min_provider_version
        .as_deref()
        .and_then(Version::parse)
    {
        let actual = Version::parse(&provider.version);
        if !actual.is_some_and(|v| v >= min_ver) {
            reasons.push(RejectionReason::ProviderVersionUnsupported);
        }
    }
    if cell.lease_seconds > provider.max_lease_seconds {
        reasons.push(RejectionReason::LeaseExceedsProviderLimit);
    }
    if cell.device.is_some() && !provider.supports_devices {
        reasons.push(RejectionReason::ProviderCannotAttachDevices);
    }

    let effective_cost = match provider.effective_resources(cell.resources) {
        Some(cost) => {
            if host.available.vcpu < cost.vcpu {
                reasons.push(RejectionReason::InsufficientCpuWithOverhead);
            }
            if host.available.memory_mib < cost.memory_mib {
                reasons.push(RejectionReason::InsufficientMemoryWithOverhead);
            }
            if host.available.scratch_gib < cost.scratch_gib {
                reasons.push(RejectionReason::InsufficientScratchWithOverhead);
            }
            Some(cost)
        }
        None => {
            reasons.push(RejectionReason::CostOverflow);
            None
        }
    };

    let reserved_devices = cell.device.as_ref().map_or(0, |d| d.count);
    let estimated_cost_units =
        match provider.estimate_cost_units(cell.lease_seconds, reserved_devices) {
            Some(cost) => Some(cost),
            None => {
                reasons.push(RejectionReason::CostOverflow);
                None
            }
        };

    if !reasons.is_empty() {
        reasons.sort();
        reasons.dedup();
        return Err(reasons);
    }

    Ok(PlacementBinding {
        host: host.id.clone(),
        provider_id: provider.provider_id.clone(),
        provider_class: provider.class,
        provider_version: provider.version.clone(),
        isolation: cell.isolation,
        effective_cost: effective_cost.expect("checked above"),
        reserved_devices,
        accelerator: device_choice.map(|(kind, _)| kind.clone()),
        driver_version: device_choice.and_then(|(_, ver)| ver.clone()),
        estimated_cost_units: estimated_cost_units.expect("checked above"),
    })
}

/// Pure, deterministic GPU and multi-provider placement evaluation.
pub fn evaluate_placement(cell: &GpuCellSpec, hosts: &[GpuHost]) -> Result<GpuPlan, Invalid> {
    validate_spec(cell)?;
    validate_hosts(hosts)?;

    let mut evaluations = Vec::with_capacity(hosts.len());
    for host in hosts {
        let mut host_reasons = BTreeSet::new();
        if !host.accepting {
            host_reasons.insert(RejectionReason::NotAccepting);
        }
        if cell.device.is_none() && host.gpu_pool_reserved && !cell.policy.allow_cpu_on_gpu_pool {
            host_reasons.insert(RejectionReason::GpuPoolReservedForAccelerators);
        }

        let device_match = match &cell.device {
            None => Ok(None),
            Some(req) => match evaluate_device_match(req, &host.devices) {
                Ok(found) => Ok(Some(found)),
                Err(reasons) => {
                    host_reasons.extend(reasons);
                    Err(())
                }
            },
        };

        let mut provider_bindings = Vec::new();
        if host.providers.is_empty() {
            host_reasons.insert(RejectionReason::NoMatchingProvider);
        } else {
            let mut provider_reasons = BTreeSet::new();
            let device_ref = device_match.as_ref().ok().and_then(Option::as_ref);
            for provider in &host.providers {
                match evaluate_provider(cell, host, provider, device_ref) {
                    Ok(binding) => provider_bindings.push(binding),
                    Err(reasons) => provider_reasons.extend(reasons),
                }
            }
            if provider_bindings.is_empty() {
                host_reasons.extend(provider_reasons);
            }
        }

        // Deterministic provider choice on this host: local before remote,
        // lowest cost, then lexicographical provider_id.
        provider_bindings.sort_by(|a, b| {
            a.provider_class
                .is_remote()
                .cmp(&b.provider_class.is_remote())
                .then_with(|| a.estimated_cost_units.cmp(&b.estimated_cost_units))
                .then_with(|| a.provider_id.cmp(&b.provider_id))
        });

        let admitted = if host_reasons.is_empty() {
            provider_bindings.into_iter().next()
        } else {
            None
        };

        evaluations.push(HostEvaluation {
            host: host.id.clone(),
            admitted,
            reasons: host_reasons.into_iter().collect(),
        });
    }

    evaluations.sort_by(|a, b| a.host.cmp(&b.host));

    // Deterministic fleet selection: local before remote, lowest cost, then host ID.
    let mut candidates: Vec<PlacementBinding> = evaluations
        .iter()
        .filter_map(|e| e.admitted.clone())
        .collect();
    candidates.sort_by(|a, b| {
        a.provider_class
            .is_remote()
            .cmp(&b.provider_class.is_remote())
            .then_with(|| a.estimated_cost_units.cmp(&b.estimated_cost_units))
            .then_with(|| a.host.cmp(&b.host))
            .then_with(|| a.provider_id.cmp(&b.provider_id))
    });

    Ok(GpuPlan {
        cell: cell.clone(),
        selected: candidates.into_iter().next(),
        evaluations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l40s() -> AcceleratorKind {
        AcceleratorKind {
            vendor: AcceleratorVendor::Nvidia,
            profile: "l40s-48g".into(),
            vram_mib: 49_152,
        }
    }

    fn kvm_provider() -> ProviderCapability {
        ProviderCapability {
            provider_id: "firecracker-kvm".into(),
            class: ProviderClass::KvmMicrovm,
            version: "1.4.0".into(),
            supported_isolation: vec![Isolation::Microvm],
            verified: true,
            supports_devices: false,
            overhead: Resources {
                vcpu: 0,
                memory_mib: 256,
                scratch_gib: 1,
            },
            cost_units_per_hour: 100,
            device_cost_units_per_hour: 0,
            max_lease_seconds: 7200,
        }
    }

    fn gpu_provider() -> ProviderCapability {
        ProviderCapability {
            provider_id: "vfio-gpu-kvm".into(),
            class: ProviderClass::GpuPassthrough,
            version: "2.1.0".into(),
            supported_isolation: vec![Isolation::Microvm],
            verified: true,
            supports_devices: true,
            overhead: Resources {
                vcpu: 1,
                memory_mib: 512,
                scratch_gib: 2,
            },
            cost_units_per_hour: 200,
            device_cost_units_per_hour: 1500,
            max_lease_seconds: 14_400,
        }
    }

    fn oci_provider() -> ProviderCapability {
        ProviderCapability {
            provider_id: "runc-oci".into(),
            class: ProviderClass::OciContainer,
            version: "1.0.0".into(),
            supported_isolation: vec![Isolation::Container],
            verified: true,
            supports_devices: false,
            overhead: Resources {
                vcpu: 0,
                memory_mib: 64,
                scratch_gib: 0,
            },
            cost_units_per_hour: 50,
            device_cost_units_per_hour: 0,
            max_lease_seconds: 3600,
        }
    }

    fn gpu_host(id: &str, free_gpus: u32) -> GpuHost {
        GpuHost {
            id: id.into(),
            accepting: true,
            available: Resources {
                vcpu: 16,
                memory_mib: 65_536,
                scratch_gib: 200,
            },
            gpu_pool_reserved: true,
            providers: vec![gpu_provider()],
            devices: vec![DeviceInventory {
                kind: l40s(),
                total_units: 2,
                allocated_units: 2 - free_gpus,
                driver_version: Some("550.90.07".into()),
                verified: true,
                passthrough_ready: true,
            }],
        }
    }

    fn cpu_host(id: &str) -> GpuHost {
        GpuHost {
            id: id.into(),
            accepting: true,
            available: Resources {
                vcpu: 8,
                memory_mib: 16_384,
                scratch_gib: 100,
            },
            gpu_pool_reserved: false,
            providers: vec![kvm_provider()],
            devices: vec![],
        }
    }

    fn gpu_spec(count: u32) -> GpuCellSpec {
        GpuCellSpec {
            name: "train-01".into(),
            isolation: Isolation::Microvm,
            resources: Resources {
                vcpu: 4,
                memory_mib: 16_384,
                scratch_gib: 40,
            },
            lease_seconds: 3600,
            device: Some(DeviceRequirement {
                vendor: AcceleratorVendor::Nvidia,
                profile: Some("l40s-48g".into()),
                count,
                min_vram_mib: 49_152,
                min_driver_version: Some("550.54.14".into()),
                exclusive: true,
            }),
            required_provider_class: Some(ProviderClass::GpuPassthrough),
            min_provider_version: Some("2.0.0".into()),
            policy: PoolPolicy::default(),
        }
    }

    #[test]
    fn gpu_devices_are_accounted_as_discrete_non_oversubscribed_units() {
        let hosts = vec![cpu_host("coder-01"), gpu_host("gpu-01", 1)];
        let plan = evaluate_placement(&gpu_spec(1), &hosts).unwrap();
        let binding = plan.selected.expect("1 discrete GPU fits");
        assert_eq!(binding.host, "gpu-01");
        assert_eq!(binding.provider_id, "vfio-gpu-kvm");
        assert_eq!(binding.provider_class, ProviderClass::GpuPassthrough);
        assert_eq!(binding.provider_version, "2.1.0");
        assert_eq!(binding.reserved_devices, 1);
        assert_eq!(binding.accelerator, Some(l40s()));
        assert_eq!(binding.driver_version.as_deref(), Some("550.90.07"));
        // Includes provider overhead (+1 vCPU, +512 MiB RAM, +2 GiB scratch).
        assert_eq!(
            binding.effective_cost,
            Resources {
                vcpu: 5,
                memory_mib: 16_896,
                scratch_gib: 42,
            }
        );
        // 1 hour * (200 base + 1 * 1500 GPU) = 1700 cost units.
        assert_eq!(binding.estimated_cost_units, 1700);
        // CPU-only host rejected with NoGpuInventory + ProviderCannotAttachDevices.
        assert!(
            plan.evaluations[0]
                .reasons
                .contains(&RejectionReason::NoGpuInventory)
        );

        // Requesting 2 GPUs when only 1 discrete unit is free MUST refuse (no oversubscription).
        let two = evaluate_placement(&gpu_spec(2), &hosts).unwrap();
        assert!(two.selected.is_none());
        assert!(
            two.evaluations[1]
                .reasons
                .contains(&RejectionReason::InsufficientDeviceUnits)
        );

        // Fractional/shared GPU request (exclusive = false) fails closed.
        let mut shared = gpu_spec(1);
        shared.device.as_mut().unwrap().exclusive = false;
        let refused = evaluate_placement(&shared, &hosts).unwrap();
        assert!(refused.selected.is_none());
        assert!(
            refused.evaluations[1]
                .reasons
                .contains(&RejectionReason::GpuSharingUnsupported)
        );
    }

    #[test]
    fn microvm_never_falls_back_to_container_or_unverified_provider() {
        let mut oci_only = cpu_host("oci-01");
        let mut fake_oci = oci_provider();
        // Even if a misconfigured inventory claims OciContainer supports Microvm,
        // ProviderClass::permits_isolation enforces fail-closed denial.
        fake_oci.supported_isolation.push(Isolation::Microvm);
        oci_only.providers = vec![fake_oci];

        let mut unverified_kvm = cpu_host("kvm-unverified");
        unverified_kvm.providers[0].verified = false;

        let spec = GpuCellSpec {
            name: "dev-01".into(),
            isolation: Isolation::Microvm,
            resources: Resources {
                vcpu: 2,
                memory_mib: 4096,
                scratch_gib: 20,
            },
            lease_seconds: 1800,
            device: None,
            required_provider_class: None,
            min_provider_version: None,
            policy: PoolPolicy {
                allow_cpu_on_gpu_pool: false,
                allow_remote_provider: false,
                allowed_classes: vec![ProviderClass::KvmMicrovm, ProviderClass::OciContainer],
            },
        };

        let plan = evaluate_placement(&spec, &[oci_only, unverified_kvm]).unwrap();
        assert!(plan.selected.is_none());
        assert!(
            plan.evaluations[0]
                .reasons
                .contains(&RejectionReason::UnverifiedProvider)
        );
        assert!(
            plan.evaluations[1]
                .reasons
                .contains(&RejectionReason::ProviderIsolationMismatch)
        );
    }

    #[test]
    fn cpu_only_request_does_not_silently_consume_reserved_gpu_pool() {
        let mut host = gpu_host("gpu-01", 2);
        host.providers.push(kvm_provider());

        let mut spec = GpuCellSpec {
            name: "cpu-job".into(),
            isolation: Isolation::Microvm,
            resources: Resources {
                vcpu: 2,
                memory_mib: 4096,
                scratch_gib: 20,
            },
            lease_seconds: 3600,
            device: None,
            required_provider_class: None,
            min_provider_version: None,
            policy: PoolPolicy::default(),
        };

        let blocked = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(blocked.selected.is_none());
        assert_eq!(
            blocked.evaluations[0].reasons,
            vec![RejectionReason::GpuPoolReservedForAccelerators]
        );

        // Explicit policy opt-in allows placement onto the GPU pool.
        spec.policy.allow_cpu_on_gpu_pool = true;
        let allowed = evaluate_placement(&spec, &[host]).unwrap();
        let binding = allowed.selected.expect("explicit opt-in admits CPU cell");
        assert_eq!(binding.host, "gpu-01");
        assert_eq!(binding.reserved_devices, 0);
        assert_eq!(binding.accelerator, None);
    }

    #[test]
    fn provider_overhead_breaks_exact_fit_and_refuses_placement() {
        let mut host = cpu_host("coder-01");
        host.available = Resources {
            vcpu: 2,
            memory_mib: 4096, // Exact demand, but firecracker-kvm adds 256 MiB overhead!
            scratch_gib: 20,  // Exact demand, but firecracker-kvm adds 1 GiB overhead!
        };
        let spec = GpuCellSpec {
            name: "exact-fit".into(),
            isolation: Isolation::Microvm,
            resources: Resources {
                vcpu: 2,
                memory_mib: 4096,
                scratch_gib: 20,
            },
            lease_seconds: 3600,
            device: None,
            required_provider_class: None,
            min_provider_version: None,
            policy: PoolPolicy::default(),
        };
        let plan = evaluate_placement(&spec, &[host]).unwrap();
        assert!(plan.selected.is_none());
        assert_eq!(
            plan.evaluations[0].reasons,
            vec![
                RejectionReason::InsufficientMemoryWithOverhead,
                RejectionReason::InsufficientScratchWithOverhead,
            ]
        );
    }

    #[test]
    fn fail_closed_on_vram_driver_version_provider_version_and_remote_policy() {
        let mut host = gpu_host("gpu-01", 2);
        let spec = gpu_spec(1);

        // Insufficient VRAM
        host.devices[0].kind.vram_mib = 24_576;
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::InsufficientVram)
        );
        host.devices[0].kind.vram_mib = 49_152;

        // Missing/old driver version
        host.devices[0].driver_version = Some("535.129.03".into());
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::DriverVersionUnsupported)
        );
        host.devices[0].driver_version = None;
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::DriverVersionUnsupported)
        );
        host.devices[0].driver_version = Some("550.90.07".into());

        // Provider version too old
        host.providers[0].version = "1.9.9".into();
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::ProviderVersionUnsupported)
        );
        host.providers[0].version = "2.1.0".into();

        // Unverified device or missing passthrough
        host.devices[0].verified = false;
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::UnverifiedDevice)
        );
        host.devices[0].verified = true;
        host.devices[0].passthrough_ready = false;
        let r = evaluate_placement(&spec, std::slice::from_ref(&host)).unwrap();
        assert!(r.selected.is_none());
        assert!(
            r.evaluations[0]
                .reasons
                .contains(&RejectionReason::PassthroughUnavailable)
        );
        host.devices[0].passthrough_ready = true;

        // Remote provider denied unless allow_remote_provider=true and class allowed.
        host.providers[0].class = ProviderClass::RemoteProvider;
        let mut remote_spec = spec.clone();
        remote_spec.required_provider_class = None;
        remote_spec
            .policy
            .allowed_classes
            .push(ProviderClass::RemoteProvider);
        let denied = evaluate_placement(&remote_spec, std::slice::from_ref(&host)).unwrap();
        assert!(denied.selected.is_none());
        assert!(
            denied.evaluations[0]
                .reasons
                .contains(&RejectionReason::RemoteProviderNotAllowed)
        );
        remote_spec.policy.allow_remote_provider = true;
        let admitted = evaluate_placement(&remote_spec, &[host]).unwrap();
        assert_eq!(
            admitted.selected.unwrap().provider_class,
            ProviderClass::RemoteProvider
        );
    }

    #[test]
    fn strict_json_parsers_reject_malformed_and_duplicate_fields() {
        let spec = gpu_spec(1);
        let raw = serde_json::to_string(&spec).unwrap();
        assert_eq!(GpuCellSpec::parse(raw.as_bytes()), Some(spec));
        assert!(
            GpuCellSpec::parse(
                raw.replace("\"train-01\"", "\"train-01\",\"extra\":1")
                    .as_bytes()
            )
            .is_none()
        );
        assert!(
            GpuCellSpec::parse(
                raw.replace(
                    "\"lease_seconds\":3600",
                    "\"lease_seconds\":3600,\"lease_seconds\":3600"
                )
                .as_bytes()
            )
            .is_none()
        );
        assert!(GpuCellSpec::parse(b"[]").is_none());

        let fleet = vec![gpu_host("gpu-01", 2)];
        let raw_fleet = serde_json::to_string(&fleet).unwrap();
        assert_eq!(GpuHost::parse_fleet(raw_fleet.as_bytes()), Some(fleet));
        assert!(GpuHost::parse_fleet(b"{}").is_none());
    }
}
