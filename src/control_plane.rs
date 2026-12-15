//! Typed dynamic control-plane models and policy evaluators (RC62).
//!
//! Pure validation and policy enforcement for PostgreSQL-backed teams, users,
//! agents, compute pools, platform policies, and immutable audit events.
//! Never handles raw credentials, private keys, or guest data.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MIN_OVERCOMMIT_BPS: u32 = 10_000;
pub const MAX_CPU_OVERCOMMIT_BPS: u32 = 40_000;
pub const MAX_MEM_OVERCOMMIT_BPS: u32 = 20_000;
pub const MIN_LEASE_SECONDS: u64 = 60;
pub const MAX_LEASE_SECONDS: u64 = 86_400 * 7;
pub const MAX_RENEWALS_LIMIT: u16 = 64;
pub const MIN_IDLE_SUSPEND_SECONDS: u64 = 30;
pub const MAX_IDLE_SUSPEND_SECONDS: u64 = 86_400;

fn valid_slug(s: &str, max_len: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if !bytes[bytes.len() - 1].is_ascii_lowercase() && !bytes[bytes.len() - 1].is_ascii_digit() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

fn valid_text(s: &str, max_len: usize) -> bool {
    s.len() <= max_len
        && !s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')
        && !s.contains('\0')
}

fn valid_email(s: &str) -> bool {
    if s.is_empty() || s.len() > 160 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
        && !domain.contains('@')
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_isolation_name(s: &str) -> bool {
    matches!(s, "microvm" | "container")
}

fn valid_network_name(s: &str) -> bool {
    matches!(s, "none" | "internet" | "project")
}

fn valid_unique_list(items: &[String], max_items: usize, check: impl Fn(&str) -> bool) -> bool {
    if items.len() > max_items {
        return false;
    }
    let mut seen = BTreeSet::new();
    for item in items {
        if !check(item) || !seen.insert(item.as_str()) {
            return false;
        }
    }
    true
}

fn parse_strict<T>(bytes: &[u8]) -> Option<T>
where
    T: for<'de> Deserialize<'de>,
{
    if bytes.is_empty() || bytes.len() > MAX_PAYLOAD_BYTES {
        return None;
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserRole {
    Admin,
    Operator,
    Manager,
    Member,
    Viewer,
}

impl UserRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::Operator => "operator",
            Self::Manager => "manager",
            Self::Member => "member",
            Self::Viewer => "viewer",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(Self::Admin),
            "operator" => Some(Self::Operator),
            "manager" => Some(Self::Manager),
            "member" => Some(Self::Member),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub fn is_admin_surface(self) -> bool {
        matches!(self, Self::Admin | Self::Operator | Self::Manager)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformPolicy {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub allowed_isolations: Vec<String>,
    pub allowed_networks: Vec<String>,
    #[serde(default)]
    pub egress_policy_id: Option<String>,
    #[serde(default)]
    pub allowed_image_ids: Vec<String>,
    pub max_cells_per_owner: u16,
    pub max_vcpu_per_cell: u32,
    pub max_memory_mib_per_cell: u32,
    pub max_disk_gib_per_cell: u32,
    pub max_lease_seconds: u64,
    pub max_renewals: u16,
    #[serde(default)]
    pub idle_suspend_seconds: Option<u64>,
    pub allow_human_direct_launch: bool,
    pub allow_self_service_agents: bool,
    #[serde(default)]
    pub updated_at: u64,
}

impl PlatformPolicy {
    pub fn valid(&self) -> bool {
        valid_slug(&self.id, 48)
            && !self.name.trim().is_empty()
            && valid_text(&self.name, 80)
            && valid_text(&self.description, 400)
            && !self.allowed_isolations.is_empty()
            && valid_unique_list(&self.allowed_isolations, 4, valid_isolation_name)
            && !self.allowed_networks.is_empty()
            && valid_unique_list(&self.allowed_networks, 4, valid_network_name)
            && self
                .egress_policy_id
                .as_deref()
                .is_none_or(|id| valid_slug(id, 48))
            && valid_unique_list(&self.allowed_image_ids, 64, |id| valid_slug(id, 64))
            && (1..=64).contains(&self.max_cells_per_owner)
            && (1..=64).contains(&self.max_vcpu_per_cell)
            && (256..=262_144).contains(&self.max_memory_mib_per_cell)
            && (1..=2048).contains(&self.max_disk_gib_per_cell)
            && (MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&self.max_lease_seconds)
            && self.max_renewals <= MAX_RENEWALS_LIMIT
            && self
                .idle_suspend_seconds
                .is_none_or(|s| (MIN_IDLE_SUSPEND_SECONDS..=MAX_IDLE_SUSPEND_SECONDS).contains(&s))
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let p: Self = parse_strict(bytes)?;
        p.valid().then_some(p)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub max_cells: u16,
    pub max_vcpu: u32,
    pub max_memory_mib: u32,
    pub max_storage_gib: u32,
    #[serde(default)]
    pub default_policy_id: Option<String>,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

impl TeamRecord {
    pub fn valid(&self) -> bool {
        valid_slug(&self.id, 48)
            && !self.name.trim().is_empty()
            && valid_text(&self.name, 80)
            && valid_text(&self.description, 400)
            && (1..=256).contains(&self.max_cells)
            && (1..=1024).contains(&self.max_vcpu)
            && (256..=4_194_304).contains(&self.max_memory_mib)
            && (1..=65_536).contains(&self.max_storage_gib)
            && self
                .default_policy_id
                .as_deref()
                .is_none_or(|id| valid_slug(id, 48))
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let t: Self = parse_strict(bytes)?;
        t.valid().then_some(t)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRecord {
    pub id: String,
    pub email: String,
    pub display_name: String,
    pub role: UserRole,
    #[serde(default)]
    pub team_ids: Vec<String>,
    #[serde(default)]
    pub policy_id: Option<String>,
    pub max_agents: u16,
    pub enabled: bool,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

impl UserRecord {
    pub fn valid(&self) -> bool {
        valid_slug(&self.id, 48)
            && valid_email(&self.email)
            && !self.display_name.trim().is_empty()
            && valid_text(&self.display_name, 80)
            && valid_unique_list(&self.team_ids, 32, |id| valid_slug(id, 48))
            && self
                .policy_id
                .as_deref()
                .is_none_or(|id| valid_slug(id, 48))
            && self.max_agents <= 32
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let u: Self = parse_strict(bytes)?;
        u.valid().then_some(u)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentRecord {
    pub id: String,
    pub name: String,
    pub owner_user_id: String,
    #[serde(default)]
    pub team_id: Option<String>,
    #[serde(default)]
    pub policy_id: Option<String>,
    pub quota: u16,
    pub allowed_network: String,
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
    pub enabled: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub created_at: u64,
    #[serde(default)]
    pub updated_at: u64,
}

impl AgentRecord {
    pub fn valid(&self) -> bool {
        valid_slug(&self.id, 48)
            && valid_slug(&self.name, 48)
            && valid_slug(&self.owner_user_id, 48)
            && self.owner_user_id != "operator"
            && self.team_id.as_deref().is_none_or(|id| valid_slug(id, 48))
            && self
                .policy_id
                .as_deref()
                .is_none_or(|id| valid_slug(id, 48))
            && (1..=32).contains(&self.quota)
            && valid_network_name(&self.allowed_network)
            && self
                .cert_fingerprint
                .as_deref()
                .is_none_or(valid_sha256_hex)
            && valid_text(&self.description, 300)
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let a: Self = parse_strict(bytes)?;
        a.valid().then_some(a)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolSpec {
    pub id: String,
    pub name: String,
    pub region: String,
    pub zone: String,
    pub isolations: Vec<String>,
    pub gpu_enabled: bool,
    pub cpu_overcommit_bps: u32,
    pub memory_overcommit_bps: u32,
    pub protected_vcpu: u32,
    pub protected_memory_mib: u32,
    pub protected_disk_gib: u32,
    pub accepting: bool,
    #[serde(default)]
    pub updated_at: u64,
}

impl PoolSpec {
    pub fn valid(&self) -> bool {
        valid_slug(&self.id, 48)
            && !self.name.trim().is_empty()
            && valid_text(&self.name, 80)
            && valid_slug(&self.region, 32)
            && valid_slug(&self.zone, 32)
            && !self.isolations.is_empty()
            && valid_unique_list(&self.isolations, 4, valid_isolation_name)
            && (MIN_OVERCOMMIT_BPS..=MAX_CPU_OVERCOMMIT_BPS).contains(&self.cpu_overcommit_bps)
            && (MIN_OVERCOMMIT_BPS..=MAX_MEM_OVERCOMMIT_BPS).contains(&self.memory_overcommit_bps)
            && self.protected_vcpu <= 256
            && self.protected_memory_mib <= 1_048_576
            && self.protected_disk_gib <= 65_536
    }

    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let p: Self = parse_strict(bytes)?;
        p.valid().then_some(p)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEvent {
    pub seq: i64,
    pub actor: String,
    pub action: String,
    pub resource_kind: String,
    pub resource_id: String,
    pub summary: String,
    pub created_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedSnapshot {
    #[serde(default)]
    pub policies: Vec<PlatformPolicy>,
    #[serde(default)]
    pub teams: Vec<TeamRecord>,
    #[serde(default)]
    pub users: Vec<UserRecord>,
    #[serde(default)]
    pub agents: Vec<AgentRecord>,
    #[serde(default)]
    pub pools: Vec<PoolSpec>,
}

impl SeedSnapshot {
    pub fn valid(&self) -> bool {
        self.policies.iter().all(PlatformPolicy::valid)
            && self.teams.iter().all(TeamRecord::valid)
            && self.users.iter().all(UserRecord::valid)
            && self.agents.iter().all(AgentRecord::valid)
            && self.pools.iter().all(PoolSpec::valid)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPolicyRequest {
    pub isolation: String,
    pub network: String,
    #[serde(default)]
    pub image_id: Option<String>,
    pub vcpu: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub lease_seconds: u64,
    pub requested_renewals: u16,
    #[serde(default)]
    pub idle_suspend_seconds: Option<u64>,
    pub current_owner_cells: u16,
    pub is_human_direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyViolation {
    HumanDirectLaunchDisabled,
    SelfServiceAgentsDisabled,
    IsolationNotAllowed,
    NetworkNotAllowed,
    ImageNotAllowed,
    OwnerCellQuotaExceeded,
    CpuExceedsPolicy,
    MemoryExceedsPolicy,
    DiskExceedsPolicy,
    LeaseExceedsPolicy,
    RenewalsExceedPolicy,
    IdleSuspendExceedsPolicy,
    AgentQuotaExceedsOwnerPolicy,
}

/// Evaluates whether a launch request complies with a platform policy.
/// Fail-closed: every constraint is verified deterministically.
pub fn check_launch_policy(
    policy: &PlatformPolicy,
    req: &LaunchPolicyRequest,
) -> Result<(), Vec<PolicyViolation>> {
    let mut violations = Vec::new();
    if req.is_human_direct && !policy.allow_human_direct_launch {
        violations.push(PolicyViolation::HumanDirectLaunchDisabled);
    }
    if !policy
        .allowed_isolations
        .iter()
        .any(|i| i == &req.isolation)
    {
        violations.push(PolicyViolation::IsolationNotAllowed);
    }
    if !policy.allowed_networks.iter().any(|n| n == &req.network) {
        violations.push(PolicyViolation::NetworkNotAllowed);
    }
    if !policy.allowed_image_ids.is_empty() {
        let ok = req
            .image_id
            .as_deref()
            .is_some_and(|img| policy.allowed_image_ids.iter().any(|a| a == img));
        if !ok {
            violations.push(PolicyViolation::ImageNotAllowed);
        }
    }
    if req.current_owner_cells >= policy.max_cells_per_owner {
        violations.push(PolicyViolation::OwnerCellQuotaExceeded);
    }
    if req.vcpu == 0 || req.vcpu > policy.max_vcpu_per_cell {
        violations.push(PolicyViolation::CpuExceedsPolicy);
    }
    if req.memory_mib < 256 || req.memory_mib > policy.max_memory_mib_per_cell {
        violations.push(PolicyViolation::MemoryExceedsPolicy);
    }
    if req.disk_gib == 0 || req.disk_gib > policy.max_disk_gib_per_cell {
        violations.push(PolicyViolation::DiskExceedsPolicy);
    }
    if req.lease_seconds < MIN_LEASE_SECONDS || req.lease_seconds > policy.max_lease_seconds {
        violations.push(PolicyViolation::LeaseExceedsPolicy);
    }
    if req.requested_renewals > policy.max_renewals {
        violations.push(PolicyViolation::RenewalsExceedPolicy);
    }
    if let Some(policy_idle) = policy.idle_suspend_seconds {
        match req.idle_suspend_seconds {
            Some(req_idle) if req_idle <= policy_idle && req_idle >= MIN_IDLE_SUSPEND_SECONDS => {}
            _ => violations.push(PolicyViolation::IdleSuspendExceedsPolicy),
        }
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Ensures a self-service agent created by a user stays strictly within
/// the owner's policy ceiling (cannot escalate quota or network access).
pub fn check_agent_ceiling(
    owner_policy: &PlatformPolicy,
    agent: &AgentRecord,
) -> Result<(), Vec<PolicyViolation>> {
    let mut violations = Vec::new();
    if !owner_policy.allow_self_service_agents {
        violations.push(PolicyViolation::SelfServiceAgentsDisabled);
    }
    if agent.quota > owner_policy.max_cells_per_owner {
        violations.push(PolicyViolation::AgentQuotaExceedsOwnerPolicy);
    }
    if !owner_policy
        .allowed_networks
        .iter()
        .any(|n| n == &agent.allowed_network)
    {
        violations.push(PolicyViolation::NetworkNotAllowed);
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_policy() -> PlatformPolicy {
        PlatformPolicy {
            id: "default-dev".into(),
            name: "Default Developer Policy".into(),
            description: "Standard bounds for developers and agents".into(),
            allowed_isolations: vec!["microvm".into(), "container".into()],
            allowed_networks: vec!["none".into(), "project".into()],
            egress_policy_id: Some("egress-default".into()),
            allowed_image_ids: vec!["ubuntu-24-04".into()],
            max_cells_per_owner: 4,
            max_vcpu_per_cell: 4,
            max_memory_mib_per_cell: 8192,
            max_disk_gib_per_cell: 64,
            max_lease_seconds: 3600,
            max_renewals: 6,
            idle_suspend_seconds: Some(900),
            allow_human_direct_launch: true,
            allow_self_service_agents: true,
            updated_at: 1_765_000_000,
        }
    }

    #[test]
    fn validates_records_and_rejects_unknown_fields() {
        let p = sample_policy();
        assert!(p.valid());
        let bytes = serde_json::to_vec(&p).unwrap();
        assert_eq!(PlatformPolicy::parse(&bytes).unwrap(), p);

        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&bytes).unwrap();
        map.insert("extra".into(), serde_json::json!(true));
        let bad = serde_json::to_vec(&map).unwrap();
        assert!(PlatformPolicy::parse(&bad).is_none());
    }

    #[test]
    fn enforces_launch_policy_bounds() {
        let p = sample_policy();
        let ok = LaunchPolicyRequest {
            isolation: "container".into(),
            network: "project".into(),
            image_id: Some("ubuntu-24-04".into()),
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 16,
            lease_seconds: 1800,
            requested_renewals: 2,
            idle_suspend_seconds: Some(600),
            current_owner_cells: 1,
            is_human_direct: true,
        };
        assert_eq!(check_launch_policy(&p, &ok), Ok(()));

        let bad = LaunchPolicyRequest {
            isolation: "microvm".into(),
            network: "internet".into(),
            image_id: Some("unapproved".into()),
            vcpu: 8,
            memory_mib: 16384,
            disk_gib: 128,
            lease_seconds: 7200,
            requested_renewals: 10,
            idle_suspend_seconds: None,
            current_owner_cells: 4,
            is_human_direct: true,
        };
        let errs = check_launch_policy(&p, &bad).unwrap_err();
        assert!(errs.contains(&PolicyViolation::NetworkNotAllowed));
        assert!(errs.contains(&PolicyViolation::ImageNotAllowed));
        assert!(errs.contains(&PolicyViolation::OwnerCellQuotaExceeded));
        assert!(errs.contains(&PolicyViolation::CpuExceedsPolicy));
        assert!(errs.contains(&PolicyViolation::MemoryExceedsPolicy));
        assert!(errs.contains(&PolicyViolation::DiskExceedsPolicy));
        assert!(errs.contains(&PolicyViolation::LeaseExceedsPolicy));
        assert!(errs.contains(&PolicyViolation::RenewalsExceedPolicy));
        assert!(errs.contains(&PolicyViolation::IdleSuspendExceedsPolicy));
    }

    #[test]
    fn enforces_self_service_agent_ceiling() {
        let p = sample_policy();
        let mut agent = AgentRecord {
            id: "agent-01".into(),
            name: "ci-helper".into(),
            owner_user_id: "nick".into(),
            team_id: Some("platform".into()),
            policy_id: Some("default-dev".into()),
            quota: 2,
            allowed_network: "project".into(),
            cert_fingerprint: Some("a".repeat(64)),
            enabled: true,
            description: "Build runner".into(),
            created_at: 1,
            updated_at: 1,
        };
        assert!(agent.valid());
        assert_eq!(check_agent_ceiling(&p, &agent), Ok(()));

        agent.quota = 8;
        agent.allowed_network = "internet".into();
        let errs = check_agent_ceiling(&p, &agent).unwrap_err();
        assert!(errs.contains(&PolicyViolation::AgentQuotaExceedsOwnerPolicy));
        assert!(errs.contains(&PolicyViolation::NetworkNotAllowed));
    }

    #[test]
    fn rejects_invalid_pool_overcommit_and_user_email() {
        let pool = PoolSpec {
            id: "us-east-main".into(),
            name: "US East Main".into(),
            region: "us-east".into(),
            zone: "az1".into(),
            isolations: vec!["microvm".into(), "container".into()],
            gpu_enabled: false,
            cpu_overcommit_bps: 15_000,
            memory_overcommit_bps: 10_000,
            protected_vcpu: 2,
            protected_memory_mib: 4096,
            protected_disk_gib: 32,
            accepting: true,
            updated_at: 10,
        };
        assert!(pool.valid());
        let mut bad_pool = pool.clone();
        bad_pool.cpu_overcommit_bps = 9_999;
        assert!(!bad_pool.valid());

        let mut user = UserRecord {
            id: "nick".into(),
            email: "nick@bitop.dev".into(),
            display_name: "Nick".into(),
            role: UserRole::Admin,
            team_ids: vec!["core".into()],
            policy_id: None,
            max_agents: 8,
            enabled: true,
            created_at: 1,
            updated_at: 1,
        };
        assert!(user.valid());
        user.email = "not-an-email".into();
        assert!(!user.valid());
    }
}
