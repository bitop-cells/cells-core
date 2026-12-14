//! Directed project TCP grants. Only a trusted controller builds a policy.
//! A DNS answer is advisory. Bind the caller to its actual worker attachment,
//! check both live endpoints at open, and withdraw active flows on any change.
use super::Project;
use crate::compute::label;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, net::Ipv4Addr};

pub const MAX_RULES: usize = 32;
pub const MAX_SECONDS: u64 = 300;
pub const MIN_SECONDS: u64 = 5;

/// Guest and host must both reserve the package proxy's port.
pub const fn project_port(port: u16) -> bool {
    port >= 1024 && port != 3128
}

/// The compute API carries the action in the duration and rule list. Decode
/// them together before authorizing a withdrawal on an unapproved runner.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectionRequest {
    pub name: String,
    pub revision: u64,
    pub seconds: u64,
    pub rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionAction {
    Open,
    Withdraw,
}

impl ConnectionRequest {
    /// Check the wire contract. Opening also requires current membership
    /// (valid_rules) and live endpoint checks at the controller and worker.
    pub fn action(&self) -> Option<ConnectionAction> {
        if !super::label(&self.name) || !(1..=super::MAX_REVISION).contains(&self.revision) {
            return None;
        }
        match self.seconds {
            0 if self.rules.is_empty() => Some(ConnectionAction::Withdraw),
            MIN_SECONDS..=MAX_SECONDS if rules_well_formed(&self.rules) => {
                Some(ConnectionAction::Open)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, Ord, PartialOrd)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub from: String,
    pub to: String,
    pub port: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub cell_id: String,
    pub host: String,
    pub generation: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub owner: String,
    pub runner: String,
    pub project: Project,
    pub issued_at: u64,
    pub expires_at: u64,
    pub endpoints: Vec<Endpoint>,
    pub rules: Vec<Rule>,
}

/// A virtual address inside the source guest only. Bind it to a Cell ID,
/// independent of member ordering. Never accept an address as authority.
fn address(id: &str) -> Option<Ipv4Addr> {
    let bits = u32::from_str_radix(id.get(28..34)?, 16).ok()?;
    Some(Ipv4Addr::from(0x7f40_0000 | (bits & 0x003f_ffff)))
}

fn rules_well_formed(rules: &[Rule]) -> bool {
    if rules.is_empty() || rules.len() > MAX_RULES {
        return false;
    }
    let mut unique = BTreeSet::new();
    rules.iter().all(|r| {
        r.from != r.to
            && super::label(&r.from)
            && super::label(&r.to)
            && project_port(r.port)
            && unique.insert(r)
    })
}

pub fn valid_rules(project: &Project, rules: &[Rule]) -> bool {
    if !project.valid() || !rules_well_formed(rules) {
        return false;
    }
    let names: BTreeSet<_> = project.members.iter().map(|m| &m.name).collect();
    rules
        .iter()
        .all(|r| names.contains(&r.from) && names.contains(&r.to))
}

impl Policy {
    pub fn valid(&self) -> bool {
        if !label(&self.owner)
            || !label(&self.runner)
            || self.owner == self.runner
            || self.owner == "operator"
            || self.runner == "operator"
            || self.issued_at == 0
            || self.expires_at <= self.issued_at
            || self.expires_at - self.issued_at > MAX_SECONDS
            || self.endpoints.len() != self.project.members.len()
            || !valid_rules(&self.project, &self.rules)
        {
            return false;
        }
        let mut aliases = BTreeSet::new();
        self.endpoints.iter().all(|e| {
            label(&e.host)
                && e.generation > 0
                && e.expires_at >= self.expires_at
                && self.project.members.iter().any(|m| m.cell_id == e.cell_id)
                && address(&e.cell_id).is_some_and(|ip| aliases.insert(ip))
        })
    }

    fn name(&self, endpoint: &Endpoint) -> Option<&str> {
        if !self.endpoints.contains(endpoint) {
            return None;
        }
        self.project
            .members
            .iter()
            .find(|m| m.cell_id == endpoint.cell_id)
            .map(|m| m.name.as_str())
    }

    fn active(&self, now: u64) -> bool {
        self.issued_at <= now && now < self.expires_at && self.valid()
    }

    pub fn permits(&self, now: u64, source: &Endpoint, destination: &Endpoint, port: u16) -> bool {
        if !self.active(now) {
            return false;
        }
        let (Some(from), Some(to)) = (self.name(source), self.name(destination)) else {
            return false;
        };
        self.rules
            .iter()
            .any(|r| r.from == from && r.to == to && r.port == port)
    }

    pub fn resolve(&self, now: u64, source: &Endpoint, fqdn: &str) -> Option<Ipv4Addr> {
        if !self.active(now) {
            return None;
        }
        let from = self.name(source)?;
        let name = fqdn.strip_suffix('.').unwrap_or(fqdn);
        let target = self.project.members.iter().find(|m| {
            name.eq_ignore_ascii_case(&format!("{}.{}.cells.internal", m.name, self.project.name))
        })?;
        self.rules
            .iter()
            .any(|r| r.from == from && r.to == target.name)
            .then_some(())?;
        address(&target.cell_id)
    }

    pub fn dns(&self, now: u64, source: &Endpoint, packet: &[u8]) -> Option<Vec<u8>> {
        self.dns_for_routes(now, source, packet, |_| true)
    }

    /// Apply the same transport constraint to DNS as to listener discovery.
    /// A relay may expose only a subset of the policy's allowed routes.
    pub fn dns_for_routes(
        &self,
        now: u64,
        source: &Endpoint,
        packet: &[u8],
        reachable: impl Fn(&Endpoint) -> bool,
    ) -> Option<Vec<u8>> {
        crate::service::dns::answer(packet, |name| {
            let ip = self.resolve(now, source, name)?;
            // valid() guarantees one endpoint per virtual address.
            self.endpoints
                .iter()
                .any(|e| address(&e.cell_id) == Some(ip) && reachable(e))
                .then_some(ip)
        })
    }
}

impl Policy {
    /// The complete listener set for one authenticated source. A guest can
    /// request an address and port, never a host, Cell ID or target socket.
    pub fn routes(&self, now: u64, source: &Endpoint) -> Vec<(std::net::SocketAddrV4, &Endpoint)> {
        if !self.active(now) {
            return Vec::new();
        }
        let Some(from) = self.name(source) else {
            return Vec::new();
        };
        self.rules
            .iter()
            .filter(|r| r.from == from)
            .filter_map(|r| {
                let member = self.project.members.iter().find(|m| m.name == r.to)?;
                let endpoint = self
                    .endpoints
                    .iter()
                    .find(|e| e.cell_id == member.cell_id)?;
                Some((
                    std::net::SocketAddrV4::new(address(&member.cell_id)?, r.port),
                    endpoint,
                ))
            })
            .collect()
    }
}
