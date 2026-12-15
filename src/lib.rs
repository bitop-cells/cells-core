//! Pure placement logic. A plan grants no authority and reserves no resources.

#[cfg(feature = "alerts")]
pub mod alerts;
#[cfg(feature = "api-client")]
pub mod api_client;
#[cfg(feature = "catalog")]
pub mod catalog;
pub mod compute;
#[cfg(feature = "containers")]
pub mod container;
#[cfg(feature = "control-plane")]
pub mod control_plane;
#[cfg(feature = "events")]
pub mod events;
#[cfg(feature = "gpu-eval")]
pub mod gpu;
#[cfg(feature = "handoff")]
pub mod handoff;
mod lease;
#[cfg(feature = "link")]
pub mod link;
#[cfg(feature = "long-services")]
pub mod long_services;
#[cfg(feature = "member")]
pub mod member;
#[cfg(feature = "mesh-storage")]
pub mod mesh_storage;
#[cfg(feature = "net-plane")]
pub mod net_plane;
#[cfg(feature = "policy-engine")]
pub mod policy_engine;
pub mod preview;
pub mod project;
#[cfg(feature = "renewal")]
pub mod renewal;
#[cfg(feature = "schedules")]
pub mod schedule;
#[cfg(feature = "sdn")]
pub mod sdn;
#[cfg(feature = "secrets")]
pub mod secret;
pub mod service;
#[cfg(feature = "service-stacks")]
pub mod service_stacks;
#[cfg(feature = "snapshots")]
pub mod snapshot;
#[cfg(feature = "storage-catalog")]
pub mod storage_catalog;
#[cfg(feature = "suspend")]
pub mod suspend;
#[cfg(feature = "volumes")]
pub mod volume;
pub use lease::{Cell, State};

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Isolation {
    Container,
    Microvm,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Resources {
    pub vcpu: u32,
    pub memory_mib: u32,
    pub scratch_gib: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CellSpec {
    pub name: String,
    pub isolation: Isolation,
    pub resources: Resources,
    pub lease_seconds: u32,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub id: String,
    pub accepting: bool,
    pub supports: Vec<Isolation>,
    /// Allocatable headroom, after host reservations and existing allocations.
    pub available: Resources,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    NotAccepting,
    UnsupportedIsolation,
    InsufficientCpu,
    InsufficientMemory,
    InsufficientScratch,
}

#[derive(Debug, Serialize)]
pub struct Evaluation<'a> {
    pub host: &'a str,
    pub reasons: Vec<Reason>,
}

#[derive(Debug, Serialize)]
pub struct Plan<'a> {
    pub cell: &'a CellSpec,
    pub proposed_host: Option<&'a str>,
    pub evaluations: Vec<Evaluation<'a>>,
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Invalid {
    CellName,
    LeaseSeconds,
    Resources,
    HostId,
    DuplicateHostId,
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 63
        && !id.starts_with('-')
        && !id.ends_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn validate_hosts(hosts: &[Host]) -> Result<(), Invalid> {
    let mut ids = BTreeSet::new();
    for host in hosts {
        if !valid_id(&host.id) {
            return Err(Invalid::HostId);
        }
        if !ids.insert(host.id.as_str()) {
            return Err(Invalid::DuplicateHostId);
        }
    }
    Ok(())
}

/// Check every host so agents can distinguish resource pressure from a missing capability.
pub fn plan<'a>(cell: &'a CellSpec, hosts: &'a [Host]) -> Result<Plan<'a>, Invalid> {
    if !valid_id(&cell.name) {
        return Err(Invalid::CellName);
    }
    if cell.lease_seconds == 0 {
        return Err(Invalid::LeaseSeconds);
    }
    let need = cell.resources;
    if need.vcpu == 0 || need.memory_mib == 0 || need.scratch_gib == 0 {
        return Err(Invalid::Resources);
    }

    validate_hosts(hosts)?;
    let mut evaluations = Vec::new();
    for host in hosts {
        let mut reasons = Vec::new();
        if !host.accepting {
            reasons.push(Reason::NotAccepting);
        }
        if !host.supports.contains(&cell.isolation) {
            reasons.push(Reason::UnsupportedIsolation);
        }
        if host.available.vcpu < need.vcpu {
            reasons.push(Reason::InsufficientCpu);
        }
        if host.available.memory_mib < need.memory_mib {
            reasons.push(Reason::InsufficientMemory);
        }
        if host.available.scratch_gib < need.scratch_gib {
            reasons.push(Reason::InsufficientScratch);
        }
        evaluations.push(Evaluation {
            host: &host.id,
            reasons,
        });
    }
    evaluations.sort_by_key(|e| e.host);
    let proposed_host = evaluations
        .iter()
        .find(|e| e.reasons.is_empty())
        .map(|e| e.host);
    Ok(Plan {
        cell,
        proposed_host,
        evaluations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example() -> (CellSpec, Vec<Host>) {
        (
            serde_json::from_str(include_str!("../examples/cell.json")).unwrap(),
            serde_json::from_str(include_str!("../examples/fleet.json")).unwrap(),
        )
    }

    #[test]
    fn explains_the_example() {
        let (cell, hosts) = example();
        let result = plan(&cell, &hosts).unwrap();
        assert_eq!(result.proposed_host, Some("coder-02"));
        assert_eq!(result.evaluations[0].reasons, [Reason::InsufficientMemory]);
        assert_eq!(
            result.evaluations[2].reasons,
            [Reason::UnsupportedIsolation]
        );
    }

    #[test]
    fn never_downgrades_isolation_or_selects_a_draining_host() {
        let (cell, mut hosts) = example();
        hosts[1].accepting = false;
        assert!(plan(&cell, &hosts).unwrap().proposed_host.is_none());
        assert!(plan(&cell, &[]).unwrap().proposed_host.is_none());
    }

    #[test]
    fn exact_fit_and_ties_are_deterministic() {
        let (cell, mut hosts) = example();
        hosts[0].available = cell.resources;
        hosts.reverse();
        assert_eq!(plan(&cell, &hosts).unwrap().proposed_host, Some("coder-01"));
    }

    #[test]
    fn reports_all_constraints() {
        let (mut cell, hosts) = example();
        cell.resources.vcpu = 10;
        cell.resources.scratch_gib = 100;
        assert_eq!(
            plan(&cell, &hosts).unwrap().evaluations[0].reasons,
            [
                Reason::InsufficientCpu,
                Reason::InsufficientMemory,
                Reason::InsufficientScratch
            ]
        );
    }

    #[test]
    fn rejects_ambiguous_inventory_and_unbounded_leases() {
        let (mut cell, mut hosts) = example();
        hosts[0].id = hosts[1].id.clone();
        assert_eq!(plan(&cell, &hosts).unwrap_err(), Invalid::DuplicateHostId);
        cell.lease_seconds = 0;
        assert_eq!(plan(&cell, &hosts).unwrap_err(), Invalid::LeaseSeconds);
    }
}
