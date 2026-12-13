//! A placement check takes no host, identity, Cell name or request ID.
//! Its response can cross the agent boundary without exposing fleet details.
use crate::compute::Launch;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Preview {
    /// nano is 1 vCPU, 512 MiB, 1 GiB disk. micro is 1 vCPU, 1024 MiB, 4 GiB disk.
    /// Larger classes are valid preview inputs and return runner_policy.
    pub class: Class,
    /// ubuntu selects Ubuntu 24.04.
    pub image: Image,
    /// Lease length in seconds. Runners can request 15 through 3600.
    #[cfg_attr(feature = "schema", schemars(range(min = 15, max = 86400)))]
    pub ttl: u32,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Nano,
    Micro,
    Small,
    Medium,
    Large,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Image {
    Busybox,
    Ubuntu,
}

impl Preview {
    pub fn launch(&self) -> Result<Launch, &'static str> {
        let class = match self.class {
            Class::Nano => "nano",
            Class::Micro => "micro",
            Class::Small => "small",
            Class::Medium => "medium",
            Class::Large => "large",
        };
        let image = match self.image {
            Image::Busybox => "busybox",
            Image::Ubuntu => "ubuntu",
        };
        Launch::parse(
            "preview",
            &[
                "--class",
                class,
                "--image",
                image,
                "--ttl",
                &self.ttl.to_string(),
            ],
        )
    }
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// At least one private host fits right now. Nothing is reserved.
    Fits,
    /// A policy, quota or known capacity constraint prevents placement.
    Blocked,
    /// Missing or incomplete observations could change the answer.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Constraint {
    RunnerPolicy,
    QuotaExceeded,
    NoPrivateSite,
    InventoryUnavailable,
    NotAccepting,
    UnsupportedIsolation,
    InsufficientCpu,
    InsufficientMemory,
    InsufficientScratch,
}

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub decision: Decision,
    /// Distinct constraints across candidate hosts, without identifying them.
    pub reasons: Vec<Constraint>,
}
impl Assessment {
    pub fn blocked(reason: Constraint) -> Self {
        Self {
            decision: Decision::Blocked,
            reasons: vec![reason],
        }
    }
    pub fn unknown() -> Self {
        Self {
            decision: Decision::Unknown,
            reasons: vec![Constraint::InventoryUnavailable],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preview_uses_the_real_launch_cost_and_limits() {
        let mut p = Preview {
            class: Class::Nano,
            image: Image::Ubuntu,
            ttl: 15,
        };
        let l = p.launch().unwrap();
        assert_eq!(l.cost().memory_mib, 768);
        assert_eq!(l.network, "none");
        assert_eq!(l.image, "ubuntu:24.04");
        p.ttl = 14;
        assert!(p.launch().is_err());
        p.ttl = 86401;
        assert!(p.launch().is_err());
    }
}
