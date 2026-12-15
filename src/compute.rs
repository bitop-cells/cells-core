//! Standalone compute request, shared by the CLI, scheduler and host admission.
use crate::{Resources, valid_id};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub name: String,
    pub resources: Resources,
    pub lease_seconds: u32,
    pub image: String,
    pub network: String,
}

pub fn label(s: &str) -> bool {
    valid_id(s) && s.len() <= 32 && s.starts_with(|c: char| c.is_ascii_lowercase())
}

/// Both stop paths use the same fixed Ubuntu readiness check. Only a
/// numeric generation enters the command. No caller supplies shell text.
pub fn quiesce_command(generation: u64) -> String {
    format!("set -- {generation}\n{}", include_str!("quiesce.sh"))
}

pub const OVERHEAD_MIB: u32 = 256;
pub const POOL: Resources = Resources {
    vcpu: 2,
    memory_mib: 6144,
    scratch_gib: 48,
};

fn size(s: &str, memory: bool) -> Option<u32> {
    if let Some(g) = s.strip_suffix("Gi") {
        return g
            .parse::<u32>()
            .ok()?
            .checked_mul(if memory { 1024 } else { 1 });
    }
    if memory {
        s.strip_suffix("Mi")?.parse().ok()
    } else {
        None
    }
}
impl Launch {
    pub fn parse(name: &str, flags: &[&str]) -> Result<Self, &'static str> {
        let mut out = Self {
            name: name.into(),
            resources: Resources::default(),
            lease_seconds: 3600,
            image: "busybox".into(),
            network: "none".into(),
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut class = "micro";
        for pair in flags.chunks(2) {
            let [key, val] = pair else {
                return Err("missing flag value");
            };
            if !seen.insert(key) {
                return Err("duplicate flag");
            }
            if *key == "--class" {
                class = val
            }
        }
        let (vcpu, memory_mib, scratch_gib) = match class {
            "nano" => (1, 512, 1),
            "micro" => (1, 1024, 4),
            "small" => (1, 2048, 8),
            "medium" => (2, 4096, 20),
            "large" => (2, 5120, 32),
            _ => return Err("unknown class"),
        };
        out.resources = Resources {
            vcpu,
            memory_mib,
            scratch_gib,
        };
        for pair in flags.as_chunks::<2>().0 {
            let v = pair[1];
            match pair[0] {
                "--cpu" => out.resources.vcpu = v.parse().map_err(|_| "invalid CPU")?,
                "--memory" => {
                    out.resources.memory_mib = size(v, true).ok_or("expected Mi or Gi")?
                }
                "--disk" => out.resources.scratch_gib = size(v, false).ok_or("expected Gi")?,
                "--ttl" => out.lease_seconds = v.parse().map_err(|_| "TTL is in seconds")?,
                "--image" => {
                    out.image = match v {
                        "ubuntu" => "ubuntu:24.04",
                        _ => v,
                    }
                    .into()
                }
                "--network" => out.network = v.into(),
                "--class" => {}
                _ => return Err("unknown create option"),
            }
        }
        out.validate()?;
        Ok(out)
    }
    pub fn validate(&self) -> Result<(), &'static str> {
        if !label(&self.name) {
            return Err("use a lowercase name, up to 32 characters");
        }
        if !(15..=86400).contains(&self.lease_seconds) {
            return Err("TTL must be 15..86400 seconds");
        }
        let r = self.resources;
        if !(1..=2).contains(&r.vcpu)
            || !(512..=5120).contains(&r.memory_mib)
            || !r.memory_mib.is_multiple_of(128)
            || !(1..=32).contains(&r.scratch_gib)
        {
            return Err("expected 1..2 vCPU, 512..5120 MiB in 128 MiB steps and 1..32 GiB disk");
        }
        if !matches!(self.image.as_str(), "busybox" | "ubuntu:24.04") {
            return Err("unsupported image");
        }
        match self.network.as_str() {
            "none" | "private" | "packages" => (),
            "internet" | "project" if self.image == "ubuntu:24.04" => (),
            "internet" => return Err("internet requires Ubuntu"),
            "project" => return Err("project networking requires Ubuntu"),
            _ => return Err("expected network none, private, packages, internet or project"),
        }
        Ok(())
    }
    pub fn cost(&self) -> Resources {
        Resources {
            memory_mib: self.resources.memory_mib + OVERHEAD_MIB,
            ..self.resources
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overrides_are_order_independent() {
        let s = Launch::parse(
            "dev-01",
            &["--cpu", "1", "--class", "medium", "--image", "ubuntu"],
        )
        .unwrap();
        assert_eq!(
            s.cost(),
            Resources {
                vcpu: 1,
                memory_mib: 4352,
                scratch_gib: 20
            }
        );
        assert_eq!(s.image, "ubuntu:24.04");
    }
    #[test]
    fn internet_requires_explicit_ubuntu_launch() {
        let parse = |args: &[&str]| Launch::parse("dev", args);
        assert_eq!(parse(&["--image", "ubuntu"]).unwrap().network, "none");
        for image in ["ubuntu", "ubuntu:24.04"] {
            let request = parse(&["--network", "internet", "--image", image]).unwrap();
            assert_eq!(request.network, "internet");
        }
        assert!(parse(&["--network", "internet"]).is_err());
        assert!(parse(&["--image", "busybox", "--network", "internet"]).is_err());
        assert!(parse(&["--image", "ubuntu", "--network", "Internet"]).is_err());
        assert!(parse(&["--network", "project"]).is_err());
        assert!(parse(&["--image", "busybox", "--network", "project"]).is_err());
        assert_eq!(
            parse(&["--image", "ubuntu", "--network", "project"])
                .unwrap()
                .network,
            "project"
        );
    }
    #[test]
    fn rejects_invalid_inputs() {
        for flags in [
            vec!["--ttl", "0"],
            vec!["--cpu", "1", "--cpu", "2"],
            vec!["--memory", "4294967295Gi"],
            vec!["--disk", "2"],
            vec!["--network", "bridge"],
            vec!["--image", "../x"],
            vec!["--class"],
        ] {
            assert!(Launch::parse("test", &flags).is_err());
        }
        assert!(Launch::parse("../test", &[]).is_err());
    }
}
