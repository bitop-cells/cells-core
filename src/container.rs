//! Container provider identity, allocation generations, and proof of removal.

use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use std::{fmt, marker::PhantomData};

const MAX_BYTES: usize = 4096;
const MAX: u64 = (1 << 53) - 1;

fn lower_hex(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// Derived structs also accept positional arrays. Require a map at each level
// and pass its entries directly to the derive so it can detect duplicate keys.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(de: D) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    de.deserialize_map(Object(PhantomData))
}

fn parse_object<'de, T: Deserialize<'de>>(bytes: &'de [u8]) -> Option<T> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = object(&mut de).ok()?;
    de.end().ok()?;
    Some(value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Limits {
    pub cpu_millis: u32,
    pub memory_mib: u32,
    pub scratch_mib: u32,
    pub max_processes: u32,
    pub reserved_mib: u32,
}

pub const LIMITS: Limits = Limits {
    cpu_millis: 1000,
    memory_mib: 512,
    scratch_mib: 1024,
    max_processes: 64,
    // Memory, scratch backing, keeper, and host overhead.
    reserved_mib: 512 + 1024 + 32 + 256,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provider {
    pub version: String,
    pub arch: String,
    pub image_digest: String,
    /// Lowercase SHA-256 hex of the immutable engine identity.
    pub engine: String,
    #[serde(deserialize_with = "object")]
    pub limits: Limits,
}

impl Provider {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        parse_object(bytes).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        self.version == "containerd-v1"
            && matches!(self.arch.as_str(), "amd64" | "arm64")
            && self
                .image_digest
                .strip_prefix("sha256:")
                .is_some_and(|hex| lower_hex(hex, 64))
            && lower_hex(&self.engine, 64)
            && self.limits == LIMITS
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    #[serde(deserialize_with = "object")]
    pub provider: Provider,
    pub allocation: String,
    pub cell_id: String,
    pub name: String,
    pub generation: u64,
    pub expires_at: u64,
    pub max_run_seconds: u32,
}

impl Binding {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        parse_object(bytes).filter(Self::valid)
    }

    pub fn valid(&self) -> bool {
        self.provider.valid()
            && lower_hex(&self.allocation, 32)
            && self
                .cell_id
                .strip_prefix("c-")
                .is_some_and(|hex| lower_hex(hex, 32))
            && self
                .name
                .strip_prefix("sandbox-")
                .is_some_and(|hex| lower_hex(hex, 12))
            && (1..=MAX).contains(&self.generation)
            && (1..=MAX).contains(&self.expires_at)
            && (15..=3600).contains(&self.max_run_seconds)
    }

    pub fn at(&self, provider: &Provider, name: &str, now: u64) -> bool {
        self.valid()
            && &self.provider == provider
            && self.name == name
            && now > 0
            && now < self.expires_at
            && self.expires_at - now <= u64::from(self.max_run_seconds) + 5
    }

    /// Only a start advances the generation. The original expiry stays fixed.
    pub fn follows(&self, prior: &Binding, start: bool) -> bool {
        self.valid()
            && prior.valid()
            && prior.generation.checked_add(u64::from(start)) == Some(self.generation)
            && self.provider == prior.provider
            && self.allocation == prior.allocation
            && self.cell_id == prior.cell_id
            && self.name == prior.name
            && self.expires_at == prior.expires_at
            && self.max_run_seconds == prior.max_run_seconds
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    #[serde(deserialize_with = "object")]
    pub binding: Binding,
    pub processes_removed: bool,
    pub mounts_removed: bool,
    pub disk_removed: bool,
    pub unit_removed: bool,
    pub network_removed: bool,
}

impl Removal {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        parse_object::<Self>(bytes).filter(|report| report.binding.valid())
    }

    pub fn proves(&self, expected: &Binding) -> bool {
        expected.valid()
            && &self.binding == expected
            && self.processes_removed
            && self.mounts_removed
            && self.disk_removed
            && self.unit_removed
            && self.network_removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn encode(value: &impl Serialize) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn provider() -> Provider {
        Provider {
            version: "containerd-v1".into(),
            arch: "amd64".into(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            engine: "b".repeat(64),
            limits: LIMITS,
        }
    }

    fn binding() -> Binding {
        Binding {
            provider: provider(),
            allocation: "0123456789abcdef0123456789abcdef".into(),
            cell_id: format!("c-{}", "c".repeat(32)),
            name: "sandbox-012345abcdef".into(),
            generation: 1,
            expires_at: 120,
            max_run_seconds: 15,
        }
    }

    fn removal() -> Removal {
        Removal {
            binding: binding(),
            processes_removed: true,
            mounts_removed: true,
            disk_removed: true,
            unit_removed: true,
            network_removed: true,
        }
    }

    #[test]
    fn parsers_consume_one_object_and_count_whitespace() {
        fn check<T: Serialize + fmt::Debug + Eq>(expected: T, parse: fn(&[u8]) -> Option<T>) {
            let text = serde_json::to_string_pretty(&expected).unwrap();
            assert!(parse(format!("{text}{{}}").as_bytes()).is_none());
            let mut bytes = format!(" \n{text}").into_bytes();
            bytes.resize(4096, b' ');
            assert_eq!(parse(&bytes), Some(expected));
            bytes.push(b' ');
            assert!(parse(&bytes).is_none());
        }
        check(provider(), Provider::parse);
        check(binding(), Binding::parse);
        check(removal(), Removal::parse);
    }

    #[test]
    fn rejects_positional_structs_at_every_level() {
        let r = removal();
        let b = &r.binding;
        let p = &b.provider;
        let provider_array = json!([p.version, p.arch, p.image_digest, p.engine, p.limits]);
        let binding_array = json!([
            p,
            b.allocation,
            b.cell_id,
            b.name,
            b.generation,
            b.expires_at,
            b.max_run_seconds
        ]);
        assert!(Provider::parse(&encode(&provider_array)).is_none());
        assert!(Binding::parse(&encode(&binding_array)).is_none());
        for (path, array) in [
            ("", json!([b, true, true, true, true, true])),
            ("/binding", binding_array),
            ("/binding/provider", provider_array),
            (
                "/binding/provider/limits",
                json!([1000, 512, 1024, 64, 1824]),
            ),
        ] {
            let mut input = json!(r);
            *input.pointer_mut(path).unwrap() = array;
            assert!(Removal::parse(&encode(&input)).is_none(), "{path}");
        }
    }

    #[test]
    fn rejects_duplicate_missing_and_unknown_fields_at_every_level() {
        let text = serde_json::to_string(&removal()).unwrap();
        for field in [
            r#""processes_removed":true,"#,
            r#""generation":1,"#,
            r#""arch":"amd64","#,
            r#""cpu_millis":1000,"#,
        ] {
            assert!(text.contains(field));
            for replacement in [
                String::new(),
                format!("{field}{field}"),
                format!(r#"{field}"extra":false,"#),
            ] {
                let bad = text.replace(field, &replacement);
                assert!(Removal::parse(bad.as_bytes()).is_none(), "{bad}");
            }
        }
        let escaped = text.replace(r#""arch":"#, r#""a\u0072ch":"amd64","arch":"#);
        assert!(Removal::parse(escaped.as_bytes()).is_none());
    }

    #[test]
    fn provider_pins_the_image_engine_and_limits() {
        let mut p = provider();
        p.arch = "arm64".into();
        assert!(p.valid());
        assert_eq!(
            json!(p.limits),
            json!({
                "cpu_millis": 1000,
                "memory_mib": 512,
                "scratch_mib": 1024,
                "max_processes": 64,
                "reserved_mib": 1824
            })
        );
        for (field, bad) in [
            ("version", "containerd-v2".into()),
            ("arch", "x86_64".into()),
            ("image_digest", "a".repeat(64)),
            ("image_digest", format!("sha256:{}", "A".repeat(64))),
            ("image_digest", format!("sha256:{}", "1".repeat(63))),
            ("engine", "B".repeat(64)),
            ("engine", "b".repeat(65)),
            ("engine", p.image_digest.clone()),
        ] {
            let mut input = json!(p);
            input[field] = json!(bad);
            assert!(Provider::parse(&encode(&input)).is_none(), "{field}");
        }
        for field in json!(LIMITS).as_object().unwrap().keys() {
            let mut input = json!(p);
            input["limits"][field] = json!(0);
            assert!(Provider::parse(&encode(&input)).is_none(), "{field}");
        }
    }

    #[test]
    fn binding_requires_canonical_ids_and_bounded_integers() {
        let mut b = binding();
        b.generation = MAX;
        b.expires_at = MAX;
        b.max_run_seconds = 3600;
        assert!(b.valid());
        for (field, bad) in [
            ("allocation", json!("0".repeat(31))),
            ("allocation", json!(b.allocation.to_uppercase())),
            ("cell_id", json!(b.allocation)),
            ("cell_id", json!(format!("c-{}", "g".repeat(32)))),
            ("name", json!("sandbox-012345abcdeF")),
            ("name", json!("sandbox-012345abcdef0")),
            ("name", json!("other-012345abcdef")),
            ("generation", json!(0)),
            ("generation", json!(MAX + 1)),
            ("generation", json!(1.0)),
            ("expires_at", json!(0)),
            ("expires_at", json!(MAX + 1)),
            ("max_run_seconds", json!(14)),
            ("max_run_seconds", json!(3601)),
        ] {
            let mut input = json!(b);
            input[field] = bad;
            assert!(Binding::parse(&encode(&input)).is_none(), "{input}");
        }
    }

    #[test]
    fn at_checks_the_requested_identity_and_remaining_time_without_overflow() {
        let mut b = binding();
        let mut other = provider();
        other.engine = "d".repeat(64);
        assert!(!b.at(&other, &b.name, 100));
        assert!(!b.at(&b.provider, "sandbox-012345abcdee", 100));
        for now in [99, 120, 121, u64::MAX] {
            assert!(!b.at(&b.provider, &b.name, now));
        }
        assert!(b.at(&b.provider, &b.name, 100));
        assert!(b.at(&b.provider, &b.name, 119));
        b.expires_at = 10;
        assert!(!b.at(&b.provider, &b.name, 0));
        b.expires_at = MAX;
        assert!(b.at(&b.provider, &b.name, MAX - 1));
        b.expires_at = u64::MAX;
        assert!(!b.at(&b.provider, &b.name, u64::MAX - 1));
    }

    #[test]
    fn only_start_advances_exactly_one_generation() {
        let mut prior = binding();
        let mut next = prior.clone();
        assert!(next.follows(&prior, false));
        assert!(!next.follows(&prior, true));
        next.generation += 1;
        assert!(next.follows(&prior, true));
        assert!(!next.follows(&prior, false));
        next.generation += 1;
        assert!(!next.follows(&prior, true));
        prior.generation = MAX - 1;
        next.generation = MAX;
        assert!(next.follows(&prior, true));
        for (from, to) in [(0, 1), (MAX, MAX + 1), (u64::MAX, 0), (u64::MAX, 1)] {
            prior.generation = from;
            next.generation = to;
            assert!(!next.follows(&prior, true));
        }
    }

    #[test]
    fn changes_to_the_binding_break_continuity_and_proof() {
        let expected = binding();
        let mut report = removal();
        assert!(report.proves(&expected));
        for (path, change) in [
            ("/provider/engine", json!("d".repeat(64))),
            ("/allocation", json!("f".repeat(32))),
            ("/cell_id", json!(format!("c-{}", "a".repeat(32)))),
            ("/name", json!("sandbox-abcdef012345")),
            ("/expires_at", json!(121)),
            ("/max_run_seconds", json!(16)),
        ] {
            let mut altered = json!(expected);
            *altered.pointer_mut(path).unwrap() = change;
            report.binding = Binding::parse(&encode(&altered)).unwrap();
            assert!(!report.proves(&expected), "{path}");
            assert!(!report.binding.follows(&expected, false), "{path}");
            report.binding.generation += 1;
            assert!(!report.binding.follows(&expected, true), "{path}");
        }
        report.binding = expected.clone();
        report.binding.generation += 1;
        assert!(!report.proves(&expected));
    }

    #[test]
    fn incomplete_removal_parses_but_cannot_prove_cleanup() {
        for field in [
            "processes_removed",
            "mounts_removed",
            "disk_removed",
            "unit_removed",
            "network_removed",
        ] {
            let mut input = json!(removal());
            input[field] = json!(false);
            let report = Removal::parse(&encode(&input)).unwrap();
            assert!(!report.proves(&binding()), "{field}");
        }
        let mut invalid = removal();
        invalid.binding.provider.limits.reserved_mib -= 1;
        assert!(!invalid.proves(&invalid.binding));
        assert!(Removal::parse(&encode(&invalid)).is_none());
    }
}
