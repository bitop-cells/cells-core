//! Exhaust every combination of support, admission and three resource boundaries.
//! Compare with resource subtraction, independent of plan's rejection list.
use cells_core::{CellSpec, Host, Isolation, Resources, plan};

#[test]
fn placement_matches_budget_and_is_independent_of_input_order() {
    let spec: CellSpec = serde_json::from_str(include_str!("../examples/cell.json")).unwrap();
    let r = spec.resources;
    for accepting in [false, true] {
        for microvm in [false, true] {
            for cpu in [0, r.vcpu - 1, r.vcpu, r.vcpu + 1, u32::MAX] {
                for ram in [
                    0,
                    r.memory_mib - 1,
                    r.memory_mib,
                    r.memory_mib + 1,
                    u32::MAX,
                ] {
                    for disk in [
                        0,
                        r.scratch_gib - 1,
                        r.scratch_gib,
                        r.scratch_gib + 1,
                        u32::MAX,
                    ] {
                        let available = Resources {
                            vcpu: cpu,
                            memory_mib: ram,
                            scratch_gib: disk,
                        };
                        let candidate = Host {
                            id: "a".into(),
                            accepting,
                            available,
                            supports: vec![if microvm {
                                Isolation::Microvm
                            } else {
                                Isolation::Container
                            }],
                        };
                        let fallback = Host {
                            id: "b".into(),
                            accepting: true,
                            supports: vec![Isolation::Microvm],
                            available: r,
                        };
                        let fits = accepting && microvm && available.checked_sub(r).is_some();
                        let mut hosts = [candidate, fallback];
                        for _ in 0..2 {
                            let result = plan(&spec, &hosts).unwrap();
                            assert_eq!(
                                result.proposed_host,
                                Some(if fits { "a" } else { "b" }),
                                "{hosts:?}"
                            );
                            assert_eq!(result.evaluations[0].reasons.is_empty(), fits, "{hosts:?}");
                            hosts.reverse();
                        }
                    }
                }
            }
        }
    }
}
