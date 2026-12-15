#![cfg(feature = "gpu-eval")]
//! End-to-end planner evaluation tests for RC61 GPU placements and additional providers.
//! Verifies JSON contract parsing, discrete 1:1 GPU accounting, isolation boundaries,
//! pool reservation rules, overhead accounting, cost ranking, and input-order determinism.

use cells_core::{
    Isolation, Resources,
    gpu::{
        AcceleratorKind, AcceleratorVendor, DeviceInventory, DeviceRequirement, GpuCellSpec,
        GpuHost, PoolPolicy, ProviderCapability, ProviderClass, RejectionReason,
        evaluate_placement,
    },
};

fn heterogeneous_fleet_json() -> &'static str {
    r#"[
        {
            "id": "coder-01",
            "accepting": true,
            "available": {"vcpu": 8, "memory_mib": 16384, "scratch_gib": 120},
            "gpu_pool_reserved": false,
            "providers": [
                {
                    "provider_id": "firecracker-kvm",
                    "class": "kvm_microvm",
                    "version": "1.5.0",
                    "supported_isolation": ["microvm"],
                    "verified": true,
                    "supports_devices": false,
                    "overhead": {"vcpu": 0, "memory_mib": 256, "scratch_gib": 1},
                    "cost_units_per_hour": 100,
                    "device_cost_units_per_hour": 0,
                    "max_lease_seconds": 7200
                }
            ],
            "devices": []
        },
        {
            "id": "oci-01",
            "accepting": true,
            "available": {"vcpu": 16, "memory_mib": 32768, "scratch_gib": 200},
            "gpu_pool_reserved": false,
            "providers": [
                {
                    "provider_id": "runc-oci",
                    "class": "oci_container",
                    "version": "1.2.0",
                    "supported_isolation": ["container"],
                    "verified": true,
                    "supports_devices": false,
                    "overhead": {"vcpu": 0, "memory_mib": 64, "scratch_gib": 0},
                    "cost_units_per_hour": 40,
                    "device_cost_units_per_hour": 0,
                    "max_lease_seconds": 3600
                }
            ],
            "devices": []
        },
        {
            "id": "gpu-local-01",
            "accepting": true,
            "available": {"vcpu": 16, "memory_mib": 65536, "scratch_gib": 300},
            "gpu_pool_reserved": true,
            "providers": [
                {
                    "provider_id": "vfio-gpu-kvm",
                    "class": "gpu_passthrough",
                    "version": "2.3.1",
                    "supported_isolation": ["microvm"],
                    "verified": true,
                    "supports_devices": true,
                    "overhead": {"vcpu": 1, "memory_mib": 512, "scratch_gib": 2},
                    "cost_units_per_hour": 250,
                    "device_cost_units_per_hour": 1800,
                    "max_lease_seconds": 14400
                }
            ],
            "devices": [
                {
                    "kind": {"vendor": "nvidia", "profile": "l40s-48g", "vram_mib": 49152},
                    "total_units": 2,
                    "allocated_units": 1,
                    "driver_version": "550.90.07",
                    "verified": true,
                    "passthrough_ready": true
                }
            ]
        },
        {
            "id": "remote-gpu-01",
            "accepting": true,
            "available": {"vcpu": 32, "memory_mib": 131072, "scratch_gib": 500},
            "gpu_pool_reserved": true,
            "providers": [
                {
                    "provider_id": "cloud-h100-v1",
                    "class": "remote_provider",
                    "version": "3.0.0",
                    "supported_isolation": ["microvm"],
                    "verified": true,
                    "supports_devices": true,
                    "overhead": {"vcpu": 1, "memory_mib": 1024, "scratch_gib": 4},
                    "cost_units_per_hour": 400,
                    "device_cost_units_per_hour": 3200,
                    "max_lease_seconds": 28800
                }
            ],
            "devices": [
                {
                    "kind": {"vendor": "nvidia", "profile": "h100-80g", "vram_mib": 81920},
                    "total_units": 4,
                    "allocated_units": 0,
                    "driver_version": "560.35.03",
                    "verified": true,
                    "passthrough_ready": true
                }
            ]
        }
    ]"#
}

#[test]
fn json_planner_places_gpu_microvm_and_is_independent_of_fleet_order() {
    let spec_json = r#"{
        "name": "inference-01",
        "isolation": "microvm",
        "resources": {"vcpu": 4, "memory_mib": 16384, "scratch_gib": 40},
        "lease_seconds": 1800,
        "device": {
            "vendor": "nvidia",
            "profile": "l40s-48g",
            "count": 1,
            "min_vram_mib": 49152,
            "min_driver_version": "550.54.14",
            "exclusive": true
        },
        "required_provider_class": null,
        "min_provider_version": "2.0.0",
        "policy": {
            "allow_cpu_on_gpu_pool": false,
            "allow_remote_provider": false,
            "allowed_classes": ["kvm_microvm", "gpu_passthrough"]
        }
    }"#;

    let spec = GpuCellSpec::parse(spec_json.as_bytes()).unwrap();
    let mut fleet = GpuHost::parse_fleet(heterogeneous_fleet_json().as_bytes()).unwrap();

    let first = evaluate_placement(&spec, &fleet).unwrap();
    fleet.reverse();
    let reversed = evaluate_placement(&spec, &fleet).unwrap();
    assert_eq!(
        first, reversed,
        "placement must be independent of host order"
    );

    let selected = first.selected.expect("local L40S host must be selected");
    assert_eq!(selected.host, "gpu-local-01");
    assert_eq!(selected.provider_id, "vfio-gpu-kvm");
    assert_eq!(selected.provider_class, ProviderClass::GpuPassthrough);
    assert_eq!(selected.provider_version, "2.3.1");
    assert_eq!(selected.isolation, Isolation::Microvm);
    assert_eq!(selected.reserved_devices, 1);
    assert_eq!(
        selected.effective_cost,
        Resources {
            vcpu: 5,
            memory_mib: 16_896,
            scratch_gib: 42,
        }
    );
    // 1800s (0.5h) * (250 + 1800) = 1025 cost units.
    assert_eq!(selected.estimated_cost_units, 1025);

    // Every rejected host must carry explicit reasons.
    let by_host = |id: &str| {
        first
            .evaluations
            .iter()
            .find(|e| e.host == id)
            .unwrap()
            .reasons
            .clone()
    };
    assert!(by_host("coder-01").contains(&RejectionReason::NoGpuInventory));
    assert!(by_host("oci-01").contains(&RejectionReason::ProviderIsolationMismatch));
    assert!(by_host("remote-gpu-01").contains(&RejectionReason::RemoteProviderNotAllowed));
}

#[test]
fn local_provider_is_preferred_over_remote_when_both_are_permitted() {
    let mut fleet = GpuHost::parse_fleet(heterogeneous_fleet_json().as_bytes()).unwrap();
    // Request any NVIDIA GPU >= 48 GiB without pinning profile, allowing remote provider too.
    let spec = GpuCellSpec {
        name: "eval-gpu".into(),
        isolation: Isolation::Microvm,
        resources: Resources {
            vcpu: 4,
            memory_mib: 8192,
            scratch_gib: 20,
        },
        lease_seconds: 3600,
        device: Some(DeviceRequirement {
            vendor: AcceleratorVendor::Nvidia,
            profile: None,
            count: 1,
            min_vram_mib: 49_152,
            min_driver_version: Some("550.0.0".into()),
            exclusive: true,
        }),
        required_provider_class: None,
        min_provider_version: None,
        policy: PoolPolicy {
            allow_cpu_on_gpu_pool: false,
            allow_remote_provider: true,
            allowed_classes: vec![ProviderClass::GpuPassthrough, ProviderClass::RemoteProvider],
        },
    };

    let plan = evaluate_placement(&spec, &fleet).unwrap();
    assert_eq!(plan.selected.as_ref().unwrap().host, "gpu-local-01");

    // Once the local GPU unit is exhausted (2/2 allocated), placement spills over
    // to the explicitly opted-in remote H100 provider with exact version binding.
    fleet
        .iter_mut()
        .find(|h| h.id == "gpu-local-01")
        .unwrap()
        .devices[0]
        .allocated_units = 2;
    let spillover = evaluate_placement(&spec, &fleet).unwrap();
    let remote = spillover
        .selected
        .expect("remote H100 admits when opted in");
    assert_eq!(remote.host, "remote-gpu-01");
    assert_eq!(remote.provider_id, "cloud-h100-v1");
    assert_eq!(remote.provider_class, ProviderClass::RemoteProvider);
    assert_eq!(remote.provider_version, "3.0.0");
    assert_eq!(remote.accelerator.unwrap().profile, "h100-80g");
    assert_eq!(remote.estimated_cost_units, 3600);
}

#[test]
fn exhaustive_discrete_gpu_unit_boundaries_prevent_oversubscription() {
    for total in 1..=4u32 {
        for allocated in 0..=total {
            for requested in 1..=4u32 {
                let host = GpuHost {
                    id: "gpu-bound".into(),
                    accepting: true,
                    available: Resources {
                        vcpu: 32,
                        memory_mib: 131_072,
                        scratch_gib: 500,
                    },
                    gpu_pool_reserved: true,
                    providers: vec![ProviderCapability {
                        provider_id: "vfio-kvm".into(),
                        class: ProviderClass::GpuPassthrough,
                        version: "2.0.0".into(),
                        supported_isolation: vec![Isolation::Microvm],
                        verified: true,
                        supports_devices: true,
                        overhead: Resources {
                            vcpu: 1,
                            memory_mib: 512,
                            scratch_gib: 2,
                        },
                        cost_units_per_hour: 100,
                        device_cost_units_per_hour: 1000,
                        max_lease_seconds: 3600,
                    }],
                    devices: vec![DeviceInventory {
                        kind: AcceleratorKind {
                            vendor: AcceleratorVendor::Amd,
                            profile: "mi300x-192g".into(),
                            vram_mib: 196_608,
                        },
                        total_units: total,
                        allocated_units: allocated,
                        driver_version: Some("6.2.0".into()),
                        verified: true,
                        passthrough_ready: true,
                    }],
                };
                let spec = GpuCellSpec {
                    name: "sweep".into(),
                    isolation: Isolation::Microvm,
                    resources: Resources {
                        vcpu: 2,
                        memory_mib: 4096,
                        scratch_gib: 16,
                    },
                    lease_seconds: 3600,
                    device: Some(DeviceRequirement {
                        vendor: AcceleratorVendor::Amd,
                        profile: Some("mi300x-192g".into()),
                        count: requested,
                        min_vram_mib: 196_608,
                        min_driver_version: Some("6.2.0".into()),
                        exclusive: true,
                    }),
                    required_provider_class: None,
                    min_provider_version: None,
                    policy: PoolPolicy::default(),
                };
                let expected_admit = (total - allocated) >= requested;
                let plan = evaluate_placement(&spec, &[host]).unwrap();
                assert_eq!(
                    plan.selected.is_some(),
                    expected_admit,
                    "total={total} allocated={allocated} requested={requested}"
                );
                if expected_admit {
                    assert_eq!(plan.selected.unwrap().reserved_devices, requested);
                } else {
                    assert!(
                        plan.evaluations[0]
                            .reasons
                            .contains(&RejectionReason::InsufficientDeviceUnits)
                    );
                }
            }
        }
    }
}
