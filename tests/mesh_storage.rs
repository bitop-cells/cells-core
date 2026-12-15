#![cfg(feature = "mesh-storage")]
//! Integration tests for RC76 (WireGuard multi-region node mesh, region/zone
//! placement & direct project routing) and RC77 (portable S3/RustFS encrypted
//! snapshot manifests & cross-host restore planning).

use cells_core::mesh_storage::{
    DirectedRule, MeshError, MeshNode, ObjectStoreTarget, PlacementPreference, PlacementTier,
    PortableSnapshotManifest, ProjectRouteSpec, RouteTransport, plan_cross_host_restore,
    plan_cross_host_restore_from_target, plan_project_routing, render_wg_peer_config,
    select_mesh_host,
};
use std::collections::BTreeMap;

const GIB: u64 = 1024 * 1024 * 1024;

fn wg_pubkey(tag: &str) -> String {
    // 42 valid base64 chars + 'A' (canonical zeroed trailing 2 bits) + '='
    let base = format!("{tag}ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789");
    format!("{}A=", &base[..42])
}

#[allow(clippy::too_many_arguments)]
fn make_node(
    host: &str,
    region: &str,
    zone: &str,
    pool: &str,
    mesh_ip: &str,
    endpoint: Option<&str>,
    direct_udp_reachable: bool,
    accepting: bool,
    vcpu: u32,
    mem_mib: u32,
    disk_gib: u32,
    rtts: &[(&str, u32)],
) -> MeshNode {
    MeshNode {
        host: host.into(),
        region: region.into(),
        zone: zone.into(),
        pool: pool.into(),
        mesh_ip: mesh_ip.into(),
        wg_pubkey: wg_pubkey(&host.replace('-', "")),
        wg_endpoint: endpoint.map(Into::into),
        direct_udp_reachable,
        accepting,
        available_vcpu: vcpu,
        available_memory_mib: mem_mib,
        available_disk_gib: disk_gib,
        rtt_by_region: rtts.iter().map(|(k, v)| ((*k).into(), *v)).collect(),
    }
}

fn multi_region_fleet() -> Vec<MeshNode> {
    vec![
        make_node(
            "us-east-01",
            "us-east-1",
            "us-east-1a",
            "general",
            "10.200.1.1",
            Some("198.51.100.11:51820"),
            true,
            true,
            8,
            16384,
            200,
            &[("us-east-1", 1), ("eu-west-1", 78), ("ap-south-1", 185)],
        ),
        make_node(
            "us-east-02",
            "us-east-1",
            "us-east-1b",
            "general",
            "10.200.1.2",
            Some("198.51.100.12:51820"),
            true,
            true,
            16,
            32768,
            500,
            &[("us-east-1", 4), ("eu-west-1", 80), ("ap-south-1", 190)],
        ),
        make_node(
            "us-east-03",
            "us-east-1",
            "us-east-1c",
            "general",
            "10.200.1.3",
            Some("198.51.100.13:51820"),
            true,
            true,
            16,
            32768,
            500,
            &[("us-east-1", 2), ("eu-west-1", 79), ("ap-south-1", 188)],
        ),
        make_node(
            "eu-west-01",
            "eu-west-1",
            "eu-west-1a",
            "general",
            "10.200.2.1",
            Some("203.0.113.21:51820"),
            true,
            true,
            16,
            32768,
            500,
            &[("us-east-1", 76), ("eu-west-1", 1), ("ap-south-1", 115)],
        ),
        make_node(
            "ap-south-01",
            "ap-south-1",
            "ap-south-1a",
            "storage",
            "10.200.3.1",
            Some("203.0.113.31:51820"),
            true,
            true,
            16,
            32768,
            1000,
            &[("us-east-1", 185), ("eu-west-1", 115), ("ap-south-1", 1)],
        ),
    ]
}

#[test]
fn multi_region_placement_affinity_progression() {
    let mut fleet = multi_region_fleet();

    // 1. Co-location preferred when peer host has sufficient capacity.
    let pref = PlacementPreference {
        required_region: None,
        required_zone: None,
        required_pool: Some("general".into()),
        co_locate_with_host: Some("us-east-01".into()),
        prefer_same_region: true,
        min_vcpu: 4,
        min_memory_mib: 8192,
        min_disk_gib: 50,
    };
    let decision = select_mesh_host(&fleet, &pref).unwrap();
    assert_eq!(decision.host, "us-east-01");
    assert_eq!(decision.tier, PlacementTier::CoLocated);
    assert_eq!(decision.estimated_rtt_ms, Some(0));

    // 2. When co-location peer lacks capacity, fall back to lowest-RTT same-region host
    //    (us-east-03 has 2ms vs us-east-02's 4ms).
    let larger_pref = PlacementPreference {
        min_vcpu: 12,
        ..pref.clone()
    };
    let decision = select_mesh_host(&fleet, &larger_pref).unwrap();
    assert_eq!(decision.host, "us-east-03");
    assert_eq!(decision.region, "us-east-1");
    assert_eq!(decision.tier, PlacementTier::SameRegion);
    assert_eq!(decision.estimated_rtt_ms, Some(2));

    // 3. When all same-region hosts are unavailable/draining, fall back to lowest-RTT
    //    healthy cross-region host (eu-west-01 at 76ms beats ap-south-01 at 185ms).
    for node in &mut fleet {
        if node.region == "us-east-1" {
            node.accepting = false;
        }
    }
    let any_pool_pref = PlacementPreference {
        required_pool: None,
        ..pref.clone()
    };
    let decision = select_mesh_host(&fleet, &any_pool_pref).unwrap();
    assert_eq!(decision.host, "eu-west-01");
    assert_eq!(decision.region, "eu-west-1");
    assert_eq!(decision.tier, PlacementTier::CrossRegion);
    assert_eq!(decision.estimated_rtt_ms, Some(76));

    // 4. Hard required_region constraint refuses placement rather than escaping region.
    let pinned_pref = PlacementPreference {
        required_region: Some("us-east-1".into()),
        required_zone: None,
        required_pool: None,
        co_locate_with_host: None,
        prefer_same_region: true,
        min_vcpu: 1,
        min_memory_mib: 512,
        min_disk_gib: 10,
    };
    assert!(matches!(
        select_mesh_host(&fleet, &pinned_pref).unwrap_err(),
        MeshError::NoEligibleHost { .. }
    ));

    // Unmatched region string also refuses placement.
    let missing_region = PlacementPreference {
        required_region: Some("sa-east-1".into()),
        ..pinned_pref
    };
    assert!(matches!(
        select_mesh_host(&fleet, &missing_region).unwrap_err(),
        MeshError::NoEligibleHost { .. }
    ));
}

#[test]
fn placement_tie_breaking_is_order_independent() {
    let mut nodes = vec![
        make_node(
            "zeta-01",
            "eu-west-1",
            "eu-west-1a",
            "general",
            "10.200.9.3",
            Some("203.0.113.93:51820"),
            true,
            true,
            8,
            16384,
            100,
            &[("eu-west-1", 3)],
        ),
        make_node(
            "alpha-01",
            "eu-west-1",
            "eu-west-1b",
            "general",
            "10.200.9.1",
            Some("203.0.113.91:51820"),
            true,
            true,
            8,
            16384,
            100,
            &[("eu-west-1", 3)],
        ),
        make_node(
            "mid-01",
            "eu-west-1",
            "eu-west-1c",
            "general",
            "10.200.9.2",
            Some("203.0.113.92:51820"),
            true,
            true,
            8,
            16384,
            100,
            &[("eu-west-1", 3)],
        ),
    ];

    let pref = PlacementPreference {
        required_region: Some("eu-west-1".into()),
        required_zone: None,
        required_pool: None,
        co_locate_with_host: None,
        prefer_same_region: true,
        min_vcpu: 2,
        min_memory_mib: 1024,
        min_disk_gib: 20,
    };

    let d1 = select_mesh_host(&nodes, &pref).unwrap();
    nodes.reverse();
    let d2 = select_mesh_host(&nodes, &pref).unwrap();
    assert_eq!(d1, d2);
    assert_eq!(d1.host, "alpha-01");
}

#[test]
fn five_cell_arr_project_routing_mixes_loopback_wireguard_and_nat_relay() {
    // 3 hosts across 2 regions:
    // - media-us-1 (us-east-1, direct UDP): sonarr, radarr
    // - media-eu-1 (eu-west-1, direct UDP): prowlarr, jellyfin
    // - edge-nat-1 (us-east-1, NAT-blocked / no endpoint): downloader
    let nodes = vec![
        make_node(
            "media-us-1",
            "us-east-1",
            "us-east-1a",
            "media",
            "10.200.10.1",
            Some("198.51.100.101:51820"),
            true,
            true,
            16,
            32768,
            500,
            &[("us-east-1", 1), ("eu-west-1", 75)],
        ),
        make_node(
            "media-eu-1",
            "eu-west-1",
            "eu-west-1a",
            "media",
            "fd00:200:10::2",
            Some("[2001:db8:10::2]:51820"),
            true,
            true,
            16,
            32768,
            500,
            &[("us-east-1", 75), ("eu-west-1", 1)],
        ),
        make_node(
            "edge-nat-1",
            "us-east-1",
            "us-east-1b",
            "edge",
            "10.200.10.3",
            None,
            false,
            true,
            8,
            16384,
            500,
            &[("us-east-1", 6), ("eu-west-1", 82)],
        ),
    ];

    let spec = ProjectRouteSpec {
        project_id: "arr-stack".into(),
        member_hosts: BTreeMap::from([
            ("sonarr".into(), "media-us-1".into()),
            ("radarr".into(), "media-us-1".into()),
            ("prowlarr".into(), "media-eu-1".into()),
            ("jellyfin".into(), "media-eu-1".into()),
            ("downloader".into(), "edge-nat-1".into()),
        ]),
        rules: vec![
            // Same-host loopback on media-us-1
            DirectedRule {
                from_cell: "sonarr".into(),
                to_cell: "radarr".into(),
                port: 7878,
            },
            // Same-host loopback on media-eu-1
            DirectedRule {
                from_cell: "jellyfin".into(),
                to_cell: "prowlarr".into(),
                port: 9696,
            },
            // Cross-region direct WireGuard (media-us-1 -> media-eu-1)
            DirectedRule {
                from_cell: "sonarr".into(),
                to_cell: "prowlarr".into(),
                port: 9696,
            },
            DirectedRule {
                from_cell: "radarr".into(),
                to_cell: "prowlarr".into(),
                port: 9696,
            },
            DirectedRule {
                from_cell: "sonarr".into(),
                to_cell: "jellyfin".into(),
                port: 8096,
            },
            DirectedRule {
                from_cell: "radarr".into(),
                to_cell: "jellyfin".into(),
                port: 8096,
            },
            // NAT-blocked destination -> ControllerRelayFallback
            DirectedRule {
                from_cell: "sonarr".into(),
                to_cell: "downloader".into(),
                port: 8080,
            },
            DirectedRule {
                from_cell: "radarr".into(),
                to_cell: "downloader".into(),
                port: 8080,
            },
            // NAT-blocked source -> ControllerRelayFallback
            DirectedRule {
                from_cell: "downloader".into(),
                to_cell: "prowlarr".into(),
                port: 9696,
            },
        ],
    };

    let routes = plan_project_routing(&nodes, &spec).unwrap();
    assert_eq!(routes.len(), 9);

    // Determinism under reversed rules and reversed nodes.
    let mut rev_nodes = nodes.clone();
    rev_nodes.reverse();
    let mut rev_spec = spec.clone();
    rev_spec.rules.reverse();
    assert_eq!(plan_project_routing(&rev_nodes, &rev_spec).unwrap(), routes);

    let find = |from: &str, to: &str, port: u16| {
        routes
            .iter()
            .find(|r| r.from_cell == from && r.to_cell == to && r.port == port)
            .expect("route must exist")
    };

    assert_eq!(
        find("sonarr", "radarr", 7878).transport,
        RouteTransport::LocalLoopback
    );
    assert_eq!(
        find("jellyfin", "prowlarr", 9696).transport,
        RouteTransport::LocalLoopback
    );

    assert_eq!(
        find("sonarr", "prowlarr", 9696).transport,
        RouteTransport::DirectWireGuard {
            src_mesh_ip: "10.200.10.1".into(),
            dst_mesh_ip: "fd00:200:10::2".into(),
            dst_pubkey: wg_pubkey("mediaeu1"),
            dst_endpoint: "[2001:db8:10::2]:51820".into(),
        }
    );
    assert_eq!(
        find("radarr", "jellyfin", 8096).transport,
        RouteTransport::DirectWireGuard {
            src_mesh_ip: "10.200.10.1".into(),
            dst_mesh_ip: "fd00:200:10::2".into(),
            dst_pubkey: wg_pubkey("mediaeu1"),
            dst_endpoint: "[2001:db8:10::2]:51820".into(),
        }
    );

    assert!(matches!(
        &find("sonarr", "downloader", 8080).transport,
        RouteTransport::ControllerRelayFallback { reason } if reason.contains("edge-nat-1")
    ));
    assert!(matches!(
        &find("downloader", "prowlarr", 9696).transport,
        RouteTransport::ControllerRelayFallback { reason } if reason.contains("edge-nat-1")
    ));

    // Verify WireGuard peer config rendering for media-us-1
    let wg_cfg = render_wg_peer_config("media-us-1", &nodes).unwrap();
    assert!(!wg_cfg.contains("PrivateKey"));
    assert!(!wg_cfg.contains("PresharedKey"));
    assert!(!wg_cfg.contains("[Interface]"));
    assert!(!wg_cfg.contains("media-us-1"));
    // NAT peer has /32 AllowedIPs and PersistentKeepalive=25, but no Endpoint
    assert!(wg_cfg.contains("AllowedIPs = 10.200.10.3/32\nPersistentKeepalive = 25"));
    // IPv6 direct peer has /128 AllowedIPs, Endpoint, and PersistentKeepalive=25
    assert!(wg_cfg.contains(
        "AllowedIPs = fd00:200:10::2/128\nEndpoint = [2001:db8:10::2]:51820\nPersistentKeepalive = 25"
    ));
}

#[test]
fn project_routing_rejects_invalid_rules() {
    let nodes = multi_region_fleet();
    let base_members = BTreeMap::from([
        ("svc-a".into(), "us-east-01".into()),
        ("svc-b".into(), "eu-west-01".into()),
    ]);

    // Self-route rejected
    let self_spec = ProjectRouteSpec {
        project_id: "proj-1".into(),
        member_hosts: base_members.clone(),
        rules: vec![DirectedRule {
            from_cell: "svc-a".into(),
            to_cell: "svc-a".into(),
            port: 8080,
        }],
    };
    assert_eq!(
        plan_project_routing(&nodes, &self_spec).unwrap_err(),
        MeshError::SelfRoute {
            cell_id: "svc-a".into()
        }
    );

    // Reserved package proxy port 3128 rejected
    let proxy_port_spec = ProjectRouteSpec {
        project_id: "proj-1".into(),
        member_hosts: base_members.clone(),
        rules: vec![DirectedRule {
            from_cell: "svc-a".into(),
            to_cell: "svc-b".into(),
            port: 3128,
        }],
    };
    assert_eq!(
        plan_project_routing(&nodes, &proxy_port_spec).unwrap_err(),
        MeshError::InvalidPort { port: 3128 }
    );

    // Duplicate rule rejected
    let dup_spec = ProjectRouteSpec {
        project_id: "proj-1".into(),
        member_hosts: base_members,
        rules: vec![
            DirectedRule {
                from_cell: "svc-a".into(),
                to_cell: "svc-b".into(),
                port: 8080,
            },
            DirectedRule {
                from_cell: "svc-a".into(),
                to_cell: "svc-b".into(),
                port: 8080,
            },
        ],
    };
    assert_eq!(
        plan_project_routing(&nodes, &dup_spec).unwrap_err(),
        MeshError::DuplicateRule {
            from_cell: "svc-a".into(),
            to_cell: "svc-b".into(),
            port: 8080,
        }
    );
}

#[test]
fn portable_snapshot_manifest_validation_and_cross_region_restore() {
    let target = ObjectStoreTarget {
        bucket: "cells-snapshots-eu".into(),
        prefix: "prod/microvm".into(),
        endpoint_url: "https://rustfs.cells.internal:9000".into(),
        region: "eu-west-1".into(),
        path_style: true,
    };
    target.validate().unwrap();

    let plain_sha = "1".repeat(64);
    let cipher_sha = "2".repeat(64);
    let object_key = target
        .object_key_for("s-media-snap-01", &cipher_sha)
        .unwrap();
    assert_eq!(
        object_key,
        format!("prod/microvm/s-media-snap-01/{cipher_sha}.enc")
    );

    let manifest = PortableSnapshotManifest {
        version: 1,
        snapshot_id: "s-media-snap-01".into(),
        owner: "team-media".into(),
        source_host: "us-east-01".into(),
        source_region: "us-east-1".into(),
        arch: "amd64".into(),
        runtime: "microvm".into(),
        plaintext_bytes: 8 * GIB,
        ciphertext_bytes: 3 * GIB,
        plaintext_sha256: plain_sha.clone(),
        ciphertext_sha256: cipher_sha.clone(),
        cipher: "aes-256-gcm".into(),
        key_id: "kms:cells/prod/snapshot-kek-2026".into(),
        object_key: object_key.clone(),
        created_at: 1_765_000_000,
        signature_ed25519: "f".repeat(128),
    };

    // Valid cross-region restore onto eu-west-01 with exact disk fit (8 GiB).
    let plan = plan_cross_host_restore_from_target(
        &target,
        &manifest,
        "eu-west-01",
        "amd64",
        "microvm",
        8,
    )
    .unwrap();
    assert!(plan.cross_host);
    assert_eq!(plan.source_host, "us-east-01");
    assert_eq!(plan.target_host, "eu-west-01");
    assert_eq!(plan.required_disk_gib, 8);
    assert_eq!(plan.object_key, object_key);
    assert_eq!(plan.expected_ciphertext_sha256, cipher_sha);
    assert_eq!(plan.expected_plaintext_sha256, plain_sha);

    // Same-host restore reports cross_host = false.
    let same_host =
        plan_cross_host_restore(&manifest, "us-east-01", "amd64", "microvm", 16).unwrap();
    assert!(!same_host.cross_host);

    // Arch mismatch refused loudly.
    assert_eq!(
        plan_cross_host_restore(&manifest, "eu-arm-01", "arm64", "microvm", 32).unwrap_err(),
        MeshError::ArchMismatch {
            source: "amd64".into(),
            target: "arm64".into(),
        }
    );

    // Runtime mismatch (microvm -> container) refused loudly.
    assert_eq!(
        plan_cross_host_restore(&manifest, "eu-oci-01", "amd64", "container", 32).unwrap_err(),
        MeshError::RuntimeMismatch {
            source: "microvm".into(),
            target: "container".into(),
        }
    );

    // Insufficient disk space refused.
    assert_eq!(
        plan_cross_host_restore(&manifest, "eu-west-01", "amd64", "microvm", 7).unwrap_err(),
        MeshError::InsufficientDiskSpace {
            required_gib: 8,
            available_gib: 7,
        }
    );
}

#[test]
fn portable_snapshot_tamper_and_secret_leak_refusals() {
    let target = ObjectStoreTarget {
        bucket: "cells-snapshots-prod".into(),
        prefix: "prod/snaps".into(),
        endpoint_url: "https://s3.us-east-1.amazonaws.com".into(),
        region: "us-east-1".into(),
        path_style: false,
    };

    let cipher_sha = "e".repeat(64);
    let base = PortableSnapshotManifest {
        version: 1,
        snapshot_id: "snap-01".into(),
        owner: "alice".into(),
        source_host: "us-east-01".into(),
        source_region: "us-east-1".into(),
        arch: "arm64".into(),
        runtime: "container".into(),
        plaintext_bytes: GIB + 1, // rounds up to 2 GiB
        ciphertext_bytes: GIB,
        plaintext_sha256: "d".repeat(64),
        ciphertext_sha256: cipher_sha.clone(),
        cipher: "aes-256-gcm".into(),
        key_id: "vault/transit/cells-snap-v2".into(),
        object_key: format!("prod/snaps/snap-01/{cipher_sha}.enc"),
        created_at: 1_765_000_123,
        signature_ed25519: "9".repeat(128),
    };
    assert_eq!(base.required_disk_gib(), 2);

    // 1. Tampered object key hash mismatch
    let mut bad_key = base.clone();
    bad_key.object_key = format!("prod/snaps/snap-01/{}.enc", "a".repeat(64));
    assert!(matches!(
        plan_cross_host_restore(&bad_key, "eu-west-01", "arm64", "container", 10).unwrap_err(),
        MeshError::ObjectKeyMismatch { .. }
    ));

    // 2. Prefix mismatch against ObjectStoreTarget
    let mut wrong_prefix = base.clone();
    wrong_prefix.object_key = format!("other/prefix/snap-01/{cipher_sha}.enc");
    assert!(matches!(
        plan_cross_host_restore_from_target(
            &target,
            &wrong_prefix,
            "eu-west-01",
            "arm64",
            "container",
            10,
        )
        .unwrap_err(),
        MeshError::ObjectKeyMismatch { .. }
    ));

    // 3. Path traversal in object_key prefix rejected
    let mut traversal = base.clone();
    traversal.object_key = format!("prod/../evil/snap-01/{cipher_sha}.enc");
    assert!(matches!(
        plan_cross_host_restore(&traversal, "eu-west-01", "arm64", "container", 10).unwrap_err(),
        MeshError::InvalidPrefix { .. }
    ));

    // 4. Raw key material in key_id rejected
    for raw_key in [
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "raw:00112233",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let mut leaked = base.clone();
        leaked.key_id = raw_key.into();
        assert!(
            matches!(
                plan_cross_host_restore(&leaked, "eu-west-01", "arm64", "container", 10)
                    .unwrap_err(),
                MeshError::InvalidKeyId { .. }
            ),
            "expected key_id '{raw_key}' to be rejected"
        );
    }

    // 5. Identical plaintext and ciphertext SHA-256 rejected
    let mut unencrypted = base.clone();
    unencrypted.plaintext_sha256 = unencrypted.ciphertext_sha256.clone();
    assert_eq!(
        plan_cross_host_restore(&unencrypted, "eu-west-01", "arm64", "container", 10).unwrap_err(),
        MeshError::IdenticalPlaintextAndCiphertextHash
    );

    // 6. All-zero signature rejected
    let mut zero_sig = base.clone();
    zero_sig.signature_ed25519 = "0".repeat(128);
    assert_eq!(
        plan_cross_host_restore(&zero_sig, "eu-west-01", "arm64", "container", 10).unwrap_err(),
        MeshError::InvalidSignature
    );

    // 7. Non-HTTPS endpoint rejected on ObjectStoreTarget
    let mut http_target = target.clone();
    http_target.endpoint_url = "http://rustfs.local:9000".into();
    assert!(matches!(
        http_target.validate().unwrap_err(),
        MeshError::InvalidEndpointUrl { .. }
    ));
}
