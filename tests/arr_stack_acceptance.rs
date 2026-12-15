#![cfg(feature = "service-stacks")]
//! Acceptance test suite for RC79 (shared multi-Cell RWX volumes) and RC81
//! (flexible egress, VPN gateway Cells, and realistic 6-service `*arr` media stack).

use cells_core::service_stacks::{
    EgressRule, GpuDeviceClass, GpuPassthroughRequest, GpuVendor, PortProtocol, RestartPolicy,
    ServiceRuntime, ServiceStackBlueprint, SharedStorageBackend, SharedVolumeSpec, StackError,
    StackService, VolumeAccessMode, VolumeAttachment, VpnGatewaySpec, VpnProtocol,
    validate_shared_attachments, validate_stack_blueprint,
};

fn pinned_digest(ch: char) -> String {
    format!("sha256:{}", std::iter::repeat_n(ch, 64).collect::<String>())
}

fn arr_media_stack_blueprint() -> ServiceStackBlueprint {
    let media_volume = SharedVolumeSpec {
        id: "vol-media-data".into(),
        name: "media-data".into(),
        project_id: "home-media".into(),
        owner: "homelab".into(),
        backend: SharedStorageBackend::VirtioFs,
        access_mode: VolumeAccessMode::ReadWriteMany,
        host_export_path: "/srv/cells/shared/home-media/data".into(),
        quota_gib: 8192,
        uid: 1000,
        gid: 1000,
        max_attachments: 8,
    };

    let gluetun_gateway = VpnGatewaySpec {
        cell_name: "gluetun-vpn".into(),
        provider_protocol: VpnProtocol::Wireguard,
        kill_switch: true,
        allowed_client_services: vec!["qbittorrent".into()],
        egress_rules: vec![
            EgressRule {
                protocol: PortProtocol::Udp,
                port_start: 51820,
                port_end: 51820,
                destinations: vec!["198.51.100.42/32".into(), "wg.mullvad.net".into()],
                block_private_cidrs: true,
            },
            EgressRule {
                protocol: PortProtocol::Tcp,
                port_start: 443,
                port_end: 443,
                destinations: vec!["api.mullvad.net".into()],
                block_private_cidrs: true,
            },
        ],
    };

    let data_mount = |cell_id: &str, service_name: &str, read_only: bool| VolumeAttachment {
        volume_id: "vol-media-data".into(),
        cell_id: cell_id.into(),
        service_name: service_name.into(),
        mount_path: "/data".into(),
        read_only,
        same_filesystem_group: Some("media-atomic".into()),
    };

    let services = vec![
        // 1. gluetun-vpn: WireGuard VPN gateway Cell with strict kill-switch
        StackService {
            name: "gluetun-vpn".into(),
            runtime: ServiceRuntime::Microvm,
            image_ref: "ghcr.io/qdm12/gluetun:v3.40.0".into(),
            digest: pinned_digest('1'),
            vcpu: 1,
            memory_mib: 512,
            disk_gib: 4,
            restart_policy: RestartPolicy::Always,
            mounts: vec![],
            vpn_gateway: None,
            exposed_port: None,
            ingress_hostname: None,
            gpu: None,
        },
        // 2. qbittorrent: routed strictly through gluetun-vpn, RW on /data
        StackService {
            name: "qbittorrent".into(),
            runtime: ServiceRuntime::Container,
            image_ref: "lscr.io/linuxserver/qbittorrent:5.0.3".into(),
            digest: pinned_digest('2'),
            vcpu: 2,
            memory_mib: 2048,
            disk_gib: 16,
            restart_policy: RestartPolicy::UnlessStopped,
            mounts: vec![data_mount("c-qbit-0001", "qbittorrent", false)],
            vpn_gateway: Some("gluetun-vpn".into()),
            exposed_port: Some(8080),
            ingress_hostname: Some("qbit.home.bitop.dev".into()),
            gpu: None,
        },
        // 3. sonarr: TV library manager, RW on /data for atomic moves/hardlinks
        StackService {
            name: "sonarr".into(),
            runtime: ServiceRuntime::Container,
            image_ref: "lscr.io/linuxserver/sonarr:4.0.12".into(),
            digest: pinned_digest('3'),
            vcpu: 2,
            memory_mib: 1024,
            disk_gib: 10,
            restart_policy: RestartPolicy::UnlessStopped,
            mounts: vec![data_mount("c-sonarr-0002", "sonarr", false)],
            vpn_gateway: None,
            exposed_port: Some(8989),
            ingress_hostname: Some("sonarr.home.bitop.dev".into()),
            gpu: None,
        },
        // 4. radarr: Movie library manager, RW on /data for atomic moves/hardlinks
        StackService {
            name: "radarr".into(),
            runtime: ServiceRuntime::Container,
            image_ref: "lscr.io/linuxserver/radarr:5.17.2".into(),
            digest: pinned_digest('4'),
            vcpu: 2,
            memory_mib: 1024,
            disk_gib: 10,
            restart_policy: RestartPolicy::UnlessStopped,
            mounts: vec![data_mount("c-radarr-0003", "radarr", false)],
            vpn_gateway: None,
            exposed_port: Some(7878),
            ingress_hostname: Some("radarr.home.bitop.dev".into()),
            gpu: None,
        },
        // 5. prowlarr: Indexer aggregator
        StackService {
            name: "prowlarr".into(),
            runtime: ServiceRuntime::Container,
            image_ref: "lscr.io/linuxserver/prowlarr:1.29.2".into(),
            digest: pinned_digest('5'),
            vcpu: 1,
            memory_mib: 512,
            disk_gib: 8,
            restart_policy: RestartPolicy::UnlessStopped,
            mounts: vec![data_mount("c-prowlarr-0004", "prowlarr", true)],
            vpn_gateway: None,
            exposed_port: Some(9696),
            ingress_hostname: Some("prowlarr.home.bitop.dev".into()),
            gpu: None,
        },
        // 6. jellyfin: Media server with Intel iGPU render node passthrough, RO on /data
        StackService {
            name: "jellyfin".into(),
            runtime: ServiceRuntime::Container,
            image_ref: "lscr.io/linuxserver/jellyfin:10.10.3".into(),
            digest: pinned_digest('6'),
            vcpu: 4,
            memory_mib: 4096,
            disk_gib: 32,
            restart_policy: RestartPolicy::UnlessStopped,
            mounts: vec![data_mount("c-jellyfin-0005", "jellyfin", true)],
            vpn_gateway: None,
            exposed_port: Some(8096),
            ingress_hostname: Some("jellyfin.home.bitop.dev".into()),
            gpu: Some(GpuPassthroughRequest {
                vendor: GpuVendor::Intel,
                device_class: GpuDeviceClass::IgpuRender,
                count: 1,
                exclusive: false,
            }),
        },
    ];

    ServiceStackBlueprint {
        project_name: "home-media".into(),
        owner: "homelab".into(),
        shared_volumes: vec![media_volume],
        vpn_gateways: vec![gluetun_gateway],
        services,
    }
}

#[test]
fn six_service_arr_media_stack_passes_acceptance_and_is_deterministic() {
    let blueprint = arr_media_stack_blueprint();
    let allowed_domains = ["*.home.bitop.dev"];

    // JSON round-trip via strict parser.
    let json = serde_json::to_vec(&blueprint).unwrap();
    let parsed = ServiceStackBlueprint::parse_json(&json).expect("blueprint JSON must round-trip");
    assert_eq!(parsed, blueprint);

    let report = validate_stack_blueprint(&parsed, &allowed_domains).unwrap();

    // Verify input-order independence (reversing services yields identical report).
    let mut reversed = blueprint.clone();
    reversed.services.reverse();
    let reversed_report = validate_stack_blueprint(&reversed, &allowed_domains).unwrap();
    assert_eq!(report, reversed_report);

    assert_eq!(report.project_name, "home-media");
    assert_eq!(report.owner, "homelab");
    assert_eq!(report.service_count, 6);

    // Shared RWX /data volume plan & atomic hardlink verification.
    assert_eq!(report.volume_plans.len(), 1);
    let media_plan = &report.volume_plans[0];
    assert_eq!(media_plan.volume_id, "vol-media-data");
    assert_eq!(media_plan.access_mode, VolumeAccessMode::ReadWriteMany);
    assert_eq!(media_plan.backend, SharedStorageBackend::VirtioFs);
    assert_eq!(media_plan.uid, 1000);
    assert_eq!(media_plan.gid, 1000);
    assert_eq!(media_plan.writer_count, 3); // qbittorrent, sonarr, radarr
    assert_eq!(media_plan.reader_count, 2); // prowlarr, jellyfin
    assert_eq!(media_plan.common_mount_root.as_deref(), Some("/data"));
    assert!(media_plan.atomic_hardlinks_guaranteed);

    assert_eq!(report.atomic_hardlink_groups.len(), 1);
    let group = &report.atomic_hardlink_groups[0];
    assert_eq!(group.group, "media-atomic");
    assert_eq!(group.common_mount_root.as_deref(), Some("/data"));
    assert!(group.atomic_moves_guaranteed);
    assert_eq!(
        group.services,
        vec!["jellyfin", "prowlarr", "qbittorrent", "radarr", "sonarr"]
    );

    // VPN gateway routing verification.
    assert_eq!(report.vpn_routes.len(), 1);
    let vpn_route = &report.vpn_routes[0];
    assert_eq!(vpn_route.client_service, "qbittorrent");
    assert_eq!(vpn_route.gateway, "gluetun-vpn");
    assert_eq!(vpn_route.provider_protocol, VpnProtocol::Wireguard);
    assert!(vpn_route.kill_switch_enforced);
    assert_eq!(vpn_route.egress_rule_count, 2);

    // 5 unique HTTPS ingress routes under *.home.bitop.dev (sorted deterministically).
    assert_eq!(report.ingress_routes.len(), 5);
    let hosts: Vec<&str> = report
        .ingress_routes
        .iter()
        .map(|r| r.hostname.as_str())
        .collect();
    assert_eq!(
        hosts,
        vec![
            "jellyfin.home.bitop.dev",
            "prowlarr.home.bitop.dev",
            "qbit.home.bitop.dev",
            "radarr.home.bitop.dev",
            "sonarr.home.bitop.dev",
        ]
    );

    // Total CPU / RAM / Disk / Shared Quota / GPU footprint.
    assert_eq!(report.footprint.total_vcpu, 1 + 2 + 2 + 2 + 1 + 4);
    assert_eq!(
        report.footprint.total_memory_mib,
        512 + 2048 + 1024 + 1024 + 512 + 4096
    );
    assert_eq!(report.footprint.total_disk_gib, 4 + 16 + 10 + 10 + 8 + 32);
    assert_eq!(report.footprint.total_shared_volume_quota_gib, 8192);
    assert_eq!(report.footprint.total_gpu_count, 1);
    assert_eq!(
        report.footprint.gpu_by_vendor.get(&GpuVendor::Intel),
        Some(&1)
    );
    assert_eq!(report.footprint.gpu_allocations.len(), 1);
    assert_eq!(report.footprint.gpu_allocations[0].service_name, "jellyfin");
    assert_eq!(
        report.footprint.gpu_allocations[0].device_class,
        GpuDeviceClass::IgpuRender
    );

    // Ensure report serializes cleanly to JSON.
    let report_json = report.to_json().unwrap();
    assert!(report_json.contains("jellyfin.home.bitop.dev"));
}

#[test]
fn rejects_rwo_multi_attach_conflict() {
    let mut blueprint = arr_media_stack_blueprint();
    blueprint.shared_volumes[0].access_mode = VolumeAccessMode::ReadWriteOnce;

    let err = validate_stack_blueprint(&blueprint, &["*.home.bitop.dev"]).unwrap_err();
    assert_eq!(
        err,
        StackError::ReadWriteOnceConflict {
            volume_id: "vol-media-data".into(),
            attachments: 5,
        }
    );
}

#[test]
fn rejects_missing_vpn_kill_switch() {
    let mut blueprint = arr_media_stack_blueprint();
    blueprint.vpn_gateways[0].kill_switch = false;

    let err = validate_stack_blueprint(&blueprint, &["*.home.bitop.dev"]).unwrap_err();
    assert_eq!(
        err,
        StackError::VpnKillSwitchDisabled {
            gateway: "gluetun-vpn".into(),
        }
    );
}

#[test]
fn rejects_unauthorized_vpn_client() {
    let mut blueprint = arr_media_stack_blueprint();
    // Sonarr tries to route through gluetun-vpn, which only authorizes qbittorrent.
    let sonarr = blueprint
        .services
        .iter_mut()
        .find(|s| s.name == "sonarr")
        .unwrap();
    sonarr.vpn_gateway = Some("gluetun-vpn".into());

    let err = validate_stack_blueprint(&blueprint, &["*.home.bitop.dev"]).unwrap_err();
    assert_eq!(
        err,
        StackError::UnauthorizedVpnClient {
            service: "sonarr".into(),
            gateway: "gluetun-vpn".into(),
        }
    );
}

#[test]
fn rejects_duplicate_ingress_hostname() {
    let mut blueprint = arr_media_stack_blueprint();
    let radarr = blueprint
        .services
        .iter_mut()
        .find(|s| s.name == "radarr")
        .unwrap();
    radarr.ingress_hostname = Some("sonarr.home.bitop.dev".into());

    let err = validate_stack_blueprint(&blueprint, &["*.home.bitop.dev"]).unwrap_err();
    assert!(matches!(
        err,
        StackError::DuplicateIngressHostname { hostname, .. }
            if hostname == "sonarr.home.bitop.dev"
    ));
}

#[test]
fn rejects_ingress_hostname_outside_allowed_domains() {
    let mut blueprint = arr_media_stack_blueprint();
    let jellyfin = blueprint
        .services
        .iter_mut()
        .find(|s| s.name == "jellyfin")
        .unwrap();
    // Suffix-spoofing attempt must be rejected.
    jellyfin.ingress_hostname = Some("jellyfin.evilhome.bitop.dev".into());

    let err = validate_stack_blueprint(&blueprint, &["*.home.bitop.dev"]).unwrap_err();
    assert_eq!(
        err,
        StackError::IngressDomainNotAllowed {
            service: "jellyfin".into(),
            hostname: "jellyfin.evilhome.bitop.dev".into(),
        }
    );
}

#[test]
fn rejects_unpinned_image_tag_and_bad_digest() {
    // Mutable `:latest` tag in image_ref is rejected even when digest is syntactically valid.
    let mut latest_tag_bp = arr_media_stack_blueprint();
    latest_tag_bp.services[2].image_ref = "lscr.io/linuxserver/sonarr:latest".into();
    assert!(matches!(
        validate_stack_blueprint(&latest_tag_bp, &["*.home.bitop.dev"]),
        Err(StackError::InvalidImageRef { service, .. }) if service == "sonarr"
    ));

    // Non-sha256 / unpinned digest value (e.g. "latest" or short sha) is rejected.
    let mut bad_digest_bp = arr_media_stack_blueprint();
    bad_digest_bp.services[2].digest = "latest".into();
    assert_eq!(
        validate_stack_blueprint(&bad_digest_bp, &["*.home.bitop.dev"]).unwrap_err(),
        StackError::UnpinnedImageDigest {
            service: "sonarr".into(),
            digest: "latest".into(),
        }
    );

    // Uppercase hex in sha256 digest is also rejected.
    let mut upper_digest_bp = arr_media_stack_blueprint();
    upper_digest_bp.services[2].digest = format!("sha256:{}", "A".repeat(64));
    assert!(matches!(
        validate_stack_blueprint(&upper_digest_bp, &["*.home.bitop.dev"]),
        Err(StackError::UnpinnedImageDigest { service, .. }) if service == "sonarr"
    ));
}

#[test]
fn rejects_path_traversal_in_host_export_and_cell_mount_paths() {
    // Host export path traversal escaping /srv/cells/shared/
    let mut export_traversal = arr_media_stack_blueprint();
    export_traversal.shared_volumes[0].host_export_path =
        "/srv/cells/shared/home-media/../../../etc/shadow".into();
    assert!(matches!(
        validate_stack_blueprint(&export_traversal, &["*.home.bitop.dev"]),
        Err(StackError::InvalidHostExportPath { .. })
    ));

    // Host export path outside allowed shared roots
    let mut export_outside = arr_media_stack_blueprint();
    export_outside.shared_volumes[0].host_export_path = "/mnt/unconfined/media".into();
    assert!(matches!(
        validate_stack_blueprint(&export_outside, &["*.home.bitop.dev"]),
        Err(StackError::InvalidHostExportPath { .. })
    ));

    // Cell mount path traversal
    let mut mount_traversal = arr_media_stack_blueprint();
    mount_traversal.services[1].mounts[0].mount_path = "/data/../etc".into();
    assert!(matches!(
        validate_stack_blueprint(&mount_traversal, &["*.home.bitop.dev"]),
        Err(StackError::InvalidMountPath { .. })
    ));

    // Cell mount path targeting sensitive host/pseudo-fs paths
    for forbidden in ["/", "/proc", "/proc/sys", "/sys", "/dev", "/dev/shm"] {
        let mut bp = arr_media_stack_blueprint();
        bp.services[1].mounts[0].mount_path = forbidden.into();
        assert!(
            matches!(
                validate_stack_blueprint(&bp, &["*.home.bitop.dev"]),
                Err(StackError::InvalidMountPath { .. })
            ),
            "expected mount path {forbidden} to be rejected"
        );
    }
}

#[test]
fn rejects_imds_egress_in_vpn_gateway_and_cross_volume_filesystem_group() {
    // VPN gateway trying to allow IMDS 169.254.169.254/32 with block_private_cidrs=true
    let mut imds_bp = arr_media_stack_blueprint();
    imds_bp.vpn_gateways[0].egress_rules.push(EgressRule {
        protocol: PortProtocol::Tcp,
        port_start: 80,
        port_end: 80,
        destinations: vec!["169.254.169.254/32".into()],
        block_private_cidrs: true,
    });
    assert_eq!(
        validate_stack_blueprint(&imds_bp, &["*.home.bitop.dev"]).unwrap_err(),
        StackError::BlockedPrivateDestination {
            destination: "169.254.169.254/32".into(),
        }
    );

    // Two services claiming the same `same_filesystem_group` across two DIFFERENT volumes
    let mut split_vol_bp = arr_media_stack_blueprint();
    split_vol_bp.shared_volumes.push(SharedVolumeSpec {
        id: "vol-downloads".into(),
        name: "downloads".into(),
        project_id: "home-media".into(),
        owner: "homelab".into(),
        backend: SharedStorageBackend::VirtioFs,
        access_mode: VolumeAccessMode::ReadWriteMany,
        host_export_path: "/var/lib/cells/shared/home-media/downloads".into(),
        quota_gib: 1024,
        uid: 1000,
        gid: 1000,
        max_attachments: 4,
    });
    // Point qbittorrent to vol-downloads while keeping same_filesystem_group = "media-atomic"
    split_vol_bp.services[1].mounts[0].volume_id = "vol-downloads".into();
    assert!(matches!(
        validate_stack_blueprint(&split_vol_bp, &["*.home.bitop.dev"]),
        Err(StackError::FilesystemGroupSpansMultipleVolumes { group, .. })
            if group == "media-atomic"
    ));

    // Also verify standalone validate_shared_attachments enforces max_attachments.
    let mut tiny_vol = arr_media_stack_blueprint().shared_volumes.remove(0);
    tiny_vol.max_attachments = 2;
    let three_atts: Vec<VolumeAttachment> = arr_media_stack_blueprint()
        .services
        .into_iter()
        .flat_map(|s| s.mounts)
        .take(3)
        .collect();
    assert_eq!(
        validate_shared_attachments(&tiny_vol, &three_atts).unwrap_err(),
        StackError::MaxAttachmentsExceeded {
            volume_id: "vol-media-data".into(),
            max: 2,
            actual: 3,
        }
    );
}
