use cells_core::project::{
    Member, Project,
    network::{Endpoint, Policy, Rule},
};
fn sample() -> Policy {
    let members: Vec<_> = ["web", "api", "db"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| Member {
            name: name.into(),
            cell_id: format!("c-{:032x}", i + 1),
        })
        .collect();
    let endpoints = members
        .iter()
        .map(|m| Endpoint {
            cell_id: m.cell_id.clone(),
            host: "worker-a".into(),
            generation: 1,
            expires_at: 500,
        })
        .collect();
    Policy {
        owner: "alice".into(),
        runner: "agent".into(),
        issued_at: 100,
        expires_at: 400,
        project: Project {
            name: "store".into(),
            revision: 2,
            members,
        },
        endpoints,
        rules: [
            ("web", "api", 8000),
            ("api", "db", 5432),
            ("web", "api", 65535),
        ]
        .into_iter()
        .map(|(from, to, port)| Rule {
            from: from.into(),
            to: to.into(),
            port,
        })
        .collect(),
    }
}

#[test]
fn directed_ports_and_names() {
    let mut p = sample();
    assert!(p.valid());
    let web = p.endpoints[0].clone();
    let api = p.endpoints[1].clone();
    let db = p.endpoints[2].clone();
    let ip = p.resolve(100, &web, "API.store.cells.internal.").unwrap();
    assert!(ip.is_loopback());
    assert_eq!(p.routes(100, &web).len(), 2);
    assert_eq!(p.routes(100, &web)[0].0.ip(), &ip);
    assert_eq!(p.routes(100, &web)[0].1, &api);
    assert!(p.permits(399, &web, &api, 8000));
    assert!(p.permits(399, &web, &api, 65535));
    assert!(p.permits(100, &api, &db, 5432));
    assert!(!p.permits(100, &web, &db, 5432));
    assert!(!p.permits(100, &api, &web, 8000));
    assert!(!p.permits(100, &web, &api, 5432));
    assert_eq!(p.routes(100, &db), vec![]);
    for n in [
        "db.store.cells.internal",
        "api.other.cells.internal",
        "api",
        "api.store.cells.internal..",
        "web.store.cells.internal",
    ] {
        assert_eq!(p.resolve(100, &web, n), None);
    }
    p.project.members.reverse();
    assert_eq!(p.resolve(100, &web, "api.store.cells.internal"), Some(ip));
    for t in [99, 400, 401, u64::MAX] {
        assert!(p.routes(t, &web).is_empty());
        assert!(!p.permits(t, &web, &api, 8000));
    }
}

#[test]
fn strict_wire_dns() {
    let p = sample();
    let src = &p.endpoints[0];
    let q = b"\x01\x23\x01\0\0\x01\0\0\0\0\0\0\x03api\x05store\x05cells\x08internal\0\0\x01\0\x01";
    let packet = p.dns(101, src, q).unwrap();
    assert_eq!(&packet[6..8], &[0, 1]);
    assert_eq!(
        &packet[packet.len() - 10..],
        &[0, 0, 0, 0, 0, 4, 127, 64, 0, 2]
    );
    let hidden = p.dns(101, &p.endpoints[1], q).unwrap();
    assert_eq!(hidden[3], 3);
    assert_eq!(hidden, p.dns(400, src, q).unwrap());
    assert_eq!(hidden.len(), q.len());
    for i in 0..q.len() {
        assert!(p.dns(101, src, &q[..i]).is_none());
    }
    let mut extra = q.to_vec();
    extra.push(0);
    assert!(p.dns(101, src, &extra).is_none());
    let mut aaaa = q.to_vec();
    aaaa[q.len() - 3] = 28;
    let empty = p.dns(101, src, &aaaa).unwrap();
    assert_eq!((empty[3], empty[7]), (0, 0));
}

#[test]
fn both_endpoints_must_still_match() {
    let p = sample();
    let (src, dst) = (&p.endpoints[0], &p.endpoints[1]);
    for modify in [
        |e: &mut Endpoint| e.host.push('x'),
        |e: &mut Endpoint| e.generation += 1,
        |e: &mut Endpoint| e.expires_at += 1,
        |e: &mut Endpoint| e.cell_id.push('x'),
    ] {
        let (mut s, mut d) = (src.clone(), dst.clone());
        modify(&mut s);
        modify(&mut d);
        assert!(!p.permits(101, &s, dst, 8000));
        assert!(!p.permits(101, src, &d, 8000));
        assert!(p.routes(101, &s).is_empty());
    }
}

#[test]
fn malformed_policies_have_no_routes() {
    fn rejected(change: fn(&mut Policy)) {
        let mut p = sample();
        change(&mut p);
        assert!(!p.valid(), "{p:?}");
        assert!(p.routes(101, &sample().endpoints[0]).is_empty());
    }
    rejected(|p| p.owner = p.runner.clone());
    rejected(|p| p.owner = "operator".into());
    rejected(|p| p.project.revision = 0);
    rejected(|p| p.issued_at = 0);
    rejected(|p| p.expires_at = 401);
    rejected(|p| p.expires_at = 100);
    rejected(|p| p.endpoints[0].expires_at = 399);
    rejected(|p| p.endpoints[1].generation = 0);
    rejected(|p| p.endpoints[2] = p.endpoints[1].clone());
    rejected(|p| p.endpoints[2].host = "?".into());
    rejected(|p| p.endpoints.clear());
    rejected(|p| p.rules[0].port = 3128);
    rejected(|p| p.rules[0].port = 1023);
    rejected(|p| p.rules[0].from = "api".into());
    rejected(|p| p.rules[0].to = "unknown".into());
    rejected(|p| p.rules.push(p.rules[0].clone()));
    rejected(|p| p.rules.clear());
    rejected(|p| {
        let id = format!("c-{:032x}", 0x400001);
        p.endpoints[2].cell_id = id.clone();
        p.project.members[2].cell_id = id;
    });
    let mut p = sample();
    p.rules = (1024..1056)
        .map(|port| Rule {
            port,
            from: "web".into(),
            to: "api".into(),
        })
        .collect();
    assert!(p.valid());
    p.rules.push(Rule {
        from: "api".into(),
        to: "web".into(),
        port: 1056,
    });
    assert!(!p.valid());
}

#[test]
fn connection_actions_have_one_unambiguous_wire_shape() {
    use cells_core::project::network::{
        ConnectionAction::{Open, Withdraw},
        ConnectionRequest,
    };
    // The API guide and the MCP example use this same wire fixture.
    let body = include_str!("../examples/project-connection.json").trim();
    let mut c: ConnectionRequest = serde_json::from_str(body).unwrap();
    assert_eq!(serde_json::to_string(&c).unwrap(), body);
    for invalid in [r#""owner":"alice""#, r#""seconds":0"#, r#""host":"worker""#] {
        let bad = format!("{{{invalid},{}", &body[1..]);
        assert!(serde_json::from_str::<ConnectionRequest>(&bad).is_err());
    }
    for seconds in [0, 1, 4, 5, 6, 299, 300, 301, u64::MAX] {
        c.seconds = seconds;
        for count in [0, 1, 2, 32, 33] {
            c.rules = (0..count)
                .map(|i| Rule {
                    from: "api".into(),
                    to: "db".into(),
                    port: 5432 + i,
                })
                .collect();
            let expected = match (seconds, count) {
                (0, 0) => Some(Withdraw),
                (5..=300, 1..=32) => Some(Open),
                _ => None,
            };
            assert_eq!(c.action(), expected, "seconds={seconds} count={count}");
        }
    }
}

#[test]
fn every_three_member_graph_agrees_on_dns_routes_and_access() {
    // Independent model: six possible directed edges, one port per edge.
    let edges = [(0, 1), (0, 2), (1, 0), (1, 2), (2, 0), (2, 1)];
    let names = ["web", "api", "db"];
    let mut p = sample();
    for mask in 0..64 {
        p.rules = edges
            .iter()
            .enumerate()
            .filter(|(k, _)| mask & (1 << k) != 0)
            .map(|(k, &(a, b))| Rule {
                from: names[a].into(),
                to: names[b].into(),
                port: 6000 + k as u16,
            })
            .collect();
        assert_eq!(p.valid(), mask != 0);
        // Order must not encode the identity of a member.
        p.endpoints.rotate_left(1);
        p.project.members.reverse();
        let endpoint = |i: usize| {
            p.endpoints
                .iter()
                .find(|e| e.cell_id == format!("c-{:032x}", i + 1))
                .unwrap()
        };
        for now in [99, 100, 399, 400] {
            for src in 0..3 {
                let routes = p.routes(now, endpoint(src));
                let mut expected_count = 0;
                for (dst, name) in names.iter().enumerate() {
                    let edge = edges.iter().position(|pair| *pair == (src, dst));
                    let allowed =
                        (100..400).contains(&now) && edge.is_some_and(|k| mask & (1 << k) != 0);
                    let port = 6000 + edge.unwrap_or(6) as u16;
                    let fqdn = format!("{name}.store.cells.internal");
                    let addr = p.resolve(now, endpoint(src), &fqdn);
                    let trace = (mask, now, src, dst);
                    assert_eq!(addr.is_some(), allowed, "dns {trace:?}");
                    assert_eq!(
                        p.permits(now, endpoint(src), endpoint(dst), port),
                        allowed,
                        "access {trace:?}"
                    );
                    assert!(
                        !p.permits(now, endpoint(src), endpoint(dst), port + 1),
                        "other port {trace:?}"
                    );
                    if let Some(ip) = addr {
                        expected_count += 1;
                        assert!(
                            routes
                                .contains(&(std::net::SocketAddrV4::new(ip, port), endpoint(dst))),
                            "route {trace:?}"
                        );
                    }
                }
                assert_eq!(routes.len(), expected_count);
            }
        }
    }
}
