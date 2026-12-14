//! SIMULATOR ONLY. A deterministic, offline model of the planned environment
//! lease in `cells-docs/DIRECTION.md` ("Environments that outlive a task").
//! It uses nothing from `cells_core` and adds no production behavior, wire
//! format or policy. Time is a counter in minutes. One controller record, one
//! worker and one guest stand in for the fleet.
//!
//! Modelled rules:
//! - The controller persists owner, project, agent, generation, charge, last
//!   confirmed expiry and hard end, separately from tasks.
//! - Every agent action presents a short-lived grant and a generation.
//! - Renewal is a controller decision inside a pre-approved ceiling. The worker
//!   accepts at most 24 hours ahead and enforces its last confirmed expiry.
//! - A renewal without an acknowledgement blocks further renewals until
//!   reconciliation replays the same request.
//! - Stop wins over renewal. A missing guest is never recreated.
//! - The charge is retained until a reachable worker shows the guest is gone.

type Min = u64;
const H: Min = 60;
const WORKER_STEP: Min = 24 * H;
const TOKEN_TTL: Min = H;
const ALICE: &str = "alice";
const PROJECT: &str = "gateway";
const AGENT: &str = "agent-a";

#[derive(Debug, PartialEq, Clone, Copy)]
enum Deny {
    Token,
    Scope,
    Identity,
    Generation,
    NotActive,
    Late,
    Reconcile,
    Revoked,
    Ceiling,
    Quota,
    WorkerStep,
    Unreachable,
}

/// Controller view. `Releasing` means stopped or expired with cleanup unconfirmed.
#[derive(Debug, PartialEq, Clone, Copy)]
enum State {
    Active,
    Releasing,
    Released,
}

/// Controller to worker path. `AckLost` applies the request and drops the reply.
#[derive(PartialEq, Clone, Copy)]
enum Link {
    Up,
    AckLost,
    Down,
}

#[derive(Clone, Copy)]
struct Guest {
    generation: u32,
    expiry: Min,
    last_req: u64,
}

struct Worker {
    guest: Option<Guest>,
    launches: u32,
}

impl Worker {
    /// Runs without the controller, so an orphan ends at its confirmed expiry.
    fn enforce(&mut self, now: Min) {
        if self.guest.is_some_and(|g| now >= g.expiry) {
            self.guest = None;
        }
    }

    fn renew(&mut self, now: Min, generation: u32, req: u64, target: Min) -> Result<Min, Deny> {
        self.enforce(now);
        let guest = self.guest.as_mut().filter(|g| g.generation == generation);
        let guest = guest.ok_or(Deny::NotActive)?;
        if guest.last_req != req {
            if target > now + WORKER_STEP {
                return Err(Deny::WorkerStep);
            }
            guest.expiry = guest.expiry.max(target);
            guest.last_req = req;
        }
        Ok(guest.expiry)
    }
}

struct Grant {
    owner: &'static str,
    project: &'static str,
    agent: &'static str,
    expires: Min,
}

struct Lease {
    owner: &'static str,
    project: &'static str,
    agent: &'static str,
    generation: u32,
    charge: u32,
    expiry: Min,
    hard_end: Min,
    state: State,
    pending: Option<(u64, Min)>,
    last_req: u64,
    revoked: bool,
    lost: bool,
}

struct Sim {
    now: Min,
    link: Link,
    worker: Worker,
    lease: Lease,
    grants: Vec<Grant>,
    /// Task outcomes live outside the lease. `None` is still running.
    tasks: Vec<Option<bool>>,
    quota_limit: u32,
}

impl Sim {
    fn launch(initial_hours: Min, ceiling_hours: Min) -> Self {
        let expiry = initial_hours * H;
        let guest = Guest {
            generation: 1,
            expiry,
            last_req: 0,
        };
        Self {
            now: 0,
            link: Link::Up,
            worker: Worker {
                guest: Some(guest),
                launches: 1,
            },
            lease: Lease {
                owner: ALICE,
                project: PROJECT,
                agent: AGENT,
                generation: 1,
                charge: 1,
                expiry,
                hard_end: ceiling_hours * H,
                state: State::Active,
                pending: None,
                last_req: 0,
                revoked: false,
                lost: false,
            },
            grants: Vec::new(),
            tasks: Vec::new(),
            quota_limit: 1,
        }
    }

    fn advance(&mut self, minutes: Min) {
        self.now += minutes;
        self.worker.enforce(self.now);
        if self.lease.state == State::Active && self.now >= self.lease.expiry {
            self.lease.state = State::Releasing;
        }
    }

    /// The controller issues the grant. Callers only hold its index.
    fn grant(&mut self, owner: &'static str, project: &'static str, agent: &'static str) -> usize {
        self.grants.push(Grant {
            owner,
            project,
            agent,
            expires: self.now + TOKEN_TTL,
        });
        self.grants.len() - 1
    }

    fn authorize(&self, grant: usize, generation: u32) -> Result<(), Deny> {
        let (g, l) = (&self.grants[grant], &self.lease);
        if self.now >= g.expires {
            Err(Deny::Token)
        } else if (g.owner, g.project) != (l.owner, l.project) {
            Err(Deny::Scope)
        } else if g.agent != l.agent {
            Err(Deny::Identity)
        } else if generation != l.generation {
            Err(Deny::Generation)
        } else {
            Ok(())
        }
    }

    /// Reconnect by ID. Returns the controller's last confirmed view.
    fn attach(&self, grant: usize, generation: u32) -> Result<(State, Min), Deny> {
        self.authorize(grant, generation)?;
        Ok((self.lease.state, self.lease.expiry))
    }

    fn start_task(&mut self, grant: usize, generation: u32) -> Result<usize, Deny> {
        self.authorize(grant, generation)?;
        if self.lease.state != State::Active {
            return Err(Deny::NotActive);
        }
        self.tasks.push(None);
        Ok(self.tasks.len() - 1)
    }

    /// A report can outlive the guest, so this ignores the lease state.
    fn finish_task(
        &mut self,
        grant: usize,
        generation: u32,
        task: usize,
        passed: bool,
    ) -> Result<(), Deny> {
        self.authorize(grant, generation)?;
        self.tasks[task] = Some(passed);
        Ok(())
    }

    /// Scheduled by the controller under the standing approval, not by an agent.
    fn renew(&mut self, req: u64) -> Result<Min, Deny> {
        let (now, l) = (self.now, &mut self.lease);
        if now >= l.expiry {
            return Err(Deny::Late);
        }
        if l.state != State::Active {
            return Err(Deny::NotActive);
        }
        if l.pending.is_some() {
            return Err(Deny::Reconcile);
        }
        if req == l.last_req {
            return Ok(l.expiry);
        }
        if l.revoked {
            return Err(Deny::Revoked);
        }
        let target = (now + WORKER_STEP).min(l.hard_end);
        if target <= l.expiry {
            return Err(Deny::Ceiling);
        }
        if l.charge > self.quota_limit {
            return Err(Deny::Quota);
        }
        l.pending = Some((req, target));
        if self.link != Link::Down {
            let ack = self.worker.renew(now, l.generation, req, target);
            if self.link == Link::Up {
                l.pending = None;
                l.expiry = ack?;
                l.last_req = req;
                return Ok(l.expiry);
            }
        }
        Err(Deny::Unreachable)
    }

    /// Compares with the worker. Replays a pending renewal under its original
    /// request, deletes a guest that should not run and releases the charge
    /// only once the worker shows no guest.
    fn reconcile(&mut self) -> Result<State, Deny> {
        if self.link != Link::Up {
            return Err(Deny::Unreachable);
        }
        self.worker.enforce(self.now);
        let l = &mut self.lease;
        let present = self
            .worker
            .guest
            .is_some_and(|g| g.generation == l.generation);
        if l.state == State::Active && present {
            if let Some((req, target)) = l.pending.take() {
                l.expiry = self.worker.renew(self.now, l.generation, req, target)?;
                l.last_req = req;
            }
        } else if l.state != State::Released {
            l.lost = l.state == State::Active;
            self.worker.guest = None;
            (l.state, l.charge, l.pending) = (State::Released, 0, None);
        }
        Ok(l.state)
    }

    fn stop(&mut self, grant: usize, generation: u32) -> Result<State, Deny> {
        self.authorize(grant, generation)?;
        if self.lease.state == State::Active {
            self.lease.state = State::Releasing;
            self.lease.pending = None;
        }
        Ok(self.reconcile().unwrap_or(self.lease.state))
    }
}

#[test]
fn fixed_two_hour_lease_outlives_tasks_and_agent_sessions() {
    let mut s = Sim::launch(2, 2);
    let first = s.grant(ALICE, PROJECT, AGENT);
    let failed = s.start_task(first, 1).unwrap();
    s.finish_task(first, 1, failed, false).unwrap();
    assert_eq!(s.attach(first, 1), Ok((State::Active, 2 * H)));

    // The agent disconnects past its token. The server keeps running.
    s.advance(H + 30);
    assert_eq!(s.attach(first, 1), Err(Deny::Token));
    let second = s.grant(ALICE, PROJECT, AGENT);
    assert_eq!(s.grants[second].expires - s.now, TOKEN_TTL);
    assert_eq!(s.attach(second, 1), Ok((State::Active, 2 * H)));
    let open = s.start_task(second, 1).unwrap();
    assert_eq!(s.worker.launches, 1);

    let other_owner = s.grant("bob", PROJECT, AGENT);
    let other_project = s.grant(ALICE, "billing", AGENT);
    let other_agent = s.grant(ALICE, PROJECT, "agent-b");
    assert_eq!(s.attach(other_owner, 1), Err(Deny::Scope));
    assert_eq!(s.stop(other_project, 1), Err(Deny::Scope));
    assert_eq!(s.start_task(other_agent, 1), Err(Deny::Identity));
    assert_eq!(s.stop(second, 2), Err(Deny::Generation));
    assert_eq!(s.renew(1), Err(Deny::Ceiling));

    // Expiry ends the guest, not the open task or the charge.
    s.advance(30);
    assert!(s.worker.guest.is_none());
    assert_eq!((s.lease.state, s.lease.charge), (State::Releasing, 1));
    assert_eq!(s.start_task(second, 1), Err(Deny::NotActive));
    s.finish_task(second, 1, open, true).unwrap();
    assert_eq!(s.tasks, [Some(false), Some(true)]);
    assert_eq!(s.reconcile(), Ok(State::Released));
    assert_eq!((s.lease.charge, s.lease.lost), (0, false));
}

#[test]
fn approved_48h_is_reached_in_24h_worker_steps_and_never_exceeded() {
    let mut s = Sim::launch(2, 48);
    assert_eq!(s.worker.renew(0, 1, 99, 48 * H), Err(Deny::WorkerStep));
    for hour in 1..48 {
        s.advance(H);
        let grant = s.grant(ALICE, PROJECT, AGENT);
        let task = s.start_task(grant, 1).unwrap();
        s.finish_task(grant, 1, task, hour % 7 != 0).unwrap();
        match s.renew(hour) {
            Ok(expiry) => assert_eq!(expiry, ((hour + 24) * H).min(48 * H)),
            Err(deny) => assert!(deny == Deny::Ceiling && hour > 24, "hour {hour}: {deny:?}"),
        }
        assert!(s.lease.expiry <= s.lease.hard_end && s.lease.expiry - s.now <= WORKER_STEP);
        assert_eq!(s.worker.guest.unwrap().expiry, s.lease.expiry);
    }
    assert_eq!((s.tasks.len(), s.worker.launches), (47, 1));

    s.advance(H);
    assert!(s.worker.guest.is_none());
    assert_eq!(s.renew(48), Err(Deny::Late));
    assert_eq!(s.lease.charge, 1);
    assert_eq!(s.reconcile(), Ok(State::Released));
    assert_eq!(s.lease.charge, 0);
}

#[test]
fn renewal_needs_standing_approval_and_quota() {
    let mut s = Sim::launch(2, 48);
    s.advance(H);
    s.lease.revoked = true;
    assert_eq!(s.renew(1), Err(Deny::Revoked));
    s.lease.revoked = false;
    s.quota_limit = 0;
    assert_eq!(s.renew(1), Err(Deny::Quota));
    assert_eq!(
        (s.lease.expiry, s.worker.guest.unwrap().expiry),
        (2 * H, 2 * H)
    );
    s.quota_limit = 1;
    assert_eq!(s.renew(1), Ok(25 * H));
}

#[test]
fn lost_acknowledgement_reconciles_to_one_idempotent_renewal() {
    for link in [Link::AckLost, Link::Down] {
        let mut s = Sim::launch(2, 48);
        s.advance(H);
        s.link = link;
        assert_eq!(s.renew(1), Err(Deny::Unreachable));
        assert_eq!(s.lease.expiry, 2 * H);
        assert_eq!(s.renew(1), Err(Deny::Reconcile));
        assert_eq!(s.renew(2), Err(Deny::Reconcile));
        assert_eq!(s.reconcile(), Err(Deny::Unreachable));

        // The replay keeps the original target, even when it arrives later.
        s.advance(30);
        s.link = Link::Up;
        assert_eq!(s.reconcile(), Ok(State::Active));
        assert_eq!(
            (s.lease.expiry, s.worker.guest.unwrap().expiry),
            (25 * H, 25 * H)
        );
        assert_eq!(s.renew(1), Ok(25 * H));
        assert_eq!(s.reconcile(), Ok(State::Active));
        assert_eq!(s.worker.guest.unwrap().expiry, 25 * H);
    }
}

#[test]
fn stop_wins_over_an_in_flight_renewal() {
    let mut s = Sim::launch(2, 48);
    s.advance(H);
    let grant = s.grant(ALICE, PROJECT, AGENT);
    s.link = Link::AckLost;
    assert_eq!(s.renew(1), Err(Deny::Unreachable));
    assert_eq!(s.worker.guest.unwrap().expiry, 25 * H);

    s.link = Link::Down;
    assert_eq!(s.stop(grant, 1), Ok(State::Releasing));
    assert_eq!(s.renew(1), Err(Deny::NotActive));
    assert_eq!(s.renew(2), Err(Deny::NotActive));
    assert_eq!(s.reconcile(), Err(Deny::Unreachable));
    assert_eq!(s.lease.charge, 1);

    // The worker had extended the guest. Reconciliation still deletes it.
    s.link = Link::Up;
    assert_eq!(s.reconcile(), Ok(State::Released));
    assert!(s.worker.guest.is_none());
    assert_eq!((s.lease.charge, s.lease.lost), (0, false));
    assert_eq!(s.worker.renew(s.now, 1, 1, 25 * H), Err(Deny::NotActive));
    assert_eq!(s.stop(grant, 1), Ok(State::Released));
}

#[test]
fn orphan_expires_at_the_last_confirmed_expiry_during_an_outage() {
    let mut s = Sim::launch(2, 48);
    s.advance(H);
    s.link = Link::Down;
    assert_eq!(s.renew(1), Err(Deny::Unreachable));

    s.advance(H);
    assert!(s.worker.guest.is_none());
    assert_eq!((s.lease.state, s.lease.charge), (State::Releasing, 1));
    assert_eq!(s.renew(2), Err(Deny::Late));
    s.link = Link::Up;
    assert_eq!(s.reconcile(), Ok(State::Released));
    assert_eq!((s.lease.charge, s.lease.lost), (0, false));
}

#[test]
fn host_loss_retains_quota_until_deletion_is_verified_and_never_relaunches() {
    let mut s = Sim::launch(2, 48);
    s.advance(H);
    let grant = s.grant(ALICE, PROJECT, AGENT);
    s.worker.guest = None;
    s.link = Link::Down;

    // The controller can only report its last confirmed view.
    assert_eq!(s.attach(grant, 1), Ok((State::Active, 2 * H)));
    assert_eq!(s.renew(1), Err(Deny::Unreachable));
    assert_eq!(s.reconcile(), Err(Deny::Unreachable));
    assert_eq!(s.lease.charge, 1);

    // The host returns empty before the lease would have expired.
    s.advance(30);
    s.link = Link::Up;
    assert_eq!(s.reconcile(), Ok(State::Released));
    assert_eq!((s.lease.charge, s.lease.lost), (0, true));
    assert_eq!(s.renew(2), Err(Deny::NotActive));
    assert_eq!(s.start_task(grant, 1), Err(Deny::NotActive));
    assert!(s.worker.guest.is_none());
    assert_eq!(s.worker.launches, 1);
}
