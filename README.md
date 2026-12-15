# cells-core

Pure Rust domain logic for Bitop Cells. This library has no host, networking
or storage side effects. Run `cargo test --locked` to exercise the planner
against the example fixtures.

Run `./check` for the full suite, including `./tests/link_rotation.sh`. This
fixture uses the OpenSSL command line to generate a temporary CA and distinct
worker key pairs. Fresh loopback connections exercise mutual TLS and worker
pin checks before, during and after the one-hour rotation overlap. The test
installs the replacement private key explicitly. The public certificate
schedule alone cannot rotate a signing key.

The planner takes a [Cell request](examples/cell.json) and a separate
[host inventory](examples/fleet.json). Each host advertises **available**
capacity after reservations. All resource requests and the lease must be
positive. Identifiers use 1–63 lowercase ASCII letters, digits or interior
hyphens. Unknown fields are rejected.

A host must be accepting work, support the exact isolation type, and have
enough of each resource. The first eligible host in ascending ID order wins.
This deterministic rule is a baseline, not a load-balancing policy.
An empty fleet or no fit produces a valid plan with a null proposed host.
A plan cannot reserve capacity, authorize execution or enforce a lease.
The offline fixture includes a container-only host to exercise refusal of
weaker isolation. It does not imply a working container runtime. The first
live provider will use microVMs. See the [compute contract](https://github.com/bitop-cells/cells-docs/blob/main/COMPUTE.md)
for the distinction between guest sizes, host reservations and actual usage.

## Member access contract in the lab

The optional `member` feature defines file and terminal messages for the
[disposable workspace](https://github.com/bitop-cells/cells-web#verify-browser-access).
The portal and controller validate the same action, actor, login, request
ID, expiry and typed result. Only the portal can add the private login
binding. A separate HMAC authenticates the signed envelope. Each side also
authenticates the member over TLS. Keep the proof key outside served
content and do not log messages or results. The standard pilot omits this
feature.

## Runner administration contract in the lab

The optional `policy` feature shares the [runner policy contract](src/member/policy.rs)
between the portal and controller. Each request binds a verified manager,
login and fresh request ID to a five-second proof. An update includes the
runner row the administrator reviewed. Its acknowledgement must include the
same runner with the new settings and a matching audit event at the latest
revision. The controller still checks the administrator list, current
reservations and configured ceiling when it applies the change.

Use an independent proof key for this experiment. Standard builds omit it.

## Project readers in the lab

With `project-reader` enabled, a grant names one client certificate,
a nonempty project and its exact revision, member names and Cell IDs.
The approval lasts at most 15 minutes. The HTTPS client preserves the
original response bytes so duplicate fields, oversized replies and
partial responses can be refused before displaying any assignments.
See the [signed test](https://github.com/bitop-cells/cells-web#verify-project-specific-credentials).

## Synthetic check contract in the lab

The optional `secrets` feature defines a single workload,
`verify-synthetic-v1`. An approval identifies its runner, the first boot
of a specific Cell, its original lease and a deadline at least ten
seconds before that lease ends. The linked member approves the check
for at most 60 seconds. The request and receipt contain only metadata.
See [the isolated test](https://github.com/bitop-cells/cells-web#verify-a-one-use-synthetic-check).

## Private service policy

The [service module](src/service.rs) checks a directed grant for one HTTP
port and one pair of private Cells. The caller supplies trusted, current
observations of both assignments. DNS returns only the source gateway,
with zero cache lifetime. Use `denied_dns` when no grant exists.

Read one bounded request through the end of the headers. Only a named
`GET /` can produce a fetch. Match the authenticated peer and compare the
entire opaque action with a fresh local decision at the destination. Check
again before returning a response. Neither DNS nor a previous decision
authorizes a later request. The loopback suite exercises denial, revocation
and pin mismatches. No listeners start when a caller imports this module.
