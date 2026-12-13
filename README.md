# cells-core

Pure Rust domain logic for Bitop Cells. This library has no host, networking
or storage side effects. Run `cargo test --locked` to exercise the planner
against the example fixtures.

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
