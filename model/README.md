# IPv4 relay daemon model

## Control flow and bounds

[Daemon.tla](Daemon.tla) composes the event loop with [Protocol.tla](Protocol.tla).
TLC starts at `Init` and explores the reachable graph until its queue is empty.
There is no trace length cutoff. [Daemon.cfg](Daemon.cfg) enables type, state and
transition invariants, deadlock checking by default, and the temporal property
`Progress`. A rejected transition records a diagnostic in `violation` so that
TLC reports a counterexample rather than omitting the edge.

| Model | Code to review when updating the model | Obligation |
| --- | --- | --- |
| Start, reload, stop and exit | [main.rs](../src/main.rs), [Daemon::reload and run](../src/daemon.rs) | Startup succeeds or exits. Staging and failed reload preserve the active snapshot. Stopping leads to an absorbing halt. |
| Link, poll and consume | `link_event`, `poll_ready`, receive loop | A removed listener invalidates its queued poll result. A stale event has no protocol effect even after rebinding. |
| Neighbor, route deletion, reconciliation and sweep | `handle_event`, mirror and sweep paths | Route intent requires learning and routing enabled. Repair recomputes intent from current state. Sweeping a missing peer removes its owned route. |

The control state represents one group of listeners, one pending poll result,
one independently tracked neighbor, one owned route and a pending repair flag.
A replacement can retire the group or invalidate a queued event on one WAN.
Generation equality is reduced to current versus stale, assuming no identifier
wraparound. A failed bind during reload may advance the allocator in Rust but
leaves active listener identities unchanged. A down group has no packet input.
A terminal process discards its private state and can only stutter.

Time is modeled by event order. Weak fairness of startup, reload completion
and exit means a continuously enabled operation eventually completes. Strong
fairness of packet consumption and reconciliation means that repeated reloads
cannot starve either action if it is enabled infinitely often. Under those
assumptions, queued work and pending repairs eventually clear or the process
exits. The model makes no deadline, packet delivery or general timer fairness
guarantee. Safety checks do not require the environment to send any packet.

## DHCPv4

The model uses two LANs, two WANs, three transaction keys and two slots
in place of the production capacity of 4096. Two keys share an (xid, MAC)
across WANs. The third belongs to a different client. Each key is free,
live or expired with an owning LAN. One address on LAN 1 has a tracked lease
owner, separate from the representative neighbor in the control model.

- `Request` models [can_track and client_request](../src/daemon.rs). It checks
  retransmission at capacity, collision rejection, lazy cleanup and send failure
  against the live set. A competing LAN cannot take over a live key.
- `Reply` uses normalized [Pending::matches](../src/dhcp.rs) results.
  Accepted offers, ACKs and NAKs are compatible with the request by definition.
  Delivery must use the active LAN. A successful final reply consumes sibling
  requests only for the same client transaction and LAN. Learning from an ACK
  precedes the send, including when that send fails.
- Expiration preserves the owner until cleanup. A WAN change clears its keys
  and preserves the other WAN. Release from a different client cannot remove
  the tracked lease. The lease abstraction models ownership only.

To check sensitivity in a scratch copy, make `Request` admit every live key,
or return the opposite LAN in `Reply`. Each change alone must violate
`TransitionOK`. A stale dispatch can be tested by removing the current-generation
test inside `Consume` without changing the independent outcome check.

## Running and interpreting the check

Run `sh tools/check_model.sh` from the repository root with Java 21, curl
and sha256sum. For offline use set `TLA2TOOLS` to a local copy of
[tla2tools.jar v1.8.0](https://github.com/tlaplus/tlaplus/releases/tag/v1.8.0).
The script checks the digest in either case and runs TLC in a temporary
directory. On failure, read the first reported state trace in the log.
For a transition error, the final `violation` identifies the event or rule.

The model is maintained by hand. Update it alongside changes to Rust event
handling, and check the corresponding scenarios in
[the Linux regression suite](../tools/test_relay_linux.py). TLC checks the
finite abstraction. Verus separately checks the functions in
[policy.rs](../src/policy.rs). There is no machine-checked refinement from
the binary to the model. Socket and netlink I/O, byte parsing, configuration
decoding, address selection, kernel effects and failures, and exact clock
values are outside this model. A route denotes requested behavior assuming a
successful operation. Unrelated kernel routes are outside the state space.
