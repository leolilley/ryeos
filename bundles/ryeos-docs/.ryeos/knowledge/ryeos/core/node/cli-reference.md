<!-- ryeos:signed:2026-12-14T06:58:54Z:9955608116467da172ff6eb71c63fc044f626e2bea2666f639c38d3c5b7eae2d:qFASc+eMt8LMiBpQVPHYG8pN2MBMjvagGsRrJA9lhKTKEktDoXMkUCIazXqgpp98WPebT8TY3lz5kOx0I0t9CQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node
tags: [reference, cli, verbs, aliases, lifecycle]
version: "4.0.0"
description: >
  Index of the ryeos CLI reference: the two execution paths, the local
  verbs, exit statuses, and one linked file per command family.
---

# CLI Reference

The `ryeos` CLI has two execution paths:

1. Verbs the CLI handles itself, not dispatched to the daemon:
   <!-- local-verbs -->
   `init`,
   `start`,
   `stop`,
   `identity`,
   `node status`,
   `node doctor`,
   `node reset ...`,
   `node offline-operation sign`,
   `node offline-operation facts`,
   `node offline-operation list`,
   `node offline-operation submit`,
   `node substrate-digest`,
   `node upgrade`,
   `node external-execution ...`,
   `trust pin`,
   `trust scope`,
   `trust retire`,
   `trust revoke`,
   `trust succeed`,
   `trust succession-statement`,
   `publish`
   <!-- /local-verbs -->.
   They are built into the CLI, or are bundle commands whose handler runs in
   the CLI or whose availability is `local` or `stopped_node`. Some of them
   still need a running node: `publish` calls the node's publication service,
   `node offline-operation submit` posts to the running node's
   offline-operations endpoint, and `node offline-operation facts` and `list`
   do the same with `--remote` or `--url`.
2. Daemon-backed verbs declared by signed bundle YAML and dispatched over
   HTTP to a running daemon, such as `authorize-key` and `commit`. With the
   node stopped, `authorize-key` refuses "initialized but not running".
   `ryeos help <verb>` prints each verb's dispatch mode.

A daemon-backed verb takes the node app root only from `RYEOS_APP_ROOT`; a
trailing `--app-root` is passed to the service as a parameter, not used to
locate the node.

Daemon-backed dispatch is preflighted with local lifecycle status unless
`RYEOSD_URL` is set. Lifecycle verbs ignore `RYEOSD_URL`.

Command metadata and bundle verification use registered definition admission:
the same signed policy, adapter checks, trust and bundle-generation fencing,
but no supervised process-scope acquisition. Direct executable dispatch
re-admits execution under the retained generation guard; it does not fall back
to definition admission if execution is refused. An `auto` command whose
resolved service declares `availability: both` uses the live daemon when that
node is running. Otherwise, its standalone service must prove stopped-node
ownership and independently admit the service. Standalone services do not
acquire the supervised worker controller's scope authority.

## Exit statuses

A program that runs `ryeos` can tell these apart without reading the message.

| Status | Meaning |
|---|---|
| 0 | Success. |
| 1 | A failure with no more specific status. |
| 64 | Usage: the project could not be resolved, or the command requires one. |
| 69 | The node is initialized and not running (stopped, stale lifecycle metadata, or a failed startup). Run `ryeos start`. |
| 70 | Internal: local input or output failed, or a response could not be decoded. |
| 75 | Try again: the node is starting or not answering, it could not be reached, a key it needs is not there yet, or it answered HTTP 429, 502, 503 or 504. |
| 76 | A streamed run finished and the read of its final result then failed. The run is not to be repeated: read its record (`ryeos thread tail <thread>`, or `GET /threads/<thread>`). |
| 77 | The node refused the caller (HTTP 401 or 403). |
| 78 | Configuration: the node is not initialized, or a file or key the CLI reads is malformed. |

The node-state statuses are those of daemon-backed commands. The local node's
state is checked first: when it is not running, nothing is sent and the status
is the node state's, whatever might answer at its address. With `RYEOSD_URL`
set there is no local check, and the HTTP status decides.

## Command families

| File | Holds |
|---|---|
| [Lifecycle verbs](cli/lifecycle.md) | init, start, stop, host setup and retire, node status |
| [node doctor](cli/doctor.md) | what `ryeos node doctor` checks and prints |
| [Node maintenance verbs](cli/maintenance.md) | capacity repair, bundle-release records, execution-history reset, host access |
| [External execution verbs](cli/external-execution.md) | `node external-execution` and `external-content` verbs |
| [Operator and endorsement verbs](cli/operator.md) | other operator verbs and endorsement verbs |
| [Usage and outcome events](cli/events.md) | the events an embedding application reads, their fields, capabilities and resume rule |
| [The client contract](cli/client-contract.md) | what any client of the node does: typed errors, cancel, reconnect, lost acknowledgement, exact integers, and the CLI's exit for a lost final result |
| [Trust verbs](cli/trust.md) | pinning, scoping, retiring and revoking signers; project registrations; key rotation |
| [Daemon-backed verbs](cli/daemon-verbs.md) | core daemon-backed verbs, bundle management, workflow verbs, remote operations, aliases |
