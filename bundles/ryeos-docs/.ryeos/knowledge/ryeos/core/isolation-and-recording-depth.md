<!-- ryeos:signed:2026-12-18T16:24:58Z:ca5988ffe1af71fdff5507011455355f95af976cfa2a3eeea21ee8b5163c2a49:ed25519.xCdfW25qgvcw+wLa5PGx1yifVwtsul+ugAXSKvxI9lBK7URHTQJJSj9taaaz3TsyOnBwq+b2f6I9NW5aUlRmDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core
tags: [fundamentals, getting-started, isolation, recording, host-class, security]
version: "1.0.0"
description: >
  The two separate things every run has: how it was enclosed (isolation) and
  how much of it was recorded (recording depth), with a newcomer summary of
  the three isolation situations and what each one means for what ran.
---

# Isolation and recording depth

Every run is described by two independent properties. Neither is a ranking of
the other, and neither is a score:

- **How it was enclosed** (isolation): the node's host class plus the
  capabilities that node has proven.
- **How much of it was recorded** (recording depth): opaque, captured,
  signalled or structured.

For example: "sandboxed on a local host, recorded as structured". Read the two
halves separately. A run can be strongly enclosed and thinly recorded, or the
other way round.

Each claim below about what ryeos records or enforces is followed by the code
or test that shows it. A sentence with no citation says what a term means, not
what the software does today.

## Isolation: the three situations a newcomer meets

A host class names the kind of host a node runs on. It is a name, not a
strength. The node's init profile declares the classes it offers; you choose one
at `ryeos init --host-class <class>`.

| In plain words | Host class | What it means for what ran |
|---|---|---|
| **Sandboxed** | `local` | The host is one you run, and its supervisor hands each job its own process scope. Jobs run in the enforced namespace sandbox with per-job limits, recovery and termination. |
| **Unconfined, by your choice** | `local_unconfined` | The explicit opt-out. Jobs run as the daemon user with no sandbox, though still in their own process scopes. They can read the node's operator key on the volume and write any `.ryeos/` path. Nothing selects this class for you: you name it. |
| **Container only** | `hosted` | A provider's container. There are no per-job process scopes and no sandbox. Jobs end when the container ends, through a trusted init. |

What shows each row:

- The `local` row (enforce mode, a namespace backend, `limits:scope`,
  `recovery:scope` and `termination:scope` required, process scopes required),
  the `local_unconfined` row (the same required capabilities, `mode: disabled`,
  no backend, the comment naming the operator-key and `.ryeos/` exposure) and
  the `hosted` row (`mode: disabled`, process scopes unconfigured, enclosure
  init required): the `host_classes` section of
  `bundles/.ryeos/node/init/profiles/standard.yaml`.
- Nothing falls back to unconfined: when the host cannot prove the enforced
  lane, init refuses and names `--host-class local_unconfined`. A node already
  initialized with another class is told to use a new, empty app root instead.
  `an_enforced_lane_that_fails_admission_names_the_explicit_unconfined_opt_out`
  in `crates/daemon/ryeos-node/src/init.rs`.
- The classes a profile offers are fixed data per profile; the classes each shipped profile declares are pinned by
  `every_shipped_profile_declares_the_host_classes_its_composition_runs_on` in
  `crates/daemon/ryeos-node/tests/composition_host_class_matrix.rs`.
- Execution isolation mode follows the class (`local` enforces, the others
  disable): [Execution Isolation](engine/isolation.md), section "Node-owned OS
  isolation".

A fourth class, `hosted_enforced`, exists in the `hosted-controller` profile
(`bundles/.ryeos/node/init/profiles/hosted-controller.yaml`). It asks a
provider container to run the namespace sandbox. Whether a given container
platform can satisfy it depends on whether that platform allows the probe the
sandbox needs; the profile says some do not, in which case the class is allowed
by policy but never resolves. It is not part of the three situations above.

### Capabilities sit on top of the class

The class sets what a node must prove; the node then proves named capabilities
(`limits:scope`, `isolation:namespaces`, `storage:durable_root` and others).
`ryeos node doctor` shows what the host proves and what is missing (the
`requires_capabilities` comment in each profile row says so;
`run_node_doctor_command` in `crates/bin/cli/src/lifecycle_commands.rs` is the
command). The capability report is built in
`crates/daemon/ryeos-node/src/capability_report.rs`.

One more exception to enclosure is data, not a mode: a tool that declares
`host_authority: required` may run on the host, unconfined, only under an exact
operator grant in the `host_access` section, and only on a class that offers
it (`host_direct: operator_granted` on `local` and `local_unconfined`;
`unavailable` on `hosted`). Same profile file.

## Recording depth

Recording depth is how much ryeos records about what a hosted program did, and
so what can honestly be claimed about it afterwards. The names are what the
docs and the UI use. Each depth includes everything below it.

| Depth | ryeos records | You can claim afterwards | You cannot claim |
|---|---|---|---|
| **opaque** | The start and end of the run, who launched it, the item and its inputs, how it ended, the result | what ran, by whom, when, how it ended, in what isolation | what it did inside |
| **captured** | Plus the raw streams in order (terminal output, input, or a browser's screen and network log) | exactly what was on screen or exchanged, and when | that it can be re-run or forked: a recording is evidence, not a reproducible run |
| **signalled** | Plus the program's own status reports (working, waiting, blocked, done), when its protocol declares signalled and it emits them; the record states the signals actually received, including none | better interface: needs-input, progress, reattach | that any of it is true: a program's own reports are hints, never approvals or evidence |
| **structured** | Plus each tool call, file change, approval and result as typed events, through an adapter that speaks the ryeos protocol | full replay, branching, rewind, verified effects | (nothing further) |

What exists today, and what shows it:

- **opaque** is the floor and it ships. A tool that declares
  `protocol:ryeos/core/opaque` is run with JSON on stdin and one result on exit,
  with no callback channel and one bounded execution-evidence record:
  `bundles/core/.ryeos/protocols/ryeos/core/opaque.yaml`; the reference is
  [Protocol: opaque](protocols/opaque.md). Every run's thread carries
  lifecycle events, among them `thread_created` and `thread_completed`
  (the recognized event types in
  `crates/daemon/ryeos-app/src/event_store_service.rs`). The terminal event is a summary and keeps a large result out
  of the event: the test in
  `crates/daemon/ryeos-app/src/state_store/tests/launch_tests.rs` that finds the
  `thread_completed` event and asserts `result_present` and
  `result_size_bytes`.
- **structured** ships for directive and graph runs: the thread records
  `cognition_in`, `cognition_out`, `tool_call_start` and `tool_call_result`
  events: they are in the pinned list of event types a run may append, checked
  by `bounded_ceiling_appends_only_observation_and_log_event_types` in
  `crates/daemon/ryeos-app/src/callback_token.rs`.
- **captured** and **signalled** are defined here but no shipped kind, bundle or
  view records raw streams or reads status reports yet. Do not expect "watch" or
  "needs input" on a run until one does. A claim on this page about them is a
  definition only.

Rules that hold at every depth:

1. Opaque is the floor and the promise: anything can run. Everything deeper is
   optional.
2. The kernel does not learn what a terminal or a browser is. Deeper depths come
   from bundles, and a view per kind of stream is drawn on the client.
3. A client shows a run's depth and offers nothing beyond it: a captured run
   offers "watch", never "fork".
4. Only structured adapters, or a person's signed act, produce authoritative
   effects and approvals. A program's own status reports are never approval.
5. One program can run at different depths in different deployments. Each
   deployment declares its depth.
6. No fallback. The depth is declared in the protocol, and the node either
   provides it or refuses the launch with a typed refusal: a captured run whose
   stream cannot be attached never starts as opaque. The record states what was
   observed against what was declared (for example "signalled, 0 signals
   received"), and a run is never shown at a depth other than the one declared.

What enforces rule 6 today, and the test that shows it:

- Every core protocol declares its depth in its `recording_depth` field, for
  example `bundles/core/.ryeos/protocols/ryeos/core/opaque.yaml` (opaque).
  A launch is admitted only when the resolved executor declares that depth for
  the protocol: `admit_recording_depth` in
  `crates/engine/ryeos-engine/src/authority/protocols/registry.rs`, shown by
  `a_depth_is_admitted_only_when_the_resolved_executor_declares_it_for_the_protocol`
  in that file.
- Otherwise the launch is refused before anything starts, with the typed code
  `recording_depth_unavailable`, and never downgraded: a worker whose entry is
  opaque, lesser or missing is refused by
  `an_opaque_lesser_or_missing_entry_is_refused_typed`, and a worker naming no
  protocol by `a_worker_naming_no_protocol_is_refused_typed` (same file). A
  worker that declares a depth for a protocol it does not name, such as the
  runtime protocol beside its own, is refused with its own code,
  `recording_depth_foreign_protocol`, by
  `a_worker_naming_the_runtime_protocol_is_refused_typed_even_beside_its_own`
  (same file). A recovered launch ends such a row with the unavailable code and
  spawns and attaches nothing:
  `a_recovered_direct_item_without_the_required_depth_ends_with_the_typed_code`
  (`crates/engine/ryeos-executor/src/execution/runner.rs`). A
  delegating runtime with no worker, or with two, is refused typed by
  `a_marker_with_no_worker_or_with_two_workers_is_refused_typed`
  (`crates/engine/ryeos-executor/src/execution/launch_preparation.rs`), which
  shows the typed code and not that nothing spawns.
- So a protocol declaring `captured` or `signalled` is refused the same way
  wherever no executor declares that depth for it, which is every shipped
  bundle today (see above). The admission test
  `a_depth_is_admitted_only_when_the_resolved_executor_declares_it_for_the_protocol`
  (registry.rs) covers a depth no executor declares; no launch-level test names
  `captured` or `signalled` on its own yet.
- The record states declared against observed: the daemon counts the typed
  actions among a run's stored events when it settles, in
  `crates/daemon/ryeos-app/src/recording_observation.rs`, and writes the depth
  once, on the signed terminal snapshot. `the_recording_depth_is_written_once`
  and `the_second_write_refusal_is_a_typed_error` pin the write-once rule, and
  `only_the_settle_path_writes_a_snapshots_recording_depth`
  (`crates/daemon/ryeos-app/tests/recording_depth_writer_guard.rs`) pins that no
  other path writes it.

What an operator can read before a launch: `ryeos bundle list` carries a
`recording_depths` listing, and `ryeos node doctor` a `recording_depths` row,
of the depths the installed runtimes and workers declare for the protocols they
run under. It is worded "declared by installed items (not measured)": a list of
declarations from installed items signed by a key the node trusts, read through
the one reader of an item's `recording_depths`, never a measurement and never a
guarantee. Only the node's operator receives it: the service's signed
disclosure names no `recording_depths` pointer for any other caller, so a
principal, a seat or a public caller gets none of it. The operator sees, for
each depth and protocol, the installed items that declare it and how many they
are (the number of distinct installed items declaring it). An item whose
declaration names a protocol it does not run under contributes nothing to any
entry or count, and the operator sees it listed as refused, typed
(`recording_depth_foreign_protocol`); an item that does not verify as trusted
installed content is counted, with the reason, as unverified, and also
contributes nothing. The signed node capability report lists one entry per
installed recording depth, named `recording_depth:<protocol>:<depth>`, from the
same function, with the grade `declared`: a signed installed item says it
records that depth and nothing measured it. No capability floor accepts that
grade, so the entries never meet or change a floor, and nothing admits a launch
from them. The report is written first without them and again once the engine
has been built, so a node whose engine fails to build still leaves a report.

Not yet enforced: no client display of declared against observed is built (the
thread read carries both on the settled record; a screen showing them is not),
so "a run is never shown at a depth other than the one declared" is held by the
record, not by a view. That is the open part of the recording-depth work, and a
claim about it on this page is a definition only.
