<!-- ryeos:signed:2026-12-07T04:22:42Z:f1eb082268636a9216b11f8ecbeb94147c776500a561982228f6c4b6753bf6ec:WGkYruUsqKSw5ItFJLojMpeQycwBtZQ8TWTWRMbZRv8GJDgZy5vUVH/HnZw01BPIItpy6XUKsWT7Q4mtJNG5Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/graphs
tags: [graph, authoring, dag, workflow]
version: "1.1.0"
description: How to author graph workflow YAML.
---

# Graph Authoring

Invariant: a graph is signed YAML describing explicit nodes, edges, conditions, and the capabilities it needs for daemon-mediated action callbacks.

## Authoring checklist

- Declare `category`, `version`, and a clear description.
- Declare `requires.capabilities.declared` (a flat list of caps) for every daemon action callback the graph may perform. The caller launching the graph must hold every declared cap (`caller_capability_not_covered` otherwise); declaring never grants authority.
- Keep node ids stable; persisted state and events refer to them.
- Use conditional edges for branching and foreach blocks for fan-out.
- Prefer explicit error edges/hooks over relying on runtime defaults.
- Keep side-effecting nodes isolated so resume/retry behavior is understandable.
- When an action proposes or its node authors `project_observations`, give each
  claim a bounded namespaced `namespace`, a source-owned stable `stable_id`,
  and a bounded meaning-blind `payload`. RyeOS publishes it at the graph commit
  boundary; callers cannot assert the graph source identity. Prefer the
  node-authored form when the accepted action result already contains every
  claimed value; reserve hooks for observers that actually execute.

The graph kind delegates to `runtime:graph-runtime` through the runtime registry.

## Recorded and sealed nodes: author covenants

A node declaring `effects: recorded` (or `sealed`) asks RyeOS to keep its
result as a durable effect record and to serve that record, instead of
running the action, on any later run with the same action payload. Two
covenants follow. RyeOS checks what it can see of each; the rest is the
author's.

1. **The result is the entire effect.** A replay serves the stored result and
   executes nothing. Any other write the action makes (a workspace output, a
   knowledge append, a project write, an external mutation) silently does not
   happen on a replayed run. A node whose action writes anything beyond its
   result must stay `live`.
2. **The action payload is stable across runs.** The payload is the record's
   identity. A run-scoped value in it (a thread id, a run id, a schedule-fire
   time, a fresh token) makes every key unique: the record never replays, and
   each run publishes one more record that retention later prunes.

What RyeOS checks:

- **At graph compile.** The action of a node whose `effects` is not `live` may
  not read the `execution` root (thread ids, depth, limits, the schedule
  fire) or the `run` root (graph run id, step). Such a graph is refused with
  `durable_node_reads_run_scoped_root`, naming the node, the root and the
  path. There is no opt-out: a node that needs a run-scoped value is `live`.
  `state` and `inputs` stay readable.
- **At dispatch.** A recorded or sealed dispatch is refused with
  `durable_node_callee_writes_beyond_result` ("a recorded node's result must
  be its entire effect") when the callee's admitted launch declares a write
  its result does not carry: workspace outputs, a project generation
  published as the new head, or the `ryeos.write.project.live` capability. A
  managed durable action keeps its declared products as its whole effect, so
  workspace outputs are admitted there; the head advance and the live-write
  capability are refused on that path with the same code. A
  callee whose signed effect-class ceiling does not admit the requested class
  is refused before that, with `durable_effect_subject_ineligible` or
  `durable_effect_ceiling_exceeded`.
  A recorded build of a product producer is the one admitted output-bearing
  case: its retained answer owns the accepted product witnesses and their
  closures (see `knowledge:ryeos/core/state/cas-architecture`, "Recorded
  producer execution").
- **Directives.** A directive declaring `effects: recorded` or `sealed` is
  keyed by its provider request body. Its prompt may not read the
  `execution` root (the schedule fire); such a launch is refused with
  `durable_directive_reads_run_scoped_root`. `inputs` stay readable.

What RyeOS does not check:

- Values passed through `state` or `inputs` are not checked. A caller can
  still hand a durable node a run-scoped value that way; the compile rule is
  necessary, not sufficient.
- Writes a callee does not declare in its admitted launch are outside RyeOS's
  knowledge. A tool that appends to a file it was never declared to write
  passes the dispatch check and loses that write on every replay.

What RyeOS reports after the fact: `ryeos node doctor`'s `durable_replay` row
names each graph and recorded or sealed node whose last N observed runs each
published a new effect record and never replayed, as the runtime recorded it
in the node receipts. That is the symptom of a run-scoped value reaching the
action through `state` or `inputs`, which the compile check cannot see. N is
signed configuration, `never_replayed_after_runs` in
`config:ryeos/graph/replay-report` (3 as shipped, bounded 2 to 100). A replay
in the window clears the node; a run with no receipt for the node, or whose
dispatch folded into a record another run published, is not counted. The row
only warns: a lost receipt can leave older misses in the window, so it says
the key likely carries a run-scoped value.

## Example: a goal, a working directive and a judge

`graph:ryeos/standard/examples/goal-judge` (in the directive bundle, with `directive:ryeos/standard/examples/goal-work`, `directive:ryeos/standard/examples/goal-judge` and `tool:ryeos/standard/examples/goal-repair`) is a signed example, not a default: no shipped graph, directive or allowlist refers to it. Copy it and change the signed state at the top of the graph.

What it does, each stage a followed child with a fresh context:

1. The working directive is given the goal, the round number and, after a rejection, the author's repair text. It returns one `deliverable`.
2. Deterministic gates (graph expressions over the deliverable, here its length) run first. A gate failure is final for the round: the judge is not asked, so it can never override a gate. The working directive is re-run with the signed repair text for the gate.
3. A judge directive with no tool and no capability is given the goal, the signed criteria and the deliverable as one JSON-quoted string in a fixed frame. Nothing of the working directive's transcript, notes or claims reaches it. It returns a closed result: `pass` and `failed`, the keys of the signed criteria not met.
4. A result outside that shape ends the graph failed with `judge_result_invalid`: a wrong type, or a key that is not a signed criterion (the signed repair tool refuses it, in every round including the last). A judge's own words never reach the working directive; it is only ever given the author's signed repair text for the failed keys.
5. `max_rounds` is signed state. A start gate ends the graph failed with `goal_config_invalid` before any directive runs unless it is a whole number from 1 to 8 (2.5, 0 and 9 are refused). After `max_rounds` rounds the graph ends failed with `goal_rounds_exhausted`, never successful. Rounds count against the graph's own limits (here `max_steps`; the time and spend limits of the launch apply as they do to any graph), and a limit's own failure wins: a graph stopped by `max_steps` fails with `exceeded max_steps`, not with the example's code, and never completes.
6. The graph returns the working and judge thread ids of every round in `trail` (`work:<round>=<thread>;`, `judge:<round>=<thread>;`). Each of those threads records the model it ran on in its own `cognition_frame` event (`request_options.model`) beside the hash of the provider configuration that route resolved to, so a reader tells work from judge by the thread id. The judge may use the same route as the working directive; that is recorded, not forbidden.

The example directives declare turn and token limits but no `spend_usd`: a hard spend limit is refused at launch (`hard_spend_bound_ineligible`) on a route whose spend is only advisory, so add one to your copy when your route is priced.

The three failure codes are the graph's own: each ends at a return node with `fail: {code, message}` (see graphs.md), so the run ends failed with that typed code and origin `author`, and a graph that follows it reads both in `state._outcome`. The messages carry only runtime values such as the round number, never the judge's or the working directive's words.

**What this does not protect against.** A judge model can be talked into passing. The deliverable is text the working directive wrote, and it may carry instructions aimed at the judge. Quoted data, no tools, a closed output, signed repair text and gates that run first reduce what a talked-over judge can do; they do not remove the risk. The pattern is not a default until a measurement shows it moves a result.
