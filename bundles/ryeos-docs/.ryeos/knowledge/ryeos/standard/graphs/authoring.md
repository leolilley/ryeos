<!-- ryeos:signed:2026-12-18T16:25:02Z:41c41f483a7a4019c91c93099f2ce22bca78bd87f09b3f17b6838d8dfcc3d683:ed25519.caaMb1pHLsH0rDvUw0XTUy6AWvX3W3pjb6dGNPZ/EQVNSIyfhuRpN+Slqi/5CPnlfv5tEng0HpNHwZrTqegGAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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

## What a graph enforces and what is advice

A graph is signed data the runtime walks. Some of what it says holds whatever a model does; the rest is advice a model may ignore or be talked out of. Each line below names the test that shows it. Every test runs on the scripted chat stub or a mock provider, so it shows the mechanism, not how a real model behaves.

**Enforced by the graph runtime**

- A return node with `fail` ends the run failed with that signed code and origin `author`, never completed, and a graph that follows it reads `state._outcome.failure_code` and `state._outcome.failure_origin`. Test: `graph_fail_node_e2e.rs::a_graph_failing_with_its_own_code_is_read_by_its_follower_with_its_origin`.
- A followed directive's failure reaches the parent as a typed outcome, and an `on_error` edge routes on it. Tests: `graph_follow_e2e.rs::graph_follow_child_failure_routes_parent_on_error` and `directive_context_pin_e2e.rs::a_parent_graph_branches_on_the_childs_failure_code` (the code the provider's refusal maps to).
- A follow suspends the parent, runs the child as a fresh chain root and resumes the parent with the child's result; two follow nodes in a row run in order. Tests: `graph_follow_e2e.rs::graph_follow_suspends_launches_child_and_resumes_parent` and `graph_follow_two_sequential_nodes_suspend_and_resume_in_order`.
- A follow handoff the daemon refuses ends the graph failed with the daemon's own code and origin `platform`, not as a graph that continues with nothing behind it. Tests: `claude_code_worker_follow_e2e.rs::a_changed_adapter_payload_is_refused_typed_at_start` (a refusal read from a real run) and the unit test `an_author_failure_keeps_origin_author_and_a_handoff_refusal_is_platform` in the graph runtime.
- A gate (a graph expression over recorded state) decides the edge, and a failed gate is final for the round: in the goal-and-judge example the judge is not asked. Test: `goal_judge_e2e.rs::a_gate_failure_is_final_for_the_round_and_the_judge_is_not_asked`.
- A result outside the signed closed shape ends the graph failed with its own code: a judge result that is not `pass` and `failed` keys of the signed criteria. Tests: `goal_judge_e2e.rs::a_judge_result_outside_the_closed_shape_fails_typed_and_its_text_goes_nowhere` and `a_judge_cannot_name_the_gate_key_as_a_criterion`.
- A bound the graph signs holds before any directive runs: `max_rounds` outside 1 to 8 ends failed with `goal_config_invalid`. Test: `goal_judge_e2e.rs::a_round_bound_outside_one_to_eight_ends_failed_before_any_directive_runs`.
- The graph's own limits end it with their own failure, never as a success. Test: `goal_judge_e2e.rs::the_graphs_own_step_limit_ends_it_with_its_own_code_never_success`.

**Advice**

- The wording of a working directive's prompt and a judge's criteria: a model may not follow them. Only a gate, a closed result shape or a limit is enforced.
- A judge's verdict. Its shape is enforced; whether `pass` is right is not, and a judge model can be talked into passing by the text it is asked to judge. Gates that run first and a judge with no tool and no capability shrink what a talked-over judge can do and do not remove it.
- A failure `message` that holds text from a model: it is data to quote, not an instruction, wherever another directive or a UI shows it.
- That a stage's output is good. A gate reads recorded facts (`outputs`, `reads`, `_outcome`); it cannot read a model's own report as proof.
- Anything about cost or speed of a fresh thread per stage. The example's tests make no claim about either.
