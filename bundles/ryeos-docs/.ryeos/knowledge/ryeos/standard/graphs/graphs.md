<!-- ryeos:signed:2027-01-02T08:18:20Z:6471fef82893c673cb14063d44ffc2235c40bc13c58a63a936eae5894cab5cdd:ed25519.rpmq1aZI+QgVfX7+ALBBzTTXSIPQq5olrztqK1ga0RcP7N6B23eCeaYzzXXgpRy9WyG1TpWHdMgOV0fPmDxLAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
tags: [reference, graphs, dag, state-machine]
version: "1.1.1"
description: >
  How state graphs work — YAML DAG definitions, node types,
  conditional edges, foreach, hooks, and state persistence.
---

# State Graphs

State graphs are declarative YAML state machines executed by the
state-graph runtime. They define multi-step workflows with
conditional branching, parallel execution, and persistent state.

## Graph Structure

```yaml
version: "1.0.0"
category: my
config:
  start: fetch
  on_error: fail
  state: {attempts: 0}
  nodes:
    fetch:
      action:
        item_id: "tool:ryeos/core/fetch"
        params: {item_ref: "knowledge:project/context"}
      assign:
        context: "${result}"
        attempts: "${state.attempts + 1}"
      next: {type: unconditional, to: process}
    process:
      action:
        item_id: "tool:my/process"
        params: {input: "${state.context}"}
      next:
        type: conditional
        branches:
          - when: 'result.status == "ok"'
            to: done
          - to: handle_error
    handle_error:
      action: {item_id: "tool:my/error-handler"}
      next: {type: unconditional, to: done}
    done:
      node_type: return
      output: "${state.context}"
```

## Inheritance and the executable graph

Graphs may `extend` another graph. Every child still declares its own
`version` and `category`. The generic extends-chain composer processes the
deepest ancestor first and applies these rules:

- omitted `config` keys inherit;
- a declared `config` key replaces that complete inherited value;
- `nodes` and `hooks` are never recursively or ID-wise merged;
- `requires.capabilities` can only narrow at each direct parent/child edge;
- `hooks: []` explicitly clears the inherited authored hook list.

This shallow rule makes graph reuse predictable: a child may inherit a whole
topology and change `max_steps`, but declaring `nodes` supplies the complete
effective node mapping. After composition, the signed graph validator proves
that `start`, every edge and error target, expressions, retry policy, hooks,
and capability facts are coherent.

The result in `LaunchEnvelope.resolution.composed.composed` is the executable
graph. The runtime never reconstructs behavior from the root file or reopens
ancestor paths. Root and ancestor bytes remain visible provenance.

## Nodes

Each node has:
- **`node_type`** — `action` (default), `foreach`, `gate`, `ask`, or `return`
- **`action`** — callback action to execute on action/foreach nodes
- **`assign`** — mapping evaluated from the pre-assignment state and `result`
- **`next`** — unconditional target or ordered conditional branches
- **`on_error`** — a recovery target, overriding top-level `fail`/`continue`
- **`cache_result`** — opt-in, execution-local result caching for repeated
  ordinary action nodes; entries never persist across runs or resumes

### Actions

```yaml
action:
  item_id: "tool:my/deploy"          # Execute a tool
  params: { target: "staging" }

action:
  item_id: "directive:my/review"     # Execute a directive
  params: { scope: "full" }
```

An action result may propose authoritative, meaning-blind project observations:

```json
{
  "project_observations": [{
    "namespace": "example.classification",
    "stable_id": "classification:subject-1",
    "payload": {"status": "accepted"}
  }]
}
```

When the graph already has every claimed value, author the same bounded
request directly on the action node instead of dispatching an observation-only
tool or hook:

```yaml
classify:
  action: {item_id: "tool:my/classify", params: {subject: "${inputs.subject}"}}
  project_observations:
    - namespace: example.classification
      stable_id: "classification:${inputs.subject}"
      payload:
        status: "${result.status}"
        graph_run_id: "${run.graph_run_id}"
```

The field is valid only on an ordinary action node. It renders from the same
pre-assignment `state`, `inputs`, successful `result`, `dispatch`, and `run`
context as `assign`, and it does not launch a second child. Use a hook when an
independent observer must execute or derive new evidence; do not use one merely
to repackage values already accepted at the node fence.

### What a followed directive read: `dispatch.reads`

After an action node that follows a directive (`follow: true`), `dispatch.reads`
holds what that directive's own recorded tool calls show it read, projected by
the daemon from the child's chain (all threads of its continuation chain):

```yaml
dispatch.reads:
  refs:                       # at most 256, each ref at most 512 bytes
    - tool: "tool:ryeos/core/fetch"
      space: bundle           # bundle | node | project
      ref: "knowledge:a/b"    # what the model asked for
      basis: requested
  truncated: false            # true when the list was cut to a bound
  covered: declared-read-tools-only
```

After any other action, and after a follow whose child is not a directive,
`dispatch.reads` is `null`, never an empty list; test for it rather than for
`refs`. It is never read from the result.

Read these limits before branching on it:

- **Only declared read tools are covered.** A tool counts when its signed item
  declares `reads: {argument: <name>}` (`fetch` and `compose` do). A shell or
  script that opens a file, and every project-file read, is not covered, and
  the fact does not say so per read: `covered` does.
- **A call counts only when it succeeded and the daemon executed that tool for
  it.** The tool is the item the daemon dispatched, taken from the daemon's own
  child record, never from what the runtime wrote about itself. `space` is
  where the tool resolved, recorded by the daemon at launch. A project-space
  tool can declare `reads` without reading anything, so a condition that
  matters filters on `space` being `bundle` or `node`. The projection never
  upgrades a project-space entry.
- **`basis: requested` is the model's own argument.** It shows the call
  succeeded, not that the content reached the model's reasoning or was
  understood. `resolved` is reserved for a tool whose result names a canonical
  item ref; none does yet. A host path a tool reports is never copied here.
- **One residual:** the daemon does not record which model call an operation
  was. That link, and the argument the ref comes from, come from the run's own
  recorded turns, so a runtime that lied about its own turns could attach a
  different call's argument to a read-declaring tool it really dispatched. It
  cannot name a tool it did not dispatch or change a space.

Graph-authored requests remain behind successful assignment and branch
evaluation. Action-returned requests retain the existing dispatch-observation
fence. On a successful action their combined list may contain at most 256
entries. The daemon supplies the chain and admitted graph
definition/effective digest, derives the durable observation identity, and
refuses ordinary runtime append of the reserved event kind. A byte-identical
retry returns the original event; reusing the same source-scoped stable ID with
different payload or occurrence fails the graph commit. The field therefore
projects one selectable entity across a crash/retry. This boundary is for
accepted project claims, not progress telemetry; use milestones for advisory
status.

### Ending a graph failed with its own code

A return node ends a graph completed and carries its `output`. A return node
that declares `fail` instead ends the graph failed, never completed:

```yaml
too_many_rounds:
  node_type: return
  fail: {code: goal_rounds_exhausted, message: "gave up after ${state.round} rounds"}
```

`fail` and `output` are mutually exclusive and `fail` is valid only on a return
node. `code` is a literal of 3 to 64 characters matching `^[a-z][a-z0-9_]*$`
(an expression is refused), so it is signed data a reader can search for.
`message` is a template rendered from state when the node is reached, at most
512 bytes with no control characters; it can hold text from a model, so quote it
wherever it is shown to another directive and show it as plain text in a UI.
A run that ends this way reports a runtime failure whose `origin` is `author`
(the platform's own failures say `platform`), and its `result` is that failure
rather than the graph's result record; the graph's state stays in its events.
A graph that follows it reads `state._outcome.failure_code` and
`state._outcome.failure_origin`; a graph that names a code the platform also
uses is told apart from the platform's failure by the origin.

### Asking a person: the `ask` node

An `ask` node puts a question to a person and waits for the answer, even across
a daemon restart. It declares `ask` (a `prompt` and a list of `options`, each
with a literal `id` and a `label`), and may declare `assign` and `next` as an
action node does. The chosen option is read as `result`: `${result.option_id}`,
`${result.label}` and `${result.ask_id}`.

```yaml
confirm_release:
  node_type: ask
  ask:
    prompt: "Ship ${state.version} to production?"
    options:
      - {id: ship, label: "Ship it"}
      - {id: hold, label: "Hold"}
  assign: {decision: "${result.option_id}"}
  next:
    type: conditional
    branches:
      - {when: 'result.option_id == "ship"', to: deploy}
      - {to: stop}
```

The prompt is rendered once, when the question is raised. The run stops at the
node and the question shows in the attention queue; a holder of
`ryeos.act.thread.answer` answers through `threads/answer`, and the run resumes
at the node with the recorded answer (the question is never raised twice, so a
prompt that would now render differently is not raised again). There is no free
text: the answer is one of the declared ids. An ask node takes no `action`,
`follow`, `detach`, `retry`, `cache_result` or iteration fields. The graph must
hold `ryeos.execute.tool.ryeos/core/ask_user` as a directive does; a graph
without it fails the node with `input_request_not_permitted`. How many options
and how long a prompt may be is the node's policy, judged when the question is
raised.

### Edge Conditions

`next` branches use the same `rye-expr/1` expression language as templates.
Conditions must produce booleans. An entry with no `when` is the single default
branch; explicit `null`, structured path/operator maps, and duplicate defaults
are invalid.

```yaml
next:
  type: conditional
  branches:
    - when: 'state.build_status == "success" && state.tests_passed'
      to: deploy
    - when: 'state.build_status == "failed"'
      to: notify
    - to: default_node
```

Use `==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `in`, arithmetic,
ternaries, and `??` for missing/null fallback. Pure functions include
`length`, `contains`, `keys`, `upper`, `lower`, `json`, `from_json`, `type`,
`exists`, `matches`, `string`, and `number`. Operators are strictly typed:
boolean operators require booleans, ordering compares two numbers or two
strings, and `+` adds two numbers or concatenates two strings. Missing paths
must be handled explicitly with `??` or `exists(path)`. Do not use pipe filters
or structured `path`/`op`/`value` conditions.

#### Assignment and branch candidate

All values in one `assign` mapping read the same pre-assignment state. RyeOS
then merges the complete delta into a candidate and evaluates `next` against
that candidate plus the action `result`. A same-node condition therefore sees
newly assigned `state.*` values:

```yaml
recall:
  action: { item_id: "tool:recall" }
  assign:
    previous_attempts: "${state.attempts}"
    attempts: "${state.attempts + 1}"
    found: "${result.found}"
  next:
    type: conditional
    branches:
      - when: 'state.found && state.attempts > state.previous_attempts'
        to: warm
      - to: study
```

If assignment or branch evaluation fails, the candidate is discarded. An
explicit node `on_error` target receives the unchanged state; top-level
`on_error: fail` terminates; top-level `continue` terminates this graph path as
`completed_with_errors` without retrying or skipping the failed branch.

## Foreach

Use `node_type: foreach` over an array. Sequential iterations may assign: each
successful iteration sees prior successful deltas, while keys within its own
assignment remain simultaneous. Failed items under `continue` add a `null`
result and no delta. Parallel foreach must not declare `assign`; use ordered
`collect` and derive aggregate state in a later node. Its optional
`max_concurrency` must be between 1 and 256. A foreach node cannot declare
`env_requires`; graph-wide `config.env_requires` is checked before `over`
evaluation, the foreach-start lifecycle event, or any iteration dispatch.

```yaml
deploy_all:
  node_type: foreach
  over: "${inputs.targets}"
  as: target
  parallel: true
  max_concurrency: 5
  action:
    item_id: "tool:my/deploy"
    params: {target: "${target}"}
  collect: deployments
  next: {type: unconditional, to: finish}
```

For managed-runtime children whose whole continuation chains must finish before
the graph proceeds, use an **action node with `follow: true` and `over`**, not a
`foreach` node:

```yaml
review_all:
  node_type: action
  over: "${inputs.subjects}"
  as: subject
  parallel: true
  max_concurrency: 4
  follow: true
  action:
    item_id: "directive:example/review"
    params:
      subject: "${subject}"
      run_id: "${run.graph_run_id}"
  facets: {cohort: "${run.graph_run_id}", subject: "${subject}"}
  collect: reviews
  collect_threads: review_threads
  on_error: handle-failure
  next: {type: unconditional, to: finish}
```

This cohort form requires `as` and `parallel: true`; `collect` and
`collect_threads`, when present, must use distinct state keys and differ from
`as`, and the node must not declare `assign`, `retry`, caching, or `detach`.
`max_concurrency`, when set, must be between 1 and 256 and bounds
launched-and-live child chains. Result collection is input-ordered and failed
slots are `null`. `collect_threads` independently records the exact daemon-owned
terminal thread id for every aligned child chain, including a failed child;
it does not alter the child's return value. Under `continue`, both ordered
collections commit atomically; an explicit redirect or failure discards both.
An empty input contributes `[]` to every declared collection. Actions, params,
and facets render per item, including `${run.graph_run_id}`. The action may use
the ordinary typed `product_selections` field. Those selections belong only to
the rendered child, are included in the bounded cohort and durable child-spec
identity, and are admitted again at child materialization. They are never
inherited from the Graph root or resolved as a latest target binding. The
parent's effective capabilities and hard limits bound every child. The complete
rendered launch cohort is also held to one rye-expr/1 JSON result budget;
exceeding it fails the node before suspension or daemon handoff. See
`graphs/follow.md` for capability wildcard examples, cancellation/resume
behavior, and a complete authoring example.

## Hooks

Declare `config.hooks` to observe graph lifecycle events with the same typed
definition the directive runtime uses (`id`, `event`, optional `condition`,
`action`) — one hook grammar across runtimes.

```yaml
config:
  hooks:
    - id: announce_done
      event: graph_completed
      result: discard
      condition: 'status == "completed"'
      action: { item_id: tool:ops/notify, params: { text: "graph ${graph_id} done" } }
```

Fire points are `graph_started`, `graph_step_completed` (after every node,
with typed `ok`, `error`, or `retry` status), and `graph_completed`.
Each event exposes an exact root schema; unknown hook events and references to
roots outside that event fail graph loading.
Every graph hook declares either `discard` for a side-effect observer or
`observation` for a bounded namespaced `{kind, payload}` record. `control` is
rejected for graph hooks at admission; a hook return value never redirects the
graph.
Hooks are **observers**: a hook action is a real dispatch, its cost accrues to
the run, and it shows in the braid, but it cannot
redirect the walk — routing stays the walker's job. Ordinary condition/action
evaluation or child-dispatch failures are warnings; accounting or integrity
failures invalidate terminal authority and fail closed. Node-level resilience
is the node `retry:` block, not a hook action. See `retry-and-hooks.md` for the
full contract. If an ordinary action already returned the values to record,
prefer node-level `project_observations`; it shares the action commit fence and
does not create an observer child.

Before launch, authored hooks and signed builtin, infrastructure, context,
operator, and project policy are normalized into one captured effective hook
plan. Authored hooks use the graph's admitted capabilities. A configured hook
uses only the dispatch grants declared by its own signed source. The runtime
does not read hook configuration from the filesystem.

## Execution and durability

A graph is advanced by a single sequential walker, one node at a time. Each node
produces exactly one outcome, and every outcome is committed through one fence.
The observable guarantees an author can rely on:

- **The checkpoint is written last.** For an advancing node the durable cursor is
  written only after that node's events, authoritative project observations,
  state mutation, and receipt. A crash anywhere before it leaves the previous
  checkpoint authoritative, so **the current node re-runs on resume** — never a
  half-applied node. Events, receipts,
  and advancing-step hooks are therefore at-least-once observability; only the
  checkpoint advances resumable state.
- **`cache_result` is fenced.** An entry becomes visible only after its advancing
  checkpoint is durable, and never on a `return` node. Entries are
  execution-local and never persist across runs or resumes.
- **Long runs drive themselves.** `max_steps` is the hard total-step ceiling;
  `segment_steps` is a soft per-segment budget. When a segment's budget is spent
  without reaching a terminal node, the walker cuts a machine continuation — it
  settles `continued` and a successor resumes from the last checkpoint, with no
  external orchestration. A crash is simply an unplanned segment cut: same resume
  path.

### State persistence

The last successfully written versioned checkpoint is the authoritative resume
cursor. It records graph definition ref, `effective_definition_digest`,
`expression_language:
"rye-expr/1"`, current node, state, retry count, accounting, and suppressed
errors. Resume requires that identity-bearing local checkpoint and the exact
definition; event replay is not a state reconstruction fallback. An older
schema or identity/language mismatch fails with
`restart_required_after_expression_language_cutover` and requires a new run.
Changing any effective contributor, composed behavior, trust/signer evidence,
or captured hook policy changes the digest, so a live run cannot resume into
that different program — start a new run instead.

Receipts, runtime events, transcripts, and artifacts remain durable
observability, but do not advance resumable state without a later successful
checkpoint write.

For the full execution-model contract — the single commit fence, its exact
ordering, the cache fence, segment continuation, and cooperative control — see
`../runtimes/graph-runtime.md`.

## Permissions

The signed generic composition rules project
`requires.capabilities.declared` into `policy_facts.effective_caps` and narrow
it across every inheritance edge. The graph validator proves parity between
the composed declaration and the policy fact. Each node action is checked
against the resulting admitted authority before execution.

## Thread Integration

Graphs run as threads. You can:
- Tail events: `ryeos thread tail <id>`
- Cancel: `ryeos commands submit <id> cancel`
- Inspect state: `ryeos thread get <id>`
- Read the state variables at a step: `ryeos thread graph-state <id> [--step <n>]`
- Resume interrupted graphs from their identity-bearing local checkpoint

Cancel and kill are **cooperative**: they are honored at a node boundary and
settle the thread as a distinct `cancelled` / `killed` terminal (not `failed`),
never a hard signal landing mid-node. `kill` supersedes `cancel` if both arrive
together.
