<!-- ryeos:signed:2026-12-05T18:30:52Z:641d24b1f4a682fe1b09b436166ca76314abc00c7574da720ca7048ab3e2fe21:/GeVDZXLeob4KMok8kaqJCyzFN+QtCd+PlAnsX7U8plq7LJXTZJiLDwQuWq4lWKIQdtVnOSNj04uA1MZ4xeJAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
tags: [fundamentals, directives, workflows, prompts]
version: "2.1.0"
description: >
  How directives work — YAML frontmatter, free-form prompt body,
  inheritance (extends), capability requirements, limits, and context blocks.
---

# Directives

**A directive authors executable intent for a model—not necessarily an
enduring assistant persona.** It is the primary model-driven item in RyeOS:
authored instructions, composed context, capability requirements and limits.
A markdown file carries the definition; an admitted invocation performs it.

## Why a directive, rather than an agent?

Start by asking what work requires judgment, what inputs it receives and what
it may do. You do not first need to invent a persistent character, workspace
owner or independent identity.

A directive may classify one observation, propose an experiment, or conduct a
longer tool-using investigation within its limits. The runtime's model/tool
loop overlaps with what other systems call an agent loop. The distinction is
what the item names: executable work, not necessarily an enduring entity.

The definition, its individual executions, the model/runtime and the principal
authorising the work are different things. A model's role description is
prompt content; it does not create a key or grant capabilities. See
[Identity model](../../core/identity-model.md).

## Compose judgment into a system

Tools perform operations, directives exercise model-driven judgment, and graphs
coordinate explicit transitions. The project defines objectives and required
evidence. A campaign can use a directive without delegating its acceptance
criteria or publication authority to that directive.

For example, a directive can propose a candidate from admitted observations;
a tool can evaluate it; a graph can require that result before a separately
authorised publication. A successful directive return establishes completion,
not that the proposal is correct or approved.

This is a design pattern, not a requirement to put every decision in a graph.
Direct execution and open-ended investigation remain valid within their
admitted contracts. Assistant experiences can also be built on this substrate.

## File Format

```markdown
---
description: "Review a proposed deployment from supplied evidence"
version: "1.0.0"
model:
  tier: high
requires:
  capabilities:
    declared: []
limits:
  turns: 10
  tokens: 8000
  spend: {usd: "0.5"}
  duration_seconds: 300
---

Review the proposed deployment to ${inputs.environment} using the supplied
evidence. Identify unresolved risks and missing checks. Distinguish observed
facts from assumptions, and return a concise recommendation.

This review does not authorise or perform deployment.
```

The `name` and `category` fields are NOT in the frontmatter — they are
derived automatically from the file path:
- `name` comes from the filename (e.g., `deploy.md` → name: `deploy`)
- `category` comes from the parent directory (e.g., `my-project/deploy.md` → category: `my-project`)

## Body: prompt text

The body is free-form prompt text, commonly written in Markdown. RyeOS does
not require XML, a `<process>` wrapper, an `<Identity>` section, or any ordering
between role instructions and task instructions. Authors may use headings,
lists or tags when useful, but they are prompt structure, not an execution DSL.

In particular, a `<render>` tag does not bypass model interpretation or
guarantee verbatim output. Named steps and condition attributes in prompt text
do not establish mechanically enforced ordering or branching. Use executable
workflow contracts where those guarantees are required. A prompted role does
not establish cryptographic identity or authority.

### Input interpolation

Use rye-expr/1 `${inputs.name}` expressions for input interpolation. Use
  `${inputs.name ?? "default"}` for a nullish fallback and `${json(inputs.value)}`
  when structured data must be embedded in text. Directive bodies expose only
  the `inputs` root, and each reference must name one exact input. Dynamic
  indexes such as `inputs[key]` are rejected (literal `inputs["name"]` is
  accepted) so RyeOS can append every unreferenced input exactly once. `$${`
  emits a literal `${`.

## Frontmatter Fields

### Model Selection
- `model.tier` — abstract capability tier: `fast`, `general`, `high`,
  `orchestrator`, `max`, `code`, `code_max`, `cheap`, `free`
- `model.name` — explicit model name (overrides tier)
- `model.context_window` — override context window size

### Capabilities
- `requires.capabilities.declared` — a flat list of self-asserted capability
  strings the item is allowed to invoke (the cap encodes its own verb). Uses
  dot-namespaced glob patterns:
  - `["ryeos.execute.tool.ryeos.file-system.*"]` — all FS tools
  - `["ryeos.execute.service.fetch"]` — just the fetch service
  - `[]` (or omitted) — no tool execution (read-only directive)
- `requires.capabilities.manifest` — runtime callback authority (bundle events /
  vault / item authoring / project snapshots) the daemon mints only as the
  signed bundle manifest backs it; not self-grantable.

`declared` and `manifest` inherit independently through extends chains. When a
child declares either subtree, that complete declaration replaces the inherited
subtree and must be covered by the immediately effective parent; any widening
fails composition. Omission inherits, while an explicit empty declaration
removes that subtree's authority.

### Limits
- `limits.turns` — max LLM round-trips
- `limits.tool_calls` — max non-lifecycle tool-call attempts across the run.
  Once exhausted, the directive runtime returns ordered limit results for any
  excess calls and stops advertising dispatchable tools, so the model must
  answer from results already gathered. `0` means unlimited.
- `limits.tokens` — settled provider-native token threshold (checked after
  each attempt settles; not a pre-issue token reservation)
- `limits.spend` — hard spend budget as a map from unit to canonical decimal
  string (e.g. `{usd: "0.5"}`; numeric values are rejected, and the retired
  `spend_usd` key is refused). A unit that is absent has no cap, and `"0"` is an
  explicit unlimited cap in that unit. The unit must be the one the route's
  signed tariff charges in: a cap stated only in another unit is refused at
  launch (`budget_unit_not_budgeted`, `budget_kind` `directive`) and never
  leaves the run uncapped, and two finite units in one directive are refused
  (`execution_unit_conflict`). A finite value requires the route to
  carry a mechanically proven spend bound (signed tariff or provider-enforced
  charge cap): the daemon reserves each attempt's worst-case charge before any
  provider contact and shares one allowance across all paid descendants.
  Routes without a proven bound reject a finite hard limit at launch.
  Conservative reserved-maximum charges are reported distinctly from
  provider-reported cost. A limit below one attempt's reservation refuses the
  first attempt with `budget_exceeded` before the provider is contacted. See
  [What one attempt reserves](#what-one-attempt-reserves).
- `limits.duration_seconds` — wall-clock limit that applies per process. The
  node itself enforces it (not the runtime): at the limit the node kills that
  process and the run's status is `timed_out`. Each resume or continuation
  starts a fresh process with a fresh limit, so the limit does not bound the
  whole run unless an aggregate duration is configured; use the run deadline
  below for a bound on the whole run.
- `limits.deadline.reserve_seconds` — time this directive keeps for itself to
  settle after its work is stopped (see Run deadline). Defaults to the signed
  directive limits config.
  Choose it from the worst-case settle time under load, not the idle case: the
  runtime must notice its hard stop, settle itself over the callback and exit
  inside this window. On a saturated node a short reserve (5 s, for example) can
  be too short. The node then kills the runtime at `E` before it settles itself,
  and the thread records a plain `timed_out` without the deadline `phase` and
  `stopped_at_ms`. The PLE directives use 30.
- `limits.wrap_up_seconds` — how long before the hard stop the model is told
  time is short. `0` never tells it. Only meaningful for a run with a deadline.

### Run deadline

A caller sets one deadline for a whole run by passing `run_timeout` (unsigned
seconds) when it launches the root execution. The daemon turns it into one
absolute instant when the execution tree is born. Every descendant, continuation
and resume shares that instant, and restarting the node does not restart the
clock. The node's `caps.aggregate.duration_seconds` caps what a caller may ask
for. Only the root launch may set it: a child that sends `run_timeout` is
refused with `run_timeout_root_only`.

Each level of the tree ends earlier than its parent. An execution keeps its
`limits.deadline.reserve_seconds` for itself, so a child launched before the
parent's reserve window opens is stopped when the window opens, and the parent
still has the reserve to react. A child launched inside the parent's reserve
window (the parent's own fallback work) may use what is left of it, never more.

A directive run with a deadline moves through three phases, with `R` the
reserve and `E` the execution's end:

- running, until `E - R - wrap_up_seconds`;
- wrap-up, until `E - R`: once, the model receives a harness input of kind
  `deadline_wrap_up` stating the time left. It is recorded durably and is not
  repeated after a recovery or continuation;
- hard stop, from `E - R`: any model call in flight is cut, no new turn or tool
  call starts, and the run settles `timed_out` with outcome `deadline`. The
  daemon's own kill at `E` is only the backstop.

Reserves stack with depth. Each level of the tree keeps its own reserve out of
its descendants' time, and every directive defaults to the signed 30 s reserve,
so a child ends 30 s before its parent's hard stop, a grandchild 60 s before,
and so on. A short `run_timeout` with deep nesting can leave a deep descendant
no window at all (it stops as soon as it launches); size `run_timeout` to at
least the depth times the reserve plus the work, or author smaller reserves on
the intermediate items.

A directive's tools are bounded by its hard stop: a tool still running when the
hard stop arrives is cut there, whatever timeout the tool declares. The cut call
is recorded as `tool_interrupted_at_deadline`, an interrupted call whose outcome
is unknown, because the tool may have partially acted before it was stopped. It
is never retried, and the model sees it as an error with that code. A tool call
made at or after the hard stop does not start. A tool's own timeout still
applies when it is the shorter.

The model can ask for the clock with the built-in `time_left` tool, which is
offered only when the run has a deadline. It returns `now_ms`,
`deadline_at_ms`, `remaining_ms` (until the hard stop), `phase`,
`wrap_up_at_ms` and `hard_stop_at_ms`.

A continuation, resume or follow successor whose end has already passed does
not launch: it settles `timed_out` with outcome `deadline` and phase
`elapsed_before_launch`. A thread whose deadline passes while the node is down
settles the same way when the node recovers. A graph reads the outcome as
`outcome_kind: deadline` on its failed branch.

### Context
Context blocks inject knowledge into the LLM prompt:

```yaml
context:
  - position: system
    ref: "knowledge:ryeos/core/signing"      # knowledge entry
  - position: system
    content: "Inline text content"            # literal content
  - position: user
    ref: "knowledge:project/context"          # in user position
```

Context merges through extends chains using
`dict_merge_string_seq_root_last` — the child's context entries
are appended after the parent's.

### Hooks

Directive frontmatter may declare `hooks` for `after_step`, `continuation`,
`provider_error`, `context_pressure`, `before_tool`, `after_tool`,
`turn_incomplete`, `idle` and `finish_check`.
Each hook has `id`, `event`, required `result`, optional `condition`, and
`action`. `discard` and `observation` are observers; `control` is accepted only
where the signed event and layer permit directive control.

`provider_error` fires when the provider refused a request and the provider
entry names the refusal with a code (see `request_rejections` in the model
provider guide). Its context root is `event` with `code`, `status`, `turn` and
`retryable`. It admits only `discard` and `observation` results: the failure is
already typed and a hook cannot turn it into a retry or another outcome.

`context_pressure` fires when live context reaches the compaction trigger
(`trigger: pressure`) and when the provider refused a request with one of the
compaction policy's overflow codes (`trigger: overflow`). Its context root is
`event` with `trigger`, `turn`, `live_context_tokens`, `trigger_tokens`,
`threshold_tokens`, `window_tokens`, `compactions_so_far`,
`last_compaction_turn`, and for an overflow the rejection `code` and `status`.
It carries no conversation text. A `control` result may name the action
`compact` (compact now) or `skip_compaction` (not this time: on pressure the
continuation boundary still applies, on an overflow the typed refusal stands);
with no action the policy decides. Both actions are invalid on any other event,
and `retry` is refused here. A hook that fails, or whose cost violates the
accounting bounds, leaves the policy's default.

`before_tool`, `after_tool`, `turn_incomplete` and `idle` only observe the
run. They admit `discard` and `observation` results, which are validated and
dropped: no result can block a call, retry a turn, end the run or reach the
model. Each context root is `event` and carries names, counts and codes, never
a call's arguments or result text:

| Event | Fires | `event` fields |
|-------|-------|----------------|
| `before_tool` | once per tool call about to be dispatched (not `directive_return`) | `turn`, `tool`, `call_id`, `index`, `batch_size` |
| `after_tool` | once per call after its result is recorded; every call that fired `before_tool` fires it | `turn`, `tool`, `call_id`, `status` (`ok`, `error`, `refused`), `raw_size`, `truncated`, `spilled`, `duplicate` |
| `turn_incomplete` | a provider turn ended without a usable answer | `turn`, `reason` (`output_limit`, `empty_reply`, `malformed_reply`), `outcome` (`corrected`, `failed`, `retried`), `streak` |
| `idle` | the loop guard's idle finding warns the model, and stops the run | `turn`, `phase` (`warned`, `stopped`), `idle_turns`, `grace_turns` |

A call refused before it ran (a limit, the deadline, a failed preflight, or a
sibling of a failed `directive_return`) has `status: refused`. `outcome:
retried` is an empty reply no `empty_replies` policy counts, retried as before,
with `streak` 0. With `empty_replies` declared, corrected empty replies leave no
loop-guard digest, so `idle` does not fire for them and `turn_incomplete` does.

A hook's own action runs as a child dispatch; it never fires the parent run's
tool hooks. A hook that fails, or whose cost violates the accounting bounds, is
warned about in the process log and the run goes on. Hook cost counts against
the run's limits. The signed `execution.observing_hooks_per_turn` (default 64,
range 1..=1024) caps how many dispatches these events make in one provider turn;
past it the turn's remaining observations are skipped and warned about once.
After a crash an event can fire again (at least once). These events ship with the
directive kind-schema; a runtime older than the schema never fires them, so a
hook on one is silently inert until the runtime is updated with it.

### The plan tool

A directive that declares `plan: { max_steps, max_step_bytes }` in its header gets
a built-in `plan` tool (the name is reserved, like `time_left`). The model sends
the whole checklist each call, each step `pending`, `in_progress` or `completed`,
and at most one `in_progress`; a call that breaks a bound, uses another status or
carries a control character is refused as a tool error the model sees. The
runtime ceilings are 64 steps, 512 bytes a step and 16 KiB in all. Without the
header field the tool does not exist.

Nothing is written per update: the newest accepted `plan` call in the
conversation is the state. When a compaction or a successor start drops that
call, the runtime pins one input, origin `plan`, kind `plan_state_rev_<n>`,
saying "your plan as recorded when the context was last cut" with each step quoted as data, and that a later plan call replaces it; a plan
call still inside the kept turns carries itself and nothing is added. The pinned
plan is the model's own words, never the harness speaking, and it counts toward
the pinned-size bound. It proves nothing about the work: a model can mark every
step complete without doing it, so the plan is a memory aid, not evidence.

### Delegates

A directive that declares `delegates: { refs, detach, wait_seconds }` in its
header gets two built-in tools, `delegate` and `delegate_status` (both names are
reserved). `refs` lists the `directive:` refs the run may start, at most 16;
`delegate` takes `ref`, one of them, and `inputs`, an object of at most 16 KiB,
and starts that directive as a detached child. The model gets `{handle, queued}`
at once and carries on. Without the header field neither tool exists.

A delegate is a child like any other: it takes one of the run's `spawns`, runs
one level deeper, and cannot start once the run's spend is used up; each of
these refuses the call with the limit's own code. The daemon admits it exactly
as it admits a detached child this key launches directly, with no more
capability than that launch would get; delegation widens nothing.

`delegate_status` reads a handle's state from the daemon's record: `status`,
`settled` and `outcome_code`, never the child's text. The daemon answers only
for a child this run's chain started detached; any other handle, even one of
the same owner, is refused `not_your_child`.

When a delegate settles, the run is told once, before its next turn, by an
input of origin `delegate` and kind `delegate_done_turn_<turn>_seq_<n>`: a
fixed line `Delegated run <handle> settled: <outcome>.`, where the outcome is
the daemon's code, then the child's result as one quoted JSON string of at most
4 KiB (a longer one is cut and says so). The child's words are data inside that
frame; they never speak as the harness. Each outstanding delegate is read at
most once per turn boundary.

A reply that would finish the run while a delegate is still running does not
finish it. The run reads its delegates with a backoff of at least a second
until they settle, `wait_seconds` pass (default 120, at most 900) or the run's
hard stop comes; nothing extends a limit. If notices arrived and a turn is
left, the model gets that turn. Delegates still running when the wait ends
fail the run with `delegate_outstanding`. With `detach: true` the run finishes
at once and names the delegates it left running in its warnings.

The outstanding delegates are rebuilt from the record on a restart and in a
successor: the handles in `delegate` results less those a recorded notice
names, so a notice is given exactly once. A delegate shows only that a child
ran and how it ended; it is not evidence that the child's work is right.

### Finish checks and reminders

A directive may sign what the model is told. Two result kinds carry signed
text: `verdict` and `notice`. A hook that declares either also declares `steer`:
a per-run `limit` and a map of `texts`. The hook's action never returns text.
It returns one key of that map, and the runtime shows the model the signed text
with only these slots filled, each by a value the runtime computed: `{turn}`,
`{attempt}` and `{remaining}`. Any other field, value or key in the action's
result fails the run (`finish_check_invalid`). A text is at most 4096 bytes, a
key is lowercase letters, digits and `_`, and an infrastructure-layer hook
cannot declare either kind. A configured (policy) hook takes its texts only
from the operator's signed node policy.

`finish_check` fires when the model replies with no tool call and the run would
finish, after any pending operator input is folded. Its only result is
`verdict`, and its `event` root is `turn`, `attempt` and `rejections_left`: it
never carries the reply. The action returns `{verdict: accept}` or
`{verdict: reject, reason: <key>}`.

- A rejection appends the signed text as a durable harness input of kind
  `finish_check_turn_<turn>_attempt_<n>` and takes another turn. The model's
  reply stays in the conversation. `limit` (1 to 16) is a total for the run, not
  a streak; a rejection never adds a turn, time or spend the limits did not
  allow, and a limit that ends the run first records its own code.
- Past `limit` the run ends failed with `finish_check_retries_exhausted`. A
  check that cannot run ends it `finish_check_failed`. Neither ever settles as a
  success, and a finish check is never advisory.
- The check runs under the directive's admitted capabilities and gains none. It
  decides from what it can read. A check that reads files the model wrote can be
  satisfied by files the model wrote; write the check to read something the
  model cannot produce by claiming it.

`notice` may be declared on `after_step` and `continuation`. The action returns
`{notice: <key>}`; the signed text is appended as a harness input of kind
`notice_turn_<turn>_seq_<n>` and shown with the next request. `limit` (1 to 64)
is the most reminders given in the run; past it a reminder is dropped with a
warning. A reminder is advice: it never changes how the run ends. Both kinds are
counted from the run's recorded history, so a restart neither repeats nor loses
one.

Authored hook inheritance is atomic. Omitting `hooks` inherits the nearest
ancestor's complete list. `hooks: []` clears it. A declared non-empty list
replaces it completely; hooks are not merged by ID. `hooks: null` and duplicate
effective IDs fail composition/admission.

After context rendering, the daemon captures authored hooks together with
signed configured policy into the finalized effective program. Authored hooks
use the directive's admitted caps; configured hooks use only their signed
source's grants. The directive runtime compiles that captured plan and never
loads hook policy from the live filesystem.

### Required tool calls

`tool_choice` says whether a turn must call a tool: `auto` (the default) leaves
it to the model, `any` requires some call, and any other value names the one
tool the model must call (so a tool literally named `auto` or `any` cannot be
required by name). `require_tool_after_rejection: true` requires a call
on the turn that follows a finish-check rejection; with `tool_choice: auto` that
turn requires any call, and a named choice stays named. A turn that offers no
tools (a compaction summary, or a run whose tool calls are used up) requires
none.

The requirement is written into the request in the provider's own wire form.
Each provider record signs that form under `schemas.tool_choice`: an `any`
mapping and a `named` mapping (carrying `"{name}"` where the tool name goes),
each merged into the request body of a forced turn. A provider that declares
no form for what the directive asks for refuses the launch with
`tool_choice_unsupported`; nothing falls back to asking for the call in prose.
A named tool the turn does not offer fails the run with
`tool_choice_tool_unavailable`. The turn after a rejection is worked out from
the run's record, so a restart keeps it forced.

A gateway may accept the field and ignore it. A reply with no call on a forced
turn is then handled like any reply with no call: the finish check runs again.
Whether a given gateway honours the field is something to measure on it, not
something the request can promise.

## What one attempt reserves

On a route with a signed tariff, each provider attempt reserves its worst case
before the request is sent:

- the model's context window at the input rate, plus
- the output ceiling (`max_provider_output_tokens_per_turn`) at the output
  rate, plus
- any per-request rate the tariff covers.

A tariff that covers cache or reasoning tokens bounds them the same way (cache
dimensions by the context window, reasoning by the output ceiling). Each term
is rounded up.

For example, Claude Haiku 4.5 in the shipped `anthropic.yaml` has a 200000-token
context window, $1 per million input tokens and $5 per million output tokens
(`pricing_generation: anthropic-2026-07`, read 6 December 2026). At the default
output ceiling of 32768 one attempt reserves $0.2 + $0.16384 = **$0.36384**,
however short the prompt is. The charge settled afterwards is for what the
attempt used.

So choose `limits.spend` from the reservation, not from the expected cost:

- A limit below one reservation refuses the first attempt with
  `budget_exceeded` before the provider is contacted.
- A fan-out that runs N children at once needs room for N reservations on top
  of what the run has already spent. With less, the extra children are refused,
  and the cohort stops launching at exhaustion (see
  [follow](../graphs/follow.md)).

To reserve less, lower `max_provider_output_tokens_per_turn` in the project's
`.ryeos/config/ryeos-runtime/execution.yaml`. It applies to every directive
launched in that project; a directive has no setting of its own for it. A
project can lower the ceiling but not raise it, and `0` takes the ceiling. The
default is 32768.

## Pinned context and continuation

The `before` and `after` context positions are recorded as inputs when the run
launches, each with the acknowledgement the model was shown after it. They and
the launch task are **pinned**, and so is an operator follow-up on a continued
chain. A crash recovery of the same thread rebuilds every recorded input and turn
in order, so the request after a crash is the one the dead process would have
sent. A continuation successor starts with its pinned inputs, in their original
order, followed by the most recent `carry_turns` turns that fit; the pinned
prefix is byte-identical to its predecessor's. The wrap-up notice is not pinned:
a successor whose carried start lacks it is told again, with the time left now.

The size of a successor's start is signed runtime config
(`ryeos-runtime/continuation`): `successor_start_tokens` (default 16000) is the
estimated-token budget for pinned inputs plus recent turns. Pinned inputs over
that budget are carried alone, with no recent turns; pinned inputs over the model
window times `context_threshold_ratio` fail the successor with
`resume_pinned_exceeds_window`. A rebuilt conversation that does not begin with a
user message, or that holds a tool call without its result (or the reverse),
fails with `resume_start_not_user`, `resume_unanswered_tool_call` or
`resume_orphan_tool_result`; the failure is a settled thread with that code, not a
request the provider would reject. The runtime descriptor's context-window
rebind floor is the default budget; a node that raises `successor_start_tokens`
should raise the floor with it.

## Compaction

A conversation that approaches the model window is compacted rather than cut:
the older part is replaced by one summary, the newest turns stay whole, and the
pinned inputs survive unchanged. The policy is signed runtime config, the
`compaction` section of `ryeos-runtime/continuation`, off until a node sets
`enabled: true`:

| Field | Default | Meaning |
|---|---|---|
| `trigger_ratio` | 0.70 | Share of the window at which live context starts a compaction (the continuation boundary stays at `context_threshold_ratio`) |
| `keep_turns` | 6 | Newest assistant turns kept whole |
| `min_turns_between` | 4 | Turns that must settle between compactions |
| `min_reduction_ratio` | 0.25 | A compaction that shrinks less is recorded `ineffective`; the next waits until live context has grown by the same share |
| `on_pressure` | `compact` | `compact`, or `observe` to leave the trigger to a `context_pressure` hook |
| `overflow_codes` | `[provider_context_length_exceeded]` | Refusal codes (named by the provider entry's `request_rejections`) that start an overflow recovery |
| `max_overflow_recoveries_per_chain` | 2 | Overflow recoveries one chain may spend |
| `summary.mode` | `model` | `model` (a bounded call writes the summary) or `none` (a fixed note) |
| `summary.instruction` | neutral text | System text of the summary call |
| `summary.max_output_tokens` | 2000 | Output cap of the summary call |
| `summary.input_ratio` | 0.6 | Share of the window the summary call's input may fill; the oldest part beyond it is left out and the rendering says so |
| `clip.tool_results` | `clip` | `clip` or `keep`: after a compaction, every kept tool result but the newest `clip.keep_recent` (4) that is longer than `clip.over_bytes` (8192) is read as its first `clip.head_bytes` (2048), a marker naming what was left out, and its last `clip.tail_bytes` (2048). The events are not edited; the rule is in the record and the fold applies it |

The compaction is a `cognition_compaction` record written once the summary is
settled. It carries the pinned inputs, the summary, the range it replaces, the
first kept turn and a seed (turn coordinate, completed turns, tool starts,
spawns and tool images before the kept turns), so every recovery reader starts
from it: a rebuild replays from the first kept turn's marker on, not from the
start of the chain, and the summary is never written twice. The summary call
takes a turn coordinate and appears in the ledger and in usage like a turn,
with `finish: compaction_summary_<trigger>`; it offers no tools, does not count
against the directive's turn limit, and follows the directive's
`provider_contact` rule on an unknown outcome. A crash after the summary
settles finishes the record from the retained summary with no second call. A
summary call that fails ends the run with `compaction_summary_failed`.
A request refused with an overflow code is recorded as a final turn at the refused
coordinate with `finish: provider_refused_<code>` (not a conversation turn and
not a completed turn); the successor, and a recovery of it, start by compacting
when the path's latest provider turn is such a refusal. A continuation
predecessor with any other unfinished turn is refused, and a turn marker's
`purpose` names a compaction summary call so a recovery re-enters it with its
trigger.

Live context reaching `trigger_ratio` compacts in place. A request the provider
refuses with an overflow code settles the thread `continued` when the policy
is on and the directive allows continuation; the successor's first act is the
compaction, and its first request is the refused request, retried on the
compacted conversation. A retried request refused again is the typed failure
`provider_context_length_exceeded`; more recoveries than
`max_overflow_recoveries_per_chain` is `compaction_recovery_exhausted`. With
continuation off, a conversation over the continuation threshold fails with
`context_window_exhausted` instead of finalising with its last message. A chain
that reaches the signed `chain_depth_limit` of `ryeos-runtime/continuation`
(default 12 continuation predecessors; the daemon keeps a higher backstop of its
own) fails with `continuation_chain_limit`, and a recovery whose replay is over the ceiling with
`replay_ceiling_exceeded`; a parent graph branches on them through
`state._outcome.failure_code`.

A successor of a path that holds a compaction starts from the compaction's fold
without cutting it again; one that does not keeps the `carry_turns` and
`successor_start_tokens` cut. A compacted start still over the window
threshold fails with `resume_compacted_start_exceeds_window`. The request
bytes after a compaction differ from the ones before it by design, so a
provider-call effect record made before a compaction never matches the request
after it.

## Inheritance (Extends)

Directives support single inheritance via `extends`:

```yaml
extends: "directive:base/workflow"
```

The extends-chain composer resolves the full chain (root → ... → child)
and merges fields with declared strategies:

| Field          | Strategy                          |
|----------------|-----------------------------------|
| `body`         | `root_verbatim` — child replaces parent body |
| `requires`     | `narrow_requires_capabilities` — each declared subtree atomically replaces its inherited value and fails on widen |
| `context`      | `dict_merge_string_seq_root_last` — child appended |
| `model`        | nearest declaration, root last |
| `limits`       | shallow mapping merge, root last |
| `inputs`       | keyed merge by input name, root last |
| `hooks`        | nearest complete list, root last |

This means:
- A child directive always overrides the prompt body
- A child can never gain more capabilities than its parent
- Context accumulates: parent context + child context

## Execution Lifecycle

1. **Resolve** — canonical ref → file path → parsed metadata
2. **Compose** — extends chain resolved, fields merged
3. **Capture and finalize** — rendered context and the complete hook plan are
   validated, mutable dependencies are rechecked, and one
   `effective_definition_digest` is sealed
4. **Launch** — directive-runtime subprocess spawned with:
   - Composed prompt body
   - Context blocks assembled into system/user positions
   - Input values interpolated
   - Permission caps set
5. **Run** — LLM loop with tool dispatch (up to `limits.turns`)
6. **Complete** — result captured, thread finalized

A reply that writes a tool call as text is not a result when the provider entry
declares `malformed_replies` (see the model provider guide): the runtime takes a
corrected turn, and fails with `malformed_reply_retries_exhausted` when the
corrections run out.

A reply with no tool call and no text is retried silently unless the provider entry
declares `empty_replies`: the runtime then takes a corrected turn, and fails with
`empty_reply_retries_exhausted` when the corrections run out.
