<!-- ryeos:signed:2026-12-18T18:30:10Z:979122a92d27b44d5171388ad26e7d67484ce9ab2237a64f7bf568cf65b61199:ed25519.tZ6XGOyxJNS7DHui0WhAdAgSV7xQcDbcZHP4kFggQj3S2MojBpir2eRPf70PcYGpsOOONNcqL71q3nNP3MRNDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/development
name: chat-latency-investigation
title: Chat Latency Investigation Runbook
description: Correlation rules, event semantics, prompt accounting, and decision gates for streamed directive latency investigations
entry_type: runbook
version: "1.5.0"
```

# Chat Latency Investigation Runbook

Use this runbook when a downstream chat application reports slow first text or
long tool loops. Do not infer provider reasoning time from the interval between
gateway `stream_started` and visible text. Correlate the downstream request,
RyeOS launch, directive process, every provider call, and every tool call by
`launch_id`, `thread_id`, turn, and attempt.

## Profiling build

Detailed measurements belong to a release-equivalent profiling build, not an
ordinary release or Cargo's unoptimized development profile. Build the same
release binaries and enable the disabled-by-default feature through either:

```sh
./scripts/populate-bundles.sh \
  --key <publisher-key> \
  --owner <publisher> \
  --bundle-set <set> \
  --build-profile latency-profiling \
  --all
```

Container artifact builders select the same closed profile with build argument
`BUNDLE_BUILD_PROFILE=latency-profiling`. This is an explicit build input, not a
runtime environment setting. The resulting daemon must report
`latency-profiling` from `ryeosd build-info --profile`, and the image must carry
the matching `io.ryeos.build-profile` label. Official release qualification
accepts only the `release` profile. Never deploy the profiling artifact to
production while investigating a downstream workload. Every profiled directive
process also emits `latency_profiling_enabled`; absence of that record means
detailed results must not be attributed to the profiling build.

Downstream projects consume a pinned profiling artifact. They do not select
Cargo features, pass a RyeOS profiling environment variable, or acquire a
project-controlled runtime switch.

The feature adds measurements and a small number of advisory callback events,
so it has observer cost. Compare ordinary and profiling artifacts on a bounded
local fixture before treating very small differences as application latency.
Profiling fixtures remain generic: workload-specific prompts and data belong in
the external benchmark driver, never in RyeOS code or tests.

Successful managed runtimes do not expose their raw stderr as an observability
surface. The daemon therefore accepts the content-free child records through a
signed-runtime-declared, thread-bound envelope and re-emits every accepted
record as `runtime_child_observation_record`. Join on `thread_id` and inspect
`child_event` for the exact runtime-owned record name. The executor checks only
the declared event name, version, clock domain, count, byte ceiling, and bounded
identities; it does not know directive, provider, cache, prompt, or tool fields.
Undeclared records, overlong records, invalid identities, and mismatched thread
identities are discarded.

## Event semantics

- Gateway `execution_planning` means durable launch planning has begun.
- Gateway `stream_started` means the launch handoff succeeded and the RyeOS
  subscription is ready. It does not mean a provider request was submitted and
  it does not prove that provider output exists.
- Profiling runtime `observation` with
  `kind: directive.provider_response_headers` is emitted after successful
  provider HTTP headers arrive.
- Profiling runtime `observation` with
  `kind: directive.provider_stream_started` is emitted after the first complete
  provider stream event is parsed.
- Profiling runtime `observation` with
  `kind: directive.provider_reasoning_started` is emitted on the first reasoning
  delta. It contains no chain-of-thought content.
- The first non-whitespace `cognition_out.delta` is the child-side proxy for
  first visible assistant text. Downstream delivery must be measured in the
  application clock domain.

Provider lifecycle events are ephemeral. Durable audit, usage accounting,
tool-call ordering, and transcript events retain their existing storage rules.

## Required timeline

For each sample record:

1. downstream request and session creation;
2. planning start and commit;
3. scheduler admission and launch handoff;
4. gateway `stream_started`;
5. directive process entry, envelope parse, bootstrap, and request preparation;
6. provider request submission, headers, first event, first reasoning, and first
   visible text;
7. each tool start/result and the next provider request;
8. final provider completion, accounting settlement, transcript persistence,
   and downstream terminal delivery.

Daemon and directive-process timings use different monotonic clocks. Compare
durations inside a clock domain; join domains at their correlated wall-clock
log timestamps rather than subtracting unrelated monotonic offsets.

## Prompt accounting

In profiling builds, `directive_prompt_source_composition` records the
directive template, rendered system/before/after context sizes, tool count, and
serialized size of every named request input. `directive_context_composition`
records each signed context item and its composer token estimate.
`directive_provider_request_profile` records the exact provider-ready body
size, source-message role sizes, converted-message size, tool-schema size and
digest, reasoning replay bytes, and an explicitly heuristic
`ceil(body_bytes / 4)` token estimate. `directive_provider_call_timing` retains
the provider/network timeline, progressive callback aggregation, final signed
provider usage and cache-hit/cache-miss token counts, and joins by provider
call ID. Its cache partition flag is evidence only after the signed schema's
checked read-plus-miss validation succeeds.

When the signed provider contract exposes prompt-cache usage, retain reported
cache-read and cache-miss tokens for each call and validate any declared
partition against total input tokens. Do not infer provider cache behavior from
matching request digests. For tail controls, record whether an exact signed
`limits.provider_request_body_bytes` ceiling refused a prepared body before
provider contact.

Compare provider-call records by turn:

- a stable tool-schema digest with repeated schema bytes proves definitions are
  serialized into each provider request;
- message/body growth after a tool result shows the marginal transcript cost;
- provider-reported usage is authoritative when available; byte-based token
  estimates are diagnostic only;
- never log prompt text, tool-result text, credentials, or reasoning content to
  obtain these measurements.

## Progressive callback backpressure

Provider read time includes any time the streaming adapter spends awaiting the
daemon callback. Publishing one authenticated callback RPC per provider delta
can therefore throttle the provider byte stream even when the provider and SSE
consumer are both fast.

RyeOS publishes the first non-whitespace text and first tool activity
immediately. Later progressive `cognition_out` events use the daemon's ordered
batch callback, flushing within 50 milliseconds, at the 64-event admission
ceiling, before a complete tool call, on interrupt, and on normal stream
completion. Adjacent text deltas in one batch are coalesced without changing a
single byte or crossing a tool event; exact text and tool ordering are
preserved. The final durable turn record and transcript folding are unchanged.

Provider-call timing schema v5 records:

- `progressive_source_event_count` before text coalescing;
- `progressive_callback_event_count`;
- `progressive_callback_batch_count` and failures;
- total and maximum callback duration;
- maximum events in one batch.

Treat a high callback-duration share or an event-to-batch ratio near one as a
RyeOS streaming transport problem, not provider reasoning. Compare these fields
with provider request-to-first-event and provider-call duration before
considering workers.

## Cache audit

Name the cache and exact authority boundary. Record hit, miss, stale,
single-flight wait, bypass, lookup time, and the work skipped. A cache hit is not
evidence that all launch work was skipped.

Mutable live projects require content/precedence revalidation. Cache keys must
bind the relevant project generation, trust/registry generation, sealed
capability closure, parser generation, and configuration identity. Do not share
provider-ready bodies, prompts, transcripts, secret-bound material, or mutable
tool descriptors across authorities.

Do not infer inventory candidates from capability string syntax in the
executor. Inventory kinds and discovery semantics are schema-declared; the
engine remains kind-free at this boundary. A future optimization must either
be schema-declared or cache an opaque, exact parser/projection result under all
content, precedence, parser, trust, and authority generations that can affect
it. Profiling evidence must identify the expensive generic phase before such a
cache is designed.

The inventoried kind schema also declares any capability template used for
admission and metadata fields required for descriptor exposure. The executor
renders the opaque template and applies capability matching without branching
on an item kind. Execution-policy overrides follow the same rule and are keyed
as `items.<kind>.<bare_id>` rather than a fixed set of plural kind sections.

Additional hard-limit dimensions are declared by the selected signed runtime,
including their config identity, maximum values, and stable inheritance
contract. The executor admits and clamps only those opaque keys. A parent
runtime dimension clamps a child only when both carry the same contract
identity; equal field names across unrelated runtimes have no effect.

## Decision gates

Separate application overhead, RyeOS launch/runtime overhead, provider network
time, provider inference, tools, and repeated provider rounds. Optimize the
largest measured component.

Do not pull forward managed runtime workers from total chat latency alone. Use
the gates in
`knowledge:ryeos/future/content-addressed-managed-runtime-workers`. In
particular, subsecond warm launch handoff, sub-500ms child-to-provider
submission, and small connection setup costs point away from workers.

Reasoning controls are a semantic policy. Benchmark the same provider/model and
provider-ready request with reasoning enabled and disabled, then expose the
choice through signed configuration. Do not use keywords, greeting shortcuts,
or an automatic complexity guess to change reasoning mode.

The model-side signed shape is:

```yaml
model:
  reasoning:
    mode: provider_default # provider_default | enabled | disabled
    effort: high           # optional; provider-declared values only
```

Provider descriptors own the wire mapping under `schemas.reasoning`; runtime
code must not branch on provider or model identity. Absence writes no reasoning
field. `provider_default` leaves the provider mode untouched, `disabled` plus
effort is invalid, and any unmapped mode or effort fails during launch
preparation. Confirm the sealed `reasoning` runtime fact for every benchmark
sample. This policy never exposes hidden reasoning text to the user.

## Benchmark discipline

Use a non-production environment. Take a small cold/warm matrix covering simple
chat, no-tool data summary, one-tool analysis, bounded aggregation, and bounded
discovery/trend workflows. Preserve provider/model identity and request shape.
Report every sample, including failures; do not publish only medians or only
successful runs. Keep paid repetitions low while taking enough alternating
samples to expose provider variance.
