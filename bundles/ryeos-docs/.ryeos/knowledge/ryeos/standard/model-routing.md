<!-- ryeos:signed:2026-12-18T16:25:02Z:3ae83f0bc242c7c37f7a0747ae03ea6bace2604c7f547cbbbda7ad54ed7328e8:ed25519.y4F0pJ3KBsX8Ooofj0b/qQN/QEnAZlrXgS4JvFwoXF6HMK/pN+EnprynkMjyuAe3SshPECZ5G+NfTgsZQV31Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->

---
tags: [models, providers, routing, tiers, llm]
version: "1.3.0"
description: >
  How model routing works — the tier system, the routing table,
  and the active provider configs (Anthropic, OpenAI, OpenRouter, Z.AI, Zen,
  local-openai),
  including offline/local routing for internet-disabled eval.
---

# Model Routing

Rye OS uses a **tier-based routing system** to abstract model selection.
Directives request a capability tier; the routing table maps it to a
concrete model and provider.

## Tiers

| Tier            | Purpose                           | Default Model (via Zen) |
|-----------------|-----------------------------------|-------------------------|
| `fast`          | Quick responses, low cost         | claude-haiku-4-5        |
| `general`       | General-purpose (default)         | claude-haiku-4-5        |
| `high`          | Complex reasoning                 | claude-sonnet-4-6       |
| `orchestrator`  | Multi-step orchestration          | claude-sonnet-4-6       |
| `max`           | Maximum capability                | claude-opus-4-7         |
| `code`          | Code generation/editing           | gpt-5.4                 |
| `code_max`      | Complex code tasks                | gpt-5.5-pro             |
| `cheap`         | Cost-optimized                    | gpt-5.4-nano            |
| `free`          | No-cost (rate-limited)            | minimax-m2.5-free       |
| `vision`        | Image understanding               | gemini-3.1-pro          |
| `vision_fast`   | Fast image processing             | gemini-3-flash          |
| `kimi`          | Kimi models                       | kimi-k2.6               |
| `glm`           | GLM models                        | glm-5.1                 |
| `qwen`          | Qwen models                       | qwen-3.6-plus           |

## The Routing Table

Defined in `config:ryeos-runtime/model_routing`. All tiers currently
route through the **Zen** provider (`opencode.ai/zen`). The routing
table specifies:

```yaml
tier_name:
  provider: zen
  model: claude-haiku-4-5
  context_window: 200000
```

## Provider configs

### Zen (`config:ryeos-runtime/model-providers/zen`)
The primary gateway. Routes to multiple model families through
`opencode.ai/zen`:
- **Anthropic Claude** (via Zen's Anthropic proxy)
- **OpenAI GPT** (via Zen's OpenAI-compatible endpoint)
- **Google Gemini** (via Zen's Google proxy)
- **Open-weights** (GLM, Kimi, Qwen, MiniMax, etc.)

Zen uses **profiles** — sub-configurations that match on model name
patterns and override the base config with provider-specific API
formats:
- `anthropic` profile for `claude-*` models
- `openai_compat` profile for `gpt-*`, `minimax-*`, `glm-*`, etc.
- `gemini` profile for `gemini-*` models

### Anthropic (`config:ryeos-runtime/model-providers/anthropic`)
Direct Anthropic Messages API access. Uses `x-api-key` auth,
`anthropic-version: 2023-06-01`, blocks-array message format.

### OpenAI (`config:ryeos-runtime/model-providers/openai`)
Direct OpenAI Chat Completions access. Uses `Bearer` token auth,
standard `chat/completions` endpoint.

### DeepSeek (`config:ryeos-runtime/model-providers/deepseek`)
Direct DeepSeek Chat Completions access. Uses `DEEPSEEK_API_KEY` Bearer auth
with the current `deepseek-v4-pro` and `deepseek-v4-flash` model ids.

### Z.AI (`config:ryeos-runtime/model-providers/zai`)
Direct Z.AI Chat Completions access through the general API endpoint. Uses
`ZAI_API_KEY` Bearer auth and native GLM model ids such as `glm-5.2`.
The GLM Coding Plan endpoint is intentionally not used because Z.AI limits
subscription quota to its documented supported tools.

### Local / offline (`config:ryeos-runtime/model-providers/local-openai`)
An OpenAI-compatible server running on `localhost` (vLLM, llama.cpp,
text-generation-webui, etc.), for environments where the internet is
disabled — e.g. competition/eval mode. It uses the same
`chat_completions` family and `delta_merge` streaming as OpenAI, but:

- `base_url` points at `http://127.0.0.1:8000/v1`,
- `auth: {}` — **no credential header is sent**, so no API key env var is
  required and the directive adapter will not refuse the call,
- `pricing` is zero (local weights cost nothing), so cost accounting still
  records token counts without inventing a dollar figure.

`stream_options.include_usage` is requested so token usage is reported in
the final SSE chunk. If a particular server rejects that option, add a
sibling `local-openai-basic` config without `stream_options`; generation
still works, but usage/cost may be reported as zero.

Prior provider tool descriptors were removed: the directive runtime now
uses the runtime-level provider configs directly. Adding a provider means
adding a signed config under `config/ryeos-runtime/model-providers/` and,
if it should be selected by tier, pointing `model_routing.yaml` at that
provider.

## Offline eval: routing the same directives to a local model

The point of tier-based routing is that a directive says `model: {tier:
high}` (or relies on the default tier) and **never names a provider**. To
run those exact directives offline, override only the routing table at the
project level — no directive item changes:

```yaml
# config:ryeos-runtime/model_routing  (project-level override)
category: "ryeos-runtime"
tiers:
  fast:         {provider: local-openai, model: Qwen/Qwen2.5-7B-Instruct,  context_window: 32768}
  general:      {provider: local-openai, model: Qwen/Qwen2.5-7B-Instruct,  context_window: 32768}
  high:         {provider: local-openai, model: Qwen/Qwen2.5-14B-Instruct, context_window: 32768}
  orchestrator: {provider: local-openai, model: Qwen/Qwen2.5-14B-Instruct, context_window: 32768}
```

Dev (hosted, via Zen) → eval (local) becomes a routing-config swap, not a
code or directive change. Note: provider configs are trust-enforced, so a
project-root model-routing override that points at a provider is only
honored under the daemon's project-config policy (e.g.
`RYEOS_ALLOW_PROJECT_PROVIDER_CONFIG=1`); otherwise sign the override into
the active bundle.

## Effort ceilings and variants

A provider config's `schemas.reasoning.effort` declares the efforts it accepts
as `values`. Two optional keys make effort data a binding can be judged
against:

- `default`: the effort a request runs at when the binding names none. It must
  be one of the `values` keys. It is judged against a ceiling, sealed with the
  launch as the thread's effort, and sent on the wire. It applies to a binding
  that declares a `reasoning` block (and not when its mode is `disabled`); a
  binding with no `reasoning` block sends no effort, and the provider's own
  default applies, which the node neither judges nor caps.
  Without a `default` the provider applies its own default on the wire, which
  nothing here can judge.
- `order`: the efforts from lowest to highest. It must name every `values` key
  exactly once, with no extras and no repeats; a config that does not is
  refused when it loads. Order never comes from the `values` map or from the
  order of keys in the file.

A model binding's `reasoning` block may set `max_effort`, the highest effort
that binding may run at. The launch judges it before any provider contact:

- the effective effort is the binding's `effort`, else the provider's
  `default`;
- a binding that sets `max_effort` against a provider that declares no `order`
  is refused with `effort_order_absent`. The refusal is on the binding, and
  names the provider;
- an effective effort above `max_effort` by `order` is refused with
  `effort_above_ceiling`, carrying the `requested` effort, the `ceiling` and
  the `order`. A provider `default` above the ceiling is refused the same way,
  at admission. Nothing is clamped: an effort is run as written or refused;
- a `max_effort` or an effort that is not in `order` is refused as an unknown
  effort (`model_reasoning_unsupported`);
- a binding with no `max_effort` is not judged and needs no `order`.

`max_effort` is judged and then dropped: the reasoning sealed with a thread
keeps its `{mode, effort}` shape, so a thread launched under a ceiling seals
the same snapshot as one without. When the effort came from the provider's
`default`, that effort is what is sealed, so what was judged is what runs. A thread's effort is fixed by its sealed
binding and the hash-pinned provider config, so changing a provider's `default`
later never moves a running thread or a plain continuation; only a new launch,
or an operator rebind, judges the current config again.

An effort variant of a model is its own signed binding item (for example one
binding for a tier at `high` and another at `max`). Each is a separate option
with its own opaque `option_id`, so each is one sealable configuration and a
rebind is judged per option. There is no variant field on a row.

A node older than this change refuses a provider config that carries `default`
or `order`, and a binding that carries `max_effort`, as unknown keys.

## Reading the model choices

`models.options` reads the model a thread or an item runs with and the model
choices that can replace it. It changes nothing. State exactly one of
`thread_id` (a thread you own) or `item_ref`; naming neither or both is refused
with `model_options_target_required`; an `item_ref` that is not a canonical
reference is refused with `model_options_item_ref_invalid`. It needs the capability
`ryeos.execute.service.models/options`.

- `current` is the provider, model, context window and reasoning of the
  model. For a thread these are the facts sealed when the thread was admitted,
  never the routing as it is now; for an item they come from the item's own
  `model` block resolved against the routing a launch would read. An item with
  no `model` block says `current_unavailable: model_comes_from_the_binding`.
- `choices` has one row per signed model binding item the runtime lets an
  operator rebind. Each row has an opaque `option_id`, `tier`, `provider`,
  `model`, `context_window` and `enabled`. A disabled row carries a `reason`:
  `rebind_operator_only` (every row, for a caller who is not the operator),
  `not_executable_by_caller`, `model_tier_not_found`, `binding_unresolvable`,
  `model_target_invalid` or `model_context_window_invalid` (the binding's
  `model` block carries a value the launch refuses: a `reasoning` block with an
  unknown key, a blank or over-long provider or model name, a model name with
  a control character, or a context window of zero; the code is the launch's
  own, for explicit and routed-tier blocks alike),
  `binding_untrusted` (the binding is installed but the launch would refuse it
  at the model binding: its kind, source space or trust class is not one the
  runtime's contract admits, judged by the launch's own function),
  `effort_order_absent` or `effort_above_ceiling` (the binding sets a
  `max_effort` that the launch would refuse, judged over the provider's signed
  effort schema by the launch's own function: the row is listed disabled and
  carries `reason_detail` with the same fields the launch refusal carries,
  `provider_id`, `requested`, `ceiling` and `order`, never an enabled row that
  the launch then refuses; a disabled row for any other reason carries no
  detail) or `context_window_below_carry_minimum` (the window is under
  `carry_minimum`, the signed floor for a rebind). A runtime whose binding is signed
  `continuation_rebind: never` (the default when the field is absent) lets no
  one replace the model, the operator included: the read says
  `rebindable: false` and lists no choices, and the judgement behind that is
  the code `continuation_rebind_never`.
- `applies` is `next_continuation` for a thread that has not settled, since it
  keeps its model until its next continuation, and `now` otherwise.

The provider and model names are copied from the signed routing. A routing
that is absent or invalid is refused with `model_routing_missing` or
`model_routing_invalid`, never answered with an empty list. A thread you do not
own is not found. No cost or spend is returned.

### Rebinding the model of a continuation

A continuation that names a different model at the `model` ref binding is
checked before any successor thread exists, and refused with a typed code:

- `rebind_operator_only` (HTTP 403): the caller is not the operator. It is
  judged on the names the request asks to replace, before anything about their
  values is read: what the thread's sealed runtime contract declares as
  `continuation_rebind` for each name decides. `operator` means only the
  operator may replace it, so any other caller is refused this way, whatever
  the value is (an offered choice, the current binding, a malformed reference).
  `never`, or a name the contract does not declare, means no one may replace
  it, and the refusal is `continuation_rebind_never` (HTTP 403) for everyone,
  the operator included. The refusal says nothing about the thread or the
  choices.
- `model_choice_not_offered` (HTTP 409): the model named is not an enabled
  choice in the `models.options` list for that thread. The check is made over
  the same list, with the same reasons, as that read gives the operator, so a
  choice shown as disabled there is refused here. The refusal carries the
  opaque `option_id` of what was named (never the reference) and a `reason`:
  the disabled reason when the choice is listed but disabled, `not_listed`
  when it is not listed or the thread has no sealed model binding, and
  `continuation_rebind_never` when the runtime lets no one replace the model.

A retry of a rebind that already produced its successor is answered from that
successor. It is still judged by name first (the operator and `never` checks
above apply to the retry too); only the membership check, that the model named
is an enabled choice in the list, is skipped.

## API Keys

Each provider reads its API key from an environment variable:

| Provider    | Env Variable          |
|-------------|-----------------------|
| Zen         | `ZEN_API_KEY`         |
| Anthropic   | `ANTHROPIC_API_KEY`   |
| DeepSeek    | `DEEPSEEK_API_KEY`    |
| OpenAI      | `OPENAI_API_KEY`      |
| OpenRouter  | `OPENROUTER_API_KEY`  |
| Z.AI        | `ZAI_API_KEY`         |

Set these in the daemon's environment or in `.ryeos/config/` secrets.
