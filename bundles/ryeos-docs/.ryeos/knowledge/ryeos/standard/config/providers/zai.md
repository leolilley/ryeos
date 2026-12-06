<!-- ryeos:signed:2026-12-06T11:11:08Z:e86f2db4e8eb3fafd81c04e01134f16a68649e1f3a2362a8d07cd7ec27b4525e:UdWZtce5GpJxZLjhpr41FH1FElerCxG3v9u3Y8Pt8/TXZROGRp4VgiHAT9/MSfFsBLjd593QE6gf3fPQNk9XCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/config/providers
tags: [provider, zai, glm, models]
version: "1.0.0"
description: Direct Z.AI provider config reference.
---

# Provider Config: zai

The `zai` provider calls Z.AI's general API directly through the
OpenAI-compatible Chat Completions protocol. It uses:

- `https://api.z.ai/api/paas/v4` as the authoritative base URL;
- `ZAI_API_KEY` as a Bearer credential;
- `/chat/completions` with streamed reasoning, text, and function calls;
- `max_tokens` as the provider-native output limit;
- the final SSE frame's `usage.prompt_tokens` and
  `usage.completion_tokens` for required accounting.

Z.AI sends token usage in the last stream frame without requiring
`stream_options.include_usage`, so the signed request body does not send that
OpenAI-specific option. The provider enables `tool_stream` for the advertised
GLM models so function arguments arrive incrementally and remain compatible
with RyeOS's `delta_merge` stream parser.

The bundled price table uses Z.AI's direct API prices in USD per million
tokens. RyeOS's two-rate estimate currently prices all reported prompt tokens
at the list input rate; it does not apply Z.AI's separate cached-input
discount. Unknown model names have no fallback price, so they remain unpriced
rather than being silently treated as free.

`glm-4.7-flash` is the explicitly priced zero-cost option. Paid models,
including `glm-5.2`, require general API balance or an applicable API resource
package; a Coding Plan subscription does not fund calls to the general API.
The signed `free-fast-no-thinking` profile disables provider reasoning only for
that zero-priced model, matching the fast request shape used for latency
measurement. Other advertised models retain Z.AI's normal reasoning behavior.

The `pricing:` prices provide estimates and settlement presentation; they are
not a hard spend certificate. The block states the `unit` its rates are in
(`unit: usd`); the unit is required, is never inferred, and must equal the
unit of the route's signed tariff. Only `glm-5.2` carries a signed spend tariff
(`spend_authority` on its profile), so a finite `limits.spend` runs on it and is
refused on every other Z.AI model. The `glm-4.7-flash` profile's tariff has
zero rates, which bound no spend, so a finite limit is refused there too. Exact
zero pricing for `glm-4.7-flash` must not be confused with the provider-wide
`pricing.explicitly_free` authority used by wholly free providers.
`setup_tiers` routes `general` and `high` to `glm-5.2`.

## Coding Plan is a separate product

This provider deliberately does not use
`https://api.z.ai/api/coding/paas/v4`. Z.AI restricts Coding Plan subscription
quota to its documented supported tools and product environments, and RyeOS is
not one of them. A Coding Plan subscription therefore does not authorize this
provider; use a normal Z.AI API key with API balance.

There is no Coding Plan alias or fallback. Adding that endpoint would require
Z.AI to authorize RyeOS as a supported integration and would be represented by
a distinct signed provider contract.

## Explicit selection

A directive can select the provider with a coherent model tuple:

```yaml
model:
  provider: zai
  name: glm-5.2
  context_window: 1000000
```

The standard tier routing table is unchanged. Selecting `zai` is explicit
until an operator intentionally changes a signed routing tier.
