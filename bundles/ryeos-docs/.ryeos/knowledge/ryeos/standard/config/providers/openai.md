<!-- ryeos:signed:2026-12-18T16:25:01Z:098b864dfb5b091d23a6edda381643f804ea0d8fcd3453f3830ee6746c853b60:ed25519.Re2fzQESmtkEmVsbiqxp83zqjcW1Kvp6Xs+p/5wcUAvIL350EW7DGSHYd8W2JHMT+aGQfw14b01CbXRyhwqiAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard/config/providers
tags: [provider, openai, models]
version: "1.0.0"
description: OpenAI provider config reference.
---

# Provider Config: openai

Invariant: the OpenAI provider config describes the Chat Completions-compatible request/response schema, Bearer auth, streaming merge behavior, tool call format, and pricing defaults.

Use model-profile overrides when one endpoint serves models with different context windows or wire-format details.
