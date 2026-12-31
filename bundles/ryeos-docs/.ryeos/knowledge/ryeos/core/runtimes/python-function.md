<!-- ryeos:signed:2026-12-18T16:25:00Z:5abd481a93796c912ade9c999f81778a0ff946ee4480ef764fd3310bafed1098:ed25519.9KudS5qojOQTy9csfcfO1dM/bkOnAA3VoJcEJtkpR1Sb14+o5Ih00qQbncI7Z911ocLdV0r/VMbka2R5ogRmBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/runtimes
tags: [runtime, python, function, tools]
version: "1.0.0"
description: Python function runtime descriptor reference.
---

# Runtime: python/function

Invariant: the Python function runtime imports a module and calls an `execute(params, project_path)` function rather than running a script as `__main__`.

The descriptor configures interpreter resolution, command template, environment injection, timeout handling, and runtime-controlled `sys.path` setup for runtime-derived bundle-local imports.

See `python-runtime-contract.md` for the shared contract: interpreter selection, working directory, `sys.path` (and how to import your own code), environment, and how params/`project_path` arrive. `execute` may be a plain function or `async def`; its return value is JSON-serialized as the tool result.
