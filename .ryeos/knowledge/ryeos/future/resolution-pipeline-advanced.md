<!-- ryeos:signed:2026-12-18T16:24:14Z:30cfeb2bc7699c5cae58b38a2a175215c3e319fc1c79d3a5afd2991cb82fdc63:ed25519.njYS06+AA82WJYtlnpuNoyvkKkN7Vm9OGkwe+4tN6/q21+kOqpbgKF5ScFvl4eR/+vgSdjG5AgPVOcR4X/9xDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/future
name: resolution-pipeline-advanced
title: Advanced Resolution Pipeline
description: Deferred criteria for extending the closed resolution-stage registry
entry_type: design
version: "1.0.0"
```

# Advanced Resolution Pipeline

## Status

Deferred. The current kind dispatch model has a closed set of in-process
registries and subprocess terminators.

## Deferred work

Future resolution work may add additional in-process registries or resolver
stages, for example:

- parser registries;
- composer registries;
- richer protocol adaptation stages;
- multi-parent context resolution;
- non-service in-process handler families.

Do not add these until a concrete kind needs them. The current `services`
registry and subprocess terminator model is intentionally closed to keep the
dispatch path auditable.

## Requirements for any future expansion

1. The new stage must be represented in signed kind/node config.
2. The dispatch semantics must be deterministic and locally verifiable.
3. Preflight must reject unsupported stages rather than silently ignoring them.
4. Existing service/subprocess behavior must remain unchanged.
