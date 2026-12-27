<!-- ryeos:signed:2026-12-22T08:07:20Z:884b1c7610a24e5775660eeab84ea1c69fe075045a46cabd94835e86e82fe0d6:ed25519.re7nfcvuaysyxoZCGyOeLFwxjdS7dtBc8zMO0+rQtgh++4tbSOmQHHEd3E2UTaabJgkYIYR8bCjrukVh/plWBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/engine
tags: [engine, architecture, parse, compose, execute]
version: "1.3.0"
description: >
  Engine architecture and the parse → compose → plan → execute pipeline.
---

# Engine Overview

Invariant: the engine turns a canonical ref into a verified, composed item and an execution plan without hard-coding item-specific behavior in the dispatch loop.

## Pipeline

1. Parse the canonical ref (`kind:path/to/item`) and load the kind schema.
2. Resolve the item in the project space, then in the installed bundles.
3. Select the parser declared by the kind's `formats` entry for the file extension.
4. Parse metadata/body into the kind's composed-value contract.
5. Compose with the kind's handler (`identity`, `extends-chain`, or a domain composer).
6. Verify signature and trust at the boundary that requires trust.
7. Build a plan from the kind execution block: in-process service, subprocess tool, operation dispatch, or runtime-registry delegation.
8. For executable tool/runtime plans, apply the immutable node isolation snapshot
   before the Lillux spawn boundary.

Core owns the generic machine: config, handler, parser, protocol, runtime, service, node, tool, worker, and worker_execution kinds. The `directive`, `graph` and `knowledge` bundles each contribute their own workflow kind and runtime.

## Extension points

- **Kind schemas** define directory mapping, accepted formats, composer, metadata extraction, and execution model.
- **Parsers** bind a format to a handler binary and parser config.
- **Handlers** are parser/composer binaries loaded during bootstrap.
- **Protocols** define subprocess wire contracts.
- **Runtimes** are runtime binaries serving delegated workflow kinds.
- **Services** are in-process daemon endpoints.

The engine stays generic by resolving these records from signed bundle items instead of compiling the workflow layer into the core dispatch path.

Isolation remains node authority rather than item composition. See
[Execution Isolation](../node/execution-isolation.md).
