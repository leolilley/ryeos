# clients

Client libraries for a node's signed HTTP API. They are for programs that call a node, not for the node itself, so this data-only bundle is separate from `core`.

## Python

`.ryeos/tools/clients/python/lib/ryeos_client.py` is one module. It needs the `cryptography` package, version 42 or later, for Ed25519, and nothing else outside the standard library. It makes no subprocess call and reads no program's output.

It covers what the client contract page lists: typed errors (`NodeError.kind`), launch cancel, stream reconnect with `Last-Event-ID`, lost-acknowledgement discovery (`AckLost`, then `launch_status`) and exact 64-bit integers.

## TypeScript

`typescript/ryeos_client.ts` is one file with no dependency: signing is Node's own Ed25519 and requests use `fetch`. It needs **Node 22.18.0 or later**, which runs the file directly by stripping its types (it uses only syntax that stripping can erase), and which gives `JSON.parse` the number source text the client needs to keep integers exact. On an older Node the file refuses to load. It covers the same guarantees as the Python client. It is plain bundle content, not a signed tool item: a tool item must declare an executor, and the development signer does not sign `.ts`.

An integer in a reply that a JavaScript number cannot hold exactly is a `bigint`; every other number is a `number`. A field that grows past 2^53 therefore changes type, so read a counter such as `chain_seq` as `BigInt(value)`.

Run its tests from this folder with `node --test tests/ryeos_client.test.ts`.

## Python tests

Run the Python client's tests from this folder with `python3 -B -m unittest discover -s tests`. The first test replays every vector of the request-signing crate.
