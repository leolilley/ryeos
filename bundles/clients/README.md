# clients

Client libraries for a node's signed HTTP API. They are for programs that call a node, not for the node itself, so this data-only bundle is separate from `core`.

## Python

`.ryeos/tools/clients/python/lib/ryeos_client.py` is one module. It needs the `cryptography` package, version 42 or later, for Ed25519, and nothing else outside the standard library. It makes no subprocess call and reads no program's output.

It covers what the client contract page lists: typed errors (`NodeError.kind`), launch cancel, stream reconnect with `Last-Event-ID`, lost-acknowledgement discovery (`AckLost`, then `launch_status`) and exact 64-bit integers.

Run its tests from this folder with `python3 -B -m unittest discover -s tests`. The first test replays every vector of the request-signing crate.
