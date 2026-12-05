<!-- ryeos:signed:2026-12-05T06:36:19Z:f23c75d71c3161ab5e0fc768c601edca4f716d3c6e82f76067563a2f9c610269:EA0/lOek3W2bHaDRV2z+yoFRK1bzhox+GDh8dETBm1IUt+FZ8LxN7ABsD+KA+uivU6AZDa7SRQgcmypdIIdLAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/tools
tags: [tool, sign, signatures, authoring]
version: "1.3.0"
description: Core signing and content-pin authoring reference.
---

# Sign and content-pin authoring

Invariant: `ryeos sign` signs project/user items with the operator key; system bundle items are signed by publishers during bundle publish.

Signing runs in the CLI, in the operator's own process, whether the daemon is
healthy or stopped. The daemon holds no operator private key and exposes no
signing service, and no tool item, thread, graph or subprocess signs with the
operator key. The CLI takes the key through the client key selector
(`RYEOS_CLIENT_KEY` when set, else the operator key under the app root), asks
for its password at the terminal (no echo; a key file is encrypted and is never
read as plain text), requires it to be an active operator signer of the node,
and passes it to the signing code, which reads no key file of its own. It
verifies items against the node's registered kind, parser and trust generation.
Ordinary signing does not require a stop/start cycle.

Item signing happens in this process: the command asks for the password and
signs in its own process, and lets the key go when it ends. The agent has an
item domain (it signs exactly the content-hash text an item envelope signs, one
step-up for a whole batch), but the CLI's item-signing commands do not use it
yet.

This is defence in depth. The key file is encrypted at rest, so a copy of it is
not a key; but while the command runs, the key is in its process, and on a host
whose jobs are not enclosed a process of the same OS user could reach that
process.

```bash
ryeos sign <canonical-ref> --project <dir>
ryeos sign "tool:ryeos/core/*" --project <dir>
```

It supports canonical refs and glob batches in project space. Node/operator
state and system bundles are separate authoring authorities; bundle items are
signed by publishers.

The command is a local CLI handler. It performs no runtime launch or thread
recording and takes only the registered-generation read lock. `ryeos bundle sign`
is the same kind of handler for a bundle source tree.

## Completing an external-content pin

Write pinned intent directly in an unsigned project-item draft. A missing
digest is accepted only by the dedicated authoring command; ordinary signing,
validation, and execution refuse it.

```yaml
external_content:
  - id: dataset
    kind: tree
    locator:
      root: project_files
      path: data/training
    mode: pinned
    mount_root: project
    mount: data/training
```

Complete and sign the declaration atomically, in the CLI, whether the daemon is
healthy or stopped:

```bash
ryeos --project . content pin graph:training/run --id dataset
```

The command is a local CLI handler that signs with the operator key in its own
process. It constructs the node's registered parser, kind and trust generation
under the registered-generation read lock and applies the conservative
ingest-policy superset. It inserts the
observed digest, validates the completed item, and publishes one signed
replacement. It does not launch the item or publish CAS, thread, scheduler, or
runtime state. If a complete pin already names different bytes, pass `--update`
explicitly. Use `--all` to select every locator-backed declaration in one
transaction.

`mode: captured` has different meaning: it authorizes each admitted execution
to capture the then-current bytes. It is not a temporary spelling for pinned
intent and does not need a promotion run.
