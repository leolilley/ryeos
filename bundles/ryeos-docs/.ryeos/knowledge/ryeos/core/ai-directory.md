<!-- ryeos:signed:2026-12-05T06:29:52Z:7cfd52101c72f89e16ad8f2ee4678627d00e7e513e988fc11e7e2787f63b6847:5HVAsHJkGCdNKcA02OcB5qEhYwrawkuuSQWDv4nCNAyQFIgko0JDxnFZwR1xeaplSDJsCNJULl/dx68zjMU6AQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core
tags: [reference, directory, layout, filesystem]
version: "1.3.0"
description: >
  The exact .ryeos/ directory layout — bundle structure and the daemon
  state directory, and how they relate.
---

# .ryeos/ Directory Layout

Rye OS uses `.ryeos/` directories across two spaces. Each space has a
different layout serving different purposes.

The project `.ryeos/` tree is an authored RyeOS control and item surface, not a
general dependency directory. Source that belongs to one executable item stays
beside that item under its kind directory: a namespaced tool may keep helpers
under its tool namespace, and a worker may keep publisher-owned source under
its worker namespace. RyeOS admits that adjacent source as one exact source
closure before execution; it is not declared as external content.

Opaque runtimes, datasets, simulator closures, model files, and other content
trees live outside `.ryeos/`. Executable items refer to those bytes through
`external_content` with a `project_files` locator and an exact admitted
manifest digest. This keeps kind coverage meaningful, keeps source intuitive
to author, and prevents arbitrary dependency files from being mistaken for
RyeOS items.

## The project's name: `.ryeos/manifest.yaml`

A project's name is the top-level `name:` of its `.ryeos/manifest.yaml`, the same
name its items are namespaced under:

```yaml
name: my-project
```

A name is 1 to 64 characters of `[a-z0-9._-]`, starting with a letter or digit.
The node identifies a project as `pid:v1:<owner>/<name>`: the name comes from
the manifest, the owner never does. The owner is the principal the launcher's
key acts for on the node for a checkout it registered
(`ryeos project register`), or the principal whose pushed head the node found.
The manifest's signature plays no part in identity: the name is read as one
plain `name:` line, and trust comes only from a registration or a held head
(see [Signing and Trust](signing.md)). Renaming a project means changing that
name (and its item namespace) and registering the checkout again. Pushed
heads, remote bindings, signer project scopes and endorsements all key on this
name; AI-only sync carries the manifest.

## Bundle Layout (Core)

The core bundle is the engine/control-plane layer. It contains the generic
machine, not the LLM workflow layer:

```
.ryeos/
├── config/execution/execution.yaml
├── handlers/ryeos/core/
│   ├── identity.yaml
│   ├── regex-kv.yaml
│   ├── yaml-document.yaml
│   └── yaml-header-document.yaml
├── knowledge/ryeos/core/
├── node/
│   ├── aliases/                         # core CLI aliases + remote/vault aliases
│   ├── engine/kinds/                    # config, handler, parser, protocol,
│   │                                     # runtime, service, node, tool,
│   │                                     # worker, worker_execution
│   ├── routes/                          # execute, health, public-key,
│   │                                     # objects, vault, remote status, push-head
│   └── verbs/                           # core, bundle, remote, vault, maintenance verbs
├── parsers/ryeos/core/                  # javascript, markdown/frontmatter,
│                                         # python/tool-header, yaml/yaml
├── protocols/ryeos/core/                # cli_exec, opaque, runtime,
│                                         # method_runtime, tool_callback,
│                                         # tool_streaming
├── services/                            # bundle, fetch, verify, objects,
│                                         # remote, vault, system, health, etc.
└── tools/ryeos/core/                    # fetch/sign/verify, identity,
                                          # subprocess, python runtimes, verbs/list
```

The active core bundle layout is the source of truth for parser,
handler, service, protocol, tool, route, verb, and alias descriptors.

## Bundle Layout (Workflow Bundles)

The agent workflow layer is split across four bundles: `directive` (directive
kind, runtime, model routing and provider configs, launch handler), `graph`
(graph kind, runtime, validation and launch handlers), `knowledge` (knowledge
kind, runtime, compose tool and command) and `ryeos-docs` (this reference
knowledge, with no executable items). Together they contribute:

```
.ryeos/
├── config/
│   ├── directive-runtime/limits.yaml    # directive
│   ├── knowledge-runtime/               # knowledge
│   └── ryeos-runtime/                   # directive: execution, routing, providers
│       ├── execution.yaml
│       ├── model_routing.yaml
│       └── model-providers/
├── directives/                          # directive
├── handlers/ryeos/
│   ├── core/graph-effective-validator.yaml   # graph
│   └── standard/                        # graph-launch, graph-execution-evidence (graph); directive-launch (directive)
├── knowledge/ryeos/                     # ryeos-docs
├── node/
│   ├── commands/                        # graph-validate (graph), compose (knowledge)
│   └── engine/kinds/                    # directive, graph, knowledge (one per bundle)
├── parsers/ryeos/core/markdown/directive.yaml   # directive
├── runtimes/                            # directive-runtime, graph-runtime, knowledge-runtime (one per bundle)
├── services/model-providers/            # directive
└── tools/ryeos/knowledge/compose.yaml   # knowledge
```

## Daemon State Directory

Created by `ryeos init`. Lives in the system space
(default `~/.local/share/ryeos/`, overridable via `RYEOS_APP_ROOT`):

```
<system_space_dir>/
└── .ryeos/
    ├── config/
    │   └── keys/
    │       ├── signing/private_key.pem  # operator Ed25519 key file (0600, encrypted)
    │       └── trusted/<fp>.toml        # trusted publisher/operator/node keys
    ├── node/
    │   ├── config.yaml                  # daemon bootstrap paths and listener addresses
    │   ├── isolation.yaml                 # create-once strict execution policy
    │   ├── identity/
    │   │   ├── private_key.pem          # node Ed25519 key file (0600, encrypted)
    │   │   └── public-identity.json     # node public identity document
    │   ├── auth/
    │   │   └── authorized_keys/         # <fingerprint>.toml per authorized key
    │   ├── vault/
    │   │   ├── private_key.pem          # X25519 vault encryption key
    │   │   └── public_key.pem
    │   ├── bundles/                     # installed bundle registrations
    │   │   └── <name>.yaml             # path: <abs-path>
    │   ├── verbs/                       # merged from installed bundles
    │   ├── aliases/                     # merged from installed bundles
    │   └── routes/                      # merged from installed bundles
    │
    └── state/
        ├── runtime.sqlite3             # thread/event database (WAL mode)
        ├── objects/                     # CAS object store
        ├── refs/                        # CAS refs
        ├── cache/executions/            # request-owned materialized workspaces
        ├── secrets/
        │   └── store.enc               # encrypted vault (TOML)
        ├── audit/
        │   └── standalone.ndjson       # audit trail
        ├── schedules/
        │   └── <schedule-id>/fires.jsonl
        ├── trace-events.ndjson          # structured trace events
        └── operator.lock                # exclusive daemon lock
```

## Kind-to-Directory Mapping

Each kind schema declares `location.directory` — where items of that
kind live relative to any `.ryeos/` root:

| Kind            | Directory      | Executable? | Notes                       |
|-----------------|----------------|-------------|-----------------------------|
| `config`        | `config/`      | No          | Per-domain config items     |
| `directive`     | `directives/`  | Yes         | `.md` files only            |
| `graph`         | `graphs/`      | Yes         | `.yaml` files               |
| `handler`       | `handlers/`    | No          | Parser/composer descriptors |
| `knowledge`     | `knowledge/`   | Yes         | `.md` or `.yaml`            |
| `node`          | `node/`        | No          | Sections: verbs, aliases, routes, engine |
| `parser`        | `parsers/`     | No          | Format parser descriptors   |
| `protocol`      | `protocols/`   | No          | Wire protocol descriptors   |
| `runtime`       | `runtimes/`    | Yes         | Runtime binary declarations |
| `service`       | `services/`    | Yes         | In-process service endpoints |
| `tool`          | `tools/`       | Yes         | `.py`, `.yaml`, `.js`, `.ts` |
| `worker`        | `workers/`     | Yes         | Persistent subprocess definition + adjacent source |

Tools select their output/callback contract explicitly with `execution_protocol`.
The directory has one Tool authority, independent of the selected protocol.

## The `node/` Section Convention

The `node/` directory is special — it contains subdirectories that act
as sections. Each section is scanned separately by the daemon's
bootstrap loader:

| Section          | Who Contributes            | Purpose                      |
|------------------|-----------------------------|------------------------------|
| `bundles/`       | State only                  | Bundle path registrations    |
| `routes/`        | Bundles + state             | HTTP endpoint definitions    |
| `commands/`      | Bundles + state             | CLI command definitions      |
| `engine/kinds/`  | Loaded by KindRegistry      | Kind schema YAMLs            |
| `identity/`      | Bootstrap-managed           | Node signing keys            |
| `auth/`          | Bootstrap-managed           | Authorized keys              |
| `vault/`         | Bootstrap-managed           | Encryption keys              |

A YAML at `.ryeos/node/commands/sign.yaml` is a command because of its path.
The loader enforces section containment strictly and rejects duplicated
structural fields such as `section` or `category` in node-config YAML.
