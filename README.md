# RyeOS

> _In Linux, everything is a file. In RyeOS, everything is data._

RyeOS is an execution system where programs, authority and execution history
are signed data.

You do not just download a program and run it. You receive exact content with
an identity and provenance. A node checks those signatures, decides whether to
admit the program under a particular key, grant and capability set, executes it
within host-enforced limits, and retains a durable record of the run.

That lets you run someone else's code and answer four questions:

- Who signed these exact bytes?
- Why does this node trust them?
- What is this execution allowed to access?
- What ran, and what happened?

Remove every model runtime and RyeOS still stands. AI is one kind of workload.
Execution, authority, portability and trust are the product.

(_RYE Your Execution._)

## Why RyeOS exists

Software distribution and execution are usually separate systems.

A package manager distributes code. A storefront decides what appears in its
catalog. An operating system or cloud platform supplies identity. A sandbox
contains the process. Logs and observability tools try to reconstruct what
happened afterward.

RyeOS joins those responsibilities around one contract:

- **Distribution**: signed bundles and publications.
- **Identity**: keys, key links and principals that are not tied to one machine.
- **Authority**: grants and capabilities rather than ambient machine access.
- **Execution**: admitted programs, selected runtimes and explicit isolation policy.
- **History**: durable threads, lineage, results and supported recovery.
- **Trust**: signed statements that can move between compatible nodes.

The result is not merely a better package format or a better agent harness. It
is a way to make executable behavior portable without making authority portable
by accident.

## The properties

### Programs are exact

A program is resolved from signed, content-addressed data. Its identity refers
to particular bytes, not a mutable name on a server.

A bundle can contain tools, services, workflows, runtime content, schemas,
commands, views and publisher metadata. Resolution verifies the bundle and its
contents before use. Enforced isolation additionally pins verified entry bytes
through execution.

### Authority is explicit

Keys identify principals. Grants and capabilities define what those principals
may do.

A program does not gain permission because it calls itself an operator, a
worker or an assistant. Authority comes from the admitted execution context, not
from a label in a prompt or the kind of caller making a request.

### Nodes tell the truth about their hosts

A signature identifies content; it does not manufacture containment.

Nodes discover and report the isolation, runtime and lifecycle properties they
can actually enforce. Work declares what it needs. A target node decides whether
it can satisfy those requirements under its current policy.

"Verified bytes" and "safe to run on this host" are related, but they are not
the same claim.

### Every execution has durable history

An execution is a thread: an identity, an event log, lifecycle state, lineage,
results, cancellation and supported continuation.

The log is the run. You can watch it grow, inspect it after the process exits,
replay it, follow its children, or continue it from a supported recovery
boundary. Databases and running processes are projections of that history, not
the only copy of the truth.

### Trust and work travel as data

Signed bundles, project snapshots, publications and scoped requests can move
between compatible nodes.

Moving work still requires compatible runtimes, available content, target
authorisation and any custody transfer the execution contract names.
Portability does not mean bypassing admission on the next machine.

## The ryeosphere

**Ryeosphere** is a useful name for what exists when nodes exchange signed RyeOS
data: programs, runs, principals and trust statements that another compatible
node can verify.

It is not a hosted service, a central store or one node per person.

A **node** is one running instance on one machine. It is where signed data
becomes action.

A **person** is a principal identified by keys. One person may use a laptop
node, a hosted member node, a worker node and a throwaway test node. Linked keys
let those nodes speak for the same owner. Projects, publications and execution
records remain data that can move when the receiving node admits them.

The ryeosphere has four kinds of things:

| Thing | What it is | What it enables |
| --- | --- | --- |
| **Programs** | Signed items and bundles: tools, services, workflows, runtimes, views and applications | Install exact behavior without trusting a mutable download server |
| **Runs** | Threads, lineage, receipts and retained execution evidence | See what ran, under whose authority, with what result |
| **Principals** | Keys, key links, grants and ownership records | Be the same person across nodes without making a machine your identity |
| **Trust** | Publisher pins, grants, publications and signed endorsements | Decide whose code to admit and what it may do |

Publishing, endorsing, forking with lineage and sharing a run are operations
over signed data. A library, launcher, profile page or social feed is a view of
that data, not a separate system beneath it.

### What exists today

The foundation is present: signed bundles, explicit grants, durable threads,
content-addressed state, remote nodes, key-based identity and publication-lane
pull with staged activation.

The broader experience is still being built: endorsement-driven discovery, a
polished library and launcher, public profiles, richer application hosting, and
first-class browser and JavaScript runtime paths.

Ryeosphere describes the direction. It does not claim that every later surface
is complete.

## What runs on RyeOS

RyeOS is not limited to one programming model.

- **Tools and services** perform bounded operations through admitted programs
  and service contracts.
- **Graphs** coordinate explicit transitions, branching, fan-out, hooks and
  persisted workflow state.
- **Directives** express model-driven intent with signed context, permissions,
  limits and acceptance mechanisms.
- **Workers and sessions** host repeated or interactive execution, including
  coding tools through the structured-session bridge.
- **Applications** combine admitted code, runtime content, configuration and
  views.
- **Existing programs** participate through supported runtime and service
  contracts.

A coding tool can be a worker on RyeOS. RyeOS's directive and graph harness can
be the worker instead. Neither is a prerequisite for using the execution system.

AI builders are an important first audience because they produce large amounts
of code faster than anyone can read it. But they are not the substrate's
identity. The same properties apply to an ordinary CLI, a workflow, a game, a
service or a browser application.

## Mental model

```text
 operator / client / worker / application
                   │
                   ▼
          ryeos CLI or signed API
                   │
                   ▼
        ryeosd: verify, admit, execute
          │                        │
          │                        ├── signed requests ── another node
          │                        │
          ▼                        ▼
    runtime / isolation       CAS objects, signed refs,
                              threads, projects, vault
```

The node owns admission and durable state. The signed object graph is
authoritative. SQLite databases and running processes are rebuildable
projections.

## Quick start

The supported production target is Linux 6.9 or newer on x86-64 with glibc.
See the [platform support matrix](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/platform-support.md).

From a source checkout:

```bash
./scripts/pkg/install-local-direct.sh \
  --populate --all --trust-source-publishers
ryeos start
ryeos node status
```

Run a signed program and inspect its durable thread:

```bash
ryeos execute tool:ryeos/core/identity/public_key
ryeos thread list
ryeos thread tail <thread-id>
```

Open the workbench from a project directory:

```bash
cd /path/to/project
ryeos tui
# or
ryeos web
```

If you want model-driven execution, configure a provider and run a signed
directive:

```bash
ryeos setup
ryeos execute directive:ryeos/examples/continuing_research
ryeos thread get <thread-id>
```

Closing the terminal or browser does not cancel the underlying work. The node
owns the execution.

## Follow the work

```bash
ryeos thread children <thread-id>     # lineage-linked children
ryeos thread chain <thread-id>        # continuation chain
ryeos thread receipts <thread-id>     # per-node graph receipts
ryeos threads timeline <chain-root-id>
ryeos thread cancel <thread-id>
ryeos events replay <thread-id>
```

Supported recovery continues from retained boundaries. It is not arbitrary
live-process migration, and it does not inherit authority that has since been
revoked, expired or narrowed.

## Sharing and trust

Publishing a program means signing exact content and making that publication
available to another node.

The receiving node:

1. resolves the publication to exact content;
2. verifies its signatures and content identity;
3. checks publisher trust and its own admission policy;
4. stages the bundle rather than changing a running node's registrations;
5. applies it through the signed start-time operation when authorised;
6. records executions as ordinary durable threads.

A publication-lane bundle runs under the caller's own grants and the node's
signed lane policy. It is not silently promoted into a release, and its presence
does not authorise an exact installed set.

Endorsements can add signed trust statements between principals. They help
people decide what to admit; they do not replace the node's own policy or turn
untrusted content into trusted content.

## Install, deploy and operate

A release installs one of two ways. Both give you the binaries built with the
release's own features (so `ryeos setup` exists) and the signed bundles that
`ryeos init` reads.

- On Arch Linux, the AUR package `ryeos` builds the node from the release's
  source and installs the bundles under `/usr/share/ryeos`. It is published
  with the first 0.6 release.
- On any other Linux 6.9+ x86-64 machine with glibc,
  [`deploy/install/ryeos-install.sh`](deploy/install/ryeos-install.sh)
  downloads one version's node and bundle archives, checks both against their
  published checksums before installing anything, puts `ryeos` and `ryeosd`
  under a prefix (`/usr/local` unless you pass `--prefix`) and the bundles
  under `<prefix>/share/ryeos`, then prints the `ryeos init` line to run, with
  its `--source`.

On a bare machine the standard node profile runs under a host service, which
delegates the per-job cgroup subtree it needs. Host setup only associates an
exact root-owned program in a root-owned directory tree, so a node that will
run that way is installed under a root-owned prefix: the default `/usr/local`,
with the installer run by an administrator.

```bash
deploy/install/ryeos-install.sh --version <version>
```

A home prefix (`--prefix "$HOME/.local"`) suits only a node that runs without
a host service; the installer says which case it installed. Then, once, after
`ryeos init` and as the account that runs the node, run
`ryeos node host setup --confirm` with a memory and a process ceiling for the
node (`--node-memory-bytes`, `--node-processes`). Do not prefix it with `sudo`:
it runs its own administrator step. It never uses an administrator credential cached by an earlier command. At a terminal it may ask for the administrator password once, for this command; without a terminal (a script, a service, a worker) it never asks, and runs only if the host's rules allow the exact command without a password, otherwise failing at once with "a password is required". `ryeos start`, `stop` and `status` then go
through the service. Host setup does not yet work on Ubuntu 26.04, whose
coreutils it refuses.

- [Composition images and deployment](deploy/composition-images.md)
- [Operator initialisation](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/operator-init.md)
- [Execution isolation contract](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/execution-isolation.md)
- [CLI reference](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/cli-reference.md)
- [Platform support](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/platform-support.md)

Container deployments must name their host class explicitly. `local` enforces
the sandbox lane and refuses when the host cannot prove it. `local_unconfined`
is the explicit opt-out that runs jobs as the daemon user.

RyeOS never silently chooses the weaker lane for you.

Upgrades that change signed policy or execution-history schemas can require a
stopped-node operation. Back up durable state and follow the release's own
runbook rather than assuming an automatic migration.

## From an AI client

The MCP adapter is deliberately thin: one local `cli` tool that invokes the
installed `ryeos` binary. Commands come from verified bundle descriptors, so a
signed bundle can add CLI behavior without redeploying the adapter.

```json
{
  "mcpServers": {
    "ryeos": {
      "command": "ryeosd-mcp"
    }
  }
}
```

The MCP server is for local single-user stdio use. It is not itself a network
authentication boundary.

## Develop on RyeOS

Contributor documentation starts at
[RyeOS repository development knowledge](.ryeos/knowledge/ryeos/development/README.md).

```bash
./scripts/gate.sh                       # workspace tests
./scripts/gate.sh --refresh-bundles     # explicitly rebuild/sign bundles, then test
```

Bundle-owned binaries and signed state must be regenerated through the
repository's tooling. Do not copy bundle binaries onto `PATH` or leave stale
signatures behind.

## Release status

This README describes the 0.6 line. The latest stable release is v0.5.102.
Version 0.6 prereleases are tagged, and 0.6.0 itself has not been released.

Features on the development branch are not necessarily present in the release
you install. Use that release's README and operator runbook for its exact
commands and support matrix.

## License

MIT.
