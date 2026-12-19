# Ryeos

_**R**YEOS **Y**our **E**xecution **O**perating **S**ystem_

Ryeos is an execution system that turns running work into signed, verifiable
data: what can run, what ran, under whose authority, and who checked it.

Ordinary computing makes artifacts durable—files, commits, packages—while
execution vanishes with the process, leaving behind logs you have to take on
faith. Ryeos treats execution itself as a durable object: verified before
launch, confined to limits the host can actually enforce, and kept as an
append-only record—separate from whoever accepts the result, and independent
of the process, model or machine advancing it.

Remove every model runtime and ryeos still stands. AI is one kind of workload.
Execution, authority, portability and trust are the product.

[Quick start](#quick-start) · [Why Ryeos](#why-ryeos-exists) · [What that gives you](#what-that-gives-you) · [Model-driven work](#model-driven-work) · [Where it stands](#where-it-stands) · [Documentation](#documentation)

## Why Ryeos exists

The pieces are not new. Content addressing pins exact bytes. Signatures identify
who published them. Capabilities and grants limit what a caller may do.
Sandboxes contain processes. Durable executions retain what happened.

Each is useful alone, but its guarantee usually stops at the boundary between
systems. Verified code still inherits the next machine's access, identity
belongs to a service, and the record of a run stays where it was produced.

Ryeos composes those pieces around one signed execution contract:

- **Distribution**: signed bundles and publications.
- **Identity**: keys and the owners those keys act for.
- **Authority**: grants and capabilities rather than ambient machine access.
- **Execution**: admitted programs, selected runtimes and explicit isolation policy.
- **History**: durable threads, lineage, results and supported recovery.
- **Trust**: signed statements that can move between compatible nodes.

That is the point: **work becomes portable without making authority portable by
accident.**

## What that gives you

> _In Linux, everything is a file. In ryeos, everything is signed data._

### Software is exact

A bundle gives software a stable identity by binding it to exact, signed bytes.
That lets a node verify what it admits and an execution record identify what
actually ran.

It can contain executable programs, runtime content, schemas, commands, routes,
interface assets, documentation, knowledge context, configuration, publisher metadata,
and so on. Some of it runs, some is loaded, and some is read or rendered.

The node verifies the whole unit before use. Signatures and content identity
bind that use to exact bytes; enforced isolation confines what executable
behavior can reach.

### Identity and authority come from keys

Ryeos has no accounts or usernames. It has keys and owners. Your keys, execution
history and vault live on the node you run; a local node requires no central
service, collects no telemetry and never phones home.

A key signs requests and items. An owner is the principal that key acts for.
One owner can hold several keys (a laptop and a phone, say); its signed principal
record lists them, and a key joins only when one of the owner's existing keys adds
it and the new key signs too. Every node checks the same record. A laptop, hosted
node or worker node is where work happens; it is not the identity itself.

Authority is separate: a node-signed grant says what a key may do on that node.
A member is a key admitted through a one-time token and narrowed by the node's
signed membership policy. That lets one node host many members without giving
any of them the operator's authority.

Later, portable principal records let another node verify the same owner, so a
member can install their own node and carry that identity home. No program or
model gains permission from a label or prompt; authority comes from the key,
grant and policy under which the run was admitted.

### Nodes state what they can enforce

A key and grant say what a run may do. The node says whether this machine can
actually enforce it.

Each node reports its real isolation, runtime and lifecycle capabilities. A run
declares the controls it requires. If the node cannot provide them, it refuses
the run rather than pretending or silently falling back to a weaker mode. The
report is evidence, not permission: admission still checks the live host and
current policy.

A laptop, hosted server and worker node are different execution environments.
Ryeos makes those differences explicit so portable work lands only where its
requirements can actually be met.

### Execution is an object, not an event

A run has an identity independent of the process performing it. It binds the
exact capability that was admitted, the authority under which it was admitted,
its inputs, the events it emitted, the results it retained and the edge of work
still to be done.

The process is the interpreter currently advancing that object. It can crash or
be replaced without erasing the execution. What survives is the record and
whatever continuation state the execution contract retained.

Replay reads the record. Resume continues only where retained state and the
runtime contract support it. Moving execution to another node also requires
compatible content, runtime and authority. None of these is deterministic
re-execution or arbitrary live-process migration; an uncertain external effect
must be reconciled rather than blindly repeated.

This gives restart, inspection and transfer a shared identity: **the process is
replaceable, but the execution remains attributable.**

### Capability and consequence travel together

Signed software defines what a node can run, load, display or compose. An
execution record says what was done. Ryeos binds both in one object graph:
executable capability, admitted authority, inputs, events, results and retained
state.

That is what makes execution portable. A compatible node can receive the
program and its evidence, verify signatures and content, check runtime
compatibility, and decide whether the requesting key may act. It does not
inherit the original machine's filesystem, credentials or ambient authority.

Signed bundles, project snapshots, publications and scoped requests are the
pieces that travel between nodes. Trust travels with them as verifiable data;
machine access does not.

### The ryeosphere

The ryeosphere is what exists when nodes exchange signed ryeos data. Software,
execution records, identities and trust statements can move between compatible
nodes, which can verify what they receive without inheriting the sending
machine's authority.

A node is a running instance of ryeos on one machine. Its host determines what
it can execute and enforce. Keys identify owners and carry their own grants, so
one operator can compose several nodes for local work, hosting, worker sessions,
tests, and so on, without any machine becoming their identity.

Because capability, execution history and signed trust relationships live in that
same object graph, publishing, endorsing, forking and sharing runs are
relationships within it rather than separate social products. A library,
launcher or profile is only a view over it.

The ryeosphere is the direction these pieces point toward, not a claim that every
discovery, profile or hosting surface exists today.

At scale, it is not one larger service but many independent nodes and owners
reusing one another's software and execution evidence. Each new signed
relationship adds to a shared graph of what can be done, who stands behind it
and what has already been achieved, while every node keeps its own trust,
admission and enforcement decisions. The result is a compounding base of
verifiable work rather than a catalog owned by one platform.

## Model-driven work

Ryeos lets models do useful work inside the same execution system as any other
program, without making the model the identity or authority behind that work. A
model can inspect inputs, write code and choose what to do next, while the
execution retains the admitted authority, history and evidence around it.

You do not need to give up the tool or subscription you already use. Outside
coding tools can sit inside ryeos as workers, keeping their own model loops and
provider relationships while ryeos admits the session, bounds what it can reach
and records what happened. Existing sign-ins and subscriptions stay in scoped
credential profiles rather than becoming ambient access for every program on the
node.

Worker support is not a fixed product list built into the substrate. A worker is
defined by signed data and an adapter in a bundle, so support grows by building
and signing more bundles. Today, the general worker contract is in place with
initial, limited support for Codex and Claude Code. Full multi-turn workflows,
OpenCode support, and broader compatibility through a shared worker protocol are
in progress.

Ryeos also has its own native way to drive models through directives, knowledge
and execution graphs, where agency comes from the admitted program rather than a
persistent agent object. Whether a run uses an outside worker or ryeos's own
runtime, finishing a turn is not accepting a result: evaluation, publication and
applying changes to a working tree remain separate acts under their own
authority.

## Quick start

A node runs on x86-64 Linux 6.9 or newer with glibc 2.34 or newer. Tested and
promised: Debian 13+, Ubuntu 26.04, Ubuntu 24.04 with the HWE kernel, Fedora,
Arch and Void. Any other host that meets both floors runs without that promise.
The kernel is the floor that usually binds: Debian 12 (stock kernel 6.1) and
Ubuntu 22.04 (5.15) have a new enough glibc but need a newer kernel.
`ryeos init` and the installer refuse a host below either floor by name. On a
bare machine, local nodes run under a native host service; today that host
service runs under `runit` or `systemd`, chosen by probing the host; a source
checkout supports both, and the packaged release ships in `0.6.0`. See the
[platform support matrix](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/platform-support.md).

### With `0.6.0`

Installing places verified files; your first `ryeos` run checks what the machine
can enforce, creates your node and key, sets up the host service, and opens the
workbench (`ryeos tui` runs the same flow in the terminal):

```bash
# Arch Linux
yay -S ryeos-bin

# Other Linux 6.9+ x86-64 (glibc): download the release binary, then:
./ryeos install

# First run sets up your node and opens the workbench:
ryeos
```

`ryeos install` checks each release archive against the signed release
manifest before it writes anything. A binary cannot vouch for itself, so the
first binary you run is your first trust: take it from the AUR package, from
the fetch script, or build it from the signed tag.

### Today (before `0.6.0` is tagged)

Until `0.6.0` is tagged, build and run from a source checkout on a `runit` or
`systemd` machine:

```bash
./scripts/pkg/install-local-direct.sh \
  --populate --all --trust-source-publishers
ryeos node host setup --confirm \
  --node-memory-bytes 8589934592 --node-processes 512 \
  --controller-reserve-bytes 1073741824 --controller-oom-score-adj -500
ryeos start
ryeos web          # or: ryeos tui
```

## Where it stands

This README describes the `0.6` line. The latest stable release is `v0.5.102`;
`0.6` prereleases are tagged, and `0.6.0` has not been released yet.

### Working today

- Signed, content-addressed bundles and item verification.
- Keys, node-signed grants, scoped authority and remote delegation.
- Host classes, `ryeos node doctor` and a signed capability report.
- Durable threads, lineage, cancellation and replay.
- Directive and graph recovery from retained state.
- Publication links, explicit publisher pins, pull, staging and signed
  start-time application.
- Structured worker sessions, with initial Codex and Claude Code support at
  limited maturity.

### The road ahead

- **Registry and `0.6.0` release:** install official sets by name, pull
  published bundles by name and version with dependencies, and ship `0.6.0` with
  `ryeos install`, `ryeos-bin`, `systemd` host-service support and first-run
  setup.
- **Hosted members and portable identity:** hosted projects on a ryeos node with
  signed exports, browser-made keys, portable principal records, adding a web
  key to the person's principal record and pinning it on a local node, and
  continuing on a home node as the same owner.
- **Public sign-up and live demo:** public pages, stranger sign-up, lost-key
  recovery, and watching a recorded build on a public node before pulling it by
  name to continue at home.

Library and launcher experiences, social discovery, broader browser/JavaScript
hosting and federation are later direction, not current shipped surfaces.

## Documentation

| Goal                                   | Start here                                                                                                                                                                                                   |
| -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Install and set up a local node        | [Installation and setup](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/install-setup.md) · [Platform support](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/platform-support.md)                           |
| Configure keys, profiles and isolation | [Operator initialisation](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/operator-init.md) · [Execution isolation contract](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/execution-isolation.md) |
| Deploy containers or hosted nodes      | [Composition images and deployment](deploy/composition-images.md)                                                                                                                                            |
| Look up CLI commands and flags         | [CLI reference](bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/cli-reference.md)                                                                                                                        |
| Build on or contribute to ryeos        | [Development guide](.ryeos/knowledge/ryeos/development/README.md)                                                                                                                                            |
| Understand the design and deeper ideas | [The Dialogues](.ryeos/knowledge/ryeos/dialogues/README.md) · [Papers](.ryeos/knowledge/ryeos/papers/README.md)                                                                                              |

## License

MIT.
