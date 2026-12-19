<!-- ryeos:signed:2026-12-18T16:24:12Z:80d34cca83643eb0747730608b77efe55be757c9f9b4425d1123c7a569942fac:ed25519.TWHK1aa1tZmmHPerfYBhLD2WSROG8jwftTtf0GXzvwlZkjCXBFdE4jemnPV4ug6J+ETHFZbLg1CEW/4SWCM9AA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, work-without-agents, identity, directives, personas]
version: "0.1.0"
description: >
  Dialogue I: why ryeos has no agent object, how directives compile intent and
  limits, and the split between performed identity and verifiable identity.
---

# Dialogue I — The Chariot

*On why ryeos has no agent object.*

---

**Visitor:** I read the README, and I looked through the crates. You have keys,
grants, bundles, directives, graphs, threads, tools, workers, a daemon, an
isolation adapter. There is one thing I cannot find anywhere.

**Keeper:** Tell me what is missing.

**Visitor:** The agent. Everyone building in AI right now starts with an agent
object—an isolated runtime with a name, a prompt, a memory store, a set of
tools, and a loop. Look at what is actually shipping: coding agents with a
shell and a file editor, multi-agent platforms sharing a cloud filesystem,
swarms of subagents proving theorems. You built an entire execution operating
system and left out the one abstraction everyone already understands.

**Keeper:** We did not forget it. We looked for it and could not find a single
thing there.

**Visitor:** That sounds clever, not practical. An agent is obvious. It is the
thing doing the work.

**Keeper:** Then point to it. Take one of those coding agents you use every day
and tell me which part of it *is* the agent.

**Visitor:** All of it together. The model loop, its prompt, its tools, its
permissions, its memory, its session.

**Keeper:** Let us take them out of the box one by one and see what stays
behind.

First: **who is bound by what it does?** If it pushes a commit, spends money,
or signs a release, who answers for it?

**Visitor:** The user who started it, or the service account it runs under.

**Keeper:** Then accountability belongs to the person or organization standing
behind the act—the principal—not the software loop itself. In ryeos, that
principal acts through a signing key rather than an account on someone's
server. Set that on the table.

Second: **what is it allowed to touch?**

**Visitor:** Its permissions—file access, network, API keys, spend limit.

**Keeper:** Those are grants—explicit permissions issued by the machine
running the work, narrowed whenever they are passed down, and enforced by the
host rather than trusted to the model. Set grants beside the principal.

Third: **how does it know what job to do and what method to follow?**

**Visitor:** Its system prompt, instructions, maybe a workflow file.

**Keeper:** Authored executable intent—a method handed to a model as direction
for a job, declaring the context, tools, and limits that job calls for. Before
it runs, ryeos compiles all of those signed pieces into one sealed program for
that execution. The same signed file can run a thousand times under ten
different keys and ten different budgets. It is not a person; it is a program
a model evaluates. In ryeos we call that a directive. Set it on the table.

Fourth: **what actually touches disk or the network?**

**Visitor:** Its tools—shell commands, file editors, API clients, scripts.

**Keeper:** Hands, not a self. Concrete operations that run inside the boundary
the host allows. Set tools on the table.

Fifth: **what routes work across steps or fans out parallel branches?**

**Visitor:** An orchestrator—a workflow graph.

**Keeper:** Set graphs on the table.

Sixth: **what holds the record of what happened so far?**

**Visitor:** The session history and its memory files.

**Keeper:** Context compiled for the run, and the execution's own durable
record. If the process dies today and a different model picks up the job
tomorrow, that history still belongs to the work—not to whichever process or
model happened to be running it before. In ryeos, that durable run is a
thread. Set the thread and its compiled inputs on the table.

Seventh: **what decides whether the work is actually good enough to keep?**

**Visitor:** The user, or a test suite, or a separate validator.

**Keeper:** Acceptance—explicitly outside the loop doing the work. Set it on
the table.

Eighth: **what about who it says it is—its name, character, and voice?**

**Visitor:** Its persona—its character file, how it speaks and behaves.

**Keeper:** Presentation and framing. How the work faces you, not what makes
the work real. Set that on the table too.

Now look inside the box labeled "agent." What is left?

**Visitor:** Nothing is left in the box—you just pulled Nāgasena's chariot
trick on me. A chariot is still a useful chariot even if you lay out the
wheels, the axle, the yoke, and the reins.

**Keeper:** Fair—and "chariot" is a completely fine word when you want to ride
across town. It only causes trouble the moment you believe the chariot is a
being that owns the horse, owes a debt, or deserves a seat at the table.

**Visitor:** Humans come bundled too—one body, one memory, one name, one set
of hands—and we did fine treating a person as the basic unit. Why does it cost
me anything in software to bundle those eight things into an `Agent` class?

**Keeper:** We have not only dealt with bundled actors. Think of a company:
many hands, no single memory, a name that is a legal fiction. What did people
build around companies so they could trust them?

**Visitor:** Signing authority. Separation of duties. Audits. Contracts.

**Keeper:** And where do those live—inside the company's personality?

**Visitor:** No. Outside it, or underneath it. Still, good agent systems
already have their own version of that. My coding agent runs in an OS sandbox.
Its token is scoped to one repository. It cannot merge—CI and a human reviewer
decide that. Every tool call is logged, we have SLSA build provenance if we
want signed artifacts, and my subagents are stripped-down function calls, not
a chat room of personas. It works.

**Keeper:** I believe you—and those are the right fixes. Notice what every one
of them has in common, though. The sandbox sits outside the agent. The token
was issued outside it. CI runs outside it. The audit log is written by
something else so the agent cannot edit it. Even the stripped-down subagent
has had its persona and memory taken away.

**Visitor:** Of course. You do not let the thing you are constraining hold its
own constraints.

**Keeper:** Then every good patch you just named takes a piece *out* of the
agent box and sets it on the table—the same disassembly we just did, one
workaround at a time. Inside one product, one team, and one afternoon, an
agent with good controls bolted around it works fine. I am not claiming your
setup is broken.

**Visitor:** Then where does it actually start costing me?

**Keeper:** Wherever the work outlives one session or crosses a boundary. Say
your run stops halfway and a different model picks it up tomorrow—where does
the new run learn what the old one was allowed to touch?

**Visitor:** Usually it gets a fresh token. The old scope lives in some config
or dashboard somewhere.

**Keeper:** Say the reviewer checking the work is a different vendor's tool.
Whose log is the record?

**Visitor:** Both, and they do not line up.

**Keeper:** Say a teammate on another machine wants to check, next week, what
ran, under whose authority, and whether the check actually matched the output.

**Visitor:** With SLSA I can prove what CI built after the fact—not what the
live agent was allowed to do before it ran, or how five different tools stitched
the work together. I end up sending a transcript, a CI link, and a permission
policy, and hoping they trust that those three belong together.

**Keeper:** That is the seam. Each control works on its own terms, inside its
own product. When work moves across models, tools, or machines, the grant, the
record, and the verdict do not travel with it—because each vendor bolted them
onto its own box in its own format.

Ryeos starts from the far end. No standing actor to subtract limits from: each
execution is issued a grant that only narrows, and the signed record *is* the
authorization path rather than an observability log sitting beside it.

**Visitor:** That still leaves a mental picture I am trying to swap out. When
people say *"a thousand agents running,"* I can picture it immediately—a whole
swarm working in parallel. Take the word "agent" away and what am I even
picturing? What *is* a thousand directives running at once in ryeos?

**Keeper:** A thousand bounded threads of execution inside one program.

Notice how your own stripped-down subagents already moved halfway there: a
prompt, a narrow set of tools, a return value. Drop the actor wrapper the rest
of the way and look at what you actually have.

Each directive compiles the pieces we just laid on the table—its written
intent, its declared context, its allowed tools, its limits—into one sealed
definition before a single model token is spent, checked against the key and
grant that launched it. You are not cloning a person a thousand times. You are
fanning out bounded units of model judgment inside one coordinating graph,
under one spend ceiling, over exact signed inputs. Most of those threads can
run with zero write or publish authority—pure proposals—while separate gates
and checks decide what survives. Some run on a cheap fast model, some on a
local model, a few on a frontier model. None of them need a name, a private
session, or a room to negotiate in. Each reads exact compiled inputs and
leaves typed, attributable outputs in one shared history.

**Visitor:** So instead of scaling by multiplying personas, you scale the way
software scales—fanning out bounded work over immutable inputs and folding the
checked results back into one state.

**Keeper:** Exactly. When a server fans out a thousand threads, nobody gives
each thread a personality and asks them to hold a meeting. We think model runs
are closer to those threads than to colleagues.

Linux does not have a `Computer` object inside it—it has processes, files,
permissions, and memory, and the running system *is* the computer. Putting an
`Agent` object inside ryeos felt the same way to us: once you have keys,
grants, compiled directives, tools, graphs, and durable threads, agency
emerges from the running execution without needing a box named for it.

**Visitor:** What about the character side, though? People do not write
character files and names for their agents just as decoration. They want
continuity—something that knows who it is and behaves consistently across
sessions. If you strip out the character, do you not lose identity?

**Keeper:** You do not lose identity. You stop conflating two completely
different kinds of it.

One is **performed identity**—who a prompt, character file, or interface *says*
it is: a name, a voice, a list of written values, a role to play. It is useful
for framing and communication, and fragile by nature: edit two lines in a text
file or hit one bad input, and "who it is" shifts.

The other is **verifiable identity**—what actually makes work continuous and
accountable: **what exact thing ran**, **the recorded history of what
happened**, and **who stands behind it**. Even for a person, a bio is not your
identity; your history, your acts, and the commitments you stand behind are.
And crucially, that history is immutable—once a step is recorded, it is not
quietly edited or overwritten behind your back. A past that can rewrite itself
is just another bio, not real continuity. In ryeos, those three stay concrete
and checkable—content hashes for what ran, the append-only thread record for
what happened, and signing keys for who stands behind it.

**Visitor:** So where does the character or assistant voice go once you split
those apart?

**Keeper:** It becomes a lens over the work—a voice, a framing, an input
route, and a presentation tailored to whoever is looking. Precisely because a
lens holds no key and no grant, it can be as rich or warm as you want. Prompt
injection can still bend a model inside a running thread—grants do not cure
injection—but it can never reach past what that thread's grant allows, and a
voice itself can never approve anything. One lens can front sixty directives;
different people—a client, an operator, an auditor—can inspect the same thread
through different lenses; and you can always **lift the mask** straight down
to the signed events, tool calls, grants, and cost underneath.

**Visitor:** Alright. You split the actor apart, and you took acceptance away
from the voice. That still leaves the hardest question: who actually decides
when work is finished? Teams ran agents with shells and file editors all year
and produced real mathematical breakthroughs. Nobody needed an execution OS
for that.

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `README.md` — *"Remove every model runtime and ryeos still stands"*;
    *"Ryeos lets models do useful work inside the same execution system as any
    other program, without making the model the identity or authority behind
    that work."*
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/why-ryeos.md` — separates
    principal identity, content identity, and execution identity.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/identity-model.md` —
    *"Identity is separate from executable intent"*; distinct user, node,
    authoring, publisher, and vault keys; machine-authored items stay drafts
    until endorsed (`ryeos endorse`) or re-signed.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/mental-model.md` —
    *"Start with work, not a cast of agents."*
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/engine/effective-programs.md`
    — how a directive's root, declared references, hooks, and limits compile
    into one sealed `FinalizedEffectiveProgram` before launch.
  - `crates/engine/ryeos-runtime/src/cognition.rs` — model turns recorded as
    typed `cognition_in` / `cognition_out` / `tool_call_result` events, not an
    agent persona object.
  - `crates/state/ryeos-state/src/capability.rs` and
    `crates/engine/ryeos-engine/src/authority/capability_cover.rs` — explicit
    capability sets and narrowing authority checks.
  - `bundles/directive/.ryeos/config/directive-runtime/limits.yaml`,
    `crates/runtimes/graph/src/foreach.rs`, and
    `crates/runtimes/graph/src/walker/commit/follow.rs` — configurable turn,
    token, spawn, depth, and spend limits alongside parallel graph fan-out and
    follow cohorts (with per-foreach concurrency capped in graph config).
- **In flight and planned:**
  - Multi-principal browser and device keys, full multi-turn hosted worker
    workflows, and look-study workbench Surfaces showing workers, directives,
    graphs, and evidence coverage in one rail.
- **Open direction:**
  - First-class signed persona lenses (views paired with a voice, input route,
    and intended audience, holding no signing key).
