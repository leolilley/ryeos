<!-- ryeos:signed:2026-12-18T16:24:13Z:2715015a4941d4550e92519afc3e34b0cb358b8a2a59d02d60c14ee0440b1d8a:ed25519.9MxRn9OzLXxBsVLNbCHWAppPPsTwgAGS+7LgcJ4NJ088uKmjecy30RSLpKd3gdkU9Gh5Wq6JYc403Okz8l9VAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, invariants, forgetting, recording-depth, compiled-context]
version: "0.1.0"
description: >
  Dialogue IV: why digital work needs invariants that hold still, honest
  forgetting and epoch resets, recording depth, and compiled context rather
  than mutable dreaming.
---

# Dialogue IV — The Physics

*On why digital work needs invariants that hold still, and why context is
compiled rather than dreamed.*

---

**Visitor:** Software's whole superpower is that it is malleable—you can undo,
rewrite, mock, and reshape it. Why drag rigid physical constraints into a
computer?

**Keeper:** Malleability for what comes *next* is a superpower. Malleability
for what *already happened* is a trap.

Think about trying to do physics inside a dream. You measure a falling stone,
turn around to write the number down, and when you look back the room has
shifted and the notebook says something different. Nothing holds still long
enough to test, falsify, or build on.

In the physical world, time does not rewrite itself. What happened stays
happened, and that fixed past is what makes the scientific method work at all.
Most AI sessions today run inside a dream: tabs close and vanish, transcripts
get summarized and discarded, memory files get silently overwritten in place,
and permissions drift between runs.

**Visitor:** Okay, that image lands. Last time I called it "physical laws"
for software—metering cost, hash-linking events, one active writer, content
addressing, local node policies. Let me call my own metaphor out: metering
spend is not conservation of energy, hash-ordering is not physical causality,
and single-writer custody is mutual exclusion, not locality. Those are
analogies, not physics.

**Keeper:** Fair—they are analogies, not Newtonian mechanics. The point is not
the labels; it is what happens when you keep those invariants together. Exact
metered cost in fixed-point integer nanos means spend never silently vanishes
or drifts. Hash-linked append-only records mean nobody can quietly slip an
earlier event out of order. Content addressing means changing one byte of a
tool, a directive, or an input produces a different hash. And each node
running its own signed policy—refusing a run whose isolation it cannot enforce
rather than quietly falling back—means boundaries mean what they say.

**Visitor:** Wait—you just defended an immutable past, and yet disks fill up
and private data has to be erasable. Even more directly: your own repository's
upgrade notes show nodes resetting execution history past a hundred and fifty
schema epochs during development. What happened to the immutable past?

**Keeper:** Two separate answers—one honest about today, one about the design.

First, on development resets: pre-1.0, ryeos takes clean schema cuts instead of
carrying legacy readers forever. When a node upgrades across an epoch cut,
`ryeos node reset execution-history` explicitly retires old execution history
as a typed, operator-confirmed act. It is destructive, and we do not disguise
it as anything else.

Second, on real forgetting in a live system: what breaks systems is *silent*
forgetting—dropping records without saying what stopped being provable. Our
design target is explicit retention policy where deleting or compacting past
state declares honestly which verification claims still hold on what survives,
which claims become unverifiable, and which operations must now refuse. That
full forgetting semantics is still open research and design, not a finished
garbage collector—today's GC only reclaims unreachable objects alongside
explicit epoch resets.

**Visitor:** What about programs that are black boxes? If I run a plain shell
script, a headless browser, or an outside coding tool, the host cannot see
every internal thought inside it. Does your record fall apart the moment I run
ordinary software?

**Keeper:** It states honestly how deeply the host observed it.

Ryeos separates **how a run was enclosed** (host isolation and proven
capabilities) from **how deeply it was recorded**. Today, protocols declare
either *opaque* depth (exact inputs, enforced isolation, signed start and
exit) or *structured* depth (step-by-step inputs, tool calls, and approvals),
with *captured* and *signalled* stream depths planned for things like
terminals and browsers. If a run demands a depth the node cannot provide,
admission refuses it with a typed error rather than quietly downgrading.
Recording depth does not prove a node was honest or a result was good—it
simply tells you how completely the host observed what ran.

**Visitor:** Now let me push on the hottest idea in agent architecture right
now: memory hierarchies and "dreaming." Recent work showed that giving agents
transcripts, notes, wikis, and offline dreaming passes that reorganize memory
files against past transcripts produces real gains over dozens of sessions.
Why does ryeos push back on that?

**Keeper:** Not against reusing lessons across runs—against the metaphor that
a model owns a private mind quietly rewriting its own memory files between
sessions.

Even in those studies, a single bad note sent a model into repeated failure
until checked back against the raw transcript, and shared mutable tables broke
under concurrent writes until split into per-entity pages. The transcript was
always the source of truth; structure *around* the model did the heavy
lifting.

In ryeos, **context is compiled, not dreamed.** Before a directive launches,
the engine resolves every signed input and knowledge item it declared, checks
composition budgets, captures its hooks, validates the complete value,
computes one `effective_definition_digest`, and seals that exact program.
Afterward, you have one exact digest of everything the program was given at
launch—and whatever it saw mid-run is visible down to its recording depth.

**Visitor:** Fine—compile context at launch. Then how *do* lessons accumulate
across runs? If a human has to review and adopt a thousand proposed lessons a
day like software packages, nobody will do it—and if a model reviews them,
have you not just rebuilt dreaming with signatures?

**Keeper:** You put your finger right on the hard tension. Our design separates
three things: **evidence** (what actually ran), **interpretation** (a proposed
lesson or summary), and **authority** (permission to include that lesson in
future runs). Models can propose and even check lessons against evidence, so a
human is not reading raw transcripts all day—but a lesson never quietly
mutates what earlier runs saw, and promoting it into active context stays an
explicit, revocable act under a key.

**Visitor:** And all of this strictness—clean cuts, fail-closed startup, exact
digests—does it actually pay off, or does it just slow you down while looser
tools capture the users?

**Keeper:** Honestly? I do not know yet. Every clean cut and refusal costs
real momentum today. We take that cost on one wager: that once sealed history
starts piling up on real nodes, loose rules become nearly impossible to fix
afterward. Whether the market rewards getting the foundation right first is
still an open question.

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/engine/effective-programs.md`
    — the fixed ten-step admission and compilation pipeline sealing one
    `FinalizedEffectiveProgram` and `effective_definition_digest` at launch.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/execution-isolation.md`
    and `crates/daemon/ryeos-node/src/capability_report.rs` — nodes probe and
    report real host capabilities and refuse runs whose required controls
    cannot be enforced.
  - `crates/daemon/ryeos-app/src/persistent_session_admission.rs` —
    `RetainedRecordingDepthRefusal` refusing runs whose declared recording
    depth cannot be provided.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/cli/maintenance.md` —
    unreachable-object GC and explicit destructive epoch retirement via
    `ryeos node reset execution-history`.
  - `crates/runtimes/knowledge/src/compose.rs` and
    `crates/engine/ryeos-executor/src/augmentations/compose_context_positions.rs`
    — verified knowledge composition with budgets and content digests.
- **In flight and planned:**
  - Wrapping arbitrary programs at opaque depth (`ryeos run`), honest scope
    discovery on unconfined local hosts, and a systemd host-service adapter
    alongside runit.
- **Papers and design notes:**
  - `.ryeos/knowledge/ryeos/papers/semantics-of-forgetting.md` — Paper 4's
    open research questions on meaning-preserving retention and honest
    forgetting.
  - `.ryeos/knowledge/ryeos/future/determinism-classes.md` — sealed
    recomputable parts versus recorded observations and live unrepeatable
    parts.
  - `.ryeos/knowledge/ryeos/future/experience-to-reusable-knowledge.md` —
    deferred design keeping evidence, interpretation, and authority separate
    across knowledge adoption and withdrawal.
- **Open direction:**
  - General retention policies with formal preservation guarantees, full
    knowledge adoption/withdrawal workflows, and `captured` / `signalled`
    recording-depth bundles (terminals and browsers).
