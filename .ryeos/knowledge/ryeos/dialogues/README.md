<!-- ryeos:signed:2026-12-18T16:24:13Z:f698126a481a8594017ec95d058f8296946305566ff98cd1cb7dfd8b112f2fbe:ed25519.FtC0sdBGLrvcr+nB97J533VdbYPEt2Y3pdGcPt++Fat8eJ5eMQrVANCUZbC4WatHxyt/zwuZ6KeaurKxfk1MAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, index, architecture, philosophy]
version: "0.1.0"
description: >
  Chapter 0 and index for the ryeos dialogues: why the system is shaped around
  action, authority and consequence rather than an agent object, and how each
  dialogue maps back to the code.
---

# Chapter 0 — On Entering

This is not documentation, and it is not a specification.

If you want to know what ryeos runs today, read `README.md` and the manuals in
`bundles/ryeos-docs/`. If you want the formal derivations and their narrowest
bounds, read `.ryeos/knowledge/ryeos/papers/`.

What sits here is a different thing: a sequence of conversations about **why
ryeos is shaped the way it is**, and where its foundations lead if you follow
them out.

Software usually hides its assumptions until they harden into infrastructure
that nobody remembers choosing. Much of the AI industry is building around one
default abstraction right now—the *agent*: the familiar picture of a single
bundled actor that holds identity, memory, permissions, and judgment together.
It is an easy picture to reach for because every actor we worked with before
software arrived bundled that way.

Ryeos is a bet on a different abstraction. Instead of starting with an actor,
it starts with **action, authority, and consequence**, and treats actors as
names, roles, or views laid over them. We built it this way because it was the
simplest model we found that still held together once work had to be verified,
contained, and carried across machines—not because an abstraction can ever be
proven "correct" in the abstract.

A manifesto is the wrong shape for testing a design bet like that. Manifestos
preach and dodge their own weak spots. A dialogue lets the strongest objections
stay in the room.

Two voices speak across these pages:

- **Visitor** — a builder who ships real AI systems today, with coding tools,
  sandboxes, and workflows, and has no patience for philosophy that does not
  cash out in working software.
- **Keeper** — an operator running ryeos and holding a signing key. Not a
  master, and not selling a utopia; someone answering plainly from the model
  and the code, and conceding where both stop.

### How to read these—whether you are human or a model

The dialogues move from what already runs on disk toward where the design is
heading. Every dialogue ends with a short **Ground** note split cleanly into
up to four lines so you can tell them apart:

1. **In the code today** — exact crates, tests, and core manuals in this
   repository where the shipped mechanism can be checked directly.
2. **In flight and planned** — work actively landing or scheduled on the
   current roadmap.
3. **Papers and design notes** — working papers and deferred design documents
   in this repository where the deeper reasoning lives (not claims of built
   code).
4. **Open direction** — consequences and ideas beyond what has been built.

Nothing here asks to be taken on faith. Follow the file paths. Point a coding
model at the repository and ask it whether the foundations actually enforce
what the dialogue claims, and where the implementation currently ends. If a
dialogue ever claims something is built and the code disagrees, the code is
right and the dialogue owes a correction.

### The dialogues

| # | Title | The question |
|---|---|---|
| I | [The Chariot](01-the-chariot.md) | Why is there no agent object—and what happens to identity, scale, and personas without one? |
| II | [The Fruit of Action](02-the-fruit-of-action.md) | Why is completion not acceptance, and what changes when the executor never grades its own work? |
| III | [The Flame Between Candles](03-the-flame-between-candles.md) | How does work keep its identity and custody across crashes, model swaps, and machines—without a blockchain? |
| IV | [The Physics](04-the-physics.md) | Why does digital work need invariants that hold still, and why should context be compiled rather than dreamed? |
| V | [Old Light](05-old-light.md) | How can many people's setups act on each other with no company database in the middle? |
| VI | [The Graph of Work](06-the-graph-of-work.md) | What is the ryeosphere—code, runs, and verdicts, where evidence is shared, judgment is plural, and authority stays home? |
| VII | [Commitment](07-commitment.md) | When minds are cheap and copies are free, what remains that actually counts? |
