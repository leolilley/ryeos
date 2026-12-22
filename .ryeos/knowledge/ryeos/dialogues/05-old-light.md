<!-- ryeos:signed:2026-12-18T16:24:13Z:ac62d1524433c53e81c5fd6fb628043a368de6fcc272297e83d0c3d11ffa08b7:ed25519.fqgWhvWzojunc3MDPlL3ydmF+uD9wxtb0143OAFr136/8vWWf/nRVOXmfpyi1NbIyAM3QZBGT9bV9/pBHjCACg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, multi-party, grants, old-light, surfaces]
version: "0.1.0"
description: >
  Dialogue V: a web of execution without a referee, signed grants and replay
  against rules, execution versus reach (old light), and Surfaces as
  projections over the chain.
---

# Dialogue V — Old Light

*On a web of execution where many setups act on each other without a referee.*

---

**Visitor:** Everything so far sits on my machine, or between my laptop and my
own server. Now put two strangers in the picture—two people running their own
nodes with no company database between them. Most "multiplayer AI" today just
puts everyone on one hosted platform so the platform's database acts as
referee. What actually breaks if you take the referee out?

**Keeper:** Here we step ahead of what is finished on disk into where the
foundations lead.

Take the referee out and three questions immediately lose their answer when
two participants do not share an operator: **whose record is true**, **who is
acting** (platform accounts vanish off-platform), and **what were they allowed
to do** (platform permission tables do not travel with the work). Centralized
platforms can bolt on OIDC tokens or audit logs, but the moment two parties
need to deal as peers without one company owning the database, those three
have to live in the substrate itself.

**Visitor:** Per-key hash-linked chains, validation against shared rules,
offline catch-up—you are describing Secure Scuttlebutt or Holochain. What is
different here?

**Keeper:** Those are real ancestors, and the gossip-and-chain intuition is
close. Scuttlebutt built social feeds; Holochain built peer-validated DHT
applications. Ryeos starts from a different place: **host-enforced execution
of real programs and models**, narrowing capability grants, and exact cost
accounting. The peer layer is not a separate social network—it is the same
nodes running the same signed work and connecting to each other by grant.

**Visitor:** Walk me through how two setups actually touch without a middleman.

**Keeper:** A connection between two operators is a signed, scoped **grant**
between two keys—both sign what one side may ask of the other, and either can
revoke it. In the multi-party design, a deal between them is a small chain
both sides sign, so both histories agree where they touch because both signed
the exchange.

And for a shared world with rules—say, many setups running schedules and
trading—you stay completely free to edit the code on your own machine. Nobody
polices your laptop. When you connect to participate, you hand over your
signed event chain, and a receiving node replays it under the world's signed
ruleset. If your chain could not have come from those rules, it is refused.
Change the rules locally and you have not cheated the world—you have simply
stepped into a different world.

**Visitor:** Hold on—I see three holes in that right away.

First: replay only checks deterministic rules. What if I leave the rules
alone, fabricate my non-deterministic inputs—a dice roll, a model output, an
observation—or grind a thousand offline branches on my laptop and only publish
the luckiest one?

Second: what about fair exchange? In a two-party signed deal, whoever signs
last can withhold their signature after seeing mine.

Third: what about sybils—running fifty valid keys on my own machine—or
breaking a deal and simply abandoning the burned key?

**Keeper:** Every single one of those three holes is real, and none of them
gets solved by waving cryptography at it.

On inputs and branch-grinding: replay proves a chain obeys the rules *given
its declared inputs*. Anything meant to be un-riggable—like randomness or
shared state—has to be derived deterministically from signed state or an
external signed source; anything else is testimony, not proof. Offline
branch-grinding can be made expensive, not impossible.

On fair exchange: yes, last-signer withholding exists without an escrow or a
global ledger. Deals between parties who know each other—or repeated dealings
where reputation matters—handle it socially, the way ordinary contracts do.

On sybils and burned keys: replay does not prove fifty keys belong to fifty
people, and our own working note on sincerity shows that permanence alone
cannot stop a dishonest actor from omitting a broken deal or walking away from
a key. Aging keys and requiring real work raise the cost of sybils, and
neither is a complete cure. That is why we scope this honestly to worlds and
multi-party workflows where parties either play inside shared deterministic
rules or deal through known keys—not a magic trustless replacement for law.

**Visitor:** Good—I trust that answer way more than pretending it is airtight.
Now solve the everyday distributed problem: my laptop goes offline for six
hours while hosted nodes keep running. When I come back online, how do we
avoid a wall of merge conflicts?

**Keeper:** By separating **execution** from **reach**.

Each active setup has **one active home** at a time—either always-on on a
hosted node (a *trading floor*, always reachable) or on your own machine (a
*workshop*, able to go offline). Moving it between local and hosted is a
signed handoff, never dual-writing in both places.

While your local workshop is offline, its scheduled tools keep firing and
appending to its own signed chain. What it loses is **reach**: nothing it
does affects anyone else until it reconnects. Others see it as **old light**—
*"as of six hours ago."* When your node reconnects, its history arrives and is
checked against the rules. Where elapsed offline time matters, a slow
sequential proof can bound claimed time passed—though it proves sequential
compute rather than wall-clock time on identical hardware, and still has to be
reconciled against shared state that moved while you were dark.

**Visitor:** You keep sliding between talking about a multiplayer game—stars,
old light, trading floors—and talking about real engineering and business
work. Which one is ryeos actually for?

**Keeper:** Both sit on the exact same substrate—that is the whole reason to
build a small multiplayer world as a demonstration. A signed execution chain
sounds like dry plumbing until you watch setups keep running while you are
away, trade across signed grants, and reconnect after going offline.

Strip off the stars or island harbours and the same mechanics map straight to
real work: a scheduled client pipeline running while you sleep, deterministic
policy handling the routine with budgeted models waking only for judgment, an
auditor opening another company's setup to inspect what ran, or sensitive data
staying in a local workshop while public work runs on a hosted node with
signed handoffs between them.

**Visitor:** And that auditor—what do they actually look at? Raw JSON logs in
a terminal?

**Keeper:** No—a **Surface**. In ryeos, the interface is not a separate app
that traps your data; it is a signed projection over the same chain, rendered
in the browser or terminal (with a native window planned). Whether you are
looking at an atlas of running setups, a timeline of signed runs, a diff
review, or a client dashboard, every view reads the same underlying state. A
figure on a screen can open down to the run and its compiled inputs—and
because a Surface is signed data like any other bundle, you can inspect or
fork the interface itself.

**Visitor:** Two nodes dealing directly without a referee makes sense. Now
scale it to ten thousand nodes with no central app store, no company ranking
everyone, and no GitHub star count. How do I find good tools—and why would I
ever trust a stranger's signed run record?

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/remote/remote-operations.md`
    — signed cross-node requests and scoped remote grants between independent
    nodes.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/node/object-closure-policy.md`
    — explicit closure boundaries for what crosses between nodes.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/daemon/lifecycle.md` and
    `bundles/scheduling/` — durable threads and scheduled execution surviving
    restarts.
  - `crates/daemon/ryeos-app/src/worker_handoff.rs` and
    `crates/bin/daemon/tests/handoff_crash_recovery_e2e.rs` — explicit signed
    cold handoff of hosted worker placement custody.
  - `bundles/ryeos-ui/.ryeos/surfaces/`,
    `bundles/ryeos-ui/.ryeos/knowledge/ryeos/ui/frame-v2.md`,
    `crates/daemon/ryeos-ui/src/handlers/ui_seat.rs`, and
    `crates/clients/runtime/src/seat/append.rs` — signed Surfaces (supporting
    `extends:` inheritance and capability ceilings), renderers that never mint
    authority, and durable seat state projecting signed execution state.
- **In flight and planned:**
  - Multi-principal hosted nodes, caller-pays spend accounting, keyless
    visitor sessions for public Surfaces, signed node descriptors, and pulling
    execution closures by hash.
- **Papers and design notes:**
  - `.ryeos/knowledge/ryeos/papers/sincerity-under-open-frames.md` — working
    note showing why permanence alone does not enforce sincerity when an actor
    can omit records or abandon a key.
  - `.ryeos/knowledge/ryeos/future/creative-code-spaces/world-protocol-endgame.md`
    — deferred concept note on signed worlds, portals, and hosted presence.
- **Open direction:**
  - Replay-on-reconnect admission for offline worlds, verifiable delay proofs
    of elapsed time, two-party signed deal chains and offer boards, and
    multiplayer worlds/portals.
