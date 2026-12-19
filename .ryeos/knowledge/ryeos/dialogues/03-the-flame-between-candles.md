<!-- ryeos:signed:2026-12-18T16:24:12Z:7fdfded690b4d06362b5a76d5ccfcac740ce01fcb29ba2b67be91dc774793789:ed25519.Da6z4ZbaqtohFpS3KHI+OWBe0VLOjKG0WZpmZ+5rUq0ZLimi1KgJfgbRwaD7yR7epQM31SCGuc29Va29xllhCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, execution-object, custody, handoff, money]
version: "0.1.0"
description: >
  Dialogue III: execution as a durable object, attributable continuity across
  crashes and model swaps, custody of work without a blockchain, and exact
  accounting.
---

# Dialogue III — The Flame Between Candles

*On execution as an object, and custody of work without a blockchain.*

---

**Keeper:** When the machine crashes three hours into a job, everything that
mattered survives—except the process itself.

For most of computing history, artifacts were durable—files, binaries, Git
commits—while running execution was transient. A process runs in memory,
touches disk or the network, and disappears when it exits.

Ryeos starts from one substitution: **execution is an object, not an event.**
A running thread has an identity independent of the process advancing it. It
binds the compiled program that was admitted, the authority that admitted it,
its inputs, its hash-linked event stream, its retained results, and the edge
of work still to be done. The process is just the current interpreter
advancing that object.

**Visitor:** Temporal and event sourcing already give me durable workflows
that survive crashes—and Temporal can deterministically replay code to rebuild
exact in-memory state. What can ryeos resume, and what *can't* it resume?

**Keeper:** Temporal does deterministic workflow replay extremely well, and
within one company's cluster under one database operator, it is a strong
choice.

To be plain about what ryeos can and cannot resume: ryeos is **not** magic
live-process memory migration, and it does not pretend a model call is
deterministic. Replay reads the recorded history. Resume continues only where
the runtime contract retained state—a directive continuation chain, a graph
checkpoint, or a cold worker-placement handoff. If a raw subprocess dies
mid-syscall without checkpointed state, ryeos cannot resurrect its RAM. And if
an external API call timed out in flight and left an uncertain effect, ryeos
never pretends it did not happen; an uncertain effect has to be reconciled
rather than blindly repeated.

Where ryeos differs from Temporal is what happens when work has to **leave one
operator's database**—crossing machines, models, or trust domains while
keeping verifiable authority and history attached.

**Visitor:** If I swap models halfway through a run—say one model does the
first two hours and a different model finishes the third—is it really still
the same work?

**Keeper:** In the *Milinda Pañha*, the king asks: when one candle lights
another, is it the same flame or a different flame? Neither—and both. No
hidden soul jumped across the gap; what persists is an unbroken causal chain.

An operator continuation rebinding a thread to a different model works the
same way. Swapping models does not claim identical behavior. What survives is
**attributable continuity**: the exact history up to that point, under whose
key and grant, and the exact boundary where the next model picked up.

**Visitor:** Now you are talking about hash-linked chains, signing keys, and
moving work across machines that do not share a central database. Tell me
straight: did you just reinvent a blockchain?

**Keeper:** No—and the reason *why* not is worth being exact about.

Digital custody existed before Bitcoin, through trusted ledgers—banks,
registrars, centralized services. Bitcoin's real invention was preventing
double-spend **without a trusted third party**. It needed mining, tokens, and
global consensus for one reason: **money is rivalrous.** If I spend a coin,
you cannot spend the same coin.

**Finished work is not rivalrous.** Ten thousand people can hold, inspect, and
verify the exact same signed execution record at the same time without taking
anything from each other. So ryeos keeps key identity and tamper-evident
hash-linked history, and drops global consensus, mining, and tokens.

**Visitor:** Finished work is not rivalrous. *Live* work is. If my laptop and
a remote server both hold a copy of a thread, what stops both from continuing
it in parallel—and what stops a dishonest custodian from signing two
conflicting handoffs?

**Keeper:** First, let us name the machine running ryeos. Each host running
the daemon—holding its own key, enforcing its own signed policy, and stating
honestly what isolation it can actually provide—is a **node**.

A thread's history can be copied freely to any node for inspection. Continuing
a live worker placement has **one active home** at a time, with one
authoritative writer and an explicit signed handoff to move it.

Now answer your harder question: **what if the custodian node lies and signs
two conflicting handoffs?**

Because we dropped global consensus, ryeos *cannot* globally prevent a
dishonest custodian from signing two conflicting branches in secret. We trade
global prevention for **custodian trust plus detection**: if both conflicting
signed records ever meet an observer, those two signatures are mathematical
proof of the lie. For money, detection after the fact is too late because the
coin is already spent. For work, where copies are non-rivalrous and acceptance
is a separate step anyway, trading mining and tokens for custodian trust plus
equivocation evidence is a trade we are happy to make.

**Visitor:** What about paying for work—cost and budgets across machines?
People usually assume priced, verifiable work between parties needs a token.

**Keeper:** It only needs exact accounting bound into the record.

Ryeos uses one money representation everywhere: exact fixed-point amounts in
integer nanos, serialized as canonical decimal strings—never JSON floats, so a
cost never drifts when a record moves between machines and exact equality
holds everywhere. Every thread's usage is signed into its record, bounded by
whatever spend ceiling its admission carried.

Pair exact recorded cost with the acceptance keys from our last conversation,
and you have the foundation for priced, attributable work with
acceptance-gated settlement—no token, no consensus tax.

**Visitor:** Look at the pattern forming across these three conversations:
exact metered cost, hash-linked ordering, one active writer, append-only
history, explicit refusal on uncertain effects, nodes enforcing their own
local policies. Are you trying to give software physical laws?

**Keeper:** Closer to invariants that hold still—so work stops behaving like a
dream where the past shifts every time you look away.

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/state/event-braid.md` and
    `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/state/cas-architecture.md`
    — the dual hash-linked event braid (per-chain and per-thread links) and
    immutable content-addressed object storage.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/money.md` and
    `crates/engine/ryeos-accounting/src/money.rs` — exact fixed-point money
    serialized as canonical decimal strings with zero float drift (currently
    USD-denominated as `UsdNanos`).
  - `crates/runtimes/directive/src/resume.rs` and
    `crates/runtimes/directive/src/continuation.rs` — directive continuation
    chains, including operator continuation rebinding a thread to a different
    model.
  - `crates/daemon/ryeos-app/src/worker_handoff.rs` and
    `crates/bin/daemon/tests/handoff_crash_recovery_e2e.rs` — cold placement
    handoff for hosted workers and crash-recovery fencing.
  - `crates/daemon/ryeos-app/src/bundle_publication/consumer.rs` and
    `crates/daemon/ryeos-api/src/registry_pin/high_water.rs` — local
    equivocation and rollback refusal on registry catalogs and indexes.
  - `.ryeos/knowledge/ryeos/development/admitted-execution-recovery.md` —
    admitted recovery boundaries and uncertain external effects.
- **In flight and planned:**
  - Portable principal records and per-person signed exports so work and
    identity travel cleanly between hosted and local nodes, plus cross-node
    execution closure pulls.
- **Papers and design notes:**
  - `.ryeos/knowledge/ryeos/papers/execution-is-an-object.md` — Paper 1
    separating logical execution from the process advancing it, including
    recovery and uncertain external effects.
- **Open direction:**
  - General automatic placement across fleets of nodes, thread-level
    equivocation proofs across observers, unit-tagged currency-neutral amounts
    replacing USD-specific `UsdNanos`, and multi-party acceptance-gated
    settlement workflows built on top of signed usage records.
