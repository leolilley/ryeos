<!-- ryeos:signed:2026-12-18T16:24:13Z:d5de0bee999aabdec89a8daecf0b571ed5348e74a9be5b097f65562b81739921:ed25519.B/yDFUk6LguTqnMEOzfLy6GaS9y2WR/DmOn3r05WJKxEKhhQCJ3KFgL4E6/R9e8xSpg2HvxAFoY6in/ESxjLDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, ryeosphere, attestations, corroboration, signed-heads]
version: "0.1.0"
description: >
  Dialogue VI: the ryeosphere as a graph of signed work (bundles, run records
  and attestations), personal pins, corroboration, check methods as shared
  bundles, and signed heads.
---

# Dialogue VI — The Graph of Work

*On the ryeosphere: signed code, recorded runs, and checkable verdicts.*

---

**Keeper:** You should not trust a stranger's signed run record—not on its
own. Remember the rubber stamp from earlier: a signature makes a claim
attributable, not true. A dishonest node can sign a made-up run record just as
easily as an honest one.

**Visitor:** Then what is the point of sharing runs across a network at all?
And before you compare yourself only to Git and npm—we already have Sigstore,
in-toto, SLSA, and Certificate Transparency for signed provenance and audit
logs. What is the **ryeosphere** adding that those do not already cover?

**Keeper:** Sigstore, in-toto, SLSA, and Certificate Transparency proved the
exact building blocks—signed attestations, transparency logs, verifiable
supply chains—mostly for build pipelines after the fact. The ryeosphere tries
to carry that same discipline into **live, general, and model-driven work**,
where code, execution records, and verdicts live in one content-addressed
graph.

Compress the whole network into one line: **signed work—what can run, what
ran, and who checked it.**

**Visitor:** Make that concrete. If someone publishes a tool that fixes
failing Rust tests, what are the actual three objects I could hold?

**Keeper:** First, **what can run**—a signed **bundle** (hash A): exact code,
config, and profile bytes, pinned by digest and signed by its publisher. That
is the static package you already know.

Second, **what ran**—a signed **run record** (hash B) pointing straight back
at hash A: *"these exact bytes ran on this repo at this commit, under these
limits, read these files, and produced this diff."*

Third, **who checked it**—a signed **attestation** (hash C) pointing at hash B
*and* pinning the exact check method (hash D): a test suite passing 412 of 412
under test bundle D, a policy check confirming zero network egress, a human
key approving a diff, or a named judge.

The Web is a graph of documents hosted on other people's servers. Git and npm
are graphs of static code—the moment you run a package, what happened
disappears into private logs and star counts. The ryeosphere puts **bundles,
run records, and attestations** into one content-addressed graph—so you can
fork a whole working setup, not just static source files.

**Visitor:** Keys are free. A scammer generates a thousand keys, publishes a
bundle, fakes forty run records, and signs ten thousand glowing attestations.

**Keeper:** Which is why the three layers we split apart earlier move
differently across a network. **Evidence** (bundles, run records, closures) is
shared—anyone can pull it by hash. **Interpretation** (attestations,
measurements, verdicts) is plural and contested—never automatically true. And
**authority** (which keys you pin, what your node admits) stays home and never
moves.

Ten thousand glowing attestations from strangers you have never pinned are
worth zero. The moment you turn reputation into a global star count or
*"trusted by N nodes"*, free keys game it or a central platform owns it.
Reputation has to stay personal: filtered strictly through keys *you* pinned.

**Visitor:** Wait—who is my *first* pin? Your own signing docs hardcode an
official publisher key into the binary at init. Isn't whoever ships the
default pins the de facto root—and didn't PGP's web of trust die on this exact
bootstrap problem?

**Keeper:** Yes, every node starts with an explicit initial trust decision—
either the compiled official key at init or pins the operator installs
explicitly. We cannot make trust appear out of thin air; we only give every
trust decision an address you can inspect, narrow by namespace, or revoke.

Where this differs from PGP's web of trust is what signatures are *about*. PGP
asked *"did I check Alice's passport at a conference?"*, which tells you
nothing about whether Alice's code is safe. Here, attestations bind to exact
runnable hashes and exact check methods.

**Visitor:** Even then, if a stranger's run record is only testimony, how do
I ever build real confidence in a bundle I did not write?

**Keeper:** Two ways. For sealed, deterministic parts, **re-derivation**—any
node can re-run the exact bytes on the exact inputs and check whether the
output matches. For model-driven or external work, **corroboration**: you do
not magically prove the stranger's private run was honest; you gain confidence
in the **bundle** because a second node whose key *you already pin* pulled
that exact bundle digest, ran it on its own machine under its own checks, and
signed its own attestation. Independent replication—with failing verdicts
(*"attempted unexpected network egress"*) sitting right beside positive ones
on the exact same hash.

**Visitor:** If an attestation pins the check method's hash too, then the
check suite itself becomes another signed bundle in the graph.

**Keeper:** Exactly—and notice what that opens up. Because check methods—test
suites, security checks, domain verifiers—can ship as first-class signed
bundles in the ryeosphere, a small group of domain experts does not need giant
compute to shape what earns trust in their field. They can publish rigorous
checks, and anyone can run those checks against a candidate bundle before
pinning it.

**Visitor:** And with no central app store, how do I discover curators or
updated releases—and what stops a publisher from showing me one catalog and
showing someone else a different one?

**Keeper:** **Signed heads.** Because objects are immutable, anything that
moves—a release catalog, a curator's directory of *"Rust tools checked by
security group X,"* a public node's index of published runs, or the active
generation of an installed bundle—is a signed head pointer with a sequence
number that you choose to subscribe to. Registries become replaceable indexers
and caches rather than roots of truth.

Today, a single ryeos node already refuses any catalog rollback or conflicting
fork it sees locally. Catching a split view shown to two *different* observers
who never compare notes still needs gossip or witnesses—the exact same open
problem Certificate Transparency runs into, and not something a sequence
number solves by itself.

**Visitor:** Most of the code I write for clients is private. Does any of this
matter if I can never publish my runs?

**Keeper:** You never have to publish private runs. Your private history stays
on your node; you still pull public bundles, run them locally under your own
checks, and keep private verdicts. If you publish a general tool derived from
private work, strangers do not need your private repo to trust it—they check
the published bundle directly on their own inputs.

**Visitor:** Let me test the adoption story. Why would this pull normal
developers in? People usually say *"verified work gets reused like a Nix
cache"* or *"it's like the HTTPS padlock"*—except Nix caches trust signing
keys without re-running builds, model outputs aren't pure functions you can
blindly cache, the HTTPS padlock only proves the channel (not truth), and
Git winning still gave us GitHub.

**Keeper:** Every piece of that pushback is right—so let us strip out the
sloppy analogies and keep only what actually holds.

You cannot blindly cache non-deterministic model outputs as if they were pure
compilation; reusing a recorded model output is reusing a sample, not
recomputing a function. What *does* compound cleanly across nodes is verified
setups—tools, directives, graphs, evaluators, Surfaces—plus deterministic
artifacts that *can* be re-derived, and real receipts you can hand a client or
auditor.

And yes, Git did not eliminate GitHub—central hosts survive because
convenience is real. What changes when the protocol puts identity in your key
and history in your chain is that **visiting a hosted Surface no longer traps
your work there.** You can show up with your own key, collaborate, and carry
your signed history home whenever you choose.

**Visitor:** Pause there. Five conversations ago we started looking for a
missing `Agent` class, and now we are talking about a graph of verifiable work
across independent nodes. Strip away the Rust, the hashes, and the protocols—
what is the one thing this whole project is actually trying to say?

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `crates/state/ryeos-state/src/objects/attestation.rs`,
    `crates/daemon/ryeos-app/src/bundle_publication/attestation.rs`, and
    `bundles/core/.ryeos/services/worker-executions/start-candidate-evaluation.yaml`
    — signed attestation objects (issuer, subject, policy, evidence, expiry,
    signature) and locally signed evaluators resolved from the immutable base.
  - `crates/daemon/ryeos-app/src/bundle_publication/consumer.rs` and
    `crates/daemon/ryeos-api/src/registry_pin/high_water.rs` — local refusal
    of registry catalog and index rollbacks and conflicting forks
    (`catalog_equivocation_refused`).
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/signing.md` and
    `README.md` — initial official key pinning at init, local publisher pins,
    exact-byte verification, and the ryeosphere framing.
  - `crates/daemon/ryeos-node/src/capability_report.rs` — explicitly states
    that no run or chain publication exists yet on `next`.
- **In flight and planned:**
  - Publisher namespace claims, content-addressed live bundle generations,
    publishable run chains, cross-node closure pulls and head subscriptions,
    keyless public Surfaces, and portable principal records.
- **Papers and design notes:**
  - `.ryeos/knowledge/ryeos/papers/measurement-not-benchmarking.md` —
    measurement as an attributable fold over a signed record under a named
    observer frame, without a universal quality score in the substrate.
  - `.ryeos/knowledge/ryeos/future/governed-adaptation-and-memory-evidence.md`
    and `.ryeos/knowledge/ryeos/future/determinism-classes.md` — cryptographic
    integrity versus epistemic quality; re-derivation versus corroboration.
  - `.ryeos/knowledge/ryeos/future/creative-code-spaces/ryeos-substrate-roadmap.md`
    — Phase 7 (immutable objects, signed head updates, registries as indexers
    and caches).
- **Open direction:**
  - Cross-observer equivocation gossip/witnesses, attestations pinning exact
    evaluator digests alongside multi-node corroboration verdicts, opt-in
    curated directories, and signed portals into hosted spaces.
