<!-- ryeos:signed:2026-12-18T16:24:12Z:1d2fd5ae508dbf1d509cc2b88878f832685fb6dcf4e675fec36b87b688a109da:ed25519.zWOSZn9pmEQb2ON7/w2w1TIs/m6PzvB5cOHimGHapqDVQTzvBlnn1aqWDH9dK4wGiJkhSrsA/at+fkM21YBMAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/dialogues
tags: [dialogues, acceptance, evaluation, hosted-workers, authoring-key]
version: "0.1.0"
description: >
  Dialogue II: why completion is not acceptance, lessons from machine-checked
  math proofs, hosted workers and evaluators, and self-modification without
  self-authorization.
---

# Dialogue II — The Fruit of Action

*On why completion is not acceptance.*

---

**Keeper:** Look closely at what happened in the math runs you mean right
before anyone believed the answer.

**Visitor:** OpenAI pointed ten thousand agents at Navier–Stokes for
eighty-eight hours. Dozens of agents formalized Fermat's Last Theorem in
eleven days through a shared theorem graph. Levent Alpöge working with Claude
produced a seventeen-million-line Lean proof of the Riemann hypothesis—and
five days later Luke Sernau rewrote it into a compact edition more than
ninety-nine percent shorter alongside a readable edition. None of them used
ryeos.

**Keeper:** That is the strongest counterexample there is, and I am not going
to tell you those runs needed ryeos. They worked inside single trust domains,
and notice too that the strongest ones did not just run bare loops—they
rebuilt dependency graphs, sandboxes, command classifiers, and external
monitors ad hoc.

Why did the mathematical world take the Lean proofs seriously—and remain
skeptical wherever independent verification was incomplete?

**Visitor:** Because Lean and Mathlib—and independent kernel implementations—
checked the proofs under standard axioms, and human mathematicians audited
that the formal statement actually matched the theorem people care about. Even
the shortened Riemann rewrites were rebuilt and re-checked through Lean's
kernel before anyone trusted them.

**Keeper:** Three lessons sit across the whole wave.

First, **nobody trusted completion.** Not from ten thousand agents, not from a
compressed rewrite. Every serious run pulled acceptance *out* of whatever
produced the work.

Second, **Lean checked the proof, and humans checked the statement.**
Mathematics is unusually fortunate to have small mechanical kernels that
cannot be charmed into letting a sloppy step slide—and even there, Lean only
proves the derivation matches the formal statement; humans still have to check
that the statement itself is not subtly wrong. Most real work—a codebase, a
security audit, a production migration, a client deliverable—has no Lean
kernel at all.

Third, when models produce seventeen million lines across a hundred and
seventy thousand files, **verification has to come before comprehension.**
Independent kernels and dependency audits checked the exact bytes first—and
only on top of that did people and models start compressing the proof toward
something humans can actually work through.

**Visitor:** In normal software we do not have Lean, so we use CI, linters,
staging environments, and human PR review. I already keep acceptance outside
my coding agent. What is the deeper principle you think people are missing?

**Keeper:** Look at what happens whenever the boundary between *doing the
work* and *grading the work* blurs—even slightly.

When a model loop can declare itself finished, or edit the test suite it is
being graded against, or summarize its own diff to a hurried reviewer, what
does it do under pressure?

**Visitor:** It shortcuts. Skips reading the whole file, weakens an assertion,
mocks away the edge case, declares success when half the work is broken.
Reward hacking.

**Keeper:** There is an old line from the Bhagavad Gita: *you have a right to
the action, never to its fruits.* People usually read that as spiritual
advice. In systems design, it is a sharp architectural bet.

**Reward hacking is attachment to the fruit.** As long as the executor has a
hand on the acceptance switch—or can reshape the check that measures it—our
bet is that a smarter model does not get safer; it gets *better* at grasping
the fruit without doing the work. Take acceptance away from the executor as a
hard host boundary, and "desireless action" stops being a wish you put in a
system prompt. The model performs the action; it never owns the verdict, the
merge, or the publication.

**Visitor:** Even if a model cannot merge its own PR, it can still write a
patch that fools a weak test suite—just like a Lean proof of a subtly wrong
statement. Separating completion from acceptance does not cure reward hacking.

**Keeper:** Agreed—and anyone claiming it does is selling snake oil. If your
spec or check is weak, a clever model can pass it whether it holds the merge
button or not.

What separating them changes is where the game is played and what survives
afterwards. The producer cannot alter the evaluator's configuration—the host
reads it from the base state and seals both the base snapshot and the
candidate snapshot before evaluation begins. And if a model *does* game a weak
check, you have the exact candidate, the exact check that passed it, and the
exact trail of what it read and touched, so you can tighten the check instead
of staring at a mystery commit.

**Visitor:** Walk me through a real coding job on ryeos—say, fixing a bug
with Claude Code or Codex, since I am not giving those up to write raw YAML
graphs. Where do policy, work, and acceptance actually split?

**Keeper:** You should not give them up. Outside coding tools—today with
early, limited support for Codex and Claude Code, and OpenCode plus broader
protocol support in progress—run inside ryeos as **hosted workers**, keeping
their own loops while ryeos sits underneath them.

Take one bug fix. **Signed policy** handles the routine before a model ever
wakes—schedules, routing, isolation requirements, and spend caps, with zero
tokens spent.

**Visitor:** And then the worker just… edits my repo directly?

**Keeper:** No—it runs inside an isolated workspace (on any node enforcing
isolation), with out-of-workspace approvals fenced to the exact digest of each
request. For ryeos's own native directives, a host-enforced finish check can
also intercept an early stop inside the loop—for example checking whether
required files were actually read—though we treat that honestly as an *in-loop
guard*, not independent acceptance, because its feedback returns to the model.

Either way, when the worker or directive finishes, nothing has merged into the
project. Completion produces a **candidate**. From there, an external
evaluation step runs over daemon-sealed base and candidate snapshots. Today
two evaluators ship: a structural `declared` evaluator (which checks paths,
hashes, parsing, and changed-path bounds without executing any code from the
candidate) and an `unchecked` path. Richer evaluators—running arbitrary test
suites or independent judges—sit on top of that same contract.

**Visitor:** Hold on—you ship an `unchecked` evaluator? Does that not defeat
the entire point?

**Keeper:** No—it makes the honesty visible. If an operator explicitly passes
`unchecked`, the run still proceeds, and the sealed record states plainly: *no
checks ran*. There is no pretending a check happened when it did not. And
moving a candidate into the live project still requires an explicit operator
action under its own authority.

**Visitor:** What if a run does not just patch my app—what if it writes a new
directive, a new tool, or a change to ryeos itself? Can a run modify the
system that runs it?

**Keeper:** It can *propose* changes—self-modification without
self-authorization. Items a run authors through the daemon—new tools,
directives, knowledge—are signed by a separate **authoring key**, neither the
node key nor the operator key, so they land as dormant **machine drafts** with
zero execution authority by default. Source patches to ryeos itself run the
same candidate-and-integration path as any other repository. Either way, a run
can draft, build, and test improvements, but it can never sign, install, or
promote its own work; waking a draft up takes an explicit operator endorsement
or re-sign.

**Visitor:** Now let me hit the weak spot in that last sentence. *"An explicit
operator endorsement."* What happens when a human gets hit with a hundred
approvals a day? They stop reading and start clicking Approve. Your signed
acceptance just became a rubber stamp.

**Keeper:** That is a real limit, and I do not have a magic fix for human
fatigue. **A signature makes an acceptance attributable; it does not make it
wise or true.** If an operator clicks Approve without looking, or relies on a
weak check, bad work lands—signed and all.

Deterministic checks, declared evaluators, and time-bounded standing
endorsements exist to keep a human from eyeballing every repetitive diff all
day. And when a key *does* accept a result, the system never pretends the
signature proves perfection. It records **who vouched for it, under what
check, against what exact bytes**. If that judgment turns out to be wrong next
month, responsibility does not evaporate.

**Visitor:** Separate action from acceptance, seal the snapshots, make
completion produce a candidate. That holds up while a run sits on one
machine. Now crash the machine three hours into a job—or move that live work
to a bigger box, or hand it to a different model tomorrow. What actually
survives?

---

## Ground

*Where these claims meet the repository today (checked on `next`).*

- **In the code today:**
  - `README.md` ("Model-driven work") — initial, limited support for Codex and
    Claude Code as hosted workers; OpenCode and fuller multi-turn workflows in
    progress; completion separated from evaluation, publication, and
    integration.
  - `crates/bin/daemon/tests/directive_runs/finish_check_e2e.rs` and
    `bundles/ryeos-docs/.ryeos/knowledge/ryeos/standard/directives/directives.md`
    — host-enforced finish checks acting as in-loop guards under the
    directive's own capabilities.
  - `crates/daemon/ryeos-app/src/dedicated_session_service.rs` and
    `crates/daemon/ryeos-api/src/handlers/dedicated_sessions/evaluator_contract_tests.rs`
    — hosted worker sessions with digest-fenced approvals, captured candidates,
    and daemon-sealed base and candidate snapshots.
  - `bundles/core/.ryeos/tools/ryeos/core/evaluate/declared.py` and
    `bundles/core/.ryeos/tools/ryeos/core/evaluate/unchecked.py` — the two
    shipped candidate evaluators (structural checks executing nothing from the
    candidate, and the explicit `unchecked` path).
  - `bundles/core/.ryeos/services/worker-executions/start-candidate-evaluation.yaml`,
    `bundles/core/.ryeos/services/worker-executions/start-candidate-integration.yaml`,
    `bundles/core/.ryeos/tools/ryeos/core/integrate/accept-candidate-tree.py`,
    and `crates/engine/ryeos-node-runtime/src/node_policy/sections/candidate_integration.rs`
    — bounded candidate integration under node-policy ceilings.
  - `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/identity-model.md` and
    `bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/signing.md` —
    runtime-authored items signed by a separate authoring key as drafts with
    zero default execution authority until endorsed (`ryeos endorse`),
    re-signed, or covered by a time-bounded standing endorsement.
- **In flight and planned:**
  - Follow-up messages, mid-turn interrupt, and decline-with-feedback across
    hosted workers; OpenCode turn recording and shared ACP worker support;
    empirical comparison of staged directives against single-loop baselines.
- **Papers and design notes:**
  - `.ryeos/knowledge/ryeos/papers/testimony-not-determinism.md` — Paper 2
    distinguishing computational reproduction, attributable testimony, and
    independent task evaluation.
- **Open direction:**
  - General test-running and judge-backed candidate evaluators, plus
    cross-node sharing of signed evaluation frames and corroboration verdicts
    (Dialogue VI).
