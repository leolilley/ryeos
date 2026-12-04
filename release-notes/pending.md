# Pending release notes

Notes for the next release. At release this file's content moves to
`release-notes/v<version>.md` and this file starts again from this header.

The release workflow (publish-ryeosd, job `qualify`) refuses a release while
any cut since the last release has no entry under `## Cuts` here, in the
version's own notes file, or (for a stable version) in its release
candidates' notes files. The cuts and their ids are listed by:

    python3 -I -B .ryeos/tools/ryeos/development/repository-validation/lib/release-cuts.py report --to HEAD --version <version>

An entry under `## Cuts` is a level-three heading carrying the cut id exactly
as the report prints it, followed by an `Operator steps:` line and at least
one step (`- ...` or `1. ...`). `None: <reason>` is a valid step for a cut
that needs no operator action. A release that crosses a minor or major
version as a clean cut (every node reinstalls fresh) may instead carry one
entry whose id is `clean-cut`, with the reinstall steps. Other sections, such
as known issues, are free text.

## Operator authority

Keys linked to your operator identity no longer act as the operator. The
node's operator is its configured operator key or an Active Operator-role
signer; a linked device acts on its own grant. To give a key on another of
your nodes operator authority here, re-pin or re-issue the work under your
operator key (preferred), or register the key with
`ryeos trust pin --role operator <key>`, which gives that key full operator
authority on this node. `ryeos node doctor` lists Active Operator signers
(`operator_signers`) and the retained sessions, requests, allocations and
bindings whose key no longer qualifies (`retained_operator_owners`), each
with its cure; other retained owners fail closed when used. Known limit
until revocation ends a running thread's callbacks: a thread a linked key
launched as operator before the upgrade keeps its callback capabilities
until it ends. The bundle id `ryeos-node` is reserved and is refused at
install, stage and pull (`bundle_id_reserved`).

An Active Operator-role signer is a full operator everywhere, including a
signer registered only so it can endorse; there is no narrower endorsing key.
Endorsing needs the configured operator key or an Active Operator signer, and
the cure for a refused endorser is to register its key as an Operator signer
(`ryeos trust pin --role operator <key>`).

## Cuts
