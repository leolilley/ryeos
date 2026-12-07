<!-- ryeos:signed:2026-12-07T16:35:40Z:59db01bafd51bf221b2568e984049fd4ceea67102c38b9c6d709ca35b26f5e1f:EBCfyqD2AAVjW0oBsxWhQsDr3SHEDRSvhnh7e/dOwTvt7tiMwHa+wzfXP2aPVrymaS5h7A9zK1ATDEKLodYCAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, operator, endorsement]
version: "1.0.0"
description: >
  CLI reference: other operator verbs and endorsement verbs.
---

# Operator and endorsement verbs

Part of the [CLI reference](../cli-reference.md).

## Other operator verbs

- `ryeos trust ...` — manage the node's signer registry (table below).
- `ryeos authorize-key --public-key <ed25519:...> --label <label> --scopes <scope,...>` — authorize a caller. Daemon-backed: the node must be running. The grant's holder can read its label (`identity/grants/list` shows each key its own grants), so put nothing in a label you would not show that person.
- `ryeos remote-descriptor --name <name> --url <url>` — ask the running daemon for this node's signed remote descriptor (a trust pin signed by the node key inside the daemon). The reply carries the descriptor and its signed `yaml`.
- `ryeos admission-token --class <local_client|remote_node|remote_principal> --membership-class <class id> --scopes <scope,...> [--origin-site-id <site:id>] [--label <label>] [--ttl-secs <seconds>] [--grant-lifetime-secs <seconds>]` — mint a one-time local admission token file that admits one grant class into one membership class. `--membership-class` is required and must name a class of the node's membership policy, or the mint is refused `membership_class_unknown`. `--origin-site-id` is required for `remote_principal` and refused otherwise. The admitted key's holder can read the grant's `--label` through `identity/grants/list`, so put nothing in it you would not show that person.
- `RYEOS_CLIENT_KEY=<key> ryeos admission claim --token-file <minted-token.json>` — claim a `local_client` admission token as the person being admitted. The token file is the minted result the operator handed over; the claim carries exactly its token, class, scopes and label, signed by the key `RYEOS_CLIENT_KEY` names (in the command's own process, after a password prompt: a claim carries no signing domain, so the agent does not sign it), and is posted to `/admission/claim`. With no key selected it is refused `client_key_required`, never signed by the operator key; a remote-class token is refused `admission_claim_class_not_local` (claim those with `ryeos remote admit`).
- `ryeos bundle publish <source>` — the full bundle release pipeline (sign, manifest, trust doc).
- `ryeos publish <bundle> --not-after <YYYY-MM-DD or RFC 3339 UTC instant>` — publish an installed bundle to anyone holding the link, signing the record with your operator key in this CLI. The handler runs in the CLI and calls the node's publication service, so the node must be running.
  The node also serves `GET /published/index` with no credential: a node-signed list of its live publications by name and version, with each entry's record hash and the bundle's `requires_bundles`. Its sequence moves up only when the list changes and is kept in `<app root>/.ryeos/state/publication-index.state`. If that file becomes unreadable, the index answers 503 and the sequence is not reset, because pullers refuse a lower sequence than one they have seen: restore the file, or write `{"sequence": N, "entries_digest": ""}` with N above the last sequence the node served.
- `ryeos pull <https://host/published/id> --node fp:<node key fingerprint> --expect <record hash> [--allow-internal true]` — fetch, verify and stage a published bundle. It is staged, not installed; it takes effect at the next start by a signed operation (`ryeos node bundle-staging apply`).
- `ryeos registry add <name> <url> --node fp:<key>` and `ryeos registry remove <name>` — queue the signed request that pins, or unpins, a registry: a node whose signed `/published/index` names resolve through. Nothing changes until the node's next start applies it; the receipt is read with `ryeos node offline-operation list`. A pin grants nothing: the publisher pin and the node key still bind every pulled byte.
- `ryeos pull <bundle>@<version> [--from <registry>] [--replace true [--allow-rollback true]] [--allow-internal true]` — stage that exact bundle through a pinned registry. `--from` may be left out only when exactly one registry is pinned (`registry_choice_required` lists them otherwise), and a version is always required. The node fetches the registry's index, verifies it under the pinned key, refuses one older than (`index_rollback_refused`) or forked from (`index_equivocation_refused`) the last it saw, resolves the entry, then plans the pull before fetching anything: each bundle the entry requires is met by an installed bundle at a satisfying version or by the highest satisfying index entry, dependencies first, one version per name, every publisher pinned (refusals: `missing_dependency`, `dependency_unsatisfiable`, `dependency_cycle`, `lane_mixed_plan`, `dependency_plan_too_large`, `publisher_unpinned`, which names every unpinned publisher at once). Each planned bundle is then pulled by the link pull on its entry's record hash, in order, each entry compared with what was verified before staging, and a later bundle counts the earlier ones as present. The answer lists the `plan`, the requirements met by installed bundles (`met_by_installed`), and one entry in `stages` per bundle staged. A refusal part-way leaves the stages already made staged and names them (`staged_before_refusal`).

  `--replace true` makes the pull an update of the publication-lane bundle this node already holds under that name; without it an installed name is still refused. Before any payload is fetched the node reads the installed bundle's lane marker and judges the target, taken from the verified record and the index entry, against it: the publisher key must be the same (`publication_publisher_changed`), the serving node must be the same (`publication_node_changed`), the index sequence must not be below the marker's (`update_index_rollback_refused`), one version must be one record (`update_equivocation_refused`), and the version must order above the installed one (`update_rollback_refused`; versions that cannot be ordered are `update_version_not_comparable`). `--allow-rollback true`, valid only with `--replace`, lifts that last rule alone. An update that would leave another installed bundle's `requires_bundles` unmet is refused naming the dependent (`update_strands_dependent`). The target's requirements and kinds are checked as for a first pull, and its manifest signer must still be one the node admits (`publication_publisher_unpinned`). A name held by a native install is refused (`bundle_name_held_by_native_lane`), and so is a name that is not installed (`bundle_not_installed`). A target that is exactly the installed record answers `update.status` `already_current` and stages nothing. Otherwise the bundle is staged and the answer's `update` says it replaces version X with Y; the receipt says the installed bundle is unchanged and the update takes effect only through a signed apply-plan stage with replace, at the next start.
- `ryeos node bundle-staging apply --name <name> --digest <tree digest> [--replace] [--now [--wait-secs <n>]]` — queue the signed request that activates one staged bundle at the node's next start. With `--now` the same command then applies it at once: it stops the node gracefully (as `ryeos stop` does), starts it so the node's own start applies the request, and prints the receipt (`applied` or `refused`, with its outcome, closed code and the time it was recorded), exiting non-zero on a refusal. `--now` refuses before it queues or stops anything when `ryeos start` would refuse (a half-applied upgrade, or a node that needs `ryeos node upgrade`), so it never takes down a node the start will then refuse. `--wait-secs` (default 60, 1 to 600) bounds the wait for the node to exit; it does not lengthen the grace running threads get, and the command does not wait for threads or name them: each running process gets the daemon's graceful grace, and the rest are recovered when the node restarts, as on any stop. A node that does not stop in time may still be shutting down (a supervised node stays down until `ryeos start`; check `ryeos status`); the request stays queued and applies at the next start, and the command exits non-zero. A node that is already stopped is only started. `--now` cannot be combined with `--json`.
- `ryeos node bundle-staging apply-plan --stage <name>:<tree digest>:<record hash> ...` — queue the signed request that applies a pull's stages in the plan's order at the node's next start, one `--stage` per bundle, dependencies first. The request pins the bundle set the whole plan leaves. A refused stage stops the plan: earlier stages stay installed, it and later ones stay staged, and the receipt is `partially_applied`. Each stage is signed stating `replace` and `allow_rollback`, both false unless named: `--replace <name>` signs the stage of that name as an update of the installed publication-lane bundle (the stage of a pull made with `--replace true`), and `--allow-rollback <name>`, which needs `--replace` for the same name, lets its version order below the installed one. A name that is not one of the `--stage` bundles is refused.

## Wallet verbs

These run in the CLI and need no daemon. They manage the per-user signing agent
that holds unlocked person keys (see
[The person wallet](../../identity-model.md#the-person-wallet)).

| Verb | Effect |
|---|---|
| `ryeos agent` | Run the agent in this terminal: a per-user process that holds unlocked person keys in memory only and signs by domain. It listens on `$XDG_RUNTIME_DIR/ryeos/agent.sock` (directory 0700, socket 0600), admits only your own user by the kernel's peer credentials, and has no network listener. It disables core dumps and same-user debugger attach and locks seeds out of swap where the host allows it |
| `ryeos unlock [--key <file>] [--app-root <dir>]` | Ask for the key's password at the terminal (no echo) and hand it to the agent, starting one in the background first if none is running. The key is the one `RYEOS_CLIENT_KEY` selects, the operator key under the app root, or the file `--key` names |
| `ryeos lock` | Tell the agent to forget every key; each seed is zeroed. The agent keeps running |
| `ryeos agent status [--json]` | Locked or unlocked, the keys held, the lifetimes and time remaining, the hardening each process achieved (core dumps, debugger attach, seeds locked out of swap), and the recent signatures: time, pid, executable, domain and a payload digest, never the payload |
| `ryeos agent stop` | Lock the agent and end it |

The agent locks itself after 30 minutes with no signature and after 12 hours in
all. Set `idle_minutes` and `absolute_hours` in `ryeos/agent.json` under your
config directory to change either; zero and "never" are refused. It also locks
on `ryeos lock`, on `ryeos agent stop`, when your session's runtime directory is
removed, and after five wrong passwords in a row.

Signing for a command goes through one resolver. With an agent that holds the
key, the agent signs; a key it does not hold is refused `wallet_locked`. With no
agent, the command asks for the password and signs in its own process. Signing
that changes authority (principal-record events, delegations, endorsements, publication
records, admission claims, and offline operations marked authority-bearing in
`ryeos node offline-operation list`) asks for the password again even while the
agent is unlocked; with the agent that is a second prompt, and without a
terminal it is refused `wallet_step_up_required`. A wrong password is
`wallet_password_wrong`.

## Endorsement verbs

Endorsements make items the authoring key signed trusted. They are signed with
the operator key inside the CLI and submitted to the running node; see
[Signing and Trust](../signing.md#endorsements).

| Verb | Effect |
|---|---|
| `ryeos --project <dir> endorse --item <ref\|path>...` | Endorse these exact items, by the digest of their signed bytes, in project `pid:v1:<owner>/<declared name>` with the operator's principal as owner (printed before signing) |
| `ryeos --project <dir> endorse --standing --kind <kind>... --lifetime-secs <n>` | Endorse every item of those kinds the authoring key signs in that project, until the lifetime passes (required, at most 30 days; the expiry is printed before signing). Only kinds whose schema allows a standing endorsement can be named; others are refused with `endorsement_kind_not_standing` |
| `ryeos sign`, `ryeos item remove`, `ryeos endorse` (announcement) | After the change is made and recorded, each tells a running local node through `items/revised` so seats showing the changed items can pick it up. With no node running the call is skipped and the output says so; the change is unaffected |
| `ryeos endorse list` | List recorded endorsements, whether each is in force or revoked, and the ledger head |
| `ryeos endorse revoke --endorsement <digest> [--reason <text>]` | Withdraw one endorsement with a node-signed tombstone |

