## A key with no grant gets the role its path names: listed, open or token

What a key the node holds no grant for may get is now the role the node's `caller_roles` policy names for the path it arrives by, read live:

- **Listed** (`caller_roles.unknown_key.listed`): a key whose owner the `self_enrolment` policy lists enrols itself through `identity/self-enrol`, and its grant gives the listed role instead of the section's own list of scopes. The section's `scopes` field is retired: a section that still states it is refused at load, `self_enrolment_scopes_retired`, naming the field and pointing to `caller_roles.unknown_key.listed`. With `listed: null`, which every shipped profile sets, no key enrols this way. The caps a scope had (no wildcard, no service, no authority-bearing offline operation, nothing the operator's own grant lacks, no launch capability on a hosted-class node) now apply to the listed role's capabilities, with their codes unchanged and the message naming the field and the role.
- **Open** (`caller_roles.unknown_key.open`): a key whose owner is not listed gets, through the same `identity/self-enrol` request, a grant of the open role. The grant is written through the authority log as an `open_grant` entry and expires after the role's `lifetime_secs`; it never renews. The role must state the named limits `open_grants_per_window` and `open_grants_window_secs`, each above zero, and a `lifetime_secs`, or the node refuses to start and policy apply refuses the section, `caller_role_open_limit_missing`, naming the role and the field. Past `open_grants_per_window` open grants in the window, counted from the log so a restart keeps the count, the request is refused `429 unknown_key_open_limit_exceeded` and nothing is written. Every shipped profile sets `open: null`.
- **Token** (`caller_roles.unknown_key.token`): a token's role is held to this ceiling at mint and again at claim, entry by entry: each entry of the token's role must be covered by an entry of the ceiling role in its name, scope, resources and conditions, and may be passed on only where the ceiling's may. Otherwise the mint or the claim is refused `403 admission_token_role_beyond_ceiling`, naming both roles and the entry, and nothing is written; a refused claim leaves the token unspent. With `token: null`, minting and claiming are refused `403 admission_token_path_closed`.

The `identity/self-enrol` and `identity/self-enrol-renew` answers carry `path` (`listed` or `open`) and `role` besides `scopes`, which lists the role's capabilities.

Detector: a node whose `self_enrolment` section states `scopes` refuses to start with `self_enrolment_scopes_retired`; a node whose `caller_roles` names no token ceiling answers a mint or a claim with `admission_token_path_closed`.
Operator steps:
- A node that self-enrols keys: remove `scopes` from the `self_enrolment` section, add a role to the node's space that holds those capabilities, and name it as `caller_roles.unknown_key.listed`, with `ryeos node policy-apply`.
- A node that admits keys by token on a profile whose `token` is `null`: name the ceiling role as `caller_roles.unknown_key.token` with `ryeos node policy-apply`; tokens minted before keep working once their role is within it.

## A release-authority node admits no key by a one-time pass

The shipped `release-authority` profile now sets `caller_roles.unknown_key.token: null` and `hosted.admission_enabled: false`. Before, it admitted a key by token with the `full` role. That node's key signs releases for everyone, and a pass can be forwarded, so a person is added there by a holder's signed grant naming their key. Minting or claiming a pass on a node set up from this profile is refused `403 admission_token_path_closed`. A node set up before keeps the policy generation it has until its holder changes it.

Detector: `ryeos admission-token` on a new release-authority node answers `admission_token_path_closed`.
Operator steps:
- Add a person to a release-authority node with a signed grant naming their key.
- A holder who wants passes there names the token ceiling as `caller_roles.unknown_key.token` and sets `hosted.admission_enabled: true` with a bounded `hosted.admission_token_ttl_secs`, with `ryeos node policy-apply`.

## Cuts

### node-policy section self_enrolment.rs scopes retired

The `self_enrolment` section no longer states `scopes`; a stored section that does is refused by name at load, before anything is enrolled.

Detector: D4
Operator steps:
- Remove `scopes` from the section and name a role holding those capabilities as `caller_roles.unknown_key.listed`, with `ryeos node policy-apply`. No shipped profile states the section, so a node on a shipped profile needs no step.
