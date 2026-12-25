## A self-enrolled grant is written as an authority act, and ends when the owner's grant that bounds it ends

`identity/self-enrol` and `identity/self-enrol-renew` now write the grant through the act applier as a `grant_issue` or `grant_renew` entry, admitted as the key's own fresh signed request. Inside its lock the applier checks that every scope is on the node policy's self-enrolment list and still held by the owner's grant, and that the expiry is no later than the policy's lifetime from now and no later than that owner grant's own. The entry names the owner as actor and records the signed request's digest, the key, how the owner resolved, the policy generation with its place in the log, and the owner's bounding grant with its place. A scope the owner lost between the handler's read and the write, a stale renewal, or a call that is not the key's own fresh request is refused (`issuer_not_holding`, `scope_not_enrollable`, `authority_act_stale`, `fresh_request_required`) and leaves the grant and the log as they were.

A self-enrolled key bounds no further enrolment: the applier refuses a bounding grant that is itself enrolled. The entry records the policy generation's place in the log when a `policy_change` entry wrote it, and, for the generation initialization wrote, none, with the profile digest the node pinned beside it.

The enrolled grant's evidence now names the owner's key whose grant bounded it, and revoking that key (`identity/revoke-key`, or a stopped node's revoke) withdraws the enrolled grant too, as a delegate with `cascaded_from`.

Detector: a node with self-enrolled grants written before this change.
Operator steps:
- Cut: those grants carry evidence without the bounding key, so they no longer read as enrolled. Have each key enrol again (`ryeos identity self-enrol`), or revoke them with `ryeos identity revoke-key`.
