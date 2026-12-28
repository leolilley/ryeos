## A capability given by name now reaches only what the giver owns

A capability that `identity/authorize-key`, `identity/authorize-client` or an admission token's claim gives to another key by name is now written for the objects its giver owns, not for everyone's. A key given `ryeos.execute.service.threads/list` this way reads the giver's threads and no other identity's, even when the giver itself holds the capability for everyone. To give someone reach over everyone's objects, give them a role: that is a role-change act, not a pass-on.

A pass-on can also be narrowed. `authorize-key` and `authorize-client` take an optional `resources` list (the ids of the kind the capability's service owns, for example one project); the giver must hold the capability for all of them, and a request wider than that is refused `issuer_not_holding` (403) naming the capability and the resources. A giver that holds a capability only for its own objects can pass it on for those.

Grants already written, at scope any, are not rewritten; they keep their scope and still stand only while their issuer holds the capability. A narrowed or owner-scoped grant admits nothing when its request arrives through a forwarding node or a delegation, which keep only the capabilities given for everyone (the same as a role entry at scope own today). Renewing a grant is judged as before, at scope any, so a narrowed grant is renewed by a holder of the capability for everyone; otherwise issue it again. Stopped-node `node.authorize-client` follows the same owner rule and takes no `resources`.

Detector: `identity/authorize-key` for a capability the caller holds at scope any wrote `scope = "any"` before and writes `scope = { named_owners = [<the caller's identity>] }` after.
Operator steps:
- Where a key was given a capability by name and needs reach over other identities' objects, give it a role that grants that reach instead.
