## A passed-on capability stops at its role's hop cap, and a role can cap the live grants its holder has issued

A role entry's `max_hops` now counts. The first grant a capability stands on (a role entry or a direct capability) is depth 0, each grant passed on from it is one deeper, and the smallest `max_hops` along the chain binds every later link. A pass-on past the cap is refused when it is issued, by `identity/authorize-key`, `identity/authorize-client`, token claims, self-enrolment and the live grant acts, with a 403 `pass_on_hop_cap_exceeded` naming the capability and the cap that bit; a grant already passed on past a cap that was lowered later is refused at use with the same code, naming the link that would have passed it on.

A role may also declare `issued_grants_cap`, the most live grants its holder may have issued at once. `identity/authorize-key` and `identity/authorize-client` refuse a new grant past it with a 403 `issued_grants_cap_exceeded` naming the cap, the live count and the role. Only live grants count: one that ended, was revoked or whose key no longer acts does not. No shipped role declares the cap, so nothing changes until an owner sets one.

Detector: with a role entry carrying `max_hops: 0`, `identity/authorize-key` for a capability from that entry answered 200 before and answers 403 `pass_on_hop_cap_exceeded` after.
Operator steps:
- None.
