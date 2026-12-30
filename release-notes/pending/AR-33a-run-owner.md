## Every run has an owner identity, and a request that acts for no identity starts no run

A run's owner identity is stamped on its root when it is born, and children, continuations, recoveries and adopted successors take the root's stamp. A thread created with no owner is refused (`thread_created_without_owner`); a thread created while the owner lookup fails is refused with a typed 503.

A caller that is not a key (a route, a webhook, an anonymous request) acts for no identity, so a run requested for it is refused with `route_principal_has_no_identity` (403) and nothing is stored. A handler-mode route's tool run is owned by the route's verified caller, and the browser launch run is owned by the identity whose key minted the launch token.

`admission/claim` records no thread any more (its signed item sets `record_thread: false`): a claimant has no identity yet, and the claim's authority-log entry is its record. The `x-ryeos-thread-id` header is no longer returned on a claim answer; no shipped client reads it there. The other keyless services (`identity/public_key`, `health/status`, the channel services) already recorded nothing.

Operator steps:
- Cut: a handler-mode route that is anonymous or authenticated by a webhook signature now answers 403 `route_principal_has_no_identity` instead of running its tool. Make the route `ryeos_signed` and sign the request with a key.
