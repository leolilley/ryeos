## Revoking a key writes one authority log entry for each grant it withdraws

`ryeos identity revoke-key` now writes each withdrawal (the tombstone, then the grant file's removal) through the act applier as one `grant_withdraw` entry, the same kind a stopped node's revoke writes. The entry names the caller as actor, the withdrawn key's identity as subject, the digest of the signed request, `via: live`, and, for a delegate, the key it was cascaded from. `ryeos authority-log read` shows them.

The applier judges the call again before it writes: a revoke that is not the person's own signed request is refused `fresh_request_required`, and one whose caller's grant changed after the gate judged it is refused `grant_changed_since_gate`; either leaves the grants, tombstones and log as they were. Who may revoke (the granter or the operator), the cascade, the schedule pause and the live-work cancel are as before.

A revoke plans its withdrawals again after each pass that wrote, until a plan finds nothing left: a grant, enrolment or renewal that lands while the revoke runs is withdrawn too, and a call that raced a renewal converges instead of failing halfway.

If the node stops between a revoke's passes, grants the revoked key passed on (or whose enrolment it bounded) can stay live. `ryeos doctor` lists them in the `revoked_key_dependents_live` row; run `ryeos identity revoke-key` again for the revoked key and it withdraws what is left.
