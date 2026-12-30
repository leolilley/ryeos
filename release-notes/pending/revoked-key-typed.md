## A revoked key's holder is told its grant was revoked

A request signed by a key whose grant was revoked is now refused with `grant_revoked` (401). Before, the refusal was a code-less `{"error":"unauthorized"}`. The holder is told only once the request's signature verifies against the revoked key. The answer names the key's fingerprint, when its grant was revoked, and the cure: ask an issuer for a fresh grant. Who revoked the grant and why stay with the revoker's CLI and the node's log. A caller that names the fingerprint but cannot sign for it, and a key the node never admitted, get the plain 401 as before. The same holds for a revoked grant's file that is put back.

A revocation's tombstone now records the revoked grant's public key (tombstone schema 2). The ledger keeps one index entry per key, `node/auth/revoked/keys/<fingerprint>.toml`, written in the same act as the tombstone. It names the key's newest tombstone. An index entry whose tombstone is missing or does not verify changes no answer: the request is refused plainly and the node logs the fault. Tombstones written before this change (schema 1) still revoke, but their holders keep the plain 401. There is no migration.

Detector: none: no stored record changes
Operator steps:
- None.
