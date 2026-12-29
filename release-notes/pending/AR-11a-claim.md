## An admission token's claim is an authority act: the token is spent and the grant written in one entry

`admission/claim` now writes the grant through the act applier as one `grant_issue` entry (`via: token`) that also removes the token file, so a claim lands whole or not at all, and a refused claim leaves the token as it was. The old rename of the token to `.claimed` and its rename back are gone.

Inside its lock the applier judges the token first and the minter second. The token file must still hold the digest the claim read, must not have expired, and its digest must not already stand in a `grant_issue` entry by token, so a spent token copied back from a backup claims nothing; each of these is the one refusal an unknown, spent or expired token already got. Only then is the minter read: the minting key must still act for the identity that minted the token (`admission_token_minter_moved`, `admission_token_unbound_minter`), and that identity must hold every scope the claim gives, with leave to pass it on (`issuer_not_holding`), now rather than only when the grant is used. A token whose minter was narrowed after the mint is refused typed and stays unspent, so it claims once the minter holds again.

The entry records the token's digest, the claim as the claimant signed it (the digest and the signature), the minting identity, and the minter's grant with its place in the log.

Operator steps:
- Cut: a claim for a token whose minter no longer holds the scopes it names is now refused at the claim, as `issuer_not_holding`, where it used to be admitted and then hold nothing. Have the minter mint a new token once it holds them.
