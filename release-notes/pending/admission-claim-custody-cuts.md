## Cuts

### version crates/daemon/ryeos-api/src/handlers/admission_claim.rs::ADMISSION_CLAIM_PROTOCOL_VERSION

The admission claim protocol moves from 3 to 4: a claim signs where the claimant's key is held, and when the token's role has an entry that asks for custody the claim must state it (recorded on the grant). A claim at protocol 3 is refused. See "Membership classes are gone; admission tokens name a role".

Detector: none: a request protocol, no stored record changes
Operator steps:
- Upgrade the `ryeos` the claimant runs together with the node; a claim from an older CLI is refused on the protocol number. `ryeos admission claim` takes `--custody file|hardware_store` to state where the claimant's key is held, and requires it when the token's role asks for it; `browser_non_extractable` is the word a browser client states, and the CLI's own refusal offers only the first two.

