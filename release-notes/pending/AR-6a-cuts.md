## Cuts

### version crates/engine/ryeos-engine/src/authority/trust/principal_inception.rs::PRINCIPAL_RECORD_INCEPTION_SCHEMA

A principal record carries a required signed inception body, `ryeos/principal-record-inception/v1`, naming the principal, the root key and its custody, signed by the root key; its digest anchors the event chain. A record without it, or with another principal, key, schema or signer, is refused typed. See "Principal records" in the earlier note on tagged keys.

Detector: D8
Operator steps:
- Have each person issue their principal record again with this release (it carries the inception) and pin it with `ryeos trust principal pin`; `ryeos node upgrade` reports a record without its inception.

