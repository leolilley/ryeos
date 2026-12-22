## Cuts

### version crates/daemon/ryeos-app/src/vault/external_channel.rs::SCHEMA

The vault document that seals one external-execution occurrence's controller authority is schema 2: it holds the owner signing key as PKCS#8 PEM; schema 1 (a base64 seed) is refused, never converted.

Detector: none: a per-occurrence vault document; the node upgrade command does not read it
Operator steps:
- Finish or cancel external executions before step 2 of "Upgrading an installed node from rc.1": one started before the upgrade cannot resume after it, because its schema 1 vault document is refused, never converted.

### version crates/state/ryeos-state/src/external_execution/supervisor_journal.rs::HTTP_SCHEMA_EPOCH

The supervisor journal's HTTP epoch moves 8 to 10 and the relay epoch 7 to 9 (see the next entry): the journal holds its signing key as PKCS#8 PEM, and older epochs are refused.

Detector: none: the journal belongs to one external execution occurrence; the node upgrade command does not read it
Operator steps:
- Finish or cancel external executions before the upgrade (see the vault entry): a journal at an older epoch is refused with "unsupported external supervisor journal schema", never converted.

### version crates/state/ryeos-state/src/external_execution/supervisor_journal.rs::RELAY_SCHEMA_EPOCH

The supervisor journal's relay epoch moves 7 to 9, with the HTTP epoch (see the previous entry).

Detector: none: the same journal, read with the previous entry
Operator steps:
- As for `HTTP_SCHEMA_EPOCH`.

