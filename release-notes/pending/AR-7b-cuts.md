## Cuts

### bundle-resign bundle-source

The bundle-source bundle is re-signed by the service-owner change: its service items now declare `owner` (AR-7b), the bundle holds its own service namespaces alone, and the signature-envelope re-sign touched it too. See the notes "Thread services are judged by capability scope" and "Exact-grant services" for what the owner declarations mean for callers.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.

### kind-schema core/service

The service kind schema changes three ways in this release: a service item declares `owner` (the record kind and request field its capability is judged against) and the class and gap-list readers are gone (AR-7b) and `exact_grant: true` marks a service only an exactly-named grant entry meets (AR-13, see "Exact-grant services").

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.
- A service item you wrote yourself, in a bundle of your own, must be changed and re-signed: remove `class:`, and declare `owner` (the record kind and request field its capability is judged against, `{none: true}` for a node-wide service, or `{record_kind, of: caller}`), `non_owner_refusal: not_found | forbidden` beside a record owner if it should answer other than the default, and `issues_authority` (whether the handler can write authority). A missing or invalid owner is refused with `service_owner_missing` or `service_owner_invalid`, a missing `issues_authority` with `service_issues_authority_missing`.

