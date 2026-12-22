## Cuts

### bundle-resign bundle-source

The bundle-source bundle is re-signed by the service-owner change: its service items now declare `owner` (AR-7b), the bundle holds its own service namespaces alone, and the signature-envelope re-sign touched it too. See the notes "Thread services are judged by capability scope" and "Exact-grant services" for what the owner declarations mean for callers.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.

### kind-schema core/service

The service kind schema changes three ways in this release: a service item declares `owner` (the record kind and request field its capability is judged against) and the class and gap-list readers are gone (AR-7b); a service item that carries a field its contract does not declare is refused at load; and `exact_grant: true` marks a service only an exactly-named grant entry meets (AR-13, see "Exact-grant services"). Check: AR-7b's owner should confirm the operator wording.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.
- A service item you wrote yourself (in a bundle or at `.ryeos/node/services`) must declare `owner` and carry no field the kind does not declare, or it is refused at load; add the owner block and re-sign it.

