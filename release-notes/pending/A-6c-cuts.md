## Cuts

### bundle-resign clients

The clients bundle is re-signed because the TypeScript client is now a signed library item beside the Python client (A-6c: signing vectors, exact-integer tests), and by the signature-envelope re-sign. See "A Python client for the node's signed API" for the Python client.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.

