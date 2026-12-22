## Cuts

### bundle-resign local-inference

The local-inference bundle is re-signed by its cleanups since rc.1: the Modal drafts, scripts and tests are removed, provider names are out of its general content, the Qwen3 0.6B CPU routes say what they are, the entry-limit wording follows "External content entry limit", and the signature-envelope re-sign. Check: the local-inference owner should confirm this list.

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.
- If you pinned a removed Modal draft route, move to one of the CPU routes the bundle still ships.

