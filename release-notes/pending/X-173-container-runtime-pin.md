## The container runtime hook checks its runtime's bytes before it starts it

`ryeos-lillux-oci-hook docker-runtime` now takes the digest of the `runc` it delegates to, as `--runc-sha256 sha256:<64 hex>` beside `--runc`, checks the open file against it, and starts runc from that same file. A registration without the flag is refused with `program_pin_missing`; a runc whose bytes differ is refused with `program_digest_mismatch`, and nothing starts. The installer `install-contained-docker-runtime.py` writes the flag from the runc it checks. An existing `ryeos-contained` registration is refused as a different registration until it is migrated.

Detector: a Docker `ryeos-contained` runtime whose `runtimeArgs` lack `--runc-sha256`.
Operator steps: install the hook again with `scripts/pkg/install-contained-docker-runtime.py` after removing the old `ryeos-contained` runtime entry from the Docker daemon configuration.
