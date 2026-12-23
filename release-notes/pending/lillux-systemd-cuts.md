## Cuts

### version crates/kernel/lillux/src/host_service/systemd.rs::MINIMUM_SYSTEMD_VERSION

Lillux gains a systemd host-service adapter beside runit: the host service manager is probed (systemd as PID 1, or a supervising runit), never configured, and under systemd the node's unit needs systemd 254 or newer (the first release that can delegate a subgroup). An older systemd is refused `systemd_delegate_subgroup_unsupported`.

Detector: none: a new adapter; a runit host is unchanged
Operator steps:
- On a systemd host, check `systemctl --version` is 254 or newer before `ryeos node host setup`; on an older systemd the setup is refused, and a runit host needs nothing.

### version crates/kernel/lillux/src/host_service/systemd.rs::SYSTEMD_INTEGRATION_VERSION

The systemd adapter's configuration record carries `schema_version` 1; a record at another version is refused. New in this release, so no existing node has one.

Detector: none: the record is written by the new adapter, nothing earlier wrote it
Operator steps:
- None.

