## Cuts

### version crates/bin/cli/src/authority_log_check.rs::PIN_SCHEMA

`ryeos node authority-log check` keeps a pin file off the node, schema `ryeos.authority-log-pin/v1`: the node's public key pinned at first run and the last head that extended it. New in this release; nothing on a node changes.

Detector: none: a new file the CLI keeps, not a node record
Operator steps:
- None: the pin is created the first time you run `ryeos node authority-log check`; keep it off the node you are checking.

