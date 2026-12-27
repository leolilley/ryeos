## `ryeos init` refuses a root that has only the old `.ai` directory, and carries a renamed node across

`ryeos init` run against an app root that holds `.ai/` and no `.ryeos/` now stops with `control_directory_superseded` before it writes anything, instead of setting up a second node identity beside the old one. It never renames the directory: you do, with the node stopped. Once `.ryeos/` is there, the first holder's `ryeos init` (a bare run lists what it will change; the confirmed run applies it) reinstalls the node's bundles, which signs each registration again at the new root with the node's own key. The key and its fingerprint are the ones the node had.

Detector: `control_directory_superseded` from `ryeos init`
Operator steps:
- Stop the node. Rename `<app root>/.ai` to `<app root>/.ryeos`.
- As the first holder, run `ryeos init`, then `ryeos init --confirm-first-holder-scope-additions <digest>` with the digest it printed, then start the node.
