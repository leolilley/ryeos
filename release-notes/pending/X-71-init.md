## `ryeos init` refuses a root that has only the old `.ai` directory, and carries a renamed node across

`ryeos init` run against an app root that holds `.ai/` and no `.ryeos/` now stops with `control_directory_superseded` before it writes anything, instead of setting up a second node identity beside the old one. It never renames the directory: you do, with the node stopped. Once `.ryeos/` is there, the first holder's `ryeos init` (a bare run lists what it will change; the confirmed run applies it) reinstalls the node's bundles, which signs each registration again at the new root with the node's own key. The key and its fingerprint are the ones the node had.

Detector: `control_directory_superseded` from `ryeos init`
Operator steps:
- Stop the node. Rename `<app root>/.ai` to `<app root>/.ryeos`.
- As the first holder, run `ryeos init`, then `ryeos init --confirm-first-holder-scope-additions <digest>` with the digest it printed, then start the node.

A repeated `ryeos init`, a bare one included, no longer re-signs the node's public identity document when the one on disk already verifies against the node's key: it keeps its name and its timestamps, so a run that only lists what it would do writes no signed file.

A bundle you installed after the node was first set up, and that a `ryeos init` without `--node-profile` therefore keeps, has its registration moved from the old `.ai` directory to `.ryeos` by that init, signed again by the node's own key; only the registration's `path` changes. `ryeos init` checks every such registration before it writes any: one that is not signed by the node's key, whose bundle is not under `.ryeos`, or that differs from the one the node's last init completion recorded, stops the run naming the registration, with nothing written. A run that stops at the first holder's list prints the moves it would make under `registrations_re_pointed`.
