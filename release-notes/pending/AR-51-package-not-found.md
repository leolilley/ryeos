## A binary with no installed package refuses init, start, stop and host setup by name

`ryeos init`, `ryeos start`, `ryeos stop` and `ryeos node host setup` come from the installed ryeos package. A `ryeos` binary run with no package beside it (a bare build-tree binary, for instance) now refuses them with `package_not_found`. The refusal names the directory it looked in (`<prefix>/share/ryeos` for `<prefix>/bin/ryeos`) and the install step. Before this, it went on to load a node's config and failed with `trust_node_identity_unavailable`, which named a node identity file and hid the cause. A real install is unchanged.

Detector: the command answers `package_not_found` (in `--json`, `error.code`).

Operator steps: run the installed `ryeos`, or install the release so its package sits beside the binary: the distribution package, or unpack the release's node archive and run `./ryeos install`.
