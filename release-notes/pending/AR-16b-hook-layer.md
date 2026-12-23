## The node's own hook layer is named `node`

The hook layer a node configures for itself is now the `node` layer. Its source item is `config:ryeos-runtime/hooks/node` (the file `.ryeos/config/ryeos-runtime/hooks/node.yaml` in the node's app root), and the layer key inside it is `node:`. Its place among the layers, the space it is read from and the trust it needs are unchanged. No shipped bundle held the earlier item. Sealed hook plans name the layer `node`, so this release's runtime epoch moves: it is the same single execution-history reset that the release's other epoch cuts name, run once.

Detector: `ryeos node doctor` row `hook_layer_renamed` and a `node hook source` finding in `ryeos node upgrade`'s plan report a file left at `.ryeos/config/ryeos-runtime/hooks/operator.yaml`; while it is there every launch is refused `hook_layer_renamed`, with the same repair text as doctor and the upgrade plan.
Operator steps:
- With the daemon stopped, run `ryeos node reset execution-history` once for this release's epoch cuts.
- If the node holds its own hooks at `.ryeos/config/ryeos-runtime/hooks/operator.yaml` and there is no `node.yaml` beside it: rename it to `node.yaml` and rename its top key `operator:` to `node:`.
- If `node.yaml` is already there, don't rename over it, which would drop the hooks it holds: move every hook under `operator.yaml`'s `operator:` key into the `hooks` of `node.yaml`'s `node:` key (with the capabilities its `requires` declares), then delete `operator.yaml`.
- Then, in the node's app root, run `ryeos sign config:ryeos-runtime/hooks/node`, which signs the file with the key `RYEOS_CLIENT_KEY` names, or with `.ryeos/node/operator/signing/private_key.pem` in the app root when it names none; the key must be an active signer of this node. Launches are refused until this is done.
