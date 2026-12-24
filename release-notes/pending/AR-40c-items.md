## More lifecycle verbs are command items, each saying whether it needs a node

`ryeos node status`, `ryeos node doctor`, `ryeos node backup create`, `ryeos node backup verify`, `ryeos node backup recovery-key create` and `ryeos node policy-apply` are now command items of the core bundle that resolve from the installed package, like `init`, `start`, `stop` and `node host setup`. Their flags, output and refusal codes are unchanged. Their help comes from their items.

A `local_handler` command item that resolves from the package now says whether it needs a node, in a new required field `availability` under `dispatch`: `node` (refused `command_needs_node`, naming the item, where `<app_root>/.ryeos/node` does not exist) or `any` (runs with or without one). An item that resolves from the package and has no `availability` is refused `command_item_availability_missing` when the package loads; its other items still run. `node backup create` and `node policy-apply` need a node; the rest run with or without one, as before.

The largest policy source `ryeos node policy-apply` reads (256 KiB, unchanged) is now the policy-apply item's `source_max_bytes` setting. A source larger than it is refused `policy_source_over_bound` before any node config loads or the source is read, with `field`, `limit` and `size` in the refusal's details. Before, a larger source was refused `policy_source_unreadable`.

The core bundle is re-signed for the new items and for `availability` on the `init`, `start`, `stop` and `node host setup` items. A `ryeos` of an earlier build refuses these items as unknown fields, so the CLI and the bundle tree move together.
