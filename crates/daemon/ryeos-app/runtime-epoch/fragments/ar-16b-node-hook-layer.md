---
row: AR-16b
summary: The node's own hook layer is named `node`, so a sealed effective hook plan names its layer field and its sources' layer `node`.
---
A captured `ryeos.hooks.effective.v1` plan carries the node hook layer under
the field `node`, and each source's evidence names the layer `node`. A capsule
sealed before names the layer by its earlier name and no longer decodes; a
store of the earlier epoch is refused by ordinary open and reset by the
explicit execution-history reset.
