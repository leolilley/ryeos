## A graph can ask a person a question with an `ask` node

A graph node of `node_type: ask` declares a `prompt` and a list of `options` (each a literal `id` and a `label`). The run stops at the node, the question shows in the attention queue, and a holder of `ryeos.act.thread.answer` answers through `threads/answer`; the run resumes at the node and reads the chosen option as `result` (`${result.option_id}`, `${result.label}`, `${result.ask_id}`), with `assign` and `next` as on an action node. The node waits across a daemon restart. The graph must hold `ryeos.execute.tool.ryeos/core/ask_user`, as a directive does; without it the node fails with `input_request_not_permitted` and nothing is written. An `ask` node takes no `action`, `follow`, `detach`, `retry`, `cache_result` or iteration fields, and there is no free-text answer. The callback `runtime.request_input` accepts an optional `source` of `directive` (the default) or `graph_step`.

Detector: a graph definition with a node of `node_type: ask` loads; before this change it is refused as an unknown node type
Operator steps:
- A graph that asks declares `ryeos.execute.tool.ryeos/core/ask_user` in `requires.capabilities.declared`.
