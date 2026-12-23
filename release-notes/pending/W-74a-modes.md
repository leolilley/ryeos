## Thread reads show the acts a worker thread sealed

`threads/get`, `threads/chain`, `threads/children`, `remote/thread-status`, `trace/branch` and each row of `threads/list` now disclose `acts` (`interrupt`, `followup` and `decline`, exactly as the item signed and the launch sealed them) for a thread whose kind takes its acts from the item. The field is left out for a thread that sealed none, which is not the same as `none`. `execution.supports_operator_followup` and the other existing fields keep their names.

Detector: none: a read gains fields; no stored record changes
Operator steps:
- None.
