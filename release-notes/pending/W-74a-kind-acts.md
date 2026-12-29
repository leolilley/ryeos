## A worker thread's interrupt and follow-up come only from its sealed acts

The `worker_execution` kind no longer declares `supports_interrupt` or `supports_operator_followup`, and a kind that declares `acts_from_item: true` beside either key is refused at load (`thread_profile_stale_act_key`). Thread list rows, `threads/input` answers and thread views all read a worker thread's follow-up from the acts its launch sealed (a list row of a worker thread used to read the kind's fixed value). `supports_continuation` stays a fact of the kind: it describes the chain, not an act.

Detector: none: a kind schema and read paths change; no stored record changes
Operator steps:
- A bundle that ships its own kind with `acts_from_item: true` must delete any `supports_interrupt` or `supports_operator_followup` key from that kind's `thread_profile` and re-sign it.
