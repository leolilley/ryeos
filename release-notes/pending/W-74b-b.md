## A decline can carry a reason, on items that declare one

A worker item's `decline` block may now state `max_chars`, and an item whose decline takes a reason (`in_reply` or `next_prompt`) must. The owner of a thread can decline an approval with a reason: it is checked against the item's signed limit (a longer one is refused, never cut), recorded on the decision, and shown in the thread's timeline. An item whose decline takes none (`none`) refuses a reason. A reason from anyone but the thread's owner is recorded and never reaches the worker, which receives a fixed marker. A `next_prompt` reason travels as a queued act and is judged again at the boundary that takes it. A queued act whose key has lost its grant before it is recorded is refused with `queued_act_no_grant`. No shipped worker item takes a reason yet, so no behaviour changes for them.

Detector: a worker item whose `decline` block names `in_reply` or `next_prompt` without `max_chars`, or `none` with it, is refused when the bundle loads.

Operator steps:
- Check that any worker item of your own with a `decline` that takes a reason states `max_chars` (at least 1), then re-sign it.
