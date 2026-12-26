## A recorded action replays on a node that keeps an accounting ledger

A recorded graph action is meant to run once and answer later launches of the same action from its stored effect record. On a node that keeps an accounting ledger, which is every node that has started, each launch carries its own execution budget identifier, and that identifier was part of the launch authority the stored record is keyed under. No two launches ever shared a key, so the action ran again every time and never replayed, after a restart or without one. The key now holds the accounting authority the way product-build reuse already does: the financial site, the ledger generation and whether a narrower directive scope exists, and no budget identifier; which run evaluated the launch is left out too, since it is ancestry and not authority. Who asked still separates records, through the caller authority, so a record is reused only for the same caller. A different ledger generation, site or scope still gives a different key, and so does every other part of the launch authority.

Records stored under the old key are not read. Each recorded action runs once more on first use after the upgrade and is then stored under the new key; the effect identity of every recorded dispatch changes.

Detector: a recorded action that ran again on every launch; `ryeos node doctor`'s graph replay row reported its node as never replayed after several runs
Operator steps:
- Nothing to do; recorded actions run once more, then replay.
