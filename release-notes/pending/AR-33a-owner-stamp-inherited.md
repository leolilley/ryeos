## A run's whole chain carries one owner, read from the chain's root

Every `thread_created` event now carries an owner stamp, and the store refuses one without it (`thread_created_without_owner`) at every birth site: a root, an in-process child, a trace branch, a continuation successor, an adoption successor and a finalize successor. A child or successor never chooses its owner: it takes the chain root's stamp, and a named owner that differs from the root's is refused. A chain whose root was born before stamping can no longer gain a child, continuation, worker turn or successor.

Detector: a chain whose root `thread_created` has no `owner`
Operator steps:
- Finish or end such chains before updating, or run `ryeos node reset execution-history`.
