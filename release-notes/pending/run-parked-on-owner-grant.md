## A run whose owner's grant narrows waits before its next step, and resumes there

Under the node policy setting `authority_change.run_on_grant_narrowing: next_step`, a running graph whose owner's grant no longer holds what its next step needs is now parked before that step instead of failing it. The refused act answers `run_waiting_on_capability`, naming the one check's own code. The daemon writes a `run_stopped` event to the run's chain, naming the reason (`owner_grant_narrowed`), the capabilities the step needed and the authority-log head it saw. The run's last finished step stays committed, and its continuation is created but not launched. The recovery pass judges the parked step again with the step's own capabilities. Once the owner holds them, the daemon writes `run_resumed` and launches the continuation at that step. A run still missing the step's capability stays parked. A parked run that is cancelled or settles lets its wait go. Under `at_once`, the default in every shipped profile, the refused step fails as before. The node's state gains a `run_authority_wait` table, the index of parked runs. A row that names a stop its chain does not hold is reported and its run fails with `run_stop_record_missing`; it is never resumed.

Detector: none: a new table, created empty
Operator steps:
- None.
