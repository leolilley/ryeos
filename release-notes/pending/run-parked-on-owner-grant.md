## A run whose owner's grant narrows waits before its next step, and resumes there

Under the node policy setting `authority_change.run_on_grant_narrowing: next_step`, a running graph whose owner's grant no longer holds what its next step needs is now parked before that step instead of failing it. The refused act answers `run_waiting_on_capability`, naming the one check's own code. The daemon writes a `run_stopped` event to the run's chain, naming the reason (`owner_grant_narrowed`), the capabilities the step needed and the authority-log head it saw. The run's last finished step stays committed, and its continuation is created but not launched. The recovery pass judges the parked step again with the step's own capabilities. Once the owner holds them, the daemon writes `run_resumed` and launches the continuation at that step. A run still missing the step's capability stays parked. A parked run that is cancelled or settles lets its wait go. Under `at_once`, the default in every shipped profile, the refused step fails as before. The node's state gains a `run_authority_wait` table, the index of parked runs. A row that names a stop its chain does not hold is reported and its run fails with `run_stop_record_missing`; it is never resumed.

Detector: none: a new table, created empty
Operator steps:
- None.

## Under `at_once`, a running thread its owner's grant no longer admits is cancelled after the change

Under `authority_change.run_on_grant_narrowing: at_once`, the default in every shipped profile, the daemon now stops a running thread as soon as its owner's grant no longer lets it run the thread's item. It does not wait for the thread's next act. Every live grant act wakes the recovery pass, and each pass judges every running thread against its owner's grant as it stands, so a change that narrows many owners at once reaches each of them. A thread no longer admitted gets a `run_stopped` event naming `when: now`, the reason `owner_grant_narrowed`, the one check's code and the authority-log head seen. It is then cancelled on the node's own authority. A cancel that fails is retried by the next pass. Under `next_step`, the same act wakes the pass so that a parked run whose owner holds its step again resumes promptly.

Detector: none: no stored record changes
Operator steps:
- None.
