# Wall-time-dependent tests

The sweep record for row X-24: every test whose outcome depends on wall time, with its class.
Classes: **open** (found, not yet fixed), **safe** (the wait is a lower bound or a negative check that a stall can only make pass), **fixed** (waits by
observation with a bound of seconds), **owned** (another row owns it). Swept so far: `crates/kernel/lillux/tests`
(`attachment_process.rs`, `process_primitives.rs`). Not yet swept: every other file with a sleep or a sub-second deadline.

| File | Test or line | Class | Reason |
| --- | --- | --- | --- |
| lillux/tests/attachment_process.rs | `direct_target_cannot_execute_before_attachment_release` (100 ms sleep) | safe | negative check; a stall only gives the target less time to run |
| lillux/tests/attachment_process.rs | expiry test (550 ms sleep after a 0.5 s timeout) | safe | the sleep is a lower bound on a deadline that has already been set |
| lillux/tests/attachment_process.rs | supervised hold (100 ms), concurrent hold (100 ms) | safe | negative checks |
| lillux/tests/attachment_process.rs | fork-barrier `recv_timeout(100 ms).is_err()` | safe | asserts nothing arrives; a stall cannot make it arrive |
| lillux/tests/attachment_process.rs | `a_member_that_outlives_cleanup_is_still_reported_alive` (300 ms) | safe | the survivor sleeps 30 s |
| lillux/tests/attachment_process.rs | 10 ms polls at lines 94 and 626 (2 s deadline), 523 (`has_ended_within`, caller's deadline), 577 (5 s) | open | 5 s is fine; the 2 s loops wait for a killed process to vanish and are the next to raise to 10 s |
| lillux/tests/process_primitives.rs | after `wait()`: `is_alive(pid)` false (was a fixed 100 ms) | fixed | now polls up to 10 s |
| lillux/tests/process_primitives.rs | cooperative grace (75 ms sleep, `elapsed >= 200 ms`) | safe | lower bounds only |
| lillux/tests/process_primitives.rs | polls at lines 298, 524, 780, 806, 849, 1066, 1133 (`for _ in 0..50` of 10-20 ms: 0.5 to 1 s) | open | sub-second deadlines a stalled runner can miss; to be raised to seconds and run 20 times |
