# Wall-time-dependent tests

The sweep record for row X-24: every test whose outcome depends on wall time, with its class and its `file:line`
(lines as of the commit that adds this record; a later sweep diffs against them).
Classes: **safe** (the wait is a lower bound, a negative check a stall can only make pass, or an upper bound with a
margin of tens of seconds), **fixed** (waits by observation with a bound of seconds, or its bound raised to seconds),
**owned** (another row owns it). Swept so far: the tests of `crates/daemon/ryeos-app/src/engine_cache.rs` and `callback_token.rs`, the polls in `crates/kernel/lillux-sqlite/src/lib.rs`, the tests of `crates/daemon/ryeos-ui/tests/ui_stream_policy.rs` and `ui_launch.rs`, `crates/daemon/ryeos-app/src/state_store/tests/workspace_release_tests.rs` and `crates/daemon/ryeos-app/src/execution_history_reset.rs`, the tests module of `crates/kernel/lillux/src/network.rs`, `crates/daemon/ryeos-app/src/process.rs` (tests module) and `crates/kernel/lillux/tests` (`attachment_process.rs`,
`process_primitives.rs`) and the sleeps in `crates/kernel/lillux/src/exec.rs`. Not yet swept: every other file with a
sleep or a sub-second deadline.

| File:line | What | Class | Reason |
| --- | --- | --- | --- |
| attachment_process.rs:35 | 100 ms sleep, then the target must not have run | safe | negative check; a stall only gives the target less time to run |
| attachment_process.rs:92-94 | wait for a dropped target to die, 10 s | fixed | observation wait (was 2 s) |
| attachment_process.rs:177-180 | timeout 0.5 s, sleep 550 ms, expiry asserted | safe | the sleep is a lower bound on a deadline already set |
| attachment_process.rs:219 | 100 ms sleep, supervised target must not have crossed its hold | safe | negative check |
| attachment_process.rs:274 | request timeout 0.2 s (no report) or 5 s (a report) | safe | both cases expect the setup to be refused; the timeout only decides how soon, and 0.2 s is a lower bound |
| attachment_process.rs:377 | 100 ms sleep, no marker may exist | safe | negative check |
| attachment_process.rs:405 | `recv_timeout(100 ms).is_err()` | safe | asserts nothing arrives; a stall cannot make it arrive |
| attachment_process.rs:411 | `recv_timeout` after the lease drops, 30 s | fixed | was 2 s; now 30 s, returns on arrival |
| attachment_process.rs:492 | request timeout 0.2 s, group must time out | safe | lower bound |
| attachment_process.rs:515-523 | `MEMBER_END_DEADLINE` 10 s and its 10 ms poll | fixed | was 2 s |
| attachment_process.rs:534 | `has_ended_within(300 ms)` on a process that sleeps 30 s | safe | the survivor outlives any stall of the check |
| attachment_process.rs:571-577 | 5 s bounded poll for launcher output | safe | observation wait bounded at 5 s; leaves on first sighting |
| attachment_process.rs:624-626 | wait for the held target to die, 10 s | fixed | was 2 s |
| process_primitives.rs:137 | request timeout 5 s on a `cat` child | fixed | now 30 s |
| process_primitives.rs:141 | 2 s write deadline | fixed | now 10 s |
| process_primitives.rs:210 | request timeout 5 s, held interactive child | fixed | now 30 s |
| process_primitives.rs:229 | 2 s write deadline | fixed | now 10 s |
| process_primitives.rs:248 | natural-exit wait 5 s | fixed | now 30 s |
| process_primitives.rs:290-298 | `for _ in 0..500` of 20 ms, wait for the stderr tail | fixed | 10 s (was 1 s) |
| process_primitives.rs:313 | natural-exit wait 2 s on an immediate exit | fixed | now 10 s |
| process_primitives.rs:327 | a `sleep 60` child must still run after a 20 ms wait | fixed | was `sleep 2`; the child now outlives any stall |
| process_primitives.rs:494-501 | timeout 0.5 s on `sleep 60`; elapsed < 30 s | fixed | was `sleep 10` and < 5 s; margin now 29 s |
| process_primitives.rs:520-524 | `for _ in 0..1000` of 10 ms, background pid dies | fixed | 10 s (was 0.5 s) |
| process_primitives.rs:559-575 | timeout 60 s, output overflow ends it; elapsed < 30 s | fixed | was timeout 10 s and < 5 s |
| process_primitives.rs:706-728 | launcher reports at 6 s; request deadline 20 s; elapsed >= 6 s | fixed | deadline was 8 s (2 s margin); now 20 s; the 6 s is a lower bound the test is about |
| process_primitives.rs:734-746 | silent launcher fails at its request deadline; elapsed < 30 s | fixed | was < 5 s |
| process_primitives.rs:776-780, 802-806, 845-849 | `for _ in 0..1000` of 10 ms, pid dies | fixed | 10 s (was 0.5 s) |
| process_primitives.rs:1036-1038 | after reap, wait for the pid entry to clear, 10 s | fixed | was a fixed 100 ms sleep |
| process_primitives.rs:1066-1070, 1133-1137 | `for _ in 0..500` of 20 ms, log appears | fixed | 10 s (was 1 s) |
| process_primitives.rs:1229-1233 | 75 ms sleep inside the grace; `elapsed >= 200 ms` | safe | lower bounds only |
| exec.rs:12925, 13258, 14068, 14087, 14140, 14202, 14221, 16395, 16445 | sleep `remaining() + 1..5 ms` | safe | waits for a deadline already set to pass; lower bounds |
| exec.rs:13739 | 10 ms retry under a 5 s deadline | safe | observation wait bounded in seconds |
| exec.rs:4479, 4487, 4535, 6753, 15536, 15595, 15697 | poll intervals and timers | owned (production) | production code, not test waits |
| ryeos-app/src/process.rs:2536-2540 | signal target readiness, 3 s with a 0.5 s cleanup reserve | fixed | now 30 s |
| ryeos-app/src/process.rs:2548-2569, 2693-2718 | 10 ms polls under `run_kill_with_reaper`'s 10 s budget | safe | observation waits bounded at 10 s |
| ryeos-app/src/process.rs:2842 | `Graceful(300 ms)` on a target that ignores SIGTERM; the trap marker must exist | fixed | grace now 3 s; the trap runs within 50 ms of SIGTERM and the grace always expires, so the test takes 3 s |
| ryeos-app/src/process.rs:2938-2944 | 20 ms polls for a descendant to die, 5 s | safe | observation wait bounded at 5 s |
| ryeos-app/src/process.rs:2994, 3130, 3160 | 50 ms sleeps after `child.wait()` reaped a killed group | safe | the group is gone when `wait()` returns; the sleep is only a margin |
| ryeos-app/src/process.rs:2998, 3053 | `Graceful(50 ms)` against an absent group | safe | nothing to wait for; the result is `group_absent` |
| ryeos-app/src/process.rs:3028-3033 | descendant pid file, 100 x 5 ms (0.5 s) | fixed | now 2000 x 5 ms (10 s) |
| ryeos-app/src/process.rs:1983, 1988 | quiesce and recover bounds on a PID-namespace containment | fixed | the refusal "cannot quiesce" is immediate and independent of the bound; raised from 1 s to 10 s so a stall can never turn it into a timeout |
| ryeos-app/src/process.rs:2055 | stand-in launcher `sleep 0.2` then publishes; a hard kill must wait for the record (production settle `WRAPPER_PUBLISH_SETTLE` is 3 s) | fixed | was `sleep 1` (2 s margin to the 3 s settle); now 0.2 s (2.8 s margin) |
| ryeos-app/src/process.rs:2745 | `Graceful(2 s)` on a target that exits on SIGTERM | fixed | now 30 s; a clean exit returns at once |
| ryeos-app/src/process.rs:2910 | `Graceful(1 s)` on a target that ignores SIGTERM; expiry and SIGKILL are the point | fixed | now 3 s so the trap marker is written before the grace expires; expiry is still certain, the test takes 3 s |
| lillux/src/network.rs:518-531 | silent DNS: 600 ms deadline, elapsed < 10 s, 150 ms settle sleep | safe | hardened earlier (X-24b): the query goes out before the deadline, the sleep is a negative check, the bound is 10 s |
| lillux/src/network.rs:538-569 | cancel after 30 ms; elapsed < 30 s | fixed | was < 2 s; the 30 ms sleep is a lower bound before cancel |
| lillux/src/network.rs:596-615 | partial progress: 80 ms deadline for connect and read; server wrote 30 bytes at 10 ms | fixed | connect now under 30 s and the stream's deadline narrowed to 80 ms after it exists; the server writes up to 1000 bytes so it cannot finish first; elapsed < 30 s |
| lillux/src/network.rs:631-653, 668-686 | stream cancel test: accept 30 s, peer timeouts 30 s, settle wait 30 s, elapsed < 30 s, 30 ms cancel sleep | fixed | were 2 s upper bounds |
| lillux/src/network.rs:700-726 | idle 50 ms on a silent stream; absolute deadline 30 s; elapsed < 30 s; server waits 30 s | fixed | the absolute deadline was 2 s and is 30 s; the elapsed bound is 10 s, well under that deadline, so a broken idle timeout would end on the deadline and fail it; the 50 ms idle is the thing under test and a stall cannot miss it |
| lillux/src/network.rs:742-771 | server answers after 600 ms under a 4 s absolute deadline; idle override 30 s; elapsed < 10 s | safe | 3.4 s of margin by design, and the timeout read is bounded by the absolute deadline |
| lillux/src/network.rs:797-804, 813-828 | operation bound 100 ms and 50 ms (cleared); server answers after 300 ms; stream deadline 30 s; elapsed < 5 s | safe | the bound expiring is the point; 4.9 s margin; the cleared bound reads under 30 s |
| lillux/src/network.rs:843, 1007 | 1 s deadlines on a call that refuses before any I/O | safe | the refusal is immediate and independent of the deadline |
| lillux/src/network.rs:868-890 | stalled write: accept 30 s, peer write timeout 30 s, settle wait 30 s | fixed | were 2 s |
| lillux/src/network.rs:914-926 | write prefill deadline 10 s | fixed | was 1 s |
| lillux/src/network.rs:944-974 | cancel after 30 ms or deadline narrowed to 80 ms after prefill; elapsed < 30 s | fixed | narrowing happens after the stream exists and the prefill is done; the bound was 2 s |
| ryeos-app/src/execution_history_reset.rs:3620-6064 | the tests module | safe | its only time is a 60 s lock timeout (line 3754); the sleeps at 2203-3150 are production retry and drain code |
| ryeos-ui/tests/ui_launch.rs:115-141 | 1 ms token lifetimes then a 5 ms or 10 ms sleep | safe | lower bounds on an expiry |
| ryeos-ui/tests/ui_stream_policy.rs:252-268, 376, 443, 519 | `drain`: frames until the stream is quiet for 400 ms or ends | safe | used where every event is published before or while the drain is already receiving; the stream was opened before the publishes |
| ryeos-ui/tests/ui_stream_policy.rs:583, 635, 665 (now removed) | drain task spawned, 100 ms sleep, then the publishes; `drain`'s first wait was the same 400 ms | fixed | a stall over 300 ms between spawn and publish returned an empty drain; these tests use `drain_after_first`, which waits up to 30 s for the first frame or the end and applies the 400 ms quiet window only after it; the sleeps are gone |
| ryeos-ui/tests/ui_stream_policy.rs:715-735 | standing interval 50 ms; `next_frame` waits 5 s | safe | observation wait bounded at 5 s; the 50 ms interval is the thing under test and only shortens the wait |
| ryeos-ui/tests/ui_stream_policy.rs:808, 827 | `advance_clock_for_test` by two hours | safe | a test clock; no wall time |
| ryeos-app/src/state_store/tests/workspace_release_tests.rs:29-38 | wait for the workspace state, 10 s of 20 ms polls | safe | observation wait bounded at 10 s |
| ryeos-app/src/state_store/tests/workspace_release_tests.rs:69, 115 | 300 ms sleep, then nothing may have been released | safe | negative checks; a stall only gives a wrongly early release less time to show |
| ryeos-app/src/engine_cache.rs:559-569, 583-593 | idle threshold 1 ms, sleep 5 ms, then sweep (in-use entry survives; idle entry is evicted) | safe | the sleep is a lower bound past the threshold; a stall only adds idle time, and the in-use entry survives whatever the time |
| ryeos-app/src/engine_cache.rs:775-791 | four threads race one key; the builder sleeps so the others become waiters; one build expected | fixed | builder sleep 50 ms to 1 s: a thread delayed up to a second still finds the slot building |
| ryeos-app/src/engine_cache.rs:916-979 | builder fails after a 1 s hold; the waiter must find the building slot | fixed | waits by observation: the builder's closure signals on a channel once it is inside the build, and the waiter starts only after that signal (it was a 10 ms delay after a barrier, which a descheduled builder could miss); the builder's 1 s hold is the window the waiter has to call in |
| ryeos-app/src/callback_token.rs:2446-2451, 2498-2503, 2733-2734, 2760-2761 | a token minted with a zero lifetime, then a 10 ms sleep | safe | a zero lifetime is expired at mint; the sleep is a lower bound |
| lillux-sqlite/src/lib.rs:5176 | a reader probe child holds a transaction, 20 s fallback sleep | safe | a fallback if the supervising parent dies; the parent kills it earlier |
| lillux-sqlite/src/lib.rs:5215-5226, 6435-6445, 6718-6730 | 10 ms and 20 ms polls for a child's ready file or exit, 10 s deadline | safe | observation waits bounded at 10 s |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:3837-3860 | first command's completed turn: 120 polls of 250 ms | safe | an observation wait bounded at 30 s |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:3900-3922, 3936-3955, 7476-7498, 7521-7543 | wait for the first command's acceptance and for the frozen state: 120 polls of 100 ms, now 300 (30 s) | fixed | the 12 s bound was an upper bound on a daemon's progress under shard load |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:4548-4560 | restarted source thread settles: 60 polls of 1 s with a stable count | safe | an observation wait bounded at 60 s |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:4803-4811 | state lock release after teardown: 25 ms polls, bound 5 s now 30 s | fixed | an upper bound on a process's teardown |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:3639-3647 | 5 s timeouts on the driving request after the target is killed; the result is ignored | safe | the outcome is read from the durable state afterwards, not from the timeout |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:6596-6603 | killed worker group exits: 50 ms polls, 10 s bound | safe | observation of a SIGKILL'd process; a kill is delivered at once |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:6764, 6962 | settlement waits: 25 ms polls, bound 20 s | safe | observation waits with a margin of tens of seconds |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:7037 | 250 ms dwell before killing the respawned source | safe | a lower bound; a stall only lengthens it |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:7676-7700 | the lost-ACK worker reaches its command cut: up to 120 attempts of 100 ms, now 300 | fixed | an upper bound on progress under load |
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:5482-5489 | three respawns, each followed by a 15 s idle dwell for the target's startup recovery to finish | open | the dwell stands for an event no test observes; the loop tolerates a slow recovery by comparing the projection, but a recovery slower than 15 s would be reported as a replay. Needs the recovery's own completion marker: row X-24 piece 7b |

