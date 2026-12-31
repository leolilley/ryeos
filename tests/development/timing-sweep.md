# Wall-time-dependent tests

The sweep record for row X-24: every test whose outcome depends on wall time, with its class and its `file:line`
(lines as of the commit that adds this record; a later sweep diffs against them).
Classes: **safe** (the wait is a lower bound, a negative check a stall can only make pass, or an upper bound with a
margin of tens of seconds), **fixed** (waits by observation with a bound of seconds, or its bound raised to seconds),
**owned** (another row owns it). Swept so far: the tests of `crates/daemon/ryeos-app/src/engine_cache.rs` and `callback_token.rs`, the polls in `crates/kernel/lillux-sqlite/src/lib.rs`, the tests of `crates/daemon/ryeos-ui/tests/session/ui_stream_policy.rs` and `ui_launch.rs`, `crates/daemon/ryeos-app/src/state_store/tests/workspace_release_tests.rs` and `crates/daemon/ryeos-app/src/execution_history_reset.rs`, the tests module of `crates/kernel/lillux/src/network.rs`, `crates/daemon/ryeos-app/src/process.rs` (tests module) and `crates/kernel/lillux/tests` (`attachment_process.rs`,
`process_primitives.rs`) and the sleeps in `crates/kernel/lillux/src/exec.rs`, and `crates/daemon/ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs`, and, for piece 8, the files directly under `crates/bin/daemon/tests`, not its subfolders (`handoff_crash_recovery_e2e.rs` is piece 7). For piece 12, the other subfolders of `crates/bin/daemon/tests` (`authority`, `bundle_runtime`, `common`, `directive_context`, `directive_provider`, `graph`, `node_misc`, `project`, `publication`, `streams`; each sleep read with its loop or bound). For piece 10, `launch/` and `directive_runs/` under it (every `sleep(` site there). Not yet swept: every other file with a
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
| ryeos-ui/tests/session/ui_launch.rs:115-141 | 1 ms token lifetimes then a 5 ms or 10 ms sleep | safe | lower bounds on an expiry |
| ryeos-ui/tests/session/ui_stream_policy.rs:252-268, 376, 443, 519 | `drain`: frames until the stream is quiet for 400 ms or ends | safe | used where every event is published before or while the drain is already receiving; the stream was opened before the publishes |
| ryeos-ui/tests/session/ui_stream_policy.rs:583, 635, 665 (now removed) | drain task spawned, 100 ms sleep, then the publishes; `drain`'s first wait was the same 400 ms | fixed | a stall over 300 ms between spawn and publish returned an empty drain; these tests use `drain_after_first`, which waits up to 30 s for the first frame or the end and applies the 400 ms quiet window only after it; the sleeps are gone |
| ryeos-ui/tests/session/ui_stream_policy.rs:715-735 | standing interval 50 ms; `next_frame` waits 5 s | safe | observation wait bounded at 5 s; the 50 ms interval is the thing under test and only shortens the wait |
| ryeos-ui/tests/session/ui_stream_policy.rs:808, 827 | `advance_clock_for_test` by two hours | safe | a test clock; no wall time |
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
| bin/daemon/tests/handoff_crash_recovery_e2e.rs:5482-5509 | up to three respawns, each followed by a 15 s idle dwell for the target's startup recovery to finish, stopping at the first one that reads the session `terminal` | safe | bounded and named: the loop stops as soon as the projection reads terminal, and if three starts in a row do not get there the `ensure!` after it fails naming the unfinished startup recovery and the `STARTUP_RECOVERY_TRIES` x `STARTUP_RECOVERY_DWELL` it was given, not the replay |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:310-311 | the shared policy's pre-auth deadline was 400 ms, now 30 s | fixed | a stalled runner could expire a place a test meant to keep; the deadline test sets 400 ms itself (l.520) |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:520-530 | silent socket closed at a 400 ms pre-auth deadline | safe | waits for the close by observation (10 s read bound); a stall only delays it |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:637-651 | idle deadline 300 ms, then the close is awaited | safe | the reply is already queued before the idle close; the close is read with a 10 s bound |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:802-835 | guest resume test: idle 400 ms with a 900 ms sleep, now idle 2 s and the close observed through the slot occupancy (30 s bound) | fixed | the early exchanges no longer race a 400 ms idle close; no sleep stands for the close |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:934-960 | exchange deadline 800 ms against a 3 s owner delay; elapsed bound 2.5 s now 4.5 s | fixed | the ambiguous outcome is the proof (a late reply would be a success); the bound stays under the 5 s read bound |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:986-1006 | 20 ms deadline inside the redial wait; elapsed bound 500 ms now 5 s | fixed | the "waiting to redial" message is the proof; the bound only rules out a hang |
| ryeos-api/src/routes/response_modes/channel_stream_mode_tests.rs:277, 420-427 | owner exchange delay (3 s test only); 10 ms polls of the slot occupancy for 2 s | safe | a delay the test asks for; an observation wait |
| bin/daemon/tests/stub_probes_e2e.rs (whole file) | substrate probes that print timings; 9 sleeps and many `Instant` reads | safe | every test is `#[ignore = "measurement"]` and asserts nothing about elapsed time; polls end at 180 to 300 s deadlines |
| bin/daemon/tests/directive_crash_recovery_e2e.rs:490, 520, 555, 1685, 1748, 1765, 2036, 2094 | 50 and 100 ms polls under 45 s to 120 s deadlines | safe | observation waits; the 5 s and 60 s `timeout`s wrap child exits |
| bin/daemon/tests/scheduler_authority_e2e.rs:89, 313, 510, 788 | 200 and 250 ms polls under 30 s and 45 s deadlines | safe | observation waits |
| bin/daemon/tests/scheduler_authority_e2e.rs:410, 559 | 1.1 s sleep so a grant's second-resolution stamp differs | safe | a lower bound; a stall only lengthens it |
| bin/daemon/tests/scheduler_authority_e2e.rs:673 | 7 s sleep, then no fire may exist after a revocation | safe | a negative check a stall can only make pass |
| bin/daemon/tests/external_adapter/external_adapter_restart_e2e.rs:1560, 2141, 2344, 2629, 3341, 3607 | 100 and 250 ms polls for a terminal root under 90 to 330 s timeouts | safe | observation waits |
| bin/daemon/tests/external_adapter/external_adapter_restart_e2e.rs:288, 336 | fixture TLS connection serve bound 10 s, client TLS connect bound 5 s; now 30 s each | fixed | upper bounds on a handshake under shard load |
| bin/daemon/tests/session_secret_delivery_e2e.rs:647, 740, 835, 1120, 1212 | 100 and 250 ms polls, 240 to 300 attempts (60 to 30 s) | safe | observation waits |
| bin/daemon/tests/claude_code_worker_follow_e2e.rs:478, 511, 1337, 1375, 1397 | 200 ms to 2 s polls under 60 to 150 s deadlines | safe | observation waits |
| bin/daemon/tests/graph_crash_recovery_e2e.rs:135, 168, 375, 584 | 50 and 100 ms polls under 30 to 60 s deadlines | safe | observation waits |
| bin/daemon/tests/launch_trust_scheduler_e2e.rs:140, 161, 296 | 200 ms polls under 10 to 60 s deadlines; the 10 s one (l.148) is now 30 s | fixed | the dispatch-failure log line wait was a 10 s upper bound on a scheduler's progress |
| bin/daemon/tests/detached_birth_refusal_e2e.rs:198, 259, 285 | polls under 60 and 120 s deadlines; a 5 s sleep before checking no child was born | safe | the sleep is a negative check a stall can only make pass |
| bin/daemon/tests/resume_grant_revoked_e2e.rs, live_root_resume_e2e.rs, job_memory_limit_e2e.rs, execution_history_reset_scheduler_e2e.rs, directive_compaction_crash_e2e.rs, project_schedule_deploy_e2e.rs, leased_session_startup_e2e.rs (their sleeps) | 50 ms to 2 s polls under 30 to 240 s deadlines | safe | observation waits; the asserted bounds are 60 s and 120 s |
| bin/daemon/tests/directive_runs/directive_runtime_e2e.rs:655-664 | wait for a listed thread: 40 polls of 50 ms (2 s), now 600 (30 s) | fixed | a 2 s upper bound on a daemon's listing |
| bin/daemon/tests/directive_runs/directive_runtime_e2e.rs:954-966, 2363-2373 | `poll_thread` and the rebind first-thread wait: 120 polls of 100 ms, now 300 | fixed | 12 s upper bounds on progress |
| bin/daemon/tests/directive_runs/directive_runtime_e2e.rs:2151, 2535, 2811, 2957, 2997, 3302 | 100 to 500 ms polls under 30 s to 60 s bounds; `QUIET` is a lower-bound quiet window | safe | observation waits and a lower bound |
| bin/daemon/tests/launch/cancel_follow_e2e.rs:450 | the cancelled run's processes are gone: was 10 s, now the cancellation grace (5 s, `ryeos_engine::contracts::DEFAULT_CANCELLATION_GRACE_SECS`, the one the tool cancel path reads) plus 10 s | fixed | tied to the cancel's own kill: a bound much past the grace would also pass if something else (a reconciler sweep, a lease, a supervisor) removed the processes later; the failure message prints the bound |
| bin/daemon/tests/launch/cancel_follow_e2e.rs:467 | every thread settles after the cancel: was 20 s, now 30 s | fixed | an upper bound on settlement under load; it waits on thread rows, not on a kill |
| bin/daemon/tests/launch/cancel_running_tool_e2e.rs:408-418 | the cancelled tool and its child exit: was 15 s, now the cancellation grace (5 s, `DEFAULT_CANCELLATION_GRACE_SECS`) plus 10 s, the same 15 s | fixed | kept tied to the cancel's own kill, as above; the message prints the bound (it said 15s whatever the bound) |
| bin/daemon/tests/launch/cancel_running_tool_e2e.rs:216, 392, 424 | polls under 30 to 60 s bounds | safe | observation waits |
| bin/daemon/tests/launch/vault_provider_narrow_e2e.rs:661, 712, 757 | pid appears, exec, outcome: 15 s each, now 30 s | fixed | upper bounds on processes under load |
| bin/daemon/tests/launch/ (codex_session, launch_refusal, capability_provider, worker_session_on_pushed_head, live_project_sourced_runtime; other vault_provider_narrow sleeps) | 50 ms to 500 ms polls under 60 to 120 s bounds or 60 s `for` loops | safe | observation waits |
| bin/daemon/tests/directive_runs/ (directive_pushed_head, delegate, finish_check, plan_tool, issued_attempt_kill, restart_resume_retry, run_deadline) | 20 ms to 500 ms polls under 60 to 120 s bounds | safe | observation waits |
| bin/daemon/tests/directive_runs/restart_resume_retry_e2e.rs:185 | 3 s dwell so a stream's fragments are recorded before a kill | safe | a lower bound; more time only records more |
| bin/daemon/tests/directive_runs/run_deadline_e2e.rs:691, 696, 708 | 8 s dwell before killing the node (run timeout 40 s), stay down until 50 s, 3 s dwell then no model call | safe | the first leaves 32 s of margin; the others are lower bounds or a negative check |
| bin/daemon/tests/bundle_runtime/runtime_e2e.rs:1271, 1394 | wait for the subject thread to be listed: 20 polls of 50 ms (1 s), now 600 (30 s) | fixed | a 1 s upper bound on a daemon's listing |
| bin/daemon/tests/bundle_runtime/runtime_e2e.rs:749-771, 810-820 | fixture marker, process attachment and rotated-failure projection: 10 s and 5 s, now 30 s | fixed | upper bounds on progress under load |
| bin/daemon/tests/node_misc/scheduler_e2e.rs:516, 575, 669, 763, 997, 1041, 1108, 1191, 1269, 1335, 1459 | waits for a scheduled fire to be recorded: 8 to 20 s, now 30 s | fixed | upper bounds on the scheduler's own clock under load; each poll returns as soon as the fire appears |
| bin/daemon/tests/node_misc/scheduler_e2e.rs:674, 1139, 1065-1068 | 8 s and 3 s dwells, then no further fire; three 3 s observation windows | safe | negative checks; a stall only lengthens them |
| bin/daemon/tests/node_misc/item_revisions_e2e.rs:601-607 | announced revision after a restart: 50 polls of 200 ms (10 s), now 150 (30 s) | fixed | an upper bound on a node's start and announcement |
| bin/daemon/tests/publication/handler_route_http_e2e.rs:335-342 | request workspace removed: 100 polls of 100 ms (10 s), now 300 | fixed | an upper bound on a release after a response |
| bin/daemon/tests/streams/ui_live_rebind_e2e.rs:515-522 | wait for hints: 100 polls of 200 ms (20 s), now 150 (30 s) | fixed | an upper bound on a stream's delivery; the callers assert the count |
| bin/daemon/tests/streams/ui_live_rebind_e2e.rs:867, publication/service_window_status_e2e.rs:93 | 1.5 s dwell then no hint; 2.1 s dwell so the window's seconds count has moved | safe | a negative check; a lower bound |
| bin/daemon/tests/authority/, bundle_runtime/bundle_staging_apply_e2e.rs, common/ (fanout_budget, stub_rig), directive_context/, directive_provider/, graph/, node_misc/ (pinned_advance_head, threads_tree_read), project/, publication/ (the other files) | 10 ms to 500 ms polls under 30 to 240 s bounds; 2 s and 3 s dwells before a negative check | safe | observation waits and negative checks |
| ryeos-app/src/process.rs:3000-3040 | `graceful_kill_with_reaped_leader_and_live_group_fails_closed`: waited 10 s of 5 ms polls for the PID file to exist, then read it | fixed | the shell creates the file before `printf` writes the PID, so existing was not written (next's push run 49134530241); now waits up to 30 s for a PID that parses and fails with the path if none appears |
| bin/daemon/tests/directive_provider/directive_context_pin_e2e.rs:159-190 | `wait_chain_settled`: 300 s for a chain of 60 sequential `bulk` tool calls | fixed | the chain's own length plus load: ten quiet-runner runs (49218745583) settled in 268 s to 282 s, and in the shared 876-test shard of gate 49235465294 the two chain tests took 637 s and 666 s, so 300 s was red under load (next's push run 49143421564). Now 900 s (about 35% over the worst seen), returning as soon as the chain settles, and it prints the elapsed time and the bound |
