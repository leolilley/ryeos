# W-63 note: what the bridge-minted turn id leaves for OpenCode

Read before the build (acceptance 1). Reading only; nothing was run.

## What mints and carries the id

- The structured-session bridge (`crates/tools/structured-session/src/main.rs`) mints one id per turn when it admits a turn-starting route: `RunningTurn::mint()` calls `mint_turn_id()`, which is `turn-` plus 32 lowercase hex digits from the operating-system random source. The worker's wire never supplies it.
- Templates read it at `/bridge/turn_id` (`BRIDGE_TURN_ID_POINTER`), and the worker's own id for the turn, once reported, at `/bridge/upstream_turn_id`. The bridge state is `idle`, `starting` (minted, start edge not yet observed) or `running`.
- The profile compiler refuses a start edge whose `turn_id` field, or an end edge whose `completed_turn_id` field, does not read `/bridge/turn_id`.

## What the OpenCode profile does with it

Profile: `bundles/opencode/.ryeos/workers/opencode/lib/hosted/structured-session.profile.json`.

- Route `turn.start` (`turn_start: true`) and route `turn.interrupt` exist in the `session` route set.
- Notification `session.next.prompted` (durable) records `turn_id` from `/bridge/turn_id`, and while the bridge reads `starting` it emits the state observation `idle` to `turn_running`: this is the turn's start edge.
- Notification `session.idle` (durable, `ends_unstarted_turn: true`) records `turn_id` (optional) and, while the bridge reads `running`, emits the state observation `turn_running` to `idle` with `completed_turn_id` read from `/bridge/turn_id`: this is the end edge, and `result: true`.
- `session.error` and `session.next.text.delta` also carry the turn id per the row; the text delta keeps only a digest (not re-read here beyond the row's own text).
- A turn ended any other way (cancel, worker failure, session closed mid-turn) ends typed through `end_held_turn`, one `turn.failed` event with the minted id and a stable code (`turn_cancelled`, `workload_failed`, `turn_ended_before_start`, `session_failed`, `session_closed_mid_turn`), carrying the end edge only when the start edge already left the bridge.

## What this means for the two-turn test (acceptance 2)

- Each of the two turns gets its own bridge id; a test can assert the two ids differ and that each turn's events and result carry its own id, in order: start edge (`session.next.prompted`), deltas, end edge (`session.idle`).
- The id is minted by the bridge, so a test double for OpenCode's server needs to emit only the OpenCode wire (`sessionID`, `messageID`, the SSE events `session.next.prompted` then `session.idle`), never a turn id.
- Declared recording depth (acceptance 3) is X-125's declared-against-observed check; the note does not decide it.

## Not checked

- Whether OpenCode's own server reports an upstream turn id the profile should record (the profile has no pointer for it today).
- The `session.error` payload shape and the digest in the text delta.
- Whether `bundles/opencode` already has a double the e2e can reuse; the Codex e2e at `crates/bin/daemon/tests/launch/codex_session_e2e.rs:447` is the model.
