<!-- ryeos:signed:2026-12-18T16:24:29Z:4ce719eaf81078c99f5fcf74f9780d80315bb50cceb26bdca1f344f4976d40c8:ed25519.Ipdiy7BbzMO1jrATQUNOs94DhVT1ZiM17y9qHAsmokSUHJyi3PHL/1F5GsJHckK3Nka7oVYC952Vc2XqtLGbBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
# RyeOS Claude Code

Provider data for hosting Claude Code through RyeOS's generic
structured-session bridge. The bridge is Core-owned; this bundle holds the
adapter binary's contract: the signed workers, the schema-13 profile and its
route and notification schemas, the bounded-turn worker executions, the worker
environments and a credential-profile command.

**Status: real worker driver.** The adapter (`crates/tools/claude-code-adapter`)
speaks the bridge's stdio wire and drives the Claude Code CLI: one
`claude -p --output-format stream-json` process per turn, under strict
configuration, resuming the upstream session for later turns. Claude Code's own
executable (version 2.1.332, linux-x64) is pinned by digest: each environment
declares the activated `claude-code` tree, and the activation recipes under
`.ryeos/config/claude-code/activation/` fetch the vendor's archive and verify it
(see the runbook).

## Layout

| Path | Content |
|---|---|
| `.ryeos/workers/claude-code/hosted.yaml`, `trusted-hosted.yaml` | `@subprocess` workers over the bridge; the executable is this bundle's own `bin:claude-code-adapter`, captured at admission and mounted in the execution runtime |
| `.ryeos/workers/claude-code/lib/hosted/structured-session.profile.json` | schema-13 `stdio_jsonrpc` profile |
| `.ryeos/workers/claude-code/lib/hosted/schema/` | one JSON schema per route request, response and notification |
| `.ryeos/workers/claude-code/lib/hosted/settings.baseline.json` | the baseline written to `$CLAUDE_CONFIG_DIR/settings.json` |
| `.ryeos/worker-executions/claude-code/` | `bounded-turn` (read-write), `bounded-turn-read-only`, `bounded-turn-recovery`, `bounded-turn-continue` (resumes a completed predecessor named by `continue_from`) |
| `.ryeos/config/claude-code/activation/` | one `ryeos.external_content_activation.v3` recipe per environment: the pinned archive, its member digests and the `bin/claude` tree |
| `.ryeos/config/claude-code/environments/` | `ryeos.worker_environment.v7` for each worker and auth path: a model key and gateway address, or a Claude subscription token, delivered as secrets |
| `.ryeos/knowledge/claude-code/hosted-activation.md` | operator runbook |
| `test_contract.py` | authored-contract checks |

## Wire

Requests are `{id, method, params}` with integer ids, responses are
`{id, result|error}`, notifications are `{method, params}`; one object per
line.

Routes (id, upstream method, route sets):

- `session.start` (`session/start`, `session`) and `session.start_read_only`
  (`session/start_read_only`, `read_only`): bind a new session, fixing the
  access posture the adapter enforces.
- `turn.start` (`turn/start`), `turn.interrupt` (`turn/interrupt`).
- `session.resume` (`session/resume`) and `session.read` (`session/read`),
  runtime-only, for crash recovery.

Notifications: `turn/started` (idle to turn_running with the `turn_id` the
bridge minted when it admitted `turn.start`; the adapter's own id rides beside
it as `upstream_turn_id`), `turn/completed` (turn_running to idle with that
minted id as `completed_turn_id`, a status and a
durable `result` of text, structured output and usage), and `turn/progress`
(validated, not retained).

## Test-only stub driver

A build with the adapter's `stub-driver` feature (the test bundle refresh only)
answers turns from `turn_start_payload.stub` instead of running Claude Code:
`duration_ms`, `outcome` (`completed`, `crash`, `interrupt`), `text`,
`progress_events`, `structured_output`. A default build refuses the `stub`
field. See the runbook.

## Providers

Provider names appear only in this bundle and the adapter crate. Redistribution
terms for the Claude Code executable must be settled before any archive of it is
published or pinned.
