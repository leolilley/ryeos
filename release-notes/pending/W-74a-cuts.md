## Cuts

### kind-schema core/worker_execution

The worker_execution kind schema no longer carries fixed interrupt and follow-up facts, and a kind that reads its acts from each item refuses a stale `supports_interrupt` or `supports_operator_followup` key at load. The acts are the `config.thread_acts` each item signed and each launch sealed; see "A worker execution item declares how its threads take an interrupt, a follow-up and a decline" and "A worker thread's read shows the acts its item signed".

Detector: D3b
Operator steps:
- None beyond "Upgrading an installed node from rc.1": the re-init installs the re-signed bundle.
- A worker_execution item of your own must carry `config.thread_acts` (see the note above) and be re-signed; one without it is refused at load.

