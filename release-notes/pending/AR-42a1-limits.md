## Publication limits an owner could want different are node policy fields

The publication policy section is now schema 3 and requires `max_stored` (most publications the store holds, live and retired), `retired_report_days` (how long the capability report lists a retired publication) and `clock_skew_secs` (how far a record's creation time may differ from the node's clock); a policy that omits one refuses to load. The fixed 180-day ceiling on `max_lifetime_days` is gone: the policy's own value is the only bound. The 256-publication cap, the 30-day report window and the 300-second clock allowance are the values every shipped profile now carries, and changing one changes the next publish with no rebuild. The per-request read bounds and the frozen-manifest bounds stay in code: a puller with no node policy applies them before it trusts anything, and a reason sits beside each.

Detector: D4
Operator steps:
- Reset the policy generation; the cut entry for the section gives the command.

## Cuts

### node-policy section publication.rs schema 3

The `publication` section is at schema 3 and requires three new fields (`max_stored`, `retired_report_days`, `clock_skew_secs`); a stored schema 2 section is refused by number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- Run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root): the reset returns the publication section to this release's profile values.
- A node that changed its publication values copies its own into the three new fields afterwards.
