## Every keyless route is held to limits the node's policy names

A route with no key (`auth: none`) is now served only when the node's `public_routes` policy names its id with its limits: `concurrent_max`, the requests it may work on at once, and `daily_bytes`, the bytes it may send in a rolling 24 hours, where `null` means no limit and `0` means none. Both fields are required. A keyless route the policy does not name is set aside when the node boots, answers 404, and is listed with the code `public_route_limits_missing` in the skipped routes `service:system/routes` returns and in the `public_routes` row of `ryeos node doctor`; installing a bundle with such a route is refused with the same code, naming the routes. Past `concurrent_max` a request is answered `503` `public_route_concurrency_exceeded`, with the limit in the answer (this replaces `public_route_busy`). The `public: true` route marker is gone: every keyless route is bounded, so a route item that still carries the marker is refused as an unknown field.

Every shipped profile names the keyless routes of the bundles it installs, each with no byte limit and the concurrency its route file already stated (health and public key 256, admission claim 16, the external-execution channel stream 64, and with the UI, the UI page and files 256 and UI launch 64), so nothing a visitor sees changes.

Detector: D4
Operator steps:
- Reset the policy generation; the cut entry for the section gives the command.
- A node that serves the `ryeos-public` page, or a keyless route of its own, names each such route in `public_routes` with `ryeos node policy-apply` after the reset.
- A bundle of your own whose route item says `public: true`: remove the line and sign the item again.

## Cuts

### node-policy section public_routes.rs schema 2

The `public_routes` section is at schema 2: every keyless route needs an entry, and `daily_bytes` is required and may be `null`. A stored schema 1 section is refused by number, naming the section, the stored number and the one this build reads, before its body is parsed.

Detector: D4
Operator steps:
- Run `ryeos node reset policy-generation` (the refusal prints the command with the node's own app root): the reset returns the section to this release's profile values, which name the profile's keyless routes.
- A node that named the public page's routes copies its own entries back afterwards, with `daily_bytes` as it was or `null`.
