# Runtime epoch fragments

The runtime store's schema epoch is derived from this directory at build time
(`src/runtime_epoch.rs`, run by `build.rs`). Nobody edits a number.

- A change that needs a new runtime epoch adds one file,
  `fragments/<slug>.md`, named for the change. It opens with a `---` block of
  a `row:` line and a `summary:` line; the text after it says what the change
  does to the store.
- A release adds `frozen/<N>.txt`, where `N` is the epoch it releases, listing
  the slugs that epoch contains, one per line. Marker numbers have no gaps.
- The epoch is the highest marker number, plus one while any fragment is in no
  marker. The derivation refuses a malformed fragment, a fragment in two
  markers, a marker naming a missing fragment, a gap, and a result outside
  1..=255 (the store holds the epoch in the low 8 bits of its SQLite
  application id; at the switch, 97 values were left).

Between freezes, two branches that each add a fragment both build the same
unfrozen epoch with different schemas. That is by design: a development node
resets on any doubt, so the epoch is not unique to a schema until a freeze.

Adding a fragment or a marker is a release cut: `release-cuts.py` reports it
and the release needs a notes entry.
