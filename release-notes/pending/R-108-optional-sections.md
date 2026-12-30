## A node profile lists the policy sections a node may do without

Each shipped node profile gains `optional_sections`, the sections its release gives a value for their absence, derived from the release's own policy table (a test holds every shipped profile to that list). The profile reader accepts the key and refuses an unsorted or repeated list. A node judging a release it has no table for will read this list; nothing reads it yet, and a node's behaviour is unchanged. The profiles are re-signed, so `ryeos node upgrade` shows each profile's digest as changed. An older binary does not read profiles from a published release today, so no node is affected.

Detector: none: no stored record changes
Operator steps:
- Nothing to do.
