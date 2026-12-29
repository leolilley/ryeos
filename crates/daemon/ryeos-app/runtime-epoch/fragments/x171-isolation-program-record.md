---
row: X-171
summary: the runtime store records each program a launch ran with no admitted content identity
---
The runtime store gains `isolation_program_record`: the canonical path of a
program a launch ran with no admitted content identity, its sha256, when it
was recorded, and, once a launch replaced it, when and by which digest. At most
one row per path is open (a unique index), so of two first launches of one path
one digest wins. A store reset starts the record again from the first launch
after it.
