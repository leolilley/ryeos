## The session runner starts only a program whose digest the worker item names

A worker that runs a file through the session runner (`ryeos-session-exec`), as the two local-inference workers do, now names that file's sha256 in its signed environment as `RYEOS_SESSION_EXEC_TARGET_SHA256`. The node refuses to admit such a worker unless the file is a member of one of its pinned content trees and the tree's manifest records the same digest. The session runner opens the file, checks its bytes against the digest and starts that same open file; a missing or wrong digest is refused with a typed code (`session_exec_target_unpinned` and `session_exec_target_digest_mismatch` at admission, `program_pin_missing` and `program_digest_mismatch` from the runner) and nothing is started. The runner removes the variable before it starts the file, so the program does not inherit it. A file in a project's workspace that is not part of a pinned content tree can no longer be started this way. No worker we ship does that.

Detector: an installed local-inference bundle from before this release has a worker item with no `RYEOS_SESSION_EXEC_TARGET_SHA256` in its `config.env`; starting a session with it is refused with `session_exec_target_unpinned`.
Operator steps:
- Update the local-inference bundle to this release's version.
