## The first holder's top-up works on a node set up before the authority log

A node set up before ryeos kept an authority log has no log head to take its window from, so the first holder's `ryeos init --confirm-first-holder-scope-additions <digest>` was refused with `authority_log_window_unknown` and nothing was written. The top-up now reads the log's retention window from the node's policy and its entry starts the log. A policy that does not load or declares no window still refuses with the same typed code; no default window is built in.

Detector: `authority_log_window_unknown` from `ryeos init --confirm-first-holder-scope-additions`
Operator steps:
- None.
