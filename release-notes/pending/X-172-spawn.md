## A node can be started from an exact open file

Lillux gains `spawn_pinned_detached`: it starts a child from an executable file the caller already holds open, with the same descriptor-spelled executable and fork custody as `SubordinateProcess::spawn_pinned`, standard input and output null, standard error a file the caller names, and exactly the environment the caller passes. Nothing calls it yet; the daemon start moves onto it with the digest check.

Detector: none: no caller changes.
