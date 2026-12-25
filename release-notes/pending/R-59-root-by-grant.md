## The node's first completion is judged by its signer's grant and the authority log

A node's starting check no longer reads the signer registry to find who signed its completion. A key-signed completion is checked against the signer's current grant file, and both the grant it was signed under and the file now in force must be in the authority log. A completion the node signed after an operator rotation is checked against the rotation's own log entry, which now names the retired key and grant. A node set up before the authority log has no such entries, so it refuses to start with `completion_root_grant_unrecorded` until its first holder re-runs `ryeos init`. That run lists any capabilities the grant lacks, or an empty list that only records the grant, with a digest to confirm. A completion whose signer's grant has since been revoked or ended refuses with `completion_root_signer_unrecorded` until a remaining holder re-runs `ryeos init`.

Detector: `completion_root_grant_unrecorded` or `completion_root_signer_unrecorded` at node start
Operator steps:
- Every node set up before the authority log: stop it, run `ryeos init` as the first holder, then run `ryeos init --confirm-first-holder-scope-additions <digest>` with the digest it shows, then start it.
