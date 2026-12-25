## The node's first completion is judged by its signer's grant and the authority log

A node's starting check no longer reads the signer registry to find who signed its completion. A key-signed completion is checked against the signer's current grant file, which the authority log must hold. A completion the node signed after an operator rotation records the retired key and where the log holds the rotation, and boot checks that position. Neither reads anything the log's retention drops. The log's retention now also keeps the newest entry of a grant that a top-up or a rotation issued, as it did for a grant issued at genesis, so a topped-up grant stays findable after its entry ages out. A node set up before the authority log has no such entries, so it refuses to start with `completion_root_grant_unrecorded` until its first holder re-runs `ryeos init`. That run lists any capabilities the grant lacks, or an empty list that only records the grant, with a digest to confirm. A completion whose signer's grant has since been revoked or ended refuses with `completion_root_signer_unrecorded` until a remaining holder re-runs `ryeos init`.

Detector: `completion_root_grant_unrecorded` or `completion_root_signer_unrecorded` at node start
Operator steps:
- A node set up before the authority log: stop it, run `ryeos init` signed by a first holder's key, then `ryeos init --confirm-first-holder-scope-additions <digest>` with the digest it shows, then start it.
- On such a node, a first holder re-issues every other holder's grant, remote and delegated grants included, with the ordinary grant-issue act after it starts and before those holders act: their grants are not in the log until then, so anything that names a grant's position refuses.
- A node with no first holder's key left is set up fresh.
- On such a node the launch_trust admission stays ended unless it is set up fresh.
