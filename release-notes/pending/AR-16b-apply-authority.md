## A node set up before this release must be set up again: apply documents now name the key that signed them

The documents a node writes when it is initialized or changed while stopped (its init completion, plus any capacity reissue, reanchor, policy amendment or accounting reset record) used to say `signed_by: operator`. They now say `signed_by: key`, with the signing key's fingerprint and the digest of the grant it was judged under. A key signs one only when its stored grant holds the offline capability of that operation, judged when the document is made. A key without it is refused `apply_authority_capability_missing`, naming the capability and the key.

At start, a document is checked only for which key signed it, among every key the node's signer registry records. A key retired by a rotation, or revoked since, therefore still verifies what it signed, and revoking a grant leaves the node able to start. An init completion signed by a key must also carry the node's own seal, which the node writes when it installs the completion. A key-signed completion placed on the volume without one is refused `init_completion_unsealed`. A key-signed capacity reissue or reanchor document carries the same seal, and one placed on the volume without it is refused `capacity_document_unsealed`. Running `ryeos init` again on a node is judged like any other act: the key must hold its grant on this node. Capacity documents are no longer checked against an operator succession chain, and capacity operations no longer require the key that initialized the node: the grant decides.

Nothing reads the old form. A node initialized before this release holds an init completion in the old form, so it does not start until it is set up again on a fresh app root. A fresh app root does not keep:

- the node's identity and keys;
- the signer registry;
- grants and admitted keys;
- threads and execution history;
- schedules;
- credential profiles;
- bundle registrations;
- the accounting ledger and capacity history.

Detector: start refuses with `apply_document_old_signer_form`, naming the set-up-again step.

Operator steps: stop the node, keep any exports you need, move the old app root aside, and run `ryeos init` on a fresh app root with the node profile and host class you use. Then admit keys, register schedules and install bundles again.
