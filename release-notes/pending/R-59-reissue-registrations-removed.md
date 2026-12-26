## `ryeos node reissue-registrations` and the `node.registrations.reissue` operation are removed

The `ryeos node reissue-registrations` command and the offline operation `node.registrations.reissue` behind it are gone, along with the completion-chain rule that accepted their successor and the first-holder scope `ryeos.offline.node.registrations.reissue`, which no node is given any more. A node whose control directory you renamed to `.ryeos` by hand is moved by `ryeos init`: it reinstalls each bundle, so every registration is signed again at the new path. A bare `ryeos init` on a node set up before the authority log lists what the first holder's grant is missing and changes nothing; `ryeos init --confirm-first-holder-scope-additions <digest>` records the grant and finishes. The `control_directory_superseded` refusal now says to rename the directory and run `ryeos init`. A node that holds the removed scope keeps the grant as it is; the scope names nothing any more. A completion chain never held a link for this operation in a released build, so no chain needs reading back.

Detector: `ryeos node reissue-registrations` in a script or runbook, or `control_directory_superseded` at start
Operator steps:
- Replace `ryeos node reissue-registrations` with `ryeos init`.
- None for a node that was never renamed.
