## An external tool starts when its caller holds more than the qualifying key did

When an external tool starts, the node re-verifies the guest runtime's qualification. That check compared the caller's scopes to the scopes the qualifying verifier launch was sealed with and required them to be identical, so a caller holding more than the key that qualified the runtime was refused at the tool's run step. The check now requires the caller to be the sealed principal and to hold every sealed scope, and narrows the caller's context to exactly the sealed scopes before the existing equality check. Another principal, or a caller missing a sealed scope, is still refused.

Detector: none: only a refusal that no longer fires for a caller holding more than the sealed scopes; no stored record changes
Operator steps:
- Nothing to do.
