## One check of every signer's standing, and one refusal code

A bundle pull, a staged bundle's apply and every install of a bundle now ask the same one question of the node's trust store: may each signer stand behind what it signed now? A publication's publisher must be pinned and neither retired nor revoked, and every signer in the tree is judged by each file's own content hash. An install from a local source, which has no publication manifest, is judged the same way; before this an install of a local source ran no signer check. A refusal now has one code, `publisher_standing_refused`, with the failed check's own code in its text, in brackets (for example `trust_signer_retired`, `publication_publisher_revoked`, `publication_publisher_unpinned`, `signer_revoked`). A pull used to refuse with those checks' own codes (`publication_publisher_unpinned`, `trust_signer_retired`, `publication_publisher_revoked`, or the signer standing code), and an install's tree audit with `bundle_admission_refused`; a program that matches on those codes reads `publisher_standing_refused` now and, if it needs the check, the bracketed code in the text. The old codes are not accepted.

Detector: D8
Operator steps:
- None.
