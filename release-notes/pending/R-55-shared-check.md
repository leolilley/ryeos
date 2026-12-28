## One judgement says which policy section a release needs and the node lacks

`ryeos-node` gains one function, `judge_installed_sections`, that names the mandatory sections a release's shipped profile carries and the node's installed generation lacks, and one refusal detail, `sections_missing_detail`, that `ryeos node doctor` and `ryeos node upgrade` now print. The code (`node_policy_section_missing`), the sections named and the cure are unchanged for them. A consumer's bundle-set update will call the same function before it fetches bundles once a published set carries the profile; that wiring is not in this change.

Detector: none: no stored record changes
Operator steps:
- Nothing to do.
