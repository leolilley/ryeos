## One rule says which absent policy section refuses

The rule for which absent policy sections refuse is now one function, `mandatory_sections_absent`, beside the node policy table: of the sections a release names, those the node does not hold that are mandatory (a section the table registers with a stated absence is optional; one the table does not register is mandatory). The policy generation loader, which is how `ryeos node upgrade` and `ryeos node doctor` judge a generation, applies it to its own table's section names, exactly as before. `judge_installed_sections` in `ryeos-node` applies it to a shipped profile's section names, for a consumer's bundle-set update that will check a release's profile before it fetches bundles; that wiring is not in this change. The refusal's printed detail (code `node_policy_section_missing`, the sections and the cure) is built in one place, `sections_missing_detail`, which the doctor and upgrade refusal now call. No refusal an operator sees changes.

Detector: none: no stored record changes
Operator steps:
- Nothing to do.
