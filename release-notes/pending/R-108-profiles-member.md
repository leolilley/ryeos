## Every bundle set carries the release's node profiles as one data-only member

The `node-profiles` bundle holds the shipped node init profiles (copied at publish time from the one authored source, so there are never two files to keep) and registers no item. Every distribution set and every init profile's `exact_bundles` names it, so every node's inventory gains one data-only bundle. Composing a bundle set without it is refused with `bundle_release_set_profiles_missing`, in both the first-set and the successor compose steps. Nothing reads the member yet; a node's behaviour is unchanged. A node set up before this release has no `node-profiles` bundle: nothing on start or in `ryeos node doctor` compares its installed inventory with the profile, so it keeps running, and it gets the member with its next set update or a fresh `ryeos init`.

Detector: a node's installed bundle list lacks `node-profiles`
Operator steps:
- Nothing to do; the next set update installs it.
