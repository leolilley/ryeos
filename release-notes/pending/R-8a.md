## A catalog upload or publish from an unlisted key answers its own code

A call to `bundle-catalog/upload` or `bundle-catalog/publish` used to fail for every caller, listed or not, with a plain server error, because the caller's principal (written `fp:<digest>`) was checked against a list of bare digests and refused as malformed. A listed key's upload and publish now work, and a key the catalog's policy does not list answers `catalog_uploader_not_authorized` with status 403, and an upload or publish to a frozen catalog answers `catalog_namespace_frozen` with status 409; the same two codes come from every caller of the check, including the release paths and the check that a publication's recorded policy binding still holds (it answered a plain error for a frozen catalog). The uploader list stays policy data of the node's signed `bundle_publication` section, not authority: invoking the services is still decided by their declared capabilities. Nothing stored changes.

Detector: none: a catalog upload or publish that answered a plain server error now succeeds for a listed key and carries a code and a status for any other
Operator steps:
- None.
