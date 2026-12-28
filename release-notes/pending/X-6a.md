## A bad /public-key answer from a remote is refused with one typed code

A remote whose `/public-key` answer is missing a field, or carries an empty or invalid one (the signing key, its fingerprint, the principal, the site id or the vault fingerprint), is now refused by `ryeos remote configure` and `ryeos remote status` with the code `remote_public_key_invalid` (status 502), whose text names the field. Before, the refusal was an untyped error. A failed connect or read keeps its own error. Nothing is cut: an answer that was refused is still refused.

Detector: a script that matched the old untyped error text of a `remote configure` or `remote status` against a faulty peer now sees `remote_public_key_invalid`.

Operator steps:
- Match on the code `remote_public_key_invalid`, not on the old error text.
