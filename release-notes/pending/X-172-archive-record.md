## The node archive carries the signed record of its ryeosd

The release build's node-binaries archive now holds `share/ryeos/binaries.yaml`, the record of the `ryeosd` it carries, signed by the key that signs the release's bundles in the same build; the archive build fails without it. `ryeos-install.sh` copies the record to `<prefix>/share/ryeos/binaries.yaml` beside the bundles and refuses, before it writes anything, a node archive that has none. Nothing yet refuses to start a `ryeosd` the record does not name; that follows once every install path ships the record.
