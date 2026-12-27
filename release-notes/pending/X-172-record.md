## An install can record the ryeosd it carries

`ryeos binaries record --prefix <dir> --signing-key <file> --fingerprint <hex>` hashes `<prefix>/bin/ryeosd` and writes `<prefix>/share/ryeos/binaries.yaml`, signed with the key that signs the install's bundles. Node code gains one resolver that opens `ryeosd`, hashes the open file, and returns it only when the signed record states that digest; its refusals are `ryeosd_missing`, `ryeosd_record_missing`, `ryeosd_record_unverified` and `ryeosd_digest_mismatch`. Nothing starts from the record yet, and no install path writes it yet.
