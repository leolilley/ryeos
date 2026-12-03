<!-- ryeos:signed:2026-12-03T23:39:56Z:c322e51111589e108e965f12b8d9daf467c6df408d2e7868d283ed0c6c00e7c3:S6QIczyuufc/RJW+SLjWsjRgcs64M+5sqhNifq55F8a1tMWxaNeD4BESzY10CHOIyMcPm5jEB14gs21W4ReiAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node
tags: [node, backup, restore, credentials, rotation, recovery-key, doctor]
version: "1.0.0"
description: >
  Back up, verify, restore and rotate a node's credentials: the recovery
  key, the signed backup, the revocations export, the restore receipt and
  the stated limits.
---

# Credential backup, restore and rotation

A node's credentials are its grants and revocation tombstones, delegations,
grant-use ledger, signer registry, key links, principal records and pins, and
its vault store and keys. Every command below runs against a stopped node
unless it says otherwise. The node never holds the recovery key.

## Back up

1. Create the recovery key anywhere outside the app root:
   `ryeos node backup recovery-key create --out <file>`. It prints the public
   half. Keep the file off the node.
2. Write the backup: `ryeos node backup create --recipient <public half> --out <file>`.
   Every private key is sealed to the recovery key; none is written in
   plaintext. A key the node does not hold is recorded as absent, never
   invented.
3. Check it offline: `ryeos node backup verify <file> --node fp:<fingerprint>`.
   Without `--node` only internal consistency is proved, and the output says
   so. Add `--recovery-key <file>` to open every sealed file in memory.
4. On a live node, `ryeos node authorization export-revocations --out <file>`
   writes a node-signed export of every revocation the node holds, from
   finished files only.

## Restore

`ryeos node backup restore <file> --node fp:<fingerprint> --recovery-key <file>`
runs on a stopped node that has no node key, or the backup's own node key.
`--node` is required and is never read from the backup. Every file verifies
against the pinned node before anything is written.

- Each `--revocations <export>` is applied before any grant, so a grant
  revoked after the backup stays revoked. A node that holds no credentials of
  its own needs an export or `--without-revocations-export`, which the
  receipt records.
- Restore adds and revokes and never un-issues: grants and revocations already
  on the node are kept, the longest signer chain wins, and a fork is refused.
- It writes a node-signed receipt and one ledger entry, so no request signed
  before the restore applies after it.
- If it stops part-way the node refuses to start; run it again with the same
  files and it finishes.

## Rotate

`ryeos node credentials rotate` rotates the vault keypair, the operator key and
the authoring key under one journal, one step at a time. After an interruption
the same command resumes after the last finished step. A key the node does not
hold, such as an operator key supplied from outside the volume, is skipped and
named in the receipt. The node key is not rotated here.

## Doctor

The `credentials` row fails on an unfinished restore or rotation, reports the
last restore and the last rotation, and warns when the restore recorded absent
keys. It also warns when the backup used by the last restore was older than
the policy's `authorization.restored_backup_warn_after_secs` (7 days in the
shipped profiles): supply a revocations export to the restore, or revoke and
re-grant.

## Stated limits

- Restoring on a second host while the original node runs gives two nodes with
  one identity, and nothing detects it.
- The vault reverts to the values in the backup.
