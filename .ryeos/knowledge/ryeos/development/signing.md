<!-- ryeos:signed:2026-12-21T13:54:44Z:a50513868846d6f0a414cf1044723b44cb342156b653547979ef9b025b4f5773:ed25519.UxcMEfYRm4MRcqQrB/4xfnYV/LRCSDH7yz7YVigmK6D2gKCbtSjGkv7j0tzNwxV4eX8/lbn76n6XlqwRClB7CQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/development"
name: "signing"
title: "Signing Rules"
description: "Short rules for bundle signing, project item signing, keys, and recovery"
entry_type: reference
version: "1.3.0"
```

# Signing Rules

## Bundle rule

Sign bundles as bundles. Do not try to fix one bundle YAML or one staged binary
by hand.

```bash
./scripts/populate-bundles.sh \
  --key .dev-keys/PUBLISHER_DEV.pem \
  --owner "RyeOS Development" \
  --all
```

This builds release binaries, stages them into bundle bin trees, signs all
signable bundle items, rebuilds CAS manifests, and emits `PUBLISHER_TRUST.toml`.
`--all` is required (or `--crates "<crate ...>"` to rebuild a subset, `--jobs N`
to cap parallelism) — populate refuses to rebuild the full set implicitly.

Run it after:

- editing YAML under `bundles/`;
- changing Rust that affects bundled binaries;
- a fresh checkout, because bundle bins/CAS are derived;
- any `hash mismatch` or stale manifest failure.

## Init profiles

An init profile (`.ryeos/node/init/profiles/<name>.yaml` under an init source
directory) is signed by the publisher whose key `ryeos init` pins, and init
verifies it before it trusts anything the profile names. A consumer that ships
its own bundle and profile signs the profile with its own publisher key:

```bash
ryeos bundle profile-sign <source>/.ryeos/node/init/profiles/<name>.yaml <publisher.pem>
```

The profile is parsed and validated first, so a malformed one is refused
rather than signed. Without the key file argument the app root's operator signing key
signs. An unchanged profile signed again by the same key is left untouched.
The key path is read and never printed.

## Dev key

Use only the checked-in dev publisher key for dev bundles:

```text
.dev-keys/PUBLISHER_DEV.pem
.dev-keys/PUBLISHER_DEV_TRUST.toml
```

Dev fingerprint:

```text
741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
```

The private key is public and tracked in git: it signs development bundles
only and carries no authority anywhere else. `RYEOS_DEV_KEY` overrides the
path for `sign-dev.sh` (default `.dev-keys/PUBLISHER_DEV.pem`).

`sign-dev.sh --check` signs nothing. It exits 0 only when the key file exists,
parses as an Ed25519 key and its fingerprint equals the one in
`PUBLISHER_DEV_TRUST.toml`; otherwise it exits 1 with one line saying which of
the three failed, and prints no key material. The Static repository policy job
runs it and its test (`test-sign-dev-check.sh`).

Never trust this key in production. Never use old `--seed 42` instructions for
bundle artifacts; that key is not trusted by the engine test harness.

## What invalidates signatures

Any byte change to signed YAML invalidates its `# ryeos:signed:...` header.
The loader strips the signature line, hashes the body, and verifies the Ed25519
signature against the trust store. A stale header is not reusable.

Quick check:

```bash
head -1 bundles/directive/.ryeos/config/ryeos-runtime/model-providers/zen.yaml
# trailing fingerprint should begin 741a8bc...
```

## Recovery playbook

For stale signatures, stale bundle binaries, stale CAS, or wrong-key signing:

```bash
./scripts/gate.sh --refresh-bundles --no-tests

target/release/ryeos-core-tools bundle-verify bundles/core --registry-root bundles/core
target/release/ryeos-core-tools bundle-verify bundles/graph --registry-root bundles/core
target/release/ryeos-core-tools bundle-verify bundles/knowledge --registry-root bundles/core
target/release/ryeos-core-tools bundle-verify bundles/directive --registry-root bundles/core --registry-root bundles/knowledge --registry-root bundles/graph
```

Then reinitialize the system space you are actually using:

```bash
target/release/ryeos init \
  --source bundles \
  --trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml
```

If that system space has a running daemon, restart it around init.

## Project item signing

### Repository-local development bundle

This repository's root `.ryeos/` is the RyeOS development bundle, not an ordinary
operator-authored end-user project. Its authored items use the deliberately
public development publisher fixture, as specified in
`source-local-bundle-development.md`. Sign selected edited items in place:

```bash
.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh .ryeos/knowledge/ryeos/development/<entry>.md
```

This existing source-authoring entry does not need an installed node, runtime
history reset, operator key or vault. Do not route these publisher-owned items
through an unrelated installed operator merely because they live under a
project `.ryeos/` directory. Source ownership selects the signer. Validate the
result through normal resolution/admission; the fixture grants no operational
authority. It is not a substitute for private project signing or combined
`bundles/` payload publication. Never publish the entire live checkout through
a whole-directory bundle exchange; use the detached-tree procedure described
by the source-local development knowledge.

### Ordinary operator-authored projects

Project `.ryeos/` items are different from bundle items. They are signed with the
operator/user key, not the publisher key.

```bash
ryeos sign knowledge:my/entry
ryeos sign 'tool:agent-kiwi/*'
ryeos sign 'node:routes/*'
```

Use this for project knowledge/directive/tool/node files. The `sign` verb takes
canonical refs, and it accepts `*`/`?` globs in the bare-id part for batch
project signing. Quote globs so the shell does not expand them. Use
`populate-bundles.sh` for `bundles/`.

A file **path** under the project `.ryeos/` also works — `sign` resolves it to its
single canonical ref and signs that, so you can sign the file you just edited
without retyping the ref:

```bash
ryeos sign .ryeos/graphs/foo/bar.yaml      # == ryeos sign graph:foo/bar
```

Signing a graph-shaped file as a `tool:` (e.g. one under `.ryeos/tools/**/graphs/`,
which resolves as `tool:` not `graph:`) now emits a warning pointing at the
canonical `.ryeos/graphs/` location.

## Authorized-key scopes

`authorize-client` writes one authorized-key file per fingerprint and, by
default, **replaces** its scope set (the result reports dropped scopes). To add scopes
without losing existing ones, pass `--merge-scopes` (it unions with the file's
current scopes):

```bash
ryeos authorize-client --public-key <b64> --scopes <a,b> --merge-scopes
```

Normal CLI use dispatches to the node-owned `identity/authorize-client`
service, online or standalone against existing node state. It requires the
exact configured local operator and reuses the canonical locked grant writer
with the node's retained identity and configured authorization directory.
There is no worker Tool for this operation and no key mount into a subprocess.
The external core-tools entry remains only for explicit host bootstrap; it
shares request validation and the same writer, not a second grant protocol.
Remote-principal grants require an exact origin site and reject wildcards.
Existing remote-node grants are maintained with
`--remote-node-origin-site-id`; this preserves the admitted node's principal
class while reconciling its exact scopes through the same locked writer.
Class/origin conversion still needs explicit stopped-node authority; ordinary
same-class scope merging does not convert or copy any identity.

## Do not do these

- Do not manually copy `target/release/ryeos-core-tools` or another binary into
  `bundles/*/.ryeos/bin/<triple>/` as a fix.
- Do not edit signed YAML and leave the old signature header.
- Do not add hardcoded trust bypasses, raw YAML fallbacks, or registry shortcuts
  to avoid signing errors.
- Do not verify source bundles without `--registry-root`; installed
  registrations may point at stale bundle copies.
