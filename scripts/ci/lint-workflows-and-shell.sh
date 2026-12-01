#!/usr/bin/env bash

set -euo pipefail

tool_dir="${1:?usage: lint-workflows-and-shell.sh TOOL_DIRECTORY}"
actionlint="$tool_dir/actionlint"
shellcheck="$tool_dir/shellcheck"

test -x "$actionlint"
test -x "$shellcheck"

# Put the checksum-pinned ShellCheck on PATH so actionlint also checks every
# embedded `run:` block with the same version used for standalone scripts.
PATH="$tool_dir:$PATH" "$actionlint" -color

"$shellcheck" --severity=warning \
    scripts/ci/check-custody-tokens.sh \
    scripts/ci/check-test-support-feature-leak.sh \
    scripts/ci/install-static-linters.sh \
    scripts/ci/lint-workflows-and-shell.sh \
    scripts/ci/pack-bundle-state.sh \
    scripts/ci/prepare-runner.sh \
    scripts/ci/unpack-bundle-state.sh \
    scripts/ci/test-daemon-image-init-policy.sh \
    scripts/ci/test-image-build-cache.sh \
    scripts/ci/test-publisher-trust-policy.sh \
    scripts/release/resolve-version.sh \
    scripts/release/test-resolve-version.sh \
    scripts/release/official-publisher-fingerprint.sh \
    scripts/release/package-bundle-artifact.sh \
    scripts/release/test-package-bundle-artifact.sh \
    scripts/release/verify-bundle-artifact.sh \
    scripts/release/materialize-release-bundles.sh \
    scripts/release/test-materialize-release-bundles.sh \
    scripts/release/prepare-aur.sh \
    scripts/release/test-prepare-aur.sh \
    tests/e2e/container-image/qualify.sh \
    scripts/pkg/bundle-sets.sh \
    scripts/pkg/install-local-direct.sh \
    scripts/pkg/test-ryeos-terminal.sh \
    scripts/lib/ryeos-terminal.sh \
    scripts/gate.sh \
    tests/e2e/configured-remote/qualify.sh \
    tests/e2e/configured-remote/test_qualification.sh \
    .ryeos/tools/ryeos/development/runner-host/lib/apt-update.sh \
    .ryeos/tools/ryeos/development/interactive-host/lib/dev-tui.sh \
    .ryeos/tools/ryeos/development/interactive-host/lib/dev-ui-assets.sh \
    tests/e2e/execute-stream/smoke.sh \
    tests/e2e/installed-resume/smoke.sh \
    tests/e2e/init-profiles/check.sh \
    scripts/populate-bundles.sh \
    deploy/entrypoint.sh
