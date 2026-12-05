#!/usr/bin/env python3
"""Source-contract checks for the distinct fail-closed contained image."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def docker_stage(text, name):
    match = re.search(
        rf"(?ms)^FROM [^\n]+ AS {re.escape(name)}\n(.*?)(?=^FROM |\Z)", text
    )
    if not match:
        raise AssertionError(f"missing Docker stage {name}")
    return match.group(1)


class ContainedWorkflowPackagingTests(unittest.TestCase):
    def test_local_dev_publication_does_not_bypass_official_artifact_gate(self):
        release = (ROOT / "Dockerfile.release").read_text()
        self.assertIn("ARG CONTAINED_PUBLICATION_STAGE=published", release)
        self.assertIn("package-bundle-artifact.sh", docker_stage(release, "bundle-packaging"))
        self.assertIn("--from=bundle-packaging", docker_stage(release, "published"))
        self.assertNotIn("package-bundle-artifact.sh", docker_stage(release, "compiled-publication"))
        self.assertIn("PUBLISHER_DEV_TRUST.toml", docker_stage(release, "development-publication"))
        self.assertIn("--from=published", docker_stage(release, "bundle-artifact"))
        # Runtime stages take the selected publication so development
        # candidates can be built; the default stays the official one and
        # only the artifact packaging is pinned to it.
        self.assertIn("ARG PUBLICATION_STAGE=published", release)
        self.assertIn("--from=composition-publication", docker_stage(release, "ryeos-hosted-workflow"))
        self.assertNotIn("--from=development-publication", docker_stage(release, "ryeos-hosted-workflow"))
        dev = (ROOT / "docker-bake.contained-dev.hcl").read_text()
        self.assertIn('CONTAINED_PUBLICATION_STAGE = "development-publication"', dev)
        self.assertNotIn("type=registry", dev)

    def test_stages_that_run_the_node_do_not_sit_on_bookworm(self):
        """Every stage that runs `ryeos init`, the profile checks or the packaged
        node binaries has a FROM chain that ends above bookworm's glibc."""
        release = (ROOT / "Dockerfile.release").read_text()
        defaults = dict(re.findall(r"(?m)^ARG (\w+)=(\S+)$", release))
        froms = {
            m.group(2): m.group(1)
            for m in re.finditer(r"(?m)^FROM (\S+) AS (\S+)$", release)
        }
        runners = ("package-bundle-artifact.sh", "ryeos init", "--ryeos-bin", "/verify/")
        checked = []
        for name in froms:
            body = "\n".join(
                l for l in docker_stage(release, name).splitlines()
                if not l.lstrip().startswith("#")
            )
            if not any(r in body for r in runners):
                continue
            ref, seen = froms[name], {name}
            while True:
                ref = re.sub(r"\$\{(\w+)\}", lambda m: defaults[m.group(1)], ref)
                if ref not in froms:
                    break
                self.assertNotIn(ref, seen)
                seen.add(ref)
                ref = froms[ref]
            self.assertNotIn("bookworm", ref, f"stage {name} runs the node on {ref}")
            self.assertIn("trixie", ref, f"stage {name} runs the node on {ref}")
            checked.append(name)
        for required in ("bundle-packaging", "rehearsal-packaging", "node-binaries-verify"):
            self.assertIn(required, checked)

    def test_general_hosted_image_and_entrypoint_are_not_repurposed(self):
        general = (ROOT / "Dockerfile.hosted-workflow").read_text()
        ordinary_entry = (ROOT / "deploy/entrypoint.sh").read_text()
        self.assertNotIn("contained-workflow", general)
        self.assertNotIn("contained-workflow", ordinary_entry)

    def test_contained_target_has_exact_fail_closed_packaging(self):
        release = (ROOT / "Dockerfile.release").read_text()
        stage = docker_stage(release, "ryeos-contained-workflow")
        self.assertIn("/build/target/release/lillux", stage)
        self.assertNotIn("/build/target-cache/", stage)
        self.assertIn("cp /build/target-cache/release/lillux /build/target/release/lillux", release)
        self.assertNotIn("/usr/local/bin/ryeos-lillux-oci-hook", stage)
        self.assertIn("io.ryeos.image=\"contained-workflow\"", stage)
        self.assertIn("io.ryeos.required-node-profile=\"contained-workflow\"", stage)
        self.assertIn("io.ryeos.controller-uid=\"10001\"", stage)
        self.assertIn("io.ryeos.controller-gid=\"10001\"", stage)
        self.assertIn("profiles/contained-workflow.yaml", stage)
        self.assertIn('ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/contained-workflow-entrypoint"]', stage)
        self.assertNotIn("deploy/entrypoint.sh", stage)
        self.assertNotIn("RYEOS_INIT_NODE_PROFILE", stage)

    def test_entrypoint_has_one_fixed_authority_and_no_fallback(self):
        entrypoint = (ROOT / "images/contained-workflow/entrypoint.sh").read_text()
        self.assertIn("readonly BINDING=/run/ryeos/host-runtime.json", entrypoint)
        self.assertIn('exec /usr/local/bin/ryeosd host-runtime --binding "$BINDING"', entrypoint)
        for forbidden in ("RYEOS_", "cgroup", "docker", "container ID", "ryeos init"):
            self.assertNotIn(forbidden, entrypoint)

    def test_root_bootstrap_only_opens_binding_then_drops_to_fixed_account(self):
        host_runtime = (ROOT / "crates/daemon/ryeos-node/src/host_runtime.rs").read_text()
        daemon = (ROOT / "crates/bin/daemon/src/main.rs").read_text()
        self.assertIn("exec_external_controller", daemon)
        self.assertIn("InheritedReadonlyDocument::from_administrator_file", host_runtime)
        self.assertIn("exec_controller_with_inherited_document", host_runtime)
        self.assertIn("binding.account", host_runtime)
        self.assertNotIn("provision_host_delegation", host_runtime)

    def test_signed_profile_requires_scopes_and_enforcement(self):
        profile = (ROOT / "bundles/.ryeos/node/init/profiles/contained-workflow.yaml").read_text()
        self.assertTrue(profile.startswith("# ryeos:signed:"))
        self.assertRegex(profile, r"(?m)process_scopes:\n(?:[^\n]*\n){0,5}[^\S\n]+mode: required")
        self.assertRegex(profile, r"(?m)^\s+mode: enforce$")
        self.assertIn("implementation: linux-lillux", profile)
        self.assertIn("proc_filesystem: pid_namespace_nested", profile)
        self.assertIn("version: 11", profile)
        self.assertIn("trusted_process_group_sessions: false", profile)
        self.assertNotIn("trusted_process_group_sessions: true", profile)
        self.assertNotIn("mode: unconfigured", profile)
        self.assertNotIn("mode: disabled", profile)

    def test_bake_targets_are_qualification_only(self):
        bake = (ROOT / "docker-bake.release.hcl").read_text()
        self.assertIn('target "contained-workflow"', bake)
        self.assertIn('target "contained-oci-hook-artifact"', bake)
        publish = (ROOT / ".github/workflows/publish-ryeosd.yml").read_text()
        self.assertNotIn("ryeos-contained-workflow", publish)

    def test_release_workflow_carries_no_local_inference(self):
        forbidden = (
            "local-inference",
            "local_inference",
            "LOCAL_INFERENCE",
            "qwen3",
            "verify-local-inference-release",
        )
        path = ROOT / ".github/workflows/publish-ryeosd.yml"
        for number, line in enumerate(path.read_text().splitlines(), start=1):
            for needle in forbidden:
                if needle in line:
                    self.fail(f"{path.name}:{number}: {needle!r} in: {line.strip()}")

    def test_hook_is_a_locked_workspace_product(self):
        workspace = (ROOT / "Cargo.toml").read_text()
        lockfile = (ROOT / "Cargo.lock").read_text()
        self.assertIn('"crates/host-adapters/lillux-oci-hook"', workspace)
        self.assertNotIn('"crates/tools/lillux-oci-hook"', workspace)
        self.assertIn('name = "ryeos-lillux-oci-hook"', lockfile)


if __name__ == "__main__":
    unittest.main()
