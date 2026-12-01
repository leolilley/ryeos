"""A profile that ships a bundle admits the host every activation recipe of that bundle downloads from.

The node refuses an online activation whose source host is not in its policy's
`managed_activation.limits.allowed_https_hosts`. A shipped profile that lists a
bundle but not the host its recipes name hands the operator a bundle that cannot
be activated, and only a running node shows it. This reads the shipped profiles
and recipes and fails on that mismatch, and on a stale exception.
"""

import unittest
from pathlib import Path
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ROOT / "bundles/.ryeos/node/init/profiles"
ACTIVATION_SCHEMA_PREFIX = "ryeos.external_content_activation"

# Known mismatches, each with the row that settles it. A pair listed here that
# no longer mismatches fails the test, so an exception cannot outlive its fix.
KNOWN_UNADMITTED = {
    ("hosted-controller", "codex", "github.com"): "W-52",
}


def find_managed_activation(value):
    if isinstance(value, dict):
        if "managed_activation" in value:
            return value["managed_activation"]
        for child in value.values():
            found = find_managed_activation(child)
            if found is not None:
                return found
    return None


def admitted_hosts(profile: dict):
    managed = find_managed_activation(profile.get("policies") or {})
    if not isinstance(managed, dict) or managed.get("enabled") is not True:
        return set()
    limits = managed.get("limits") or {}
    return set(limits.get("allowed_https_hosts") or [])


def recipe_hosts(bundle: str):
    """{host: [recipe path relative to the bundle's config directory]}."""
    config = ROOT / "bundles" / bundle / ".ryeos/config"
    found = {}
    if not config.is_dir():
        return found
    for path in sorted(config.rglob("*.yaml")):
        try:
            document = yaml.safe_load(path.read_text())
        except yaml.YAMLError:
            continue
        if not isinstance(document, dict):
            continue
        if not str(document.get("schema", "")).startswith(ACTIVATION_SCHEMA_PREFIX):
            continue
        for source in document.get("sources") or []:
            host = urlparse(source["url"]).hostname
            found.setdefault(host, []).append(str(path.relative_to(config)))
    return found


def mismatches_of(name: str, profile: dict, recipes_of=recipe_hosts):
    """{(profile, bundle, host)} the profile ships a recipe for but does not admit."""
    hosts = admitted_hosts(profile)
    return {
        (name, bundle, host)
        for bundle in profile.get("exact_bundles") or []
        for host in recipes_of(bundle)
        if host not in hosts
    }


class ActivationHosts(unittest.TestCase):
    def test_every_recipe_host_of_a_shipped_bundle_is_admitted_by_the_profile_that_ships_it(self):
        mismatches = set()
        checked = 0
        for path in sorted(PROFILES.glob("*.yaml")):
            profile = yaml.safe_load(path.read_text())
            mismatches |= mismatches_of(path.stem, profile)
            checked += sum(len(recipe_hosts(b)) for b in profile.get("exact_bundles") or [])
        self.assertGreater(checked, 0, "no activation recipe found: the test reads nothing")
        unexpected = sorted(mismatches - set(KNOWN_UNADMITTED))
        self.assertEqual(
            unexpected,
            [],
            "a profile ships a bundle whose recipes download from a host its policy does not admit",
        )
        stale = sorted(set(KNOWN_UNADMITTED) - mismatches)
        self.assertEqual(stale, [], "an exception no longer applies; delete it")

    def test_the_claude_code_recipes_name_the_host_the_development_profile_admits(self):
        profile = yaml.safe_load((PROFILES / "development.yaml").read_text())
        self.assertIn("claude-code", profile["exact_bundles"])
        self.assertEqual(set(recipe_hosts("claude-code")), {"registry.npmjs.org"})
        self.assertIn("registry.npmjs.org", admitted_hosts(profile))

    def test_a_profile_that_does_not_admit_a_recipe_host_is_a_mismatch(self):
        profile = yaml.safe_load((PROFILES / "development.yaml").read_text())
        planted = dict(profile)
        planted["policies"] = {
            "x": {"managed_activation": {"enabled": True, "limits": {"allowed_https_hosts": ["github.com"]}}}
        }
        self.assertIn(
            ("planted", "claude-code", "registry.npmjs.org"),
            mismatches_of("planted", planted),
        )
        disabled = dict(profile)
        disabled["policies"] = {"x": {"managed_activation": {"enabled": False, "limits": {"allowed_https_hosts": ["registry.npmjs.org"]}}}}
        self.assertIn(
            ("disabled", "claude-code", "registry.npmjs.org"),
            mismatches_of("disabled", disabled),
        )


if __name__ == "__main__":
    unittest.main()
