"""A worker environment that declares the delivered-secret contract names its secret.

A credential profile that is slot-backed requires the worker environment to
declare `ryeos.credential.delivered_secret.v1`; the secret itself reaches the
workload only through a `delivered_secret` entry in the environment's process
environment, which names it. An environment that declares the contract and
names no secret has no way to receive a credential, so a live session cannot
be credentialed; each shipped environment is read here.
"""

import glob
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
CONTRACT = "ryeos.credential.delivered_secret.v1"
PATTERN = "bundles/*/.ryeos/config/*/environments/**/*.yaml"


def load(path):
    return yaml.safe_load(Path(path).read_text()) or {}


def delivered_names(environment):
    variables = (environment.get("configuration") or {}).get("process_environment") or {}
    return {
        variable: value["name"]
        for variable, value in variables.items()
        if isinstance(value, dict) and value.get("kind") == "delivered_secret"
    }


def problems(environment):
    """What is wrong with one environment's delivered-secret declaration."""
    found = []
    contract = (environment.get("credential_requirement") or {}).get(
        "subject_projection_contract"
    )
    names = delivered_names(environment)
    if contract == CONTRACT and not names:
        found.append("declares the delivered-secret contract and names no secret")
    for variable, name in names.items():
        if not isinstance(name, str) or not name:
            found.append(f"{variable} delivers a secret with no name")
    if names and contract != CONTRACT:
        found.append("names a delivered secret without declaring the contract")
    return found


class WorkerEnvironmentSecrets(unittest.TestCase):
    def test_every_shipped_worker_environment_names_the_secret_its_contract_requires(self):
        paths = sorted(glob.glob(str(ROOT / PATTERN), recursive=True))
        self.assertTrue(paths, "no worker environments found")
        opencode = ROOT / "bundles/opencode/.ryeos/config/opencode/environments/default.yaml"
        self.assertIn(
            str(opencode),
            paths,
            "the OpenCode environment is not among the files read; the pattern or the file moved",
        )
        for path in paths:
            self.assertEqual(problems(load(path)), [], path)

    def test_the_check_refuses_an_environment_that_names_no_secret(self):
        bare = {
            "credential_requirement": {"subject_projection_contract": CONTRACT},
            "configuration": {"process_environment": {"A": {"kind": "literal", "value": "x"}}},
        }
        self.assertEqual(
            problems(bare), ["declares the delivered-secret contract and names no secret"]
        )

    def test_the_check_accepts_an_environment_that_names_one(self):
        named = {
            "credential_requirement": {"subject_projection_contract": CONTRACT},
            "configuration": {
                "process_environment": {"K": {"kind": "delivered_secret", "name": "K"}}
            },
        }
        self.assertEqual(problems(named), [])


if __name__ == "__main__":
    unittest.main()
