#!/usr/bin/env python3
# ryeos:signed:2026-12-18T16:24:31Z:edcf6a5db5d0fa9c862ff94cf8e1d56025ddeb6de244868287d72a37dc01ee7e:ed25519.yh2PWl7BUSTMBQ0qX1yyxUm+r7A4FMGpukRffwQJrDL9BJZazIXgRKmikaqbZuird/1+P6h1czk7pGuH/c/LBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
"""Data contracts for the explicit authoring worker/environment composition."""

import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tomllib
import unittest

import yaml

BUNDLE = Path(__file__).resolve().parent
REPOSITORY = BUNDLE.parent.parent
SOURCE = BUNDLE / ".ryeos/workers/codex/lib/hosted"
AUTHORING_E2E = REPOSITORY / "tests/e2e/authoring-environment"
# The authoring-tools runtime the local-class origin produced
# (tests/e2e/development-cargo/remote-environment-preparation.json,
# environment_production.runtime_manifest). The environments pin this
# runtime; selection.json keeps the historical literal baseline's manifest.
PINNED_RUNTIME_MANIFEST = "462135d8fd8f9df1101b9100ba3661baaba4a07c7070288262d7dd8b22a50050"


def load(relative):
    return yaml.safe_load((BUNDLE / relative).read_text())


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


class AuthoringEnvironmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.environment = load(".ryeos/config/codex/environments/authoring.yaml")
        cls.default = load(".ryeos/config/codex/environments/default.yaml")
        cls.worker = load(".ryeos/workers/codex/hosted-authoring.yaml")
        cls.default_worker = load(".ryeos/workers/codex/hosted.yaml")
        cls.selection = json.loads((AUTHORING_E2E / "selection.json").read_text())

    def test_guest_runtime_producer_uses_exact_command_without_protected_env_override(self):
        producer = load(".ryeos/tools/codex/guest-runtime/produce.yaml")
        self.assertEqual(producer["config"]["command"],
                         "bin:codex/ryeos-codex-guest-runtime-producer")
        self.assertEqual(producer["filesystem_authority"], "captured_execution")
        self.assertEqual(producer["network_authority"], "isolated")
        # RuntimeDescriptor cannot set protected PATH. This static producer
        # needs neither a PATH mutation nor any ambient application env.
        self.assertEqual(producer["config"].get("env", {}), {})

    def test_default_and_login_remain_minimal(self):
        self.assertEqual([item["id"] for item in self.default["external_content"]], ["command-tools"])
        self.assertEqual(self.default["configuration"]["process_environment"], {})
        self.assertNotIn("authoring", json.dumps(load(".ryeos/worker-executions/codex/login.yaml")))
        self.assertNotIn(
            "authoring",
            json.dumps(load(".ryeos/worker-executions/codex/trusted-login.yaml")),
        )
        self.assertEqual(self.default["worker_ref"], "worker:codex/hosted")

    def test_explicit_worker_uses_existing_environment_contract(self):
        self.assertEqual(self.environment["schema"], "ryeos.worker_environment.v7")
        self.assertEqual(self.environment["external_product_slots"], [])
        self.assertEqual(self.environment["worker_ref"], "worker:codex/hosted-authoring")
        for key in ("credential_requirement", "portable_state_contract", "workload_client"):
            self.assertEqual(self.environment[key], self.default[key])
        self.assertIsNone(self.environment["workload_client"])

    def test_one_runtime_tree_and_descriptor_search(self):
        declarations = self.environment["external_content"]
        self.assertEqual(len(declarations), 1)
        content = declarations[0]
        for key, value in {"id": "authoring-tools", "kind": "tree", "mode": "pinned",
                           "mount_root": "execution_runtime", "mount": "authoring-tools"}.items():
            self.assertEqual(content[key], value)
        self.assertNotIn("locator", content)
        self.assertEqual(content["digest"], PINNED_RUNTIME_MANIFEST)
        self.assertEqual(self.environment["configuration"]["executable_search"], [
            {"realization_id": "authoring-tools", "relative_directory": "bin"}
        ])

    def test_worker_changes_only_entry_shell_and_captured_filesystem_ceiling(self):
        actual, original = copy.deepcopy(self.worker), copy.deepcopy(self.default_worker)
        self.assertEqual(actual.pop("filesystem_authority"), "captured_execution")
        self.assertNotIn("filesystem_authority", original)
        for item in (actual, original):
            for metadata in ("version", "description"):
                item.pop(metadata)
            item["source"].pop("entry")
        shell = next(item for item in actual["external_content"] if item["id"] == "codex-zsh")
        upstream_shell = next(item for item in original["external_content"] if item["id"] == "codex-zsh")
        self.assertEqual(shell["digest"], self.selection["expected_manifests"]["shell_file"])
        self.assertNotEqual(shell["digest"], upstream_shell["digest"])
        for resource in (shell, upstream_shell):
            resource.pop("digest")
            resource.pop("metadata_hint")
        self.assertEqual(actual, original)

    def test_worker_kind_admits_the_optional_filesystem_narrowing(self):
        kind = yaml.safe_load((REPOSITORY /
            "bundles/core/.ryeos/node/engine/kinds/worker/worker.kind-schema.yaml").read_text())
        self.assertEqual(kind["execution"]["filesystem_authority_ceiling"], {
            "path": ["filesystem_authority"], "default": "node_policy"
        })
        self.assertEqual(kind["composed_value_contract"]["optional"]["filesystem_authority"], {
            "type": "single", "prim": "string"
        })
        self.assertIn("filesystem_authority", kind["runtime"]["ignored_keys"])

    def test_shared_source_digest_is_recomputed_for_both_workers(self):
        contracts = module("codex_contracts", BUNDLE / "test_contract.py")
        for worker in (self.worker, self.default_worker):
            self.assertEqual(worker["source"]["root"], "lib/hosted")
            self.assertEqual(worker["source"]["digest"], contracts.source_manifest_digest())
        self.assertEqual(self.worker["source"]["entry"], "authoring.profile.json")
        self.assertEqual(self.default_worker["source"]["entry"], "structured-session.profile.json")

    def test_profile_selects_unattended_authoring_and_signed_invocation(self):
        actual = json.loads((SOURCE / "authoring.profile.json").read_text())
        original = json.loads((SOURCE / "structured-session.profile.json").read_text())
        self.assertEqual(actual["required_process_environment"], ["TMPDIR"])
        actual["required_process_environment"] = []
        self.assertEqual(actual["initialization"][0]["params"].pop("capabilities"),
                         {"experimentalApi": True})
        invocation = actual["workload_client"]["structured_session"]
        self.assertEqual(invocation["method"], "item/tool/call")
        self.assertEqual(invocation["registration_route"], "session.start")
        self.assertEqual(invocation["required_values"], {
            "/message/params/tool": "ryeos_execute",
            "/message/params/namespace": None,
        })
        self.assertIsNone(actual["workload_client"]["cli_endpoint_env"])
        actual["workload_client"] = None
        route = next(route for route in actual["routes"] if route["id"] == "session.start")
        self.assertEqual(route["request_schema"], "schema/ThreadStartParams.experimental.json")
        self.assertIn("dynamicTools", route["forbidden_fields"])
        route["forbidden_fields"].remove("dynamicTools")
        route["request_schema"] = "schema/ThreadStartParams.json"
        turn_route = next(route for route in actual["routes"] if route["id"] == "turn.start")
        self.assertEqual(turn_route.pop("progress_notifications"), ["turn/started"])
        started = next(rule for rule in actual["notifications"] if rule["method"] == "turn/started")
        self.assertEqual(started.pop("upstream_session_pointer"), "/message/params/threadId")
        self.assertEqual(len(started["observations"]), 1)
        self.assertEqual(started["observations"][0]["value"]["fields"]["turn_id"]["pointer"],
                         "/bridge/turn_id")
        started["observations"] = []
        # Authoring enables raw events, so it also ignores the raw-response
        # notifications the pinned app-server then sends; the default profile
        # leaves raw events off and never receives them.
        raw_events = {"rawResponse/completed", "rawResponseItem/completed"}
        def ignored_methods(profile):
            return {entry["method"] for entry in profile["ignored_notifications"]}
        self.assertEqual(raw_events - ignored_methods(actual), set())
        self.assertEqual(raw_events & ignored_methods(original), set())
        actual["ignored_notifications"] = [
            entry for entry in actual["ignored_notifications"] if entry["method"] not in raw_events
        ]
        self.assertEqual(actual["baseline_config"], "authoring.config.toml")
        actual["baseline_config"] = original["baseline_config"]
        self.assertIn('approval_policy="never"', actual["workload_args"])
        self.assertIn('default_permissions=":danger-full-access"', actual["workload_args"])
        self.assertFalse(any(arg.startswith("permissions=") for arg in actual["workload_args"]))
        actual["workload_args"] = original["workload_args"]
        original_routes = {route["id"]: route for route in original["routes"]}
        for route in actual["routes"]:
            if route["id"] in ("session.start", "session.resume"):
                self.assertIn({
                    "pointer": "/response/result/activePermissionProfile/id",
                    "equals": ":danger-full-access",
                }, route["response_predicates"])
                self.assertIn({
                    "pointer": "/response/result/approvalPolicy",
                    "equals": "never",
                }, route["response_predicates"])
                self.assertIn({
                    "pointer": "/response/result/sandbox/type",
                    "equals": "dangerFullAccess",
                }, route["response_predicates"])
                route["response_predicates"] = original_routes[route["id"]][
                    "response_predicates"
                ]
        self.assertEqual(actual, original)

    def test_authoring_baseline_is_explicitly_unattended_and_unconfined(self):
        actual = tomllib.loads((SOURCE / "authoring.config.toml").read_text())
        self.assertEqual(actual["approval_policy"], "never")
        self.assertEqual(actual["default_permissions"], ":danger-full-access")
        self.assertNotIn("permissions", actual)
        self.assertEqual(actual["shell_environment_policy"]["filters"]["TMPDIR"], "include")
        self.assertTrue(actual["features"]["code_mode_host"])

    def test_authored_shell_environment_is_not_silently_dropped(self):
        policy = tomllib.loads((SOURCE / "authoring.config.toml").read_text())[
            "shell_environment_policy"]
        self.assertEqual(policy["inherit"], "all")
        development = yaml.safe_load((REPOSITORY /
            ".ryeos/config/development/ryeos/worker-environment.yaml").read_text())
        for environment in (self.environment, development):
            for name in environment["configuration"]["process_environment"]:
                self.assertEqual(policy["filters"].get(name), "include", name)

    def test_current_production_contract_selects_fresh_utility_products(self):
        production = module("authoring_production", REPOSITORY /
            ".ryeos/tools/ryeos/development/authoring-environment-production/lib/production.py")
        config = yaml.safe_load((REPOSITORY /
            ".ryeos/config/development/ryeos/authoring-environment-inputs.yaml").read_text())
        production.validate_config(config)
        # This is the current producer's source contract, not reproduction of
        # the separately retained September 6/7 literal-baseline evidence.
        self.assertEqual(hashlib.sha256(production.canonical_json(config)).hexdigest(),
                         "4206611322b3609e395cbc2e9a01973866e1e0a3e0ac500d8a61a3b6a477ec4c")
        self.assertEqual(config["schema"], "ryeos.development.authoring-environment-inputs.v2")
        self.assertEqual(len(config["inputs"]), 111)
        self.assertEqual(sum(item["bytes"] for item in config["inputs"].values()),
                         139999257)
        self.assertEqual(len(config["built_utility_files"]), 41)
        self.assertEqual(config["built_utility_files"]["environment/bin/sed"], "bin/sed")
        self.assertNotIn("environment/bin/sed", config["files"])
        self.assertEqual(len(production.REQUIRED_COMMANDS), 43)
        graph = yaml.safe_load((REPOSITORY /
            ".ryeos/graphs/ryeos/development/authoring-environment-production.yaml").read_text())
        self.assertEqual({slot["id"] for slot in graph["external_product_slots"]},
                         {"assembly-inputs", "built-utilities"})
        for operation in ("assemble", "verify"):
            text = (REPOSITORY / ".ryeos/tools/ryeos/development/authoring-environment-production" /
                    (operation + ".py")).read_text()
            header = text.split("# ryeos-tool:\n", 1)[1].split("\n\n", 1)[0]
            definition = yaml.safe_load("\n".join(line.removeprefix("# ") for line in header.splitlines()))
            self.assertEqual([entry["id"] for entry in definition["external_content"]],
                             ["producer-python"])
            self.assertIn("development/ryeos/authoring-environment-inputs.yaml",
                          [spec["path"] for spec in definition["config_resolve"]["specs"]])

    def test_literal_baseline_retains_its_historical_input_selection(self):
        # Historical receipts cannot be relabelled with the new producer's
        # input digest or used as evidence that its changed recipe executed.
        self.assertEqual(self.selection["input_contract_sha256"],
                         "88e99105df613be12870b3ff6283af77c36d78075d741595a4d028c048a5f946")
        self.assertEqual(self.selection["input_files"], 107)
        self.assertEqual(self.selection["input_bytes"], 139930117)
        # The environment now pins the local-class origin's runtime; the
        # historical selection keeps the literal baseline's own manifest.
        self.assertEqual(self.environment["external_content"][0]["digest"],
                         PINNED_RUNTIME_MANIFEST)
        self.assertNotEqual(PINNED_RUNTIME_MANIFEST,
                            self.selection["expected_manifests"]["environment"])
        for name, manifest in self.selection["expected_manifests"].items():
            self.assertRegex(manifest, r"^[0-9a-f]{64}$")
            self.assertEqual(manifest, self.selection["admitted_production_evidence"][
                "observed_imports"][name]["manifest_hash"])

    def test_evidence_distinguishes_admitted_production_from_model_qualification(self):
        self.assertTrue(self.selection["qualification"]["independent_reproduction"])
        self.assertTrue(self.selection["qualification"]["offline_empty_root"])
        for gate in ("admitted_prepare", "admitted_assemble", "admitted_verify",
                     "ryeos_production", "retained_result_import", "consumer_binding"):
            self.assertTrue(self.selection["qualification"][gate])
        evidence = self.selection["admitted_production_evidence"]
        graph = evidence["shared_workspace_graph"]
        self.assertRegex(graph["thread_id"], r"^T-[0-9a-f-]+$")
        for field in ("capsule_hash", "base_snapshot_hash", "result_snapshot_hash"):
            self.assertRegex(graph[field], r"^[0-9a-f]{64}$")
        self.assertNotEqual(graph["base_snapshot_hash"], graph["result_snapshot_hash"])
        self.assertEqual(graph["inventory_sha256"], self.selection["inventory_sha256"])
        self.assertTrue(graph["assemble_executed"])
        self.assertTrue(graph["independent_verify_executed"])
        self.assertFalse(graph["cache_hit"])
        self.assertFalse(graph["source_head_advanced"])
        self.assertFalse(graph["binding_published"])
        self.assertEqual(set(evidence["observed_imports"]),
                         {"assembly_inputs", "environment", "production", "shell_file"})
        for binding in evidence["observed_bindings"].values():
            if isinstance(binding, dict):
                self.assertRegex(binding["binding_hash"], r"^[0-9a-f]{64}$")
        for gate in ("hosted_turn", "restart"):
            self.assertFalse(self.selection["qualification"][gate])
        self.assertNotIn("release_url", self.selection)
        self.assertNotIn("staging_id", self.selection)

    def test_no_ambient_runtime_or_client_authority(self):
        self.assertEqual(self.environment["configuration"]["process_environment"], {
            "GIT_CONFIG_NOSYSTEM": {"kind": "literal", "value": "1"},
            "GIT_CONFIG_GLOBAL": {"kind": "literal", "value": "/dev/null"},
            "GIT_PAGER": {"kind": "literal", "value": "cat"},
            "TZ": {"kind": "literal", "value": "UTC"},
            "TMPDIR": {"kind": "runtime_view_directory", "relative_path": "scratch"},
        })


if __name__ == "__main__":
    unittest.main()
