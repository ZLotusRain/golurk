"""Native variable precedence and frozen binding regression coverage."""

import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import yaml

from golurk import cli
from golurk.ansible.controller.ansible import context_inventory

# Standalone producers import this same copied source from the frozen asset root.
sys.path[:0] = [str(cli.assets()), str(cli.assets() / "scripts")]
from controller.ansible import active_workspace
from controller.inputs import declaration_path, validate_snapshot_references
from controller.workspace import WorkspaceError, load_workspace, build_ansible_env
from controller.evidence import write_once
from golurk_flow.deployment_model import (
    compile_deployment,
    deployment_contract_definition,
)
from golurk_flow.model import digest, implementation_manifest
import deployment_flow_action as action


class ControllerContractTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="golurk-controller-test-")
        self.addCleanup(self.temporary.cleanup)
        self.job = Path(self.temporary.name).resolve()
        self.root = self.job / "bundle/ansible"
        self.root.mkdir(parents=True)
        self.workspace = self.root.parent / "workspace"
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["init", str(self.workspace)])
        self.ws = load_workspace(self.workspace)

    @unittest.skipUnless(shutil.which("ansible-inventory"), "Ansible required")
    def test_external_inventory_keeps_host_overrides_and_host_authority(self):
        (self.workspace / "environments/dev.yml").write_text(
            "play_serial: 2\nuv_index_url: https://environment.invalid\n"
        )
        (self.workspace / ".local/secrets/dev.yml").write_text(
            "uv_index_url: https://local.invalid\n"
        )
        topology = self.workspace / "inventory/servers/dev.yml"
        values = yaml.safe_load(topology.read_text())
        values["roles"] = {"app_servers": {"role_value": "applied"}}
        values["hosts"]["workspace-only"] = {
            "ansible_host": "10.0.0.2",
            "roles": ["app_servers"],
        }
        topology.write_text(yaml.safe_dump(values))
        inventory = self.job / "inventory.ini"
        inventory.write_text(
            "[app_servers_dev]\ndirectory-node ansible_host=127.0.0.2 play_serial=9\n"
        )
        overlay = context_inventory(
            cli.assets(), self.ws, "dev", self.job / "context.golurk-context.yml"
        )
        env = build_ansible_env(self.ws, cli.assets()) | {
            "ANSIBLE_LOCAL_TEMP": str(self.job / "ansible")
        }
        result = subprocess.run(
            ["ansible-inventory", "-i", str(inventory), "-i", str(overlay), "--list"],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        hosts = json.loads(result.stdout)["_meta"]["hostvars"]
        self.assertEqual(set(hosts), {"directory-node", "localhost"})
        self.assertEqual(hosts["directory-node"]["play_serial"], 9)
        self.assertEqual(
            hosts["directory-node"]["uv_index_url"], "https://local.invalid"
        )
        self.assertEqual(hosts["directory-node"]["role_value"], "applied")
        self.assertEqual(hosts["localhost"]["play_serial"], 2)
        self.assertEqual(hosts["directory-node"]["ansible_host"], "127.0.0.2")

    def test_frozen_workspace_cannot_be_shadowed_by_live_environment(self):
        live = self.job / "live"
        with contextlib.redirect_stdout(io.StringIO()):
            cli.main(["init", str(live)])
        with patch.dict(os.environ, {"GOLURK_WORKSPACE": str(live)}):
            self.assertEqual(active_workspace(self.root).root, self.workspace)
            with self.assertRaises(WorkspaceError):
                active_workspace(self.root, live)

    def test_invalid_manifest_and_missing_vars_rejected(self):
        manifest = self.workspace / "golurk.yml"
        original = manifest.read_text()
        manifest.write_text(original.replace("workspace/v2", "workspace/v999"))
        with self.assertRaises(WorkspaceError):
            active_workspace(self.root)
        manifest.write_text(original)
        (self.workspace / "environments/dev.yml").unlink()
        with self.assertRaises(WorkspaceError):
            active_workspace(self.root)

    def test_declaration_and_binding_share_one_reference_rule(self):
        declaration = self.workspace / "flows/release.yml"
        declaration.write_text("test: fixed\n")
        self.assertEqual(declaration_path("flows/release.yml", self.root), declaration)
        self.assertEqual(
            declaration_path(str(declaration), self.root, bound=True), declaration
        )
        for reference in ("../workspace/flows/release.yml", str(declaration)):
            with self.assertRaises(WorkspaceError):
                declaration_path(reference, self.root)
        outside = self.job / "outside.yml"
        outside.write_text("outside: true\n")
        with self.assertRaises(WorkspaceError):
            declaration_path(str(outside), self.root, bound=True)
        declaration.unlink()
        declaration.symlink_to(outside)
        with self.assertRaises(ValueError):
            declaration_path("flows/release.yml", self.root)

    def _formal_binding(self):
        # Compile a formal sync-only plan locally; no host execution is involved.
        archive = self.workspace / "release.tar"
        with tarfile.open(archive, "w") as stream:
            data = b"example artifact"
            member = tarfile.TarInfo("demo.txt")
            member.size = len(data)
            stream.addfile(member, io.BytesIO(data))
        catalog = {
            "projects": [
                {
                    "name": "demo",
                    "archive_path": "release.tar",
                    "archive_sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
                    "release_root": "/srv/example/releases",
                }
            ]
        }
        (self.workspace / "projects.yml").write_text(yaml.safe_dump(catalog))
        source = {
            "apiVersion": "golurk/deployment/v1alpha1",
            "kind": "DeploymentFlow",
            "metadata": {"name": "test"},
            "scope": {"deploy_env": "dev", "role": "app_servers"},
            "targets": ["dev-app-01"],
            "projects_config_file": "../projects.yml",
            "projects": [{"name": "demo", "sync": True, "install": False}],
        }
        declaration = self.workspace / "flows/release.yml"
        declaration.write_text(yaml.safe_dump(source))
        plan = compile_deployment(
            source,
            {"all": ["dev-app-01"], "app_servers_dev": ["dev-app-01"]},
            {
                "dev-app-01": {
                    "ansible_host": "127.0.0.1",
                    "deployment_environment": "dev",
                }
            },
            declaration.parent,
            "dev",
        )
        validate_snapshot_references(plan, self.root)
        write_once(plan, self.job / "plan.json")
        inventory = self.job / "inventory.ini"
        inventory.write_text("[app_servers_dev]\ndev-app-01\n")
        shutil.copyfile(cli.assets() / "actions.json", self.root / "actions.json")
        binding = {
            "api_version": action.BINDING_VERSION,
            "action": "deployment_flow",
            "action_digest": digest(
                json.loads((self.root / "actions.json").read_text())["actions"][1]
            ),
            "deployment_content_revision": plan["revision"],
            "implementation_digest": plan["implementation_digest"],
            "materials_digest": digest(plan["input_files"]),
            "parameters": {"deployment_file": "flows/release.yml", "deploy_env": "dev"},
            "environment": "dev",
            "targets": plan["targets"],
            "operation_job_id": "op-1",
            "flow_run_id": "run-1",
            "incident_id": None,
            "timeout_seconds": 300,
            "consumer_bindings": None,
            "expected_generations": {},
            "policies": {},
            "files": {
                name: {
                    "path": str(path.relative_to(self.job)),
                    "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                }
                for name, path in {
                    "plan": self.job / "plan.json",
                    "deployment": declaration,
                    "inventory": inventory,
                }.items()
            },
        }
        binding["binding_digest"] = digest(binding)
        write_once(binding, self.job / "operation-binding.json")
        checksum = hashlib.sha256(
            (self.job / "operation-binding.json").read_bytes()
        ).hexdigest()
        return declaration, plan, checksum

    def test_real_plan_binding_accepts_workspace_declaration_and_rejects_drift(self):
        declaration, _plan, checksum = self._formal_binding()
        with patch.object(action, "ROOT", self.root):
            self.assertEqual(
                action.load_binding(self.job, "operation-binding.json", checksum)[3][
                    "deployment"
                ],
                declaration,
            )
            declaration.write_text("changed: true\n")
            with self.assertRaisesRegex(ValueError, "frozen input bytes changed"):
                action.load_binding(self.job, "operation-binding.json", checksum)

    def test_interrupted_formal_transport_keeps_context_and_unknown(self):
        declaration, plan, _checksum = self._formal_binding()
        import deployment_flow_cli as deployment_cli
        from types import SimpleNamespace

        request = SimpleNamespace(
            deployment=str(declaration),
            inventory=str(self.job / "inventory.ini"),
            result_dir=str(self.job / "runs"),
            operation_id="transport-op",
            flow_run_id="transport-run",
            incident_id=None,
            expected_generations=None,
            timeout_seconds=60,
            output=None,
        )
        observed = []

        def interrupted(command, environment, cwd, timeout, **kwargs):
            sources = [
                command[i + 1] for i, token in enumerate(command) if token == "-i"
            ]
            context = json.loads(Path(sources[-1]).read_text())
            self.assertEqual(context["workspace"], str(self.workspace))
            self.assertEqual(context["environment"], "dev")
            observed.append(command)
            raise OSError("synthetic transport loss before any host access")

        with (
            patch.dict(os.environ, {"GOLURK_WORKSPACE": str(self.workspace)}),
            patch.object(deployment_cli, "run_transport", side_effect=interrupted),
        ):
            result = deployment_cli.execute_ansible(plan, request)
        self.assertEqual(len(observed), 1)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["hosts"]["dev-app-01"]["status"], "unknown")
        self.assertTrue((self.job / "runs/transport-run/execution.json").is_file())

    def test_manifest_contains_controller_and_resolvers(self):
        files = implementation_manifest()
        contract = deployment_contract_definition()
        self.assertEqual(contract["resolver"], "resolvers/deployment.py")
        self.assertTrue(
            all((cli.assets() / path).exists() for path in contract["snapshot_paths"])
        )
        self.assertIn("controller/workspace.py", files)
        self.assertIn("resolvers/deployment.py", files)
        self.assertIn("plugins/inventory/golurk_context.py", files)
        self.assertNotIn("scripts/flow_controller.py", files)
