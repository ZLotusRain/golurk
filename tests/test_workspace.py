"""Tests for Golurk workspace discovery, inventory isolation, and CLI."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

from golurk import cli
from golurk.ansible.controller.workspace import WorkspaceError, build_ansible_env, discover_workspace, load_workspace

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_WS = REPO_ROOT / "examples" / "workspace"


class WorkspaceTests(unittest.TestCase):
    def test_load_example_workspace_and_environments(self):
        ws = load_workspace(EXAMPLE_WS)
        self.assertEqual(ws.name, "example-service")
        self.assertEqual(set(ws.environments), {"dev", "prod"})
        self.assertEqual(ws.require_environment("dev").name, "dev")
        with self.assertRaises(WorkspaceError):
            ws.require_environment("unknown")

    def test_discover_workspace_from_parent_deploy_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            deploy = root / "deploy"
            rc = cli.main(["init", str(deploy), "--name", "demo"])
            self.assertEqual(rc, 0)
            ws = discover_workspace(cwd=root)
            self.assertIsNotNone(ws)
            self.assertEqual(ws.name, "demo")
            self.assertEqual(ws.root, deploy.resolve())

    def test_reject_path_traversal_in_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "golurk.yml").write_text(
                yaml.safe_dump(
                    {
                        "apiVersion": "golurk/workspace/v2",
                        "name": "bad",
                        "environments": {"dev": "../outside.yml"},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(WorkspaceError):
                load_workspace(root)

    @unittest.skipUnless(shutil.which("ansible-inventory"), "ansible-inventory not installed")
    def test_inventory_plugin_merges_local_profiles_and_enforces_env_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            ws_dir = Path(tmp) / "ws"
            self.assertEqual(cli.main(["init", str(ws_dir), "--name", "inv-test"]), 0)
            (ws_dir / ".local" / "profiles.local.yml").write_text(
                "default:\n  custom_secret_marker: loaded-from-local\n",
                encoding="utf-8",
            )
            ws = load_workspace(ws_dir)
            inv = ws.resolve_inventory()
            env = build_ansible_env(ws, cli.assets())
            proc = subprocess.run(
                [shutil.which("ansible-inventory"), "-i", str(inv), "--list"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertIn("app_servers_dev", parsed)
            self.assertIn("app_servers_prod", parsed)
            hv = parsed["_meta"]["hostvars"]["dev-app-01"]
            self.assertEqual(hv["deployment_environment"], "dev")
            self.assertEqual(hv["custom_secret_marker"], "loaded-from-local")

            # Duplicate host across two environments must fail
            (ws_dir / "inventory/servers/prod.yml").write_text(
                "defaults:\n  profile: default\nhosts:\n  dev-app-01:\n    roles: [app_servers]\n    ansible_host: 10.0.0.10\n",
                encoding="utf-8",
            )
            dup = subprocess.run(
                [shutil.which("ansible-inventory"), "-i", str(inv), "--list"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(dup.returncode, 0)

    def test_cli_env_list_and_assets(self):
        self.assertEqual(cli.main(["assets"]), 0)
        self.assertEqual(cli.main(["-w", str(EXAMPLE_WS), "env", "list"]), 0)

    def test_generic_defaults_exclude_deploy_dir(self):
        all_vars = yaml.safe_load((cli.assets() / "group_vars/all.yml").read_text(encoding="utf-8"))
        self.assertIn("deploy", all_vars["deploy_common_excludes"])
        self.assertIn("golurk.yml", all_vars["deploy_common_excludes"])


if __name__ == "__main__":
    unittest.main()
