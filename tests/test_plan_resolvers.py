"""Tests for control-plane deployment plan resolvers with external workspaces."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from golurk import cli


class PlanResolverTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ansible-playbook"), "ansible-playbook not installed")
    def test_fastapi_resolver_with_external_workspace(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "deploy"
            self.assertEqual(cli.main(["init", str(ws), "--name", "demo"]), 0)

            (ws / "projects.yml").write_text(
                "projects:\n  - name: demo-api\n    local_path: '{{ golurk_workspace_root }}'\n    remote_path: /opt/demo\n",
                encoding="utf-8",
            )
            (ws / "apps/fastapi/fastapi.yml").write_text(
                "fastapi_backend: systemd\nfastapi_app_vars_dir: apps\nfastapi_apps:\n"
                "  - \"{{ fastapi_app_demo | combine(fastapi_app_overrides.get('demo-api', {}), recursive=True) }}\"\n",
                encoding="utf-8",
            )
            (ws / "apps/fastapi/apps/demo.yml").write_text(
                "fastapi_app_demo:\n  name: demo-api\n  project: demo-api\n  hosts: app_servers\n"
                "  chdir: /opt/demo\n  module: demo:app\n",
                encoding="utf-8",
            )
            (ws / "apps/fastapi/environments/dev.yml").write_text(
                "fastapi_app_overrides: {}\n",
                encoding="utf-8",
            )

            inv = root / "control-plane-inventory.ini"
            inv.write_text(
                "[app_servers_dev]\ndev-app-01 ansible_host=127.0.0.1 deployment_environment=dev\n\n"
                "[nginx_servers_dev]\ndev-gw-01 ansible_host=127.0.0.1 deployment_environment=dev\n",
                encoding="utf-8",
            )

            resolver = cli.assets() / "resolvers/fastapi.py"
            payload = {
                "environment": "dev",
                "parameters": {"app_name": "demo-api", "play_serial": 1},
                "inventory_path": str(inv),
            }
            proc = subprocess.run(
                [sys.executable, str(resolver)],
                input=json.dumps(payload),
                text=True,
                capture_output=True,
                env=os.environ | {"GOLURK_WORKSPACE": str(ws)},
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            resolved = json.loads(proc.stdout)
            self.assertEqual(resolved["roles"]["service"], ["dev-app-01"])
            self.assertEqual(resolved["roles"]["nginx"], ["dev-gw-01"])
            self.assertEqual(resolved["roles"]["controller"], ["localhost"])

            manifest = ws / 'golurk.yml'
            original = manifest.read_text()
            manifest.write_text(original.replace('workspace/v2', 'workspace/v999'))
            failed = subprocess.run([sys.executable, str(resolver)], input=json.dumps(payload), text=True,
                                    capture_output=True, env=os.environ | {'GOLURK_WORKSPACE': str(ws)})
            self.assertNotEqual(failed.returncode, 0)
            self.assertEqual(failed.stdout, '')
            manifest.write_text(original)

            # Exercise the copied resolver without an installed Golurk package.
            bundle = root / 'bundle'
            shutil.copytree(cli.assets(), bundle / 'ansible', ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copytree(ws, bundle / 'workspace')
            frozen = subprocess.run([sys.executable, str(bundle / 'ansible/resolvers/fastapi.py')],
                                    input=json.dumps(payload), text=True, capture_output=True,
                                    env=os.environ | {'PYTHONPATH': '', 'GOLURK_WORKSPACE': str(ws)})
            self.assertEqual(frozen.returncode, 0, frozen.stderr)
            self.assertEqual(json.loads(frozen.stdout)['roles'], resolved['roles'])


    def test_deployment_resolver_uses_validated_workspace(self):
        from golurk.ansible.controller.ansible import active_workspace
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp) / "ws"
            self.assertEqual(cli.main(["init", str(ws)]), 0)
            with patch.dict(os.environ, {"GOLURK_WORKSPACE": str(ws)}):
                self.assertEqual(active_workspace(cli.assets()).root, ws.resolve())


if __name__ == "__main__":
    unittest.main()
