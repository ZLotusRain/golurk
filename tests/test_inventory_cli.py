"""Integration coverage for target isolation and declarative workspace boundaries."""
from contextlib import redirect_stdout, redirect_stderr
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import yaml

from golurk import cli
from golurk.ansible.controller.workspace import load_workspace, build_ansible_env, WorkspaceError


@unittest.skipUnless(shutil.which('ansible-inventory'), 'Ansible is required')
class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='golurk-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'workspace'
        with redirect_stdout(io.StringIO()):
            cli.main(['init', str(self.root)])
        self.ws = load_workspace(self.root)
        self.env = build_ansible_env(self.ws, cli.assets())
        self.env['ANSIBLE_LOCAL_TEMP'] = str(Path(self.temporary.name) / 'ansible')

    def inventory(self, **overrides):
        return subprocess.run(['ansible-inventory', '-i', str(self.ws.resolve_inventory()), '--list'],
                              env=self.env | overrides, capture_output=True, text=True)

    def topology(self, env, document):
        (self.root / f'inventory/servers/{env}.yml').write_text(yaml.safe_dump(document))

    def test_multirole_defaults_and_environment_precedence(self):
        manifest = yaml.safe_load((self.root / 'golurk.yml').read_text())
        manifest['roles'].append('gateway_servers')
        (self.root / 'golurk.yml').write_text(yaml.safe_dump(manifest))
        self.ws = load_workspace(self.root)
        self.topology('dev', {'defaults': {'profile': 'default'}, 'hosts': {
            'dev-app-01': {'ansible_host': '127.0.0.1', 'roles': ['app_servers', 'gateway_servers']}}})
        (self.root / 'environments/dev.yml').write_text('uv_index_url: https://example.invalid/simple\n')
        result = self.inventory()
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        host = data['_meta']['hostvars']['dev-app-01']
        self.assertEqual(host['deployment_node_id'], 'dev-app-01')
        self.assertEqual(host['deployment_roles'], ['app_servers', 'gateway_servers'])
        self.assertEqual(host['ansible_user'], 'root')
        self.assertEqual(host['uv_index_url'], 'https://example.invalid/simple')
        self.assertIn('deploy', host['deploy_common_excludes'])
        self.assertEqual(data['gateway_servers_dev']['hosts'], ['dev-app-01'])

    def test_typo_roles_duplicate_endpoints_and_private_addresses_rejected(self):
        for first, second in [
            ({'roles': ['app_server']}, None),
            ({'roles': ['app_servers'], 'ansible_host': '10.0.0.1'}, {'roles': ['app_servers'], 'ansible_host': '10.0.0.1'}),
            ({'roles': ['app_servers'], 'private_ip': '10.0.0.1'}, {'roles': ['app_servers'], 'private_ip': '10.0.0.1'}),
        ]:
            with self.subTest(first=first):
                hosts = {'host-a': first}
                if second:
                    hosts['host-b'] = second
                self.topology('dev', {'hosts': hosts})
                self.assertNotEqual(self.inventory().returncode, 0)

    def test_duplicate_yaml_keys_rejected(self):
        (self.root / 'inventory/servers/dev.yml').write_text('hosts:\n  host-a: {roles: [app_servers]}\n  host-a: {roles: [app_servers]}\n')
        self.assertNotEqual(self.inventory().returncode, 0)

    def test_private_credentials_and_missing_profile(self):
        credentials = self.root / '.local/credentials.yml'
        credentials.write_text(yaml.safe_dump({'profiles': {'batch': {'ansible_password': 'test-only-value'}}, 'hosts': {'dev-app-01': 'batch'}}))
        credentials.chmod(0o600)
        result = self.inventory()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['_meta']['hostvars']['dev-app-01']['ansible_password'], 'test-only-value')
        self.assertNotEqual(self.inventory(GOLURK_REQUIRE_CREDENTIALS='1').returncode, 0)
        credentials.write_text('hosts: {dev-app-01: missing}\n')
        self.assertNotEqual(self.inventory().returncode, 0)
        credentials.chmod(0o644)
        self.assertNotEqual(self.inventory().returncode, 0)

    def test_limit_can_only_narrow_environment_and_role(self):
        self.assertEqual(cli._selected_hosts(self.ws, 'dev', 'app_servers', 'all', self.env), ['dev-app-01'])
        with self.assertRaises(WorkspaceError):
            cli._selected_hosts(self.ws, 'dev', None, 'env_prod', self.env)
        with self.assertRaises(WorkspaceError):
            cli._selected_hosts(self.ws, 'dev', 'app_server', None, self.env)
        self.assertEqual(cli._selected_hosts(self.ws, 'dev', None, 'env_dev,env_prod', self.env), ['dev-app-01'])

    def test_cli_preview_and_catalog_configuration(self):
        manifest = yaml.safe_load((self.root / 'golurk.yml').read_text())
        manifest['catalogs']['pm2'] = 'apps/pm2'
        (self.root / 'golurk.yml').write_text(yaml.safe_dump(manifest))
        catalog = self.root / 'apps/pm2';catalog.mkdir()
        (catalog / 'demo.yml').write_text('pm2_cwd: /opt/demo\npm2_ecosystem: /opt/demo/ecosystem.cjs\n')
        observed = []
        real_run = subprocess.run
        def run(command, **kwargs):
            if Path(command[0]).name == 'ansible-playbook':
                parameter = Path(command[command.index('--extra-vars') + 1][1:])
                observed.append((command, json.loads(parameter.read_text()), parameter.stat().st_mode & 0o777))
                return subprocess.CompletedProcess(command, 0)
            return real_run(command, **kwargs)
        with patch('golurk.cli.subprocess.run', side_effect=run):
            self.assertEqual(cli.main(['deploy', 'pm2', '-w', str(self.root), '-e', 'dev', '--app', 'demo']), 0)
        command, values, mode = observed[0]
        self.assertIn('--check', command)
        self.assertEqual(command[command.index('--limit') + 1], 'dev-app-01')
        self.assertEqual(values['pm2_cwd'], '/opt/demo')
        self.assertEqual(mode, 0o600)

    def test_bootstrap_framework_defaults_loaded_without_connection(self):
        result = subprocess.run(['ansible-playbook', str(cli.assets() / 'playbooks/bootstrap.yml'),
                                 '-i', str(self.ws.resolve_inventory()), '--check', '--limit', 'dev-app-01',
                                 '--start-at-task', 'Decide whether bootstrap must run'],
                                env=self.env, capture_output=True, text=True)
        # Runtime state is deliberately absent because the earlier read was skipped.
        self.assertNotIn("'bootstrap_force' is undefined", result.stdout)
        self.assertIn('bootstrap_runtime_state', result.stdout)

    def test_hosts_displays_registered_memberships(self):
        output = io.StringIO()
        with patch.dict(os.environ, {'ANSIBLE_LOCAL_TEMP': self.env['ANSIBLE_LOCAL_TEMP']}), redirect_stdout(output):
            self.assertEqual(cli.main(['-w', str(self.root), 'hosts', '-e', 'dev']), 0)
        self.assertIn('dev-app-01', output.getvalue())
        self.assertIn('roles=app_servers', output.getvalue())

    def test_validate_reports_redundant_identity_without_values(self):
        self.topology('dev', {'hosts': {'dev-app-01': {'roles': ['app_servers'], 'deployment_node_id': 'dev-app-01'}}})
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['-w', str(self.root), 'validate']), 1)
        self.assertIn('redundant deployment_node_id', output.getvalue())
