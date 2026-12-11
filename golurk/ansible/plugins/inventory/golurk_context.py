"""Add workspace variable groups to an authoritative external inventory.

No business host is added. Connection values and host variables remain owned by
that inventory; workspace defaults retain Ansible group-level precedence.
"""

import sys
from pathlib import Path

from ansible.errors import AnsibleParserError
from ansible.plugins.inventory import BaseInventoryPlugin

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from controller.workspace import load_workspace, read_yaml

DOCUMENTATION = """
name: golurk_context
plugin_type: inventory
short_description: Add Golurk workspace variables without importing host topology
options:
  plugin:
    description: Plugin token.
    required: true
    choices: [golurk_context]
  workspace:
    description: Validated workspace root or manifest.
    type: path
  environment:
    description: Selected deployment environment.
    type: str
"""


class InventoryModule(BaseInventoryPlugin):
    NAME = "golurk_context"

    def verify_file(self, path):
        return super().verify_file(path) and path.endswith(".golurk-context.yml")

    def parse(self, inventory, loader, path, cache=True):
        super().parse(inventory, loader, path, cache)
        config = self._read_config_data(path)
        try:
            workspace = (
                load_workspace(config["workspace"]) if config.get("workspace") else None
            )
            environment = config.get("environment")
            if workspace:
                if environment is not None:
                    workspace.require_environment(environment)
                groups = workspace.group_variables(ROOT)
                for name in workspace.environments:
                    inventory.add_group("env_" + name)
                    for role in workspace.roles:
                        inventory.add_group(role + "_" + name)
                        inventory.add_child("env_" + name, role + "_" + name)
            else:
                groups = {"all": read_yaml(ROOT / "group_vars/all.yml")}
                groups["all"].update(
                    golurk_root=str(ROOT), golurk_environments=[environment]
                )
            for group, values in groups.items():
                inventory.add_group(group)
                for name, value in values.items():
                    inventory.set_variable(group, name, value)
            # Only the controller receives selected environment values directly;
            # business hosts inherit through groups and keep their own overrides.
            inventory.add_host("localhost")
            inventory.set_variable("localhost", "ansible_connection", "local")
            inventory.set_variable(
                "localhost", "ansible_python_interpreter", sys.executable
            )
            for name, value in groups.get("env_" + str(environment), {}).items():
                inventory.set_variable("localhost", name, value)
        except Exception as exc:
            raise AnsibleParserError("Golurk workspace context rejected") from exc
