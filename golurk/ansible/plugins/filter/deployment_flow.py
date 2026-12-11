"""Compile the unified plan against Ansible's already merged inventory."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from golurk_flow.deployment_model import compile_deployment


class FilterModule:
    def filters(self):
        return {'deployment_flow_compile': compile_deployment}
