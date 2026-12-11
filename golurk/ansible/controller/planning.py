"""Compile verified deployment plans through the native Ansible boundary."""

from pathlib import Path

from .ansible import run_plan

ROOT = Path(__file__).resolve().parents[1]


def build_deployment_plan(
    deployment_file,
    inventory_path,
    environment=None,
    expected_revision=None,
    timeout=90,
    *,
    workspace=None,
):
    from golurk_flow.deployment_model import verify_deployment

    parameters = {"deployment_file": str(Path(deployment_file).resolve(strict=True))}
    if expected_revision is not None:
        parameters["expected_deployment_revision"] = expected_revision
    plan = run_plan(
        ROOT,
        "playbooks/deployment_flow.yml",
        inventory_path,
        environment,
        parameters,
        "deployment_flow_plan",
        workspace=workspace,
        timeout=timeout,
        owned=True,
    )
    return verify_deployment(plan)
