"""Resolve the frozen deployment contract using shared controller rules."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
from controller.inputs import declaration_path, validate_snapshot_references
from controller.planning import build_deployment_plan
from controller.evidence import write_once
from golurk_flow.deployment_model import deployment_contract


def resolve_request(request):
    parameters = request["parameters"]
    if set(parameters) - {"deployment_file", "deploy_env"}:
        raise ValueError("Unsupported deployment parameters")
    if parameters.get("deploy_env", request["environment"]) != request["environment"]:
        raise ValueError("Environment mismatch")
    workspace = request.get("workspace")
    path = declaration_path(parameters["deployment_file"], ROOT, workspace=workspace)
    plan = build_deployment_plan(
        path, request["inventory_path"], request["environment"], workspace=workspace
    )
    validate_snapshot_references(plan, ROOT, workspace=workspace)
    write_once(plan, ROOT / "plans" / (plan["revision"] + ".json"))
    return deployment_contract(plan)


def main():
    try:
        json.dump(resolve_request(json.load(sys.stdin)), sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    except Exception:
        print(
            "Deployment plan resolution rejected; check frozen workspace and references",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
