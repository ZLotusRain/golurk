"""Resolve FastAPI targets; workspace semantics belong to the controller."""

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
from controller.ansible import run_plan


def resolve_request(request):
    parameters = request.get("parameters") or {}
    if set(parameters) - {"app_name", "play_serial", "deploy_env"}:
        raise ValueError("Unsupported FastAPI plan parameters")
    if parameters.get("deploy_env", request["environment"]) != request["environment"]:
        raise ValueError("Environment mismatch")
    return run_plan(
        ROOT,
        "playbooks/deploy_fastapi.yml",
        request["inventory_path"],
        request["environment"],
        parameters,
        "fastapi_plan",
        workspace=request.get("workspace"),
    )


def main():
    try:
        json.dump(resolve_request(json.load(sys.stdin)), sys.stdout, sort_keys=True)
        sys.stdout.write("\n")
        return 0
    except Exception:
        print(
            "FastAPI plan resolution rejected; check workspace and action inputs",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
