#!/usr/bin/env python3
"""Protected, synchronous host stage entry for the unified Ansible playbook."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

from golurk_flow.deployment_executor import execute_request
from golurk_flow.executor import atomic_json
from golurk_flow.systemd import SystemdBackend


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--request", required=True)
    parser.add_argument("--result", required=True)
    parser.add_argument("--state-dir", default=os.environ.get("GOLURK_STATE_ROOT", "/var/lib/golurk/flow"))
    args = parser.parse_args(argv)
    try:
        if sys.version_info < (3, 9):
            raise ValueError('host_python_39_required')
        request = json.loads(Path(args.request).read_text())
        if request.get("plan", {}).get("simulation"):
            # A substitute backend is injected through the Python API by local
            # acceptance tests, never silently selected on a remote host.
            raise ValueError("simulation_plan_at_formal_boundary")
        result = execute_request(request, args.state_dir, backend=SystemdBackend())
        atomic_json(args.result, result)
        response = result.get("response", {})
        print(json.dumps({"status": response.get("status", result["status"]),
                          "stage_status": response.get("stage_status"), "reason": response.get("reason"),
                          "result_ref": args.result, "revision": result.get("revision"),
                          "flow_run_id": result.get("flow_run_id"), "node": result.get("node")}, sort_keys=True))
        # The controller parses the envelope. Zero means a receipt was written,
        # not that the worker is online or the deployment succeeded.
        return 0
    except Exception:
        print("Deployment host boundary unconfirmed; inspect the protected receipt with query", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
