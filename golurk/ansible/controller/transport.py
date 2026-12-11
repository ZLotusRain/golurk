#!/usr/bin/env python3
"""Frozen runtime transport and host receipt verification; no CLI dispatch."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from golurk_flow.model import FlowError

ROOT = Path(__file__).resolve().parents[1]


def run_transport(
    command, environment, cwd, timeout, *, lifecycle_dir=None, identity=None
):
    """Finite owned transport; cleanup evidence is separate from its return code."""
    from golurk_flow.process_lifecycle import run_owned, run_ansible_owned

    controlled_playbooks = {
        Path(cwd) / "playbooks/deployment_flow_apply.yml",
        Path(cwd) / "playbooks/deployment_flow_apply.yml",
    }
    runner = (
        run_ansible_owned
        if len(command) > 1 and Path(command[1]) in controlled_playbooks
        else run_owned
    )
    result = runner(
        command,
        environment,
        cwd,
        timeout,
        capture=lifecycle_dir is not None,
        lifecycle_dir=lifecycle_dir,
        identity=identity,
    )
    if lifecycle_dir is not None:
        path = Path(lifecycle_dir) / "transport-output.private.log"
        if not path.exists():
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(descriptor, "wb") as output:
                output.write(result.get("stdout") or b"")
        elif path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise FlowError("transport output is not a private regular file")
    return result["returncode"], result["interrupted"]


def write_json(value, destination=None):
    serialized = json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
    if destination:
        path = Path(destination)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=path.parent, prefix="." + path.name, delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.chmod(0o600)
        temporary.replace(path)
    else:
        sys.stdout.write(serialized)


def freeze_runtime(plan, destination):
    from golurk_flow.model import digest

    manifest = plan.get("implementation_manifest", {})
    if not manifest or digest(manifest) != plan.get("implementation_digest"):
        raise FlowError("implementation manifest is missing or changed")
    root = Path(destination)
    for relative, checksum in manifest.items():
        path = Path(relative)
        if path.is_absolute() or ".." in path.parts:
            raise FlowError("implementation manifest path is invalid")
        source = ROOT / path
        if source.is_symlink():
            raise FlowError("implementation sources cannot be symlinks")
        payload = source.read_bytes()
        if hashlib.sha256(payload).hexdigest() != checksum:
            raise FlowError(
                "executor source changed after plan/check; review a new plan"
            )
        target = root / path
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        target.write_bytes(payload)
        target.chmod(0o600)
    return root


def validate_host_receipt(plan, value, node, operation_id, run_id):
    """Shared transport/outer-stage boundary; a nested result keeps its cause."""
    expected_ids = {
        item["instance_id"] for item in plan["instances"] if item["node"] == node
    }
    returned = value.get("instances") if isinstance(value, dict) else None
    if (
        not isinstance(returned, list)
        or any(not isinstance(item, dict) for item in returned)
        or value.get("status") not in {"success", "failed", "unknown"}
        or value.get("revision") != plan["revision"]
        or value.get("operation_job_id") != operation_id
        or value.get("flow_run_id") != run_id
        or value.get("simulation") is not plan["simulation"]
        or value.get("api_version") != "golurk/flow-result/v1alpha1"
        or value.get("node") != node
        or {item.get("instance_id") for item in returned} != expected_ids
        or len(returned) != len(expected_ids)
        or any(
            item.get("outcome") not in {"success", "failed", "unknown", "not_executed"}
            for item in returned
        )
        or (
            value["status"] == "success"
            and any(item.get("outcome") != "success" for item in returned)
        )
    ):
        raise FlowError("instance receipt identity mismatch")
    return value
