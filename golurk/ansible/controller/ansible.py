"""Ansible invocation and workspace context shared by CLI and resolvers."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .workspace import Workspace, WorkspaceError, build_ansible_env, load_workspace


def active_workspace(root: Path, reference=None) -> Workspace | None:
    frozen = root.parent / "workspace"
    candidate = reference or (
        frozen
        if (frozen / "golurk.yml").is_file()
        else os.environ.get("GOLURK_WORKSPACE")
    )
    if not candidate:
        return None
    workspace = load_workspace(candidate)
    if (frozen / "golurk.yml").is_file() and workspace.root != frozen.resolve():
        raise WorkspaceError("A frozen action cannot read a different live workspace")
    return workspace


def context_inventory(
    root: Path, workspace: Workspace | None, environment, destination: Path
) -> Path:
    if workspace is not None and environment is not None:
        workspace.require_environment(str(environment))
    document = {"plugin": "golurk_context", "environment": environment}
    if workspace:
        document["workspace"] = str(workspace.root)
    destination.write_text(json.dumps(document), encoding="utf-8")
    destination.chmod(0o600)
    return destination


def run_plan(
    root: Path,
    playbook: str,
    inventory,
    environment,
    parameters,
    callback: str,
    *,
    workspace=None,
    timeout=90,
    owned=False,
):
    ws = active_workspace(root, workspace)
    env = build_ansible_env(ws, root)
    env["ANSIBLE_STDOUT_CALLBACK"] = callback
    binary = shutil.which("ansible-playbook", path=env.get("PATH"))
    if binary is None:
        raise WorkspaceError("ansible-playbook not found")
    with tempfile.TemporaryDirectory(prefix="golurk-plan-") as temporary:
        directory = Path(temporary)
        env["ANSIBLE_LOCAL_TEMP"] = temporary
        env["ANSIBLE_REMOTE_TEMP"] = temporary + "/remote"
        overlay = context_inventory(
            root, ws, environment, directory / "workspace.golurk-context.yml"
        )
        variables = dict(parameters)
        if environment is not None:
            variables["deploy_env"] = str(environment)
        path = directory / "parameters.json"
        path.write_text(json.dumps(variables), encoding="utf-8")
        path.chmod(0o600)
        command = [
            binary,
            str(root / playbook),
            "--check",
            "--tags",
            "plan",
            "-i",
            str(inventory),
            "-i",
            str(overlay),
            "--extra-vars",
            "@" + str(path),
        ]
        if owned:
            from golurk_flow.process_lifecycle import run_ansible_owned

            result = run_ansible_owned(command, env, root, timeout, capture=True)
        else:
            # FastAPI target preview only runs controller evaluation and facts.
            # Protected deployment planning retains its owned transport proof.
            import signal

            process = subprocess.Popen(
                command,
                env=env,
                cwd=root,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                output, _ = process.communicate(timeout=timeout)
                result = {
                    "returncode": process.returncode,
                    "interrupted": False,
                    "stdout": output,
                }
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=5)
    if result["interrupted"] or result["returncode"]:
        # Raw YAML/inventory diagnostics can contain secrets.
        raise WorkspaceError(
            "Ansible plan rejected the workspace, inputs or target identities"
        )
    try:
        return json.loads(result["stdout"])
    except (ValueError, TypeError):
        raise WorkspaceError("Ansible did not return a deployment contract") from None
