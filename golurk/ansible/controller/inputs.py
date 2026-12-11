"""One declaration reference rule for resolution, binding and input verification."""

from pathlib import Path

from .ansible import active_workspace
from .evidence import safe_path
from .workspace import WorkspaceError


def declaration_path(reference, root: Path, *, workspace=None, bound=False):
    ws = active_workspace(root, workspace)
    base = ws.root if ws else root
    relative = Path(reference)
    if ".." in relative.parts or (relative.is_absolute() and not bound):
        raise WorkspaceError("Declaration requires a confined relative reference")
    path = safe_path(relative if relative.is_absolute() else base / relative)
    if not path.is_relative_to(base):
        raise WorkspaceError("Declaration is outside the selected workspace")
    return path


def validate_snapshot_references(plan, root: Path, *, workspace=None):
    ws = active_workspace(root, workspace)
    base = ws.root if ws else root
    references = list(plan["input_files"])
    references += [
        project["archive_path"]
        for host in plan["hosts"].values()
        for project in host["projects"]
    ]
    references += [
        item["source_file"]
        for host in plan["hosts"].values()
        for project in host["projects"]
        for item in project.get("configuration_files", [])
    ]
    if any(not safe_path(reference).is_relative_to(base) for reference in references):
        raise WorkspaceError("Input is outside the selected frozen workspace")
