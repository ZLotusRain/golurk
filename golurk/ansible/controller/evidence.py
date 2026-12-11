"""Controlled paths and write-once controller evidence; no remote effects."""

import hashlib
import json
import os
from pathlib import Path
import tempfile

from golurk_flow.model import FlowError


def safe_path(value, *, directory=False, existing=True):
    path = Path(os.path.abspath(os.fspath(value)))
    for component in (path, *path.parents):
        if component.is_symlink():
            raise FlowError("symlink is not a controlled evidence path")
    if existing and not path.exists():
        raise FileNotFoundError(path)
    if existing and (not path.is_dir() if directory else not path.is_file()):
        raise FlowError("controlled evidence path has the wrong type")
    return path


def read_document(path):
    path = safe_path(path)
    if path.stat().st_size > 64 * 1024 * 1024:
        raise FlowError("saved evidence is too large")
    raw = path.read_bytes()
    return json.loads(raw), hashlib.sha256(raw).hexdigest()


def read_json(path):
    return read_document(path)[0]


def write_once(value, destination):
    """Idempotent publication: an existing identity never receives different bytes."""
    destination = safe_path(destination, existing=False)
    payload = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    if destination.exists():
        if not destination.is_file() or destination.read_bytes() != payload:
            raise FlowError("evidence identity already exists with different bytes")
        return
    destination.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as temporary:
        temp = Path(temporary.name)
        try:
            os.chmod(temp, 0o600)
            temporary.write(payload)
            temporary.flush()
            os.fsync(temporary.fileno())
            try:
                os.link(temp, destination)
            except FileExistsError:
                if destination.read_bytes() != payload:
                    raise FlowError("concurrent evidence identity conflict") from None
        finally:
            temp.unlink(missing_ok=True)
