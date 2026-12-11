"""Host gate and resource ownership tracking for finite deployment stage runners.

The flock covers a process lifetime; the durable reservation covers the gaps
between Ansible tasks. Reservations have no expiry and are never stolen.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path


AUTHORITY_DIR = Path('/var').resolve() / 'lib/golurk'


def dependency_paths(dependency):
    """Only explicitly declared environments enter the protected resource set."""
    if dependency['action'] == 'none':
        return []
    if dependency['action'] not in {'python.venv', 'python.existing'}:
        raise ResourceRefusal('unsupported_dependency_resource')
    return [dependency['venv_dir']]


def _content_digest(value):
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class ResourceRefusal(RuntimeError):
    def __init__(self, reason, status="unknown"):
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _has_sync_recovery(state_dir, run_id):
    directory = _state_directory(Path(state_dir) / "deployments" / "recoveries")
    path = directory / (_content_digest(run_id) + ".json")
    if path.is_symlink():
        raise ResourceRefusal("sync_recovery_record_unreadable")
    if not path.exists():
        return False
    if not path.is_file():
        raise ResourceRefusal("sync_recovery_record_unreadable")
    return True


def verify_state_authority(state_dir):
    """Never open a fresh alternate namespace while a durable host authority exists.

    Formal host roots belong under /var/lib/golurk; explicit temporary paths are
    retained for simulation. Existing receipts are only inspected, never moved.
    """
    root = Path(state_dir)
    configured = os.environ.get("GOLURK_STATE_ROOT")
    if configured and root != Path(configured):
        raise ResourceRefusal("host_state_root_mismatch")
    canonical = AUTHORITY_DIR / 'flow'
    if root.parent != canonical.parent:
        if configured:
            raise ResourceRefusal("host_state_root_outside_authority_directory")
        return
    try:
        for other in canonical.parent.iterdir():
            if other == root or not other.is_dir():
                continue
            # Any retained namespace requires an explicit retirement, including
            # released receipts. A configuration change is not a migration.
            if (other / 'host-reservation.json').exists() or any(
                    (other / name).exists() and any((other / name).iterdir())
                    for name in ('instances', 'operations', 'deployments', 'evidence')):
                raise ResourceRefusal("another_host_state_namespace_exists")
    except FileNotFoundError:
        return
    except OSError:
        raise ResourceRefusal("host_state_authority_unreadable") from None


def read_reservation(state_dir):
    verify_state_authority(state_dir)
    _state_directory(state_dir)
    path = Path(state_dir) / "host-reservation.json"
    if path.is_symlink():
        raise ResourceRefusal("reservation_path_unsafe")
    if not path.exists():
        return None
    try:
        raw = path.read_bytes()
        value = json.loads(raw)
    except (OSError, ValueError):
        raise ResourceRefusal("reservation_unreadable") from None
    if (
        not isinstance(value, dict)
        or value.get("api_version") != "golurk/host-reservation/v1alpha1"
        or value.get("status") not in {"reserved", "unknown", "released"}
        or not value.get("flow_run_id")
        or not value.get("receipt_ref")
    ):
        raise ResourceRefusal("reservation_invalid")
    if _has_sync_recovery(state_dir, value["flow_run_id"]):
        from .sync_recovery import released_reservation

        return released_reservation(state_dir, value, hashlib.sha256(raw).hexdigest())
    return value


@contextlib.contextmanager
def host_gate(state_dir, *, reservation_owner=None, manage_reservation=False):
    root = Path(state_dir)
    fd = None
    try:
        if root.parent == AUTHORITY_DIR:
            _state_directory(AUTHORITY_DIR)
            AUTHORITY_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(AUTHORITY_DIR / '.host-authority.lock',
                         os.O_CREAT | os.O_RDWR | getattr(os, 'O_NOFOLLOW', 0), 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise ResourceRefusal('host_state_authority_busy') from None
        with _host_gate(root, reservation_owner=reservation_owner, manage_reservation=manage_reservation) as reservation:
            yield reservation
    finally:
        if fd is not None:
            os.close(fd)


@contextlib.contextmanager
def _host_gate(state_dir, *, reservation_owner=None, manage_reservation=False):
    """Hold this exclusive lock around host state transitions and admission."""
    verify_state_authority(state_dir)
    state_dir = _state_directory(state_dir)
    for name in ("instances", "operations", "deployments", "locks", "evidence"):
        _state_directory(state_dir / name)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = state_dir / "host-gate.lock"
    try:
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except OSError:
        raise ResourceRefusal("host_gate_unavailable") from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ResourceRefusal("host_gate_busy") from None
        reservation = read_reservation(state_dir)
        if (
            not manage_reservation
            and reservation
            and reservation["status"] != "released"
            and reservation_owner != reservation["flow_run_id"]
        ):
            raise ResourceRefusal("host_reserved_by_unresolved_deployment")
        yield reservation
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def safe_absolute_path(value):
    path = Path(value)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or str(path) != value
        or path == Path("/")
        or any(part.is_symlink() for part in (path, *path.parents))
    ):
        raise ResourceRefusal("resource_path_unsafe", "failed")
    return path


def paths_overlap(left, right):
    left, right = Path(left), Path(right)
    return left == right or left in right.parents or right in left.parents


def _state_directory(path):
    path = Path(path).absolute()
    if any(parent.is_symlink() for parent in (path, *path.parents)) or (
        path.exists() and not path.is_dir()
    ):
        raise ResourceRefusal("resource_state_directory_unsafe")
    return path


def _state_records(state_dir, name):
    path = _state_directory(Path(state_dir) / name)
    if not path.exists():
        return []
    return [item for item in path.iterdir() if item.suffix == ".json"]


def registered_resources(state_dir):
    """Read existing Flow/deployment records for ownership guards."""
    verify_state_authority(state_dir)
    state_dir = _state_directory(state_dir)
    result = []
    fields = {
        "working_directory": "release",
        "loader_python": "interpreter",
        "runtime_bin": "entrypoint",
        "allocator_env": "allocator",
        "env_file": "environment",
    }
    try:
        for path in _state_records(state_dir, "instances"):
            if path.is_symlink():
                raise ResourceRefusal("resource_state_unreadable")
            record = json.loads(path.read_text())
            if (
                not isinstance(record, dict)
                or record.get("api_version") != "golurk/flow-result/v1alpha1"
                or record.get("record_version") not in {None, "golurk/instance-state/v2"}
                or record.get("outcome") not in {"not_executed", "success", "failed", "unknown"}
            ):
                raise ResourceRefusal("resource_state_unreadable")
            trusted = record.get("trusted_baseline")
            pending = record.get("pending_launch")
            if trusted is not None and (
                not isinstance(trusted, dict)
                or not trusted.get("instance")
                or not trusted.get("deployed_instance")
            ):
                raise ResourceRefusal("resource_state_unreadable")
            if pending is not None and (
                not isinstance(pending, dict) or not pending.get("instance")
            ):
                raise ResourceRefusal("resource_state_unreadable")
            trusted = {} if trusted is None else trusted
            pending = {} if pending is None else pending
            found = False
            for spec in (
                record.get("instance"),
                trusted.get("instance"),
                trusted.get("deployed_instance"),
                pending.get("instance"),
            ):
                if spec is None:
                    continue
                if not isinstance(spec, dict) or not any(spec.get(field) for field in fields):
                    raise ResourceRefusal("resource_state_unreadable")
                for field, kind in fields.items():
                    value = spec.get(field)
                    if value:
                        if (
                            not isinstance(value, str)
                            or not Path(value).is_absolute()
                            or ".." in Path(value).parts
                        ):
                            raise ResourceRefusal("resource_state_unreadable")
                        found = True
                        result.append(
                            {
                                "path": value,
                                "kind": kind,
                                "record_ref": str(path),
                                "instance_id": spec.get("instance_id"),
                                "unresolved": bool(pending or record.get("outcome") != "success"),
                            }
                        )
            if not found:
                raise ResourceRefusal("resource_state_unreadable")
        kinds = {
            "release_dirs": "release",
            "dependency_dirs": "dependency",
            "environment_files": "environment",
            "allocator_files": "allocator",
            "service_unit_files": "unit",
        }
        for path in _state_records(state_dir, "deployments"):
            if path.is_symlink():
                raise ResourceRefusal("resource_state_unreadable")
            record = json.loads(path.read_text())
            if (
                not isinstance(record, dict)
                or record.get("api_version") != "golurk/deployment-result/v1alpha1"
                or record.get("status") not in {"running", "success", "failed", "unknown"}
                or not isinstance(record.get("stages"), dict)
                or not record["stages"]
            ):
                raise ResourceRefusal("resource_state_unreadable")
            recovered_replacement = False
            if _has_sync_recovery(state_dir, record.get("flow_run_id")):
                from .sync_recovery import completed_recovery, retired_receipt

                if retired_receipt(state_dir, path, record):
                    recovery = completed_recovery(state_dir, record["flow_run_id"])
                    if recovery["decision"]["operation"] in {
                        "abort_unstarted_sync",
                        "abort_unstarted_replacement",
                        "abort_unstarted_multi_project_sync",
                    }:
                        continue
                    recovered_replacement = True
            resources = record.get("resources")
            if resources is None:
                prepare = record["stages"].get("host.prepare", {})
                if (
                    record["status"] not in {"failed", "unknown"}
                    or prepare.get("status") not in {"failed", "unknown"}
                    or any(
                        stage.get("status") != "skipped"
                        for name, stage in record["stages"].items()
                        if name != "host.prepare"
                    )
                ):
                    raise ResourceRefusal("resource_state_unreadable")
                continue
            if not isinstance(resources, dict) or not any(resources.get(key) for key in kinds):
                raise ResourceRefusal("resource_state_unreadable")
            for key, kind in kinds.items():
                values = resources.get(key, [])
                if not isinstance(values, list):
                    raise ResourceRefusal("resource_state_unreadable")
                for value in values:
                    if (
                        not isinstance(value, str)
                        or not Path(value).is_absolute()
                        or ".." in Path(value).parts
                    ):
                        raise ResourceRefusal("resource_state_unreadable")
                    result.append(
                        {
                            "path": value,
                            "kind": kind,
                            "record_ref": str(path),
                            "flow_run_id": record.get("flow_run_id"),
                            "unresolved": not recovered_replacement
                            and record.get("status") in {"running", "unknown"},
                        }
                    )
    except ResourceRefusal:
        raise
    except (OSError, ValueError, AttributeError, TypeError):
        raise ResourceRefusal("resource_state_unreadable") from None
    return result


def live_consumers(paths):
    """Read-only Linux process proof. Missing access never means no consumer."""
    proc = Path("/proc")
    if not proc.is_dir():
        raise ResourceRefusal("resource_consumer_observation_unavailable")
    consumers = []
    for child in proc.iterdir():
        if not child.name.isdigit() or int(child.name) == os.getpid():
            continue
        try:
            references = []
            for name in ("cwd", "exe"):
                try:
                    references.append(os.readlink(child / name).removesuffix(" (deleted)"))
                except FileNotFoundError:
                    pass
            for raw in (child / "cmdline").read_bytes().split(b"\0"):
                value = raw.decode("utf-8", errors="replace")
                if value.startswith("/"):
                    references.append(value)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            raise ResourceRefusal("resource_consumer_observation_unavailable") from None
        if any(
            Path(path) == Path(reference) or Path(path) in Path(reference).parents
            for path in paths
            for reference in references
        ):
            consumers.append({"pid": int(child.name), "reason": "process_uses_resource"})
    return consumers
