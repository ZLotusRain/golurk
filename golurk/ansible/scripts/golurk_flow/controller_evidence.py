"""Local writer closure, separate from transport cleanup and remote outcomes.

Only the owning execution closes a writer after saving its final bytes. Readers
never infer closure from a dead PID, take ownership, release remote reservations,
or upgrade an unknown transport. There is no environment switch for this gate.
"""
from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import uuid

from .model import FlowError, digest

WRITER_VERSION = 'golurk/controller-writer/v1alpha1'
COLLECTION_VERSION = 'golurk/collection-readiness/v1alpha1'
WRITER_FILE = 'controller-writer.json'
LOCK_FILE = '.controller-writer.lock'
TRANSPORT_FILE = 'transport-lifecycle.json'
IDENTITY_FIELDS = {'operation_job_id', 'flow_run_id', 'incident_id', 'revision'}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _safe(path):
    path = Path(os.path.abspath(path))
    if any(component.is_symlink() for component in (path, *path.parents)):
        raise FlowError('controller evidence cannot use symlinks')
    return path


def _identity(value):
    if not isinstance(value, dict) or set(value) != IDENTITY_FIELDS:
        raise FlowError('controller writer requires the complete execution identity')
    return dict(value)


def _save(path, value):
    from .executor import atomic_json
    value = dict(value)
    value['artifact_digest'] = digest({k: v for k, v in value.items() if k != 'artifact_digest'})
    atomic_json(path, value)


def _transport(run_dir, identity):
    # Kept lazy so the generic writer gate is independent of process startup.
    from .process_lifecycle import inspect_transport
    return inspect_transport(run_dir, identity)


class ControllerWriter:
    def __init__(self, run_dir, identity):
        self.directory = _safe(run_dir)
        self.identity = _identity(identity)
        self.path = self.directory / WRITER_FILE
        self.record = {'api_version': WRITER_VERSION, 'identity': self.identity,
            'token': str(uuid.uuid4()), 'state': 'open', 'transport_expected': False,
            'transport_token': None, 'execution_ref': None, 'execution_sha256': None,
            'opened_at': _now(), 'closed_at': None}

    def expect_transport(self):
        if self.record['state'] != 'open':
            raise FlowError('closed controller writer cannot launch transport')
        self.record['transport_expected'] = True
        _save(self.path, self.record)

    def close(self, execution_path):
        if self.record['state'] != 'open':
            raise FlowError('controller writer is already closed')
        execution = _safe(execution_path)
        if execution.parent != self.directory or not execution.is_file():
            raise FlowError('final execution must be a regular file in this run')
        transport = _transport(self.directory, self.identity)
        token = transport.get('token') if self.record['transport_expected'] else None
        if not self.record['transport_expected'] and (self.directory / TRANSPORT_FILE).exists():
            raise FlowError('unannounced transport cannot close a controller writer')
        self.record.update(state='closed', transport_token=token, execution_ref=execution.name,
            execution_sha256=hashlib.sha256(execution.read_bytes()).hexdigest(), closed_at=_now())
        _save(self.path, self.record)


@contextlib.contextmanager
def writer_session(run_dir, identity):
    writer = ControllerWriter(run_dir, identity)
    lock = _safe(writer.directory / LOCK_FILE)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if writer.path.exists() or writer.path.is_symlink():
            raise FlowError('controller writer identity already exists')
        _save(writer.path, writer.record)
        yield writer
    finally:
        # Exiting/being killed does NOT create a closed marker. A later reader
        # cannot prove what the interrupted writer was about to persist.
        os.close(fd)


def inspect_collection(run_dir, identity, execution_path):
    """Read-only readiness; does not create locks or rewrite a historical record."""
    result = {'api_version': COLLECTION_VERSION, 'ready': False,
              'reason': 'controller_closure_not_proven', 'writer_state': 'unknown',
              'transport_state': 'unknown', 'cleanup_confirmed': False}
    fd = None
    try:
        directory = _safe(run_dir)
        identity = _identity(identity)
        path = _safe(directory / WRITER_FILE)
        lock = _safe(directory / LOCK_FILE)
        if not path.is_file() or not lock.is_file():
            return result | {'reason': 'controller_lifecycle_missing'}
        fd = os.open(lock, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return result | {'writer_state': 'open', 'reason': 'controller_writer_active'}
        raw = path.read_bytes()
        value = json.loads(raw)
        if (not isinstance(value, dict) or value.get('api_version') != WRITER_VERSION
                or value.get('identity') != identity or not isinstance(value.get('token'), str)
                or value.get('artifact_digest') != digest({k: v for k, v in value.items() if k != 'artifact_digest'})
                or type(value.get('transport_expected')) is not bool):
            return result | {'reason': 'controller_lifecycle_mismatch'}
        result['writer_state'] = value.get('state', 'unknown')
        if value.get('state') != 'closed':
            return result
        execution = _safe(execution_path)
        if execution.parent != directory or execution.name != value.get('execution_ref') or not execution.is_file():
            return result | {'reason': 'controller_execution_reference_mismatch'}
        checksum = hashlib.sha256(execution.read_bytes()).hexdigest()
        if checksum != value.get('execution_sha256'):
            return result | {'reason': 'controller_execution_bytes_changed'}
        if value['transport_expected']:
            transport = _transport(directory, identity)
            result.update(transport_state=transport.get('state', 'unknown'),
                          cleanup_confirmed=transport.get('cleanup_confirmed') is True)
            if (transport.get('state') != 'closed' or transport.get('cleanup_confirmed') is not True
                    or not value.get('transport_token') or transport.get('token') != value['transport_token']):
                return result | {'reason': 'transport_cleanup_not_proven'}
            transport_path = _safe(directory / TRANSPORT_FILE)
            result['transport_sha256'] = hashlib.sha256(transport_path.read_bytes()).hexdigest()
        else:
            if (directory / TRANSPORT_FILE).exists() or (directory / TRANSPORT_FILE).is_symlink():
                return result | {'reason': 'unexpected_transport_record'}
            result.update(transport_state='not_started', cleanup_confirmed=True)
        return result | {'ready': True, 'reason': 'local_writers_closed',
            'writer_sha256': hashlib.sha256(raw).hexdigest(), 'saved_execution_sha256': checksum}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return result | {'reason': 'controller_lifecycle_unreadable'}
    finally:
        if fd is not None:
            os.close(fd)
