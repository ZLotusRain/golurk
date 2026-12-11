"""Bounded maintenance of one instance's closed, rotated logs.

The executor journals action intent before calling this module. Nothing here
truncates an active file, recursively removes a directory, or replays recovery.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import time
from typing import Callable


class LogSafetyError(RuntimeError):
    pass


def _fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)


def linux_open_files() -> set[tuple[int, int]]:
    """Fail closed unless every live process's descriptors can be inspected."""
    proc = Path('/proc')
    if not (proc / 'self/fd').is_dir():
        raise LogSafetyError('complete descriptor inspection is unavailable')
    opened = set()
    for process in proc.iterdir():
        if not process.name.isdigit():
            continue
        try:
            descriptors = list((process / 'fd').iterdir())
        except FileNotFoundError:
            continue  # Process exited during enumeration.
        except OSError as exc:
            raise LogSafetyError('descriptor inspection was incomplete') from exc
        for descriptor in descriptors:
            try:
                info = descriptor.stat()
                opened.add((info.st_dev, info.st_ino))
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise LogSafetyError('descriptor inspection was incomplete') from exc
    return opened


def _opened(provider):
    values = provider()
    result = set()
    for value in values:
        if isinstance(value, tuple):
            result.add(value)
        else:
            info = Path(value).stat()
            result.add((info.st_dev, info.st_ino))
    return result


def _persist(path, value):
    payload = json.dumps(value, indent=2, sort_keys=True).encode()
    temporary = path.with_suffix('.tmp')
    with open(temporary, 'xb') as stream:
        os.chmod(temporary, 0o600)
        stream.write(payload)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    descriptor = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def prune_rotated(instance: dict, action: dict, evidence_dir, *,
                  open_files: Callable | None = None, now=None,
                  recovery=False) -> dict:
    """Archive candidates durably before deletion; retain everything on doubt.

    ``open_files`` is a test boundary; production always scans Linux /proc.
    An action with an existing manifest is never replayed, including when its
    previous deletion result is unknown.
    """
    if recovery:
        return {'status': 'skipped', 'reason': 'recovery_never_replays_cleanup'}
    if action.get('scope') != 'current_instance':
        raise LogSafetyError('log maintenance must have current_instance scope')
    age = action.get('min_age_days', 7)
    budget = action.get('max_delete_bytes_per_run', 1073741824)
    if isinstance(age, bool) or not isinstance(age, (int, float)) or not math.isfinite(age) or age < 1:
        raise LogSafetyError('min_age_days must be at least one')
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
        raise LogSafetyError('max_delete_bytes_per_run must be positive')
    root = Path(instance['log_dir'])
    active = Path(instance['log_file'])
    if not active.is_absolute():
        active = root / active
    if not root.is_absolute() or active.parent != root:
        raise LogSafetyError('log path must belong to the isolated instance directory')
    # No ancestor may be a symlink: ownership cannot be inferred across links.
    if any(path.is_symlink() for path in (root, *root.parents)):
        raise LogSafetyError('symlink log directories are not supported')
    evidence = Path(evidence_dir)
    evidence.mkdir(mode=0o700, parents=True, exist_ok=True)
    evidence.chmod(0o700)
    manifest_path = evidence / 'log-maintenance.json'
    if manifest_path.exists():
        return {'status': 'skipped', 'reason': 'prior_action_requires_reconciliation',
                'evidence_ref': str(manifest_path)}
    if not root.exists():
        _persist(manifest_path, {'status': 'completed', 'candidates': [], 'deleted_bytes': 0})
        return {'status': 'completed', 'deleted_count': 0, 'evidence_ref': str(manifest_path)}
    provider = open_files or linux_open_files
    opened = _opened(provider)
    cutoff = (time.time() if now is None else now) - age * 86400
    rotation = re.compile(re.escape(active.name) + r'\.(?:[1-9][0-9]*|[0-9]{8}(?:[-T][0-9-]+)?)(?:\.gz)?$')
    candidates = []
    total = 0
    for path in sorted(root.iterdir()):
        info = path.lstat()
        if (not rotation.fullmatch(path.name) or not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1 or info.st_mtime > cutoff
                or (info.st_dev, info.st_ino) in opened):
            continue
        if total + info.st_size > budget:
            continue
        total += info.st_size
        candidates.append((path, info))
    manifest = {'status': 'archiving', 'instance_id': instance['instance_id'],
                'candidates': [], 'deleted_bytes': 0}
    _persist(manifest_path, manifest)
    try:
        # Preserve the complete selected evidence set before deleting any file.
        for path, before in candidates:
            descriptor = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
            archive = evidence / path.name
            with os.fdopen(descriptor, 'rb') as source, open(archive, 'xb') as target:
                os.chmod(archive, 0o600)
                if _fingerprint(os.fstat(source.fileno())) != _fingerprint(before):
                    raise LogSafetyError('log changed before archival')
                digest = hashlib.sha256()
                remaining = before.st_size
                while remaining:
                    chunk = source.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise LogSafetyError('log shrank during archival')
                    target.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                if source.read(1):
                    raise LogSafetyError('log grew during archival')
                target.flush()
                os.fsync(target.fileno())
                if _fingerprint(os.fstat(source.fileno())) != _fingerprint(before):
                    raise LogSafetyError('log changed during archival')
            verify = hashlib.sha256()
            with open(archive, 'rb') as saved:
                for chunk in iter(lambda: saved.read(1024 * 1024), b''):
                    verify.update(chunk)
            if verify.hexdigest() != digest.hexdigest():
                raise LogSafetyError('archive verification failed')
            manifest['candidates'].append({'file_ref': str(path), 'archive_ref': str(archive),
                                            'sha256': digest.hexdigest(), 'size': before.st_size,
                                            'status': 'archived'})
            _persist(manifest_path, manifest)
        opened = _opened(provider)
        for path, before in candidates:
            if (_fingerprint(path.lstat()) != _fingerprint(before)
                    or (before.st_dev, before.st_ino) in opened):
                raise LogSafetyError('log changed or reopened after archival')
        manifest['status'] = 'deleting'
        _persist(manifest_path, manifest)
        for entry, (path, before) in zip(manifest['candidates'], candidates):
            if (_fingerprint(path.lstat()) != _fingerprint(before)
                    or (before.st_dev, before.st_ino) in _opened(provider)):
                raise LogSafetyError('log changed immediately before deletion')
            entry['status'] = 'delete_intent'
            _persist(manifest_path, manifest)
            path.unlink()
            entry['status'] = 'deleted'
            manifest['deleted_bytes'] += before.st_size
            _persist(manifest_path, manifest)
        manifest['status'] = 'completed'
        _persist(manifest_path, manifest)
        return {'status': 'completed', 'deleted_count': len(candidates),
                'deleted_bytes': manifest['deleted_bytes'], 'evidence_ref': str(manifest_path)}
    except BaseException:
        manifest['status'] = 'unknown'
        _persist(manifest_path, manifest)
        raise
