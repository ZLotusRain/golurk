"""Pinned, separate runtime private files; never include their bytes in artifacts.

Business layouts are validated by project_policy. This module owns bounded
file reads, safe destinations, immutable digests, freezing and materialization.
"""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path, PurePosixPath

from .model import FlowError, SHA256, digest

from .project_policy import validate_configuration_policy
LIMIT = 1024 * 1024


def _destination_path(value):
    if not isinstance(value, str) or not value or len(value) > 1024:
        return False
    path = PurePosixPath(value)
    return (bool(path.parts) and not path.is_absolute() and str(path) == value
            and '..' not in path.parts and path.parts[0] not in {'.venv', '.golurk-release.json'}
            and not any(c in value for c in '\x00\r\n\\'))


def _source(value):
    if not isinstance(value, str) or not value.startswith('/') or any(c in value for c in '\x00\n\r'):
        raise FlowError('private_configuration_source_invalid')
    path = Path(value)
    if ('..' in path.parts or any(p.is_symlink() for p in (path, *path.parents))
            or not path.is_file() or path.stat().st_size > LIMIT):
        raise FlowError('private_configuration_source_unavailable')
    return path


def _bytes(item):
    data = _source(item['source_file']).read_bytes()
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != item['sha256']:
        raise FlowError('private_configuration_digest_mismatch')
    return data


def configuration_digest(archive_sha256, files, *, configuration_group=None):
    value = {'archive_sha256': archive_sha256,
             'configuration_files': {item['path']: item['sha256'] for item in files}}
    if configuration_group is not None:
        value.update(configuration_layout='files', configuration_group=configuration_group)
    return digest(value)


def validate_configuration(project):
    """Validate frozen metadata on the host without reading controller paths."""
    files = project.get('configuration_files')
    if files is None:
        if project.get('configuration_layout') == 'files' and 'release_digest' not in project:
            validate_configuration_policy(project)
        elif any(key in project for key in ('release_digest', 'configuration_layout', 'configuration_group')):
            raise FlowError('release_digest_requires_configuration')
        return project['archive_sha256']
    if not isinstance(files, list) or not files:
        raise FlowError('private_configuration_files_invalid')
    seen = set()
    for item in files:
        if (not isinstance(item, dict) or set(item) != {'path', 'source_file', 'sha256'}
                or not _destination_path(item['path']) or item['path'] in seen
                or not isinstance(item['sha256'], str) or not SHA256.fullmatch(item['sha256'])
                or not isinstance(item['source_file'], str) or not item['source_file'].startswith('/')
                or '..' in Path(item['source_file']).parts
                or any(c in item['source_file'] for c in '\x00\n\r')
                or project['manifest'].get(item['path']) != item['sha256']):
            raise FlowError('private_configuration_metadata_invalid')
        seen.add(item['path'])
    validate_configuration_policy(project)
    manifest = project['manifest']
    if any(str(parent) in manifest for relative in manifest
           for parent in PurePosixPath(relative).parents if str(parent) != '.'):
        raise FlowError('private_configuration_file_directory_conflict')
    result = configuration_digest(project['archive_sha256'], files, configuration_group=project.get('configuration_group'))
    if project.get('release_digest') != result:
        raise FlowError('private_configuration_release_identity_mismatch')
    return result


def compile_configuration(project, files, base):
    """Attach config metadata after normal archive/dependency compilation."""
    if files is None:
        validate_configuration(project)
        return project
    if not isinstance(files, list) or not files:
        raise FlowError('private_configuration_files_invalid')
    result = copy.deepcopy(project)
    rows = []
    for item in files:
        if (not isinstance(item, dict) or set(item) != {'path', 'source_file', 'sha256'}
                or not _destination_path(item['path'])
                or item['path'] in result['manifest']
                or not isinstance(item['source_file'], str)):
            raise FlowError('private_configuration_must_be_separate_from_archive')
        source = Path(item['source_file'])
        if not source.is_absolute():
            source = Path(base) / source
        row = dict(item, source_file=str(source.absolute()))
        _bytes(row)
        rows.append(row)
        result['manifest'][item['path']] = item['sha256']
    result['configuration_files'] = sorted(rows, key=lambda item: item['path'])
    result['release_digest'] = configuration_digest(project['archive_sha256'], rows, configuration_group=project.get('configuration_group'))
    validate_configuration(result)
    result['remote_path'] = project['release_root'] + '/' + project['name'] + '/' + result['release_digest']
    if result['dependency']['action'] == 'python.venv':
        result['dependency']['venv_dir'] = result['remote_path'] + '/.venv'
    return result


def freeze_configurations(plan, destination):
    """Freeze once, after validating all bytes, into the private run directory."""
    items = {}
    for host in plan['hosts'].values():
        for project in host['projects']:
            validate_configuration(project)
            for item in project.get('configuration_files', []):
                data = _bytes(item)
                if project['sync']:
                    items[item['sha256']] = data
    if not items:
        return {}
    destination = Path(destination)
    if any(p.is_symlink() for p in (destination, *destination.parents)):
        raise FlowError('private_configuration_destination_unsafe')
    destination.mkdir(parents=True, mode=0o700, exist_ok=False)
    result = {}
    for checksum, data in items.items():
        target = destination / checksum
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        result[checksum] = str(target)
    return result


def materialize_configurations(project, destination=None):
    """Local controller mirror only; matching files are never rewritten.

    Ansible applies root and the frozen service group (default root), 0640.
    This local helper
    keeps current-user files 0600 and is not a remote privilege validation.
    """
    validate_configuration(project)
    root = Path(destination or project['remote_path'])
    if not root.is_absolute() or any(p.is_symlink() for p in (root, *root.parents)):
        raise FlowError('private_configuration_destination_unsafe')
    rows = [(item, _bytes(item)) for item in project.get('configuration_files', [])]
    for item, data in rows:
        target = root / item['path']
        if any(p.is_symlink() for p in (target, *target.parents)):
            raise FlowError('private_configuration_destination_unsafe')
        if target.exists():
            if not target.is_file() or target.read_bytes() != data:
                raise FlowError('private_configuration_existing_drift')
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    return {'status': 'verified', 'release_digest': project.get('release_digest', project['archive_sha256']),
            'configuration_files': {item['path']: item['sha256'] for item in project.get('configuration_files', [])}}
