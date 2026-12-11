"""Explicit stopped replacement completion under the existing recovery host gate.

No launch, dependency action, lock stealing or automatic replay. Old receipts and
backups remain immutable. Publication of the common recovery record is the sole
reservation-release boundary, even if file repair or daemon-reload is interrupted.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile

from .managed_services import service_stage, split_replacement
from .executor import atomic_json, timestamp
from .resources import ResourceRefusal, live_consumers, safe_absolute_path

CHECKS = {'original_identity', 'stage_intents', 'release', 'replacement', 'live_consumers'}


def protected_bytes(path, mode):
    path = safe_absolute_path(str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                or before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != mode
                or before.st_size > 2097152):
            raise ResourceRefusal('replacement_file_identity_unconfirmed')
        raw = bytearray()
        while len(raw) <= 2097152:
            block = os.read(fd, min(65536, 2097153 - len(raw)))
            if not block:
                break
            raw.extend(block)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if len(raw) > 2097152 or any(getattr(before, k) != getattr(other, k)
                for other in (os.fstat(fd), path.lstat()) for k in fields):
            raise ResourceRefusal('replacement_file_changed_during_observation')
        return bytes(raw)
    finally:
        os.close(fd)


def inspect_runtime(runtime, action):
    from .managed_service_runtime import FIELDS
    from .managed_services import binding_version
    from .existing_environment import executable_matches

    desired, previous = split_replacement(action)
    if previous is None:
        raise ResourceRefusal('replacement_prior_binding_required')
    for service in (previous, desired):
        runtime._validate(service)
    binding = runtime._state_path(desired['name'])
    history = safe_absolute_path(str(binding.parent / 'replacements' /
        (previous['service_digest'] + '-' + desired['service_digest'])))
    for path in (history.parent, history):
        metadata = path.stat()
        if not path.is_dir() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
            raise ResourceRefusal('replacement_backup_not_protected')
    backup = {name: protected_bytes(history / name, 0o600)
              for name in ('binding.json', 'unit.service', 'intent.json')}
    old = json.loads(backup['binding.json'])
    if (set(old) != {'api_version', 'service', 'executable_path'}
            or old['api_version'] != (binding_version(previous))
            or {k: v for k, v in old['service'].items() if k != 'operation'} !=
               {k: v for k, v in previous.items() if k != 'operation'}
            or not executable_matches(previous, old['executable_path'])
            or backup['unit.service'] != previous['unit_text'].encode()
            or json.loads(backup['intent.json']) != {
                'api_version': 'golurk/stopped-service-replacement/v1',
                'previous_service_digest': previous['service_digest'], 'service_digest': desired['service_digest'],
                'binding_sha256': hashlib.sha256(backup['binding.json']).hexdigest(),
                'unit_sha256': previous['unit_sha256']}):
        raise ResourceRefusal('replacement_backup_binding_changed')
    executable = str(Path(desired['command_argv'][0]).resolve())
    if not executable_matches(desired, executable):
        raise ResourceRefusal('replacement_interpreter_binding_changed')
    new = {'api_version': binding_version(desired),
           'service': desired, 'executable_path': executable}
    current_binding = protected_bytes(binding, 0o600)
    current = json.loads(current_binding)
    if current not in (old, new):
        raise ResourceRefusal('replacement_current_binding_outside_transition')
    runtime._resolve(previous if current == old else desired)
    unit = runtime.unit_dir / desired['unit']
    current_unit = protected_bytes(unit, 0o644)
    disk = next((s for s in (previous, desired) if current_unit == s['unit_text'].encode()), None)
    if disk is None:
        raise ResourceRefusal('replacement_current_unit_outside_transition')
    properties = runtime._properties(desired['unit'])
    if (properties['LoadState'] != 'loaded' or properties['ActiveState'] != 'inactive'
            or properties['SubState'] != 'dead' or properties['MainPID'] != '0'
            or properties['UnitFileState'] != 'disabled' or runtime._cgroup_pids(desired)):
        raise ResourceRefusal('replacement_requires_stopped_disabled_empty_cgroup')
    # The manager may still hold either known version after an interrupted
    # reload. Only this recovery path permits that known disk/manager split.
    for loaded in (previous, desired):
        try:
            runtime._disk_and_policy(loaded, properties, disk_service=disk, allow_reload=True)
            break
        except ResourceRefusal:
            continue
    else:
        raise ResourceRefusal('replacement_effective_policy_outside_transition')
    after = runtime._properties(desired['unit'])
    if (any(after[key] != properties[key] for key in FIELDS) or runtime._cgroup_pids(desired)
            or protected_bytes(binding, 0o600) != current_binding
            or protected_bytes(unit, 0o644) != current_unit
            or any(protected_bytes(history / name, 0o600) != raw for name, raw in backup.items())):
        raise ResourceRefusal('replacement_changed_during_observation')
    return {'previous_service_digest': previous['service_digest'], 'service_digest': desired['service_digest'],
            'binding_sha256': hashlib.sha256(current_binding).hexdigest(),
            'unit_sha256': hashlib.sha256(current_unit).hexdigest(),
            'backup_sha256': {name: hashlib.sha256(raw).hexdigest() for name, raw in backup.items()},
            'observed_state': 'stopped', 'enabled': False, 'cgroup_empty': True}, new


def inspect_replacement(executor, request, record, reservation):
    from .deployment_executor import file_digest, inspect_release
    plan = request['plan']
    host = plan['hosts'][request['node']]
    result = {'status': 'unknown', 'observed_at': timestamp(), 'checks': {},
              'semantics': 'read_only_no_recovery_authorization', 'can_release_reservation': False}
    if (plan['simulation'] or plan.get('flow_plan') or len(host['projects']) != 1
            or len(host.get('services', [])) != 1 or 'replace_from' not in host['services'][0]):
        return result | {'status': 'not_applicable'}
    service, project = host['services'][0], host['projects'][0]
    stage_id = service_stage(service)
    if record['stages'].get(stage_id, {}).get('status') not in {'unknown', 'running'}:
        return result | {'status': 'not_applicable'}

    def identity():
        receipt, reserved = executor._path(request), executor.state_dir / 'host-reservation.json'
        if (record.get('status') not in {'unknown', 'running'} or record.get('environment') != plan['environment']
                or record.get('simulation') is not False or record.get('evidence_ref') != str(receipt)
                or not reservation or reservation.get('status') != 'reserved'
                or reservation.get('receipt_ref') != str(receipt)
                or any(reservation.get(key) != record.get(key) for key in
                       ('flow_run_id', 'operation_job_id', 'node', 'revision'))
                or json.loads(receipt.read_text()) != record or json.loads(reserved.read_text()) != reservation):
            raise ResourceRefusal('replacement_original_identity_changed')
        return {key: record[key] for key in ('operation_job_id', 'flow_run_id', 'node', 'revision')} | {
            'receipt_sha256': file_digest(receipt), 'reservation_sha256': file_digest(reserved)}

    def stages():
        if set(record['stages']) != {s['id'] for s in host['stages']}:
            raise ResourceRefusal('replacement_stage_set_changed')
        reached = False
        for spec in host['stages']:
            row = record['stages'][spec['id']]
            if row.get('scope') != spec['scope']:
                raise ResourceRefusal('replacement_stage_scope_changed')
            if spec['id'] == stage_id:
                reached = True
                if row.get('status') not in {'unknown', 'running'} or not row.get('started_at'):
                    raise ResourceRefusal('replacement_stage_intent_missing')
            elif not spec['enabled']:
                if row.get('status') != 'skipped' or row.get('reason') != 'disabled_in_frozen_plan':
                    raise ResourceRefusal('replacement_disabled_stage_changed')
            elif not reached:
                if row.get('status') != 'success':
                    raise ResourceRefusal('replacement_preceding_stage_unconfirmed')
            elif row.get('status') != 'pending' or any(k in row for k in ('started_at', 'finished_at', 'evidence')):
                raise ResourceRefusal('replacement_later_stage_has_intent')
        return {'preceding_stages': 'success', 'service_stage': record['stages'][stage_id]['status'], 'later_stages': 'no_intent'}

    def release():
        inspect_release(project)
        # Reads the original dependency receipt; optional runtime checks keep
        # their frozen policy. Recovery never executes dependency installation.
        executor._verify_dependency(project)
        return {'release_digest': project['release_digest'], 'dependency_receipt': 'verified'}

    def consumers():
        paths = [service['release_path'], service['replace_from']['release_path']]
        if (executor.consumer_probe or live_consumers)(paths):
            raise ResourceRefusal('replacement_release_has_live_consumer')
        return {'release_references': 'none_observed'}

    for name, action in [('original_identity', identity), ('stage_intents', stages), ('release', release),
                         ('replacement', lambda: inspect_runtime(executor._service_adapter(), service)[0]),
                         ('live_consumers', consumers)]:
        try:
            result['checks'][name] = {'status': 'verified', **action()}
        except ResourceRefusal as exc:
            result['checks'][name] = {'status': exc.status, 'reason': exc.reason}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            result['checks'][name] = {'status': 'unknown', 'reason': 'replacement_observation_unavailable'}
    if all(row['status'] == 'verified' for row in result['checks'].values()):
        result['status'] = 'host_checks_passed'
    return result


def finish_replacement(executor, request, record, reservation):
    observed = inspect_replacement(executor, request, record, reservation)
    if observed['status'] != 'host_checks_passed':
        raise ResourceRefusal('replacement_host_checks_unconfirmed')
    runtime = executor._service_adapter()
    service, = request['plan']['hosts'][request['node']]['services']
    proof, desired_binding = inspect_runtime(runtime, service)
    if proof != {k: v for k, v in observed['checks']['replacement'].items() if k != 'status'}:
        raise ResourceRefusal('replacement_changed_before_repair')
    desired = desired_binding['service']
    unit, binding = runtime.unit_dir / desired['unit'], runtime._state_path(desired['name'])
    fd, temporary = tempfile.mkstemp(prefix='.dispatcher-recovery-', dir=runtime.unit_dir)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(desired['unit_text'].encode()); stream.flush(); os.fsync(stream.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, unit)
        fd = os.open(runtime.unit_dir, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        # A partial repair is again a known old/new pair, never a released gate.
        inspect_runtime(runtime, service)
        atomic_json(binding, desired_binding)
        inspect_runtime(runtime, service)
        runtime._command(['daemon-reload'], mutation=True)
        runtime._resolve(desired)
        runtime._require_stopped_replacement(runtime._probe(desired))
        verified = inspect_replacement(executor, request, record, reservation)
        if verified['status'] != 'host_checks_passed':
            raise ResourceRefusal('replacement_completion_unconfirmed')
        return verified
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
