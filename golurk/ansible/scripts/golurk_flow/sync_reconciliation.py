"""Read-only facts for an interrupted managed-service release sync.

Host observations are not a recovery authorization. Controller closure and a
separate reviewed recovery operation are still required. No receipt is changed,
reservation released, or stage retried here.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat

from .executor import timestamp
from .resources import ResourceRefusal, live_consumers, safe_absolute_path


VERSION = 'golurk/sync-reconciliation/v1alpha1'


def configuration_evidence(project):
    """Read bounded ordinary files; return identities and hashes, never bytes."""
    account = project.get('service_account')
    if not account:
        raise ResourceRefusal('sync_reconciliation_requires_frozen_service_account')
    rows = []
    for item in project.get('configuration_files', []):
        path = safe_absolute_path(project['remote_path'] + '/' + item['path'])
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
                    or before.st_uid != 0 or before.st_gid != account['gid']
                    or stat.S_IMODE(before.st_mode) != 0o640 or before.st_size > 1048576):
                raise ResourceRefusal('sync_configuration_identity_or_permissions_drift', 'failed')
            data = bytearray()
            while len(data) <= 1048576:
                block = os.read(fd, min(65536, 1048577 - len(data)))
                if not block:
                    break
                data.extend(block)
            after = os.fstat(fd)
            current = path.lstat()
            fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size',
                      'st_mtime_ns', 'st_ctime_ns')
            if any(getattr(before, field) != getattr(other, field)
                   for other in (after, current) for field in fields):
                raise ResourceRefusal('sync_configuration_changed_during_observation')
            checksum = hashlib.sha256(data).hexdigest()
            if len(data) > 1048576 or checksum != item['sha256']:
                raise ResourceRefusal('sync_configuration_content_drift', 'failed')
            rows.append({'path': item['path'], 'sha256': checksum, 'uid': before.st_uid,
                         'gid': before.st_gid, 'mode': '0640', 'single_link': True})
        finally:
            os.close(fd)
    if not rows:
        raise ResourceRefusal('sync_configuration_evidence_missing')
    return {'files': rows}


def inspect_sync(executor, request, record, reservation):
    """Called under the existing host gate by query; no additional state store."""
    from .deployment_executor import DEPENDENCY_RECEIPT, inspect_release, file_digest

    result = {'api_version': VERSION, 'observed_at': timestamp(),
              'status': 'unknown', 'semantics': 'read_only_no_recovery_authorization',
              'can_release_reservation': False, 'checks': {},
              'controller_closure': 'not_verified_by_host_query'}
    plan = request['plan']
    host = plan['hosts'][request['node']]
    projects, services = host['projects'], host.get('services', [])
    if len(projects) > 1:
        return inspect_multi_project_sync(executor, request, record, reservation)
    if (len(projects) != 1 or len(services) > 1 or plan.get('flow_plan')
            or (services and services[0]['operation'] != 'start') or not projects[0]['sync']):
        result.update(status='not_applicable', reason='requires_single_managed_service_initial_sync')
        return result
    project, service = projects[0], services[0] if services else {}
    stage_id = 'project.' + project['name'] + '.sync'
    replacement = 'replace_from' in service
    prepared_source = (not services and record.get('status') == 'running'
                       and record['stages'].get(stage_id, {}).get('status') == 'pending')
    interrupted_states = {'unknown', 'running'} if replacement or not services else {'unknown'}
    sync_states = interrupted_states | ({'pending'} if prepared_source else {'success'} if replacement else set())
    if record['stages'].get(stage_id, {}).get('status') not in sync_states:
        result.update(status='not_applicable', reason='sync_is_not_unknown')
        return result

    def check(name, action):
        try:
            result['checks'][name] = {'status': 'verified', **action()}
        except ResourceRefusal as exc:
            result['checks'][name] = {'status': exc.status, 'reason': exc.reason}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            result['checks'][name] = {'status': 'unknown', 'reason': 'sync_observation_unavailable'}

    def identity():
        receipt = executor._path(request)
        reservation_path = executor.state_dir / 'host-reservation.json'
        if (record.get('api_version') != 'golurk/deployment-result/v1alpha1'
                or record.get('environment') != plan['environment']
                or record.get('simulation') is not plan['simulation']
                or record.get('status') not in interrupted_states or record.get('evidence_ref') != str(receipt)
                or not reservation or reservation.get('status') != 'reserved'
                or reservation.get('receipt_ref') != str(receipt)
                or any(reservation.get(key) != record.get(key) for key in
                       ('flow_run_id', 'operation_job_id', 'node', 'revision'))
                or json.loads(receipt.read_text()) != record
                or json.loads(reservation_path.read_text()) != reservation):
            raise ResourceRefusal('sync_original_identity_or_reservation_mismatch')
        return {'receipt_sha256': file_digest(receipt), 'reservation_sha256': file_digest(reservation_path),
                'operation_job_id': record['operation_job_id'], 'flow_run_id': record['flow_run_id'],
                'revision': plan['revision'], 'node': request['node']}

    def stages():
        specs = host['stages']
        if set(record['stages']) != {item['id'] for item in specs}:
            raise ResourceRefusal('sync_stage_set_mismatch')
        for spec in specs:
            stage = record['stages'][spec['id']]
            if stage.get('scope') != spec['scope']:
                raise ResourceRefusal('sync_stage_scope_mismatch')
            if spec['id'] == 'host.prepare':
                if stage.get('status') != 'success':
                    raise ResourceRefusal('sync_prepare_not_confirmed')
            elif spec['id'] == stage_id and prepared_source:
                if stage.get('status') != 'pending' or any(key in stage for key in
                        ('started_at', 'finished_at', 'observation_ended_at', 'evidence')):
                    raise ResourceRefusal('sync_unstarted_intent_not_confirmed')
            elif spec['id'] == stage_id:
                if (stage.get('status') == 'running' and (stage.get('reason') != 'stage_intent_persisted'
                        or any(key in stage for key in ('finished_at', 'observation_ended_at', 'evidence')))):
                    raise ResourceRefusal('sync_running_intent_not_confirmed')
                if (stage.get('status') not in sync_states or not stage.get('started_at')
                        or (stage.get('status') == 'unknown'
                            and stage.get('reason') != 'external_stage_completion_unconfirmed')):
                    raise ResourceRefusal('sync_unknown_intent_not_confirmed')
            elif replacement and spec['id'] in {'project.' + project['name'] + '.dependencies',
                                                'project.' + project['name'] + '.verify'} and stage.get('status') == 'success':
                if record['stages'][stage_id]['status'] != 'success' or not stage.get('started_at') or not stage.get('finished_at'):
                    raise ResourceRefusal('sync_preceding_stage_not_confirmed')
                if (spec['id'].endswith('.verify') and
                        record['stages']['project.' + project['name'] + '.dependencies']['status'] != 'success'):
                    raise ResourceRefusal('sync_dependencies_not_confirmed')
            elif spec['enabled']:
                if stage.get('status') != 'pending' or any(key in stage for key in
                        ('started_at', 'finished_at', 'observation_ended_at', 'evidence')):
                    raise ResourceRefusal('sync_dependent_stage_may_have_started')
            elif stage.get('status') != 'skipped' or stage.get('reason') != 'disabled_in_frozen_plan':
                raise ResourceRefusal('sync_disabled_stage_not_confirmed')
        return {'dependent_stages': ('service_has_no_intent_in_original_receipt' if replacement
                                     else 'no_intent_in_original_receipt'),
                'shared_environment_contents': 'not_inspected'}

    def release():
        if services:
            inspect_release(project)
        else:
            # A source-only abort preserves partial copies; it never adopts them.
            root = safe_absolute_path(project['remote_path'])
            if prepared_source and root.exists():
                raise ResourceRefusal('unstarted_sync_release_must_be_absent')
            if root.exists():
                allowed_dirs = {str(parent) for name in project['manifest'] for parent in Path(name).parents}
                for current, dirs, files in os.walk(root, followlinks=False):
                    for name in dirs + files:
                        path = Path(current) / name
                        relative = path.relative_to(root).as_posix()
                        if (path.is_symlink() or (path.is_dir() and relative not in allowed_dirs)
                                or (not path.is_dir() and (not path.is_file() or relative not in project['manifest']))):
                            raise ResourceRefusal('sync_partial_release_has_unexpected_material')
        return {'manifest_files': len(project['manifest']), 'release_digest': project.get('release_digest')}

    def dependency():
        if replacement and record['stages']['project.' + project['name'] + '.dependencies']['status'] == 'success':
            executor._verify_dependency(project)
            return {'original_dependency_receipt': 'verified', 'installation_replayed': False,
                    'shared_environment_rollback': False}
        for name in (DEPENDENCY_RECEIPT, '.venv'):
            path = Path(project['remote_path']) / name
            if path.is_symlink() or path.exists():
                raise ResourceRefusal('sync_dependency_artifacts_present', 'failed')
        return {'release_local_dependency_artifacts': 'absent'}

    def previous_service():
        from .service_replacement_recovery import protected_bytes
        from .managed_services import split_replacement
        desired, previous = split_replacement(service)
        runtime = executor._service_adapter()
        runtime._validate(desired)
        binding = runtime._state_path(previous['name'])
        unit = runtime.unit_dir / previous['unit']
        before = {path: protected_bytes(path, mode) for path, mode in ((binding, 0o600), (unit, 0o644))}
        _, bound = runtime._resolve(previous)
        if not bound:
            raise ResourceRefusal('sync_previous_binding_missing')
        observed = runtime._probe(previous)
        runtime._require_stopped_replacement(observed)
        after = runtime._probe(previous)
        runtime._require_stopped_replacement(after)
        if (observed != after or any(protected_bytes(path, 0o600 if path == binding else 0o644) != raw
                                    for path, raw in before.items())):
            raise ResourceRefusal('sync_previous_service_changed')
        return {'service_digest': previous['service_digest'], 'observed_state': 'stopped',
                'binding_sha256': hashlib.sha256(before[binding]).hexdigest(),
                'unit_sha256': hashlib.sha256(before[unit]).hexdigest(), 'enabled': False}

    def consumers():
        probe = executor.consumer_probe or live_consumers
        paths = [project['remote_path']]
        if replacement:
            paths.append(service['replace_from']['release_path'])
        if probe(paths):
            raise ResourceRefusal('sync_release_has_live_consumer')
        return {'release_references': 'none_observed'}

    check('original_identity', identity)
    check('stage_intents', stages)
    check('release', release)
    if services:
        check('configuration', lambda: configuration_evidence(project))
    check('dependency_artifacts', dependency)
    if replacement:
        check('previous_service', previous_service)
    elif services:
        check('service_absence', lambda: executor._service_adapter().inspect_absence(service))
    check('live_consumers', consumers)
    statuses = {item['status'] for item in result['checks'].values()}
    result['status'] = ('host_checks_passed' if statuses == {'verified'} else
                        'blocked' if 'failed' in statuses else 'unknown')
    result['reason'] = ('controller_closure_and_explicit_recovery_still_required'
                        if result['status'] == 'host_checks_passed' else 'host_evidence_incomplete_or_conflicting')
    return result

def inspect_multi_project_sync(executor, request, record, reservation):
    """Observe an interrupted first sync with every dependent stage untouched."""
    from .deployment_executor import DEPENDENCY_RECEIPT, file_digest, inspect_release, _manifest
    plan = request['plan']
    host = plan['hosts'][request['node']]
    projects = host['projects']
    services = host.get('services', [])
    result = {'api_version': VERSION, 'observed_at': timestamp(), 'status': 'unknown',
              'semantics': 'read_only_no_recovery_authorization', 'can_release_reservation': False,
              'checks': {}, 'controller_closure': 'not_verified_by_host_query'}
    if (len(projects) < 2 or plan.get('flow_plan') or not projects[0]['sync']
            or any(service['operation'] != 'start' or 'replace_from' in service for service in services)):
        result.update(status='not_applicable', reason='requires_unstarted_multi_project_sync')
        return result

    # A completed prefix is retained and verified, never replayed or rolled back.
    completed = 0
    for project in projects:
        if all(record['stages'].get('project.' + project['name'] + '.' + suffix, {}).get('status')
               in ({'success'} if suffix != 'dependencies' or project['install'] else {'skipped'})
               for suffix in ('sync', 'dependencies', 'verify')):
            completed += 1
        else:
            break
    if completed == len(projects):
        result.update(status='not_applicable', reason='no_interrupted_sync')
        return result
    current_stage = 'project.' + projects[completed]['name'] + '.sync'
    completed_stages = {'project.' + p['name'] + '.' + suffix
                        for p in projects[:completed] for suffix in ('sync', 'dependencies', 'verify')}

    def check(name, operation):
        try:
            result['checks'][name] = {'status': 'verified', **operation()}
        except ResourceRefusal as exc:
            result['checks'][name] = {'status': exc.status, 'reason': exc.reason}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            result['checks'][name] = {'status': 'unknown', 'reason': 'sync_observation_unavailable'}

    def identity():
        receipt = executor._path(request)
        reservation_path = executor.state_dir / 'host-reservation.json'
        if (record.get('status') not in {'unknown', 'running'} or not reservation
                or reservation.get('status') != 'reserved' or reservation.get('receipt_ref') != str(receipt)
                or any(reservation.get(k) != record.get(k) for k in
                       ('flow_run_id', 'operation_job_id', 'node', 'revision'))
                or json.loads(receipt.read_text()) != record
                or json.loads(reservation_path.read_text()) != reservation):
            raise ResourceRefusal('sync_original_identity_or_reservation_mismatch')
        return {'receipt_sha256': file_digest(receipt), 'reservation_sha256': file_digest(reservation_path),
                **{k: record[k] for k in ('operation_job_id', 'flow_run_id', 'revision', 'node')}}

    def stages():
        stage_id = current_stage
        specs = host['stages']
        if set(record['stages']) != {s['id'] for s in specs}:
            raise ResourceRefusal('sync_stage_set_mismatch')
        for spec in specs:
            stage = record['stages'][spec['id']]
            if stage.get('scope') != spec['scope']:
                raise ResourceRefusal('sync_stage_scope_mismatch')
            if spec['id'] == 'host.prepare':
                if stage.get('status') != 'success':
                    raise ResourceRefusal('sync_prepare_not_confirmed')
            elif spec['id'] in completed_stages:
                if spec['enabled']:
                    if stage.get('status') != 'success' or not stage.get('started_at') or not stage.get('finished_at'):
                        raise ResourceRefusal('sync_completed_prefix_not_confirmed')
                elif stage.get('status') != 'skipped' or stage.get('reason') != 'disabled_in_frozen_plan':
                    raise ResourceRefusal('sync_disabled_stage_not_confirmed')
            elif spec['id'] == stage_id:
                running = stage.get('status') == 'running'
                if (stage.get('status') not in {'unknown', 'running'} or not stage.get('started_at')
                        or stage.get('reason') != ('stage_intent_persisted' if running else 'external_stage_completion_unconfirmed')
                        or (running and any(k in stage for k in ('finished_at', 'observation_ended_at', 'evidence')))):
                    raise ResourceRefusal('sync_unknown_intent_not_confirmed')
            elif spec['enabled']:
                if stage.get('status') != 'pending' or any(k in stage for k in
                        ('started_at', 'finished_at', 'observation_ended_at', 'evidence')):
                    raise ResourceRefusal('sync_dependent_stage_may_have_started')
            elif stage.get('status') != 'skipped' or stage.get('reason') != 'disabled_in_frozen_plan':
                raise ResourceRefusal('sync_disabled_stage_not_confirmed')
        return {'completed_prefix_projects': completed, 'dependent_stages': 'no_intent_in_original_receipt',
                'shared_environment_contents': 'not_inspected'}

    def release():
        for index, project in enumerate(projects):
            root = safe_absolute_path(project['remote_path'])
            if index < completed:
                inspect_release(project)
                continue
            if index > completed and root.exists():
                raise ResourceRefusal('sync_later_release_must_be_absent')
            manifest = _manifest(project)
            allowed_dirs = {str(p) for name in manifest for p in Path(name).parents}
            if root.exists():
                for current, dirs, files in os.walk(root, followlinks=False):
                    for name in dirs + files:
                        path = Path(current) / name
                        relative = path.relative_to(root).as_posix()
                        if (path.is_symlink() or (path.is_dir() and relative not in allowed_dirs)
                                or (not path.is_dir() and (not path.is_file()
                                    or relative not in manifest))):
                            raise ResourceRefusal('sync_partial_release_boundary_unconfirmed')
        return {'partial_release': 'preserved_without_adoption', 'later_releases': 'absent'}

    def dependency():
        for project in projects[:completed]:
            executor._verify_dependency(project)
        if any((Path(p['remote_path']) / DEPENDENCY_RECEIPT).exists()
               or (Path(p['remote_path']) / '.venv').exists() for p in projects[completed:]):
            raise ResourceRefusal('sync_dependency_artifacts_may_exist')
        return {'completed_prefix_dependencies': 'verified', 'pending_dependency_receipts': 'absent',
                'pending_dependency_stages': 'no_intent_in_original_receipt'}

    def service_absence():
        for service in services:
            executor._service_adapter().inspect_absence(service)
        return {'service_count': len(services), 'state': 'absent'}

    def consumers():
        probe = executor.consumer_probe or live_consumers
        if probe([p['remote_path'] for p in projects]):
            raise ResourceRefusal('sync_release_has_live_consumer')
        return {'release_references': 'none_observed'}

    for name, operation in [('original_identity', identity), ('stage_intents', stages),
                            ('release', release), ('dependency_artifacts', dependency),
                            ('service_absence', service_absence), ('live_consumers', consumers)]:
        check(name, operation)
    statuses = {v['status'] for v in result['checks'].values()}
    result['status'] = ('host_checks_passed' if statuses == {'verified'} else
                        'blocked' if 'failed' in statuses else 'unknown')
    result['reason'] = ('controller_closure_and_explicit_recovery_still_required'
                        if result['status'] == 'host_checks_passed' else 'host_evidence_incomplete_or_conflicting')
    return result
