"""End one unstarted sync attempt without rewriting its unknown receipt.

The controller must bind this decision to a new operation and recheck its
authority and original writer closure before transport. This module has no CLI
or automatic retry entry point. It never installs, starts, removes a release,
or changes the selected shared Python environment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

from .executor import atomic_json, digest, timestamp
from .resources import ResourceRefusal, host_gate, safe_absolute_path


VERSION = 'golurk/sync-recovery-decision/v1alpha1'
RECORD_VERSION = 'golurk/sync-recovery-record/v1alpha1'
CHECKS = {'original_identity', 'stage_intents', 'release', 'configuration',
          'dependency_artifacts', 'service_absence', 'live_consumers'}


def checks_for(operation):
    if operation == 'abort_unstarted_multi_project_sync':
        return CHECKS - {'configuration'}
    if operation == 'abort_unstarted_project_sync':
        return CHECKS - {'configuration', 'service_absence'}
    if operation == 'finish_replacement_stopped':
        from .service_replacement_recovery import CHECKS as replacement_checks
        return replacement_checks
    if operation == 'abort_unstarted_replacement':
        return (CHECKS - {'service_absence'}) | {'previous_service'}
    if operation != 'abort_unstarted_sync':
        raise ResourceRefusal('recovery_operation_invalid', 'failed')
    return CHECKS


def operation_for(plan, host_query=None):
    if len(plan['hosts']) == 1 and len(next(iter(plan['hosts'].values()))['projects']) > 1:
        return 'abort_unstarted_multi_project_sync'
    services = [s for host in plan['hosts'].values() for s in host.get('services', [])]
    if len(services) == 1 and 'replace_from' in services[0]:
        if host_query is not None:
            host, = plan['hosts'].values()
            from .managed_services import service_stage
            stage = host_query.get('stages', {}).get(service_stage(services[0]), {})
            if stage.get('status') == 'pending':
                return 'abort_unstarted_replacement'
        return 'finish_replacement_stopped'
    return 'abort_unstarted_sync'


def _sealed(value):
    return value | {'artifact_digest': digest(value)}


def _read(path):
    path = safe_absolute_path(str(path))
    if not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size > 64 * 1024 ** 2:
        raise ResourceRefusal('sync_recovery_record_unreadable')
    value = json.loads(path.read_text())
    if (not isinstance(value, dict) or value.get('api_version') != RECORD_VERSION
            or value.get('artifact_digest') != digest({k: v for k, v in value.items() if k != 'artifact_digest'})):
        raise ResourceRefusal('sync_recovery_record_unreadable')
    return value


def recovery_path(state_dir, run_id):
    return safe_absolute_path(str(Path(state_dir) / 'deployments' / 'recoveries' / (digest(run_id) + '.json')))


def validate_decision(value):
    from .deployment_executor import SAFE_REFERENCE, SHA
    from .deployment_model import verify_deployment

    fields = {'api_version', 'operation', 'operation_job_id', 'flow_run_id', 'platform_binding_digest',
              'original', 'plan', 'controller_closure', 'artifact_digest'}
    if (not isinstance(value, dict) or set(value) != fields or value['api_version'] != VERSION
            or value['operation'] not in {'abort_unstarted_sync', 'abort_unstarted_replacement', 'finish_replacement_stopped', 'abort_unstarted_project_sync', 'abort_unstarted_multi_project_sync'}
            or value['artifact_digest'] != digest({k: v for k, v in value.items() if k != 'artifact_digest'})):
        raise ResourceRefusal('sync_recovery_decision_invalid', 'failed')
    plan = verify_deployment(value['plan'])
    allowed = ({'finish_replacement_stopped', 'abort_unstarted_replacement'}
               if operation_for(plan) == 'finish_replacement_stopped' else {operation_for(plan)})
    source_only = value['operation'] in {'abort_unstarted_project_sync', 'abort_unstarted_multi_project_sync'}
    if source_only:
        allowed = {'abort_unstarted_project_sync', 'abort_unstarted_multi_project_sync'}
    if value['operation'] not in allowed:
        raise ResourceRefusal('recovery_operation_plan_mismatch', 'failed')
    original = value['original']
    if set(original) != {'operation_job_id', 'flow_run_id', 'incident_id', 'node', 'revision',
                         'receipt_sha256', 'reservation_sha256', 'binding_digest'}:
        raise ResourceRefusal('sync_recovery_original_identity_invalid', 'failed')
    for identity in (value, original):
        for key in ('operation_job_id', 'flow_run_id'):
            if not isinstance(identity[key], str) or not SAFE_REFERENCE.fullmatch(identity[key]):
                raise ResourceRefusal('sync_recovery_original_identity_invalid', 'failed')
    if (original['incident_id'] is not None and
            (not isinstance(original['incident_id'], str) or not SAFE_REFERENCE.fullmatch(original['incident_id']))):
        raise ResourceRefusal('sync_recovery_original_identity_invalid', 'failed')
    if (value['operation_job_id'] == original['operation_job_id'] or value['flow_run_id'] == original['flow_run_id']
            or plan['revision'] != original['revision'] or set(plan['targets']) != {original['node']}
            or plan['simulation'] or plan.get('flow_plan')):
        raise ResourceRefusal('sync_recovery_requires_distinct_formal_operation', 'failed')
    host = plan['hosts'][original['node']]
    multi_source = value['operation'] == 'abort_unstarted_multi_project_sync'
    services = host.get('services', [])
    if multi_source:
        scope_valid = len(host['projects']) >= 2 and all(
            s['operation'] == 'start' and 'replace_from' not in s for s in services)
    elif source_only:
        scope_valid = len(host['projects']) == 1 and not services
    else:
        scope_valid = len(host['projects']) == 1 and len(services) == 1 and services[0]['operation'] == 'start'
    if not scope_valid or not host['projects'][0]['sync']:
        raise ResourceRefusal('sync_recovery_scope_not_supported', 'failed')
    checksums = [original['receipt_sha256'], original['reservation_sha256']]
    if source_only:
        if original['binding_digest'] is not None or value['platform_binding_digest'] is not None:
            raise ResourceRefusal('project_sync_recovery_requires_cli_origin', 'failed')
    else:
        checksums.extend([original['binding_digest'], value['platform_binding_digest']])
    for checksum in checksums:
        if not isinstance(checksum, str) or not SHA.fullmatch(checksum):
            raise ResourceRefusal('sync_recovery_digest_invalid', 'failed')
    closure = value['controller_closure']
    if (not isinstance(closure, dict) or set(closure) != {'writer_sha256', 'transport_sha256', 'saved_execution_sha256'}
            or any(not isinstance(v, str) or not SHA.fullmatch(v) for v in closure.values())):
        raise ResourceRefusal('sync_recovery_controller_closure_missing', 'failed')
    return value


def _request(decision):
    original = decision['original']
    return {'plan': decision['plan'], 'operation_id': original['operation_job_id'],
            **{key: original[key] for key in ('flow_run_id', 'node', 'incident_id')}}


def _released(record, path):
    return record['original_reservation'] | {
        'status': 'released', 'result_status': ('replacement_finished_stopped'
            if record['decision']['operation'] == 'finish_replacement_stopped' else
            'aborted_unstarted_replacement' if record['decision']['operation'] == 'abort_unstarted_replacement' else
            'aborted_unstarted_sync'),
        'released_at': record['completed_at'], 'recovery_ref': str(path),
        'recovery_digest': record['artifact_digest'],
    }


def _verify_record(record, receipt_path):
    if (set(record) != {'api_version', 'state', 'decision', 'original_reservation', 'host_checks',
                       'completed_at', 'artifact_digest'} or record['state'] != 'committed'):
        raise ResourceRefusal('sync_recovery_record_unreadable')
    decision = validate_decision(record['decision'])
    original, reservation = decision['original'], record['original_reservation']
    checks = record['host_checks']
    if (reservation.get('status') != 'reserved' or reservation.get('receipt_ref') != str(receipt_path)
            or reservation.get('api_version') != 'golurk/host-reservation/v1alpha1'
            or any(reservation.get(key) != original[key] for key in ('flow_run_id', 'operation_job_id', 'node', 'revision'))
            or set(checks) != checks_for(decision['operation']) or any(row.get('status') != 'verified' for row in checks.values())
            or checks['original_identity']['receipt_sha256'] != original['receipt_sha256']
            or checks['original_identity']['reservation_sha256'] != original['reservation_sha256']
            or receipt_path.name != digest(original['flow_run_id']) + '.json'
            or hashlib.sha256(receipt_path.read_bytes()).hexdigest() != original['receipt_sha256']):
        raise ResourceRefusal('sync_recovery_original_evidence_changed')
    receipt = json.loads(receipt_path.read_text())
    if (receipt.get('status') not in ({'unknown', 'running'} if decision['operation'] in {'finish_replacement_stopped', 'abort_unstarted_replacement', 'abort_unstarted_project_sync', 'abort_unstarted_multi_project_sync'} else {'unknown'})
            or any(receipt.get(key) != original[key]
            for key in ('flow_run_id', 'operation_job_id', 'node', 'revision'))):
        raise ResourceRefusal('sync_recovery_original_evidence_changed')
    return record


def completed_recovery(state_dir, run_id):
    path = recovery_path(state_dir, run_id)
    if not path.exists():
        return None
    try:
        receipt_path = safe_absolute_path(str(Path(state_dir) / 'deployments' / (digest(run_id) + '.json')))
        record = _verify_record(_read(path), receipt_path)
        if record['decision']['original']['flow_run_id'] != run_id:
            raise ResourceRefusal('sync_recovery_original_evidence_changed')
        return record
    except ResourceRefusal:
        raise
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise ResourceRefusal('sync_recovery_record_unreadable') from None


def released_reservation(state_dir, reservation, raw_sha256):
    """Project the one durable decision; never rewrite the original reservation.

    Admission and resource ownership derive from the same atomic record. A
    crash before publication keeps both gates closed; after it both see exactly
    the same decision. A later reservation belongs only to its new run.
    """
    record = completed_recovery(state_dir, reservation['flow_run_id'])
    if record is None:
        return reservation
    if (record['original_reservation'] != reservation
            or record['decision']['original']['reservation_sha256'] != raw_sha256):
        raise ResourceRefusal('sync_recovery_reservation_changed')
    return _released(record, recovery_path(state_dir, reservation['flow_run_id']))


def retired_receipt(state_dir, receipt_path, record):
    recovered = completed_recovery(state_dir, record.get('flow_run_id'))
    if recovered is None:
        return False
    original = recovered['decision']['original']
    if (receipt_path.name != digest(original['flow_run_id']) + '.json'
            or any(record.get(key) != original[key] for key in ('flow_run_id', 'operation_job_id', 'node', 'revision'))):
        raise ResourceRefusal('sync_recovery_original_evidence_changed')
    return True


def summary(record):
    decision = record['decision']
    return {'api_version': RECORD_VERSION, 'state': record['state'],
            'operation_job_id': decision['operation_job_id'], 'flow_run_id': decision['flow_run_id'],
            'original': decision['original'], 'decision_digest': decision['artifact_digest'],
            'artifact_digest': record['artifact_digest'], 'completed_at': record['completed_at'],
            'semantics': ('replacement_finished_stopped_no_install_start_or_collection_success'
                          if decision['operation'] == 'finish_replacement_stopped'
                          else 'replacement_not_started_previous_binding_preserved_no_install_or_start'
                          if decision['operation'] == 'abort_unstarted_replacement'
                          else 'attempt_aborted_no_install_start_or_collection_success')}


def _ensure_directory(path):
    # Ensure the newly created directory entry is durable before committing a
    # file inside it. Atomic file publication alone does not fsync this parent.
    path = safe_absolute_path(str(path))
    if not path.exists():
        path.mkdir(mode=0o700)
        fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def recover(executor, decision):
    """Apply one controller-bound decision under the existing host gate.

    No retry is scheduled here. On a lost reply the caller collects the exact
    committed record. An identical replay is read-only, including after a new
    owner acquires the reservation; a different decision cannot replace it.
    """
    from .deployment_executor import file_digest
    from .sync_reconciliation import inspect_sync

    validate_decision(decision)
    request = _request(decision)
    executor._identity(request)
    with host_gate(executor.state_dir, manage_reservation=True) as reservation:
        record = executor._load(request, reservation, require_owner=False)
        receipt_path = executor._path(request)
        if file_digest(receipt_path) != decision['original']['receipt_sha256']:
            raise ResourceRefusal('sync_recovery_original_receipt_changed')
        existing = completed_recovery(executor.state_dir, request['flow_run_id'])
        if existing:
            if existing['decision'] != decision:
                raise ResourceRefusal('sync_recovery_decision_conflict')
            return existing
        if file_digest(executor.state_dir / 'host-reservation.json') != decision['original']['reservation_sha256']:
            raise ResourceRefusal('sync_recovery_reservation_changed')
        if decision['operation'] == 'finish_replacement_stopped':
            from .service_replacement_recovery import finish_replacement
            observed = finish_replacement(executor, request, record, reservation)
        else:
            observed = inspect_sync(executor, request, record, reservation)
        if (observed['status'] != 'host_checks_passed'
                or set(observed['checks']) != checks_for(decision['operation'])):
            raise ResourceRefusal('sync_recovery_host_checks_unconfirmed')
        committed = _sealed({'api_version': RECORD_VERSION, 'state': 'committed', 'decision': decision,
                             'original_reservation': reservation, 'host_checks': observed['checks'],
                             'completed_at': timestamp()})
        _verify_record(committed, receipt_path)
        path = recovery_path(executor.state_dir, request['flow_run_id'])
        _ensure_directory(path.parent)
        atomic_json(path, committed)
        return committed
