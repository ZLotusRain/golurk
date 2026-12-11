"""Explicit CLI-origin recovery; preserve unknown receipts and never replay a commit."""
from __future__ import annotations

import sys
from pathlib import Path

from deployment_flow_cli import (
    identity,
    require_collection_ready,
    saved_execution,
    validate_receipt,
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.evidence import read_json, safe_path, write_once
from golurk_flow.controller_evidence import inspect_collection, writer_session
from golurk_flow.executor import atomic_json
from golurk_flow.model import FlowError, digest
from golurk_flow.deployment_model import file_digest
from golurk_flow.sync_recovery import VERSION, RECORD_VERSION, checks_for, validate_decision
from sync_recovery_action import host_request, transport


def source(directory):
    plan, execution = saved_execution(directory)
    require_collection_ready(execution)
    if (execution['status'] != 'unknown' or len(plan['targets']) != 1 or plan['simulation']
            or plan.get('flow_plan') or (directory / 'operation-binding.json').exists()):
        raise FlowError('CLI recovery requires one closed unknown CLI-origin deployment')
    request = read_json(directory / 'request.json')
    if request.get('platform_binding_digest') is not None:
        raise FlowError('platform operations require their platform recovery entry')
    node, = plan['targets']
    host = plan['hosts'][node]
    services = host.get('services', [])
    initial_services = len(host['projects']) > 1 and all(
        service.get('operation') == 'start' and 'replace_from' not in service for service in services
    )
    if not host['projects'] or (services and not initial_services):
        raise FlowError('CLI recovery requires source sync with untouched initial services')
    closure = execution['collection']
    if closure['transport_state'] != 'closed' or not closure['cleanup_confirmed']:
        raise FlowError('original transport closure not proven')
    return plan, execution


def decision(plan, execution, query, operation_id, run_id):
    node, = plan['targets']
    validate_receipt(plan, query, node, execution['operation_job_id'], execution['flow_run_id'], execution.get('incident_id'))
    observed = query.get('reconciliation', {}).get('sync_recovery', {})
    operation = ('abort_unstarted_project_sync' if len(plan['hosts'][node]['projects']) == 1
                 else 'abort_unstarted_multi_project_sync')
    checks = observed.get('checks', {})
    if (observed.get('status') != 'host_checks_passed' or set(checks) != checks_for(operation)
            or any(row.get('status') != 'verified' for row in checks.values())):
        raise FlowError('original host recovery checks incomplete; no commit')
    original = {k: checks['original_identity'][k] for k in
                ('operation_job_id', 'flow_run_id', 'node', 'revision', 'receipt_sha256', 'reservation_sha256')}
    original.update(incident_id=execution.get('incident_id'), binding_digest=None)
    value = {'api_version': VERSION, 'operation': operation, 'operation_job_id': operation_id,
             'flow_run_id': run_id, 'platform_binding_digest': None, 'original': original, 'plan': plan,
             'controller_closure': {k: execution['collection'][k] for k in
                                    ('writer_sha256', 'transport_sha256', 'saved_execution_sha256')}}
    return validate_decision(value | {'artifact_digest': digest(value)})


def collect_record(record, expected):
    if not isinstance(record, dict):
        raise FlowError('recovery receipt not received; do not replay commit')
    if (record.get('api_version') != RECORD_VERSION or record.get('state') != 'committed'
            or record.get('decision') != expected
            or record.get('artifact_digest') != digest({k: v for k, v in record.items() if k != 'artifact_digest'})
            or set(record.get('host_checks', {})) != checks_for(expected['operation'])
            or any(row.get('status') != 'verified' for row in record['host_checks'].values())):
        raise FlowError('recovery receipt differs from reviewed decision')
    return {'status': 'success', 'operation': expected['operation'],
            'operation_job_id': expected['operation_job_id'], 'flow_run_id': expected['flow_run_id'],
            'recovery_digest': record['artifact_digest'], 'original_status': 'unknown_preserved',
            'services_started': False, 'dependencies_installed': False}


def run(args):
    original = safe_path(args.run_dir, directory=True)
    plan, execution = source(original)
    identity(args.operation_id, args.flow_run_id, None)
    if args.operation_id == execution['operation_job_id'] or args.flow_run_id == execution['flow_run_id']:
        raise FlowError('recovery needs its own identity linked to the original operation')
    root = safe_path(args.result_dir, existing=False)
    if root.is_relative_to(original) or args.timeout_seconds <= 0:
        raise FlowError('recovery output must be separate and transport timeout positive')
    inventory = safe_path(args.inventory)
    # This is a transport context derived from real CLI evidence, not a platform binding.
    context = {'operation_job_id': args.operation_id, 'flow_run_id': args.flow_run_id,
               'inventory': str(inventory), 'inventory_sha256': file_digest(inventory),
               'timeout_seconds': args.timeout_seconds,
               'original_binding': {'targets': plan['targets'], 'deployment_content_revision': plan['revision'],
                                    **{k: execution.get(k) for k in ('operation_job_id', 'flow_run_id', 'incident_id')}},
               'source': {'plan': plan}}
    frozen = {'original_run': str(original), 'original_closure': execution['collection'], 'transport': context}
    request = host_request(context, 'inspect')
    if args.phase == 'inspect':
        root.mkdir(mode=0o700)
        write_once(frozen, root / 'source.json')
        query = transport(context, request, root / 'preview')
        write_once(query, root / 'preview.json')
        value = decision(plan, execution, query, args.operation_id, args.flow_run_id)
        write_once(value, root / 'decision.json')
        return {'status': 'reviewable', 'operation': value['operation'], 'decision_digest': value['artifact_digest']}
    if read_json(root / 'source.json') != frozen:
        raise FlowError('original source, closure or recovery inventory changed')
    expected = validate_decision(read_json(root / 'decision.json'))
    attempt = root / 'attempt'
    lifecycle_identity = {'operation_job_id': args.operation_id, 'flow_run_id': args.flow_run_id,
                          'incident_id': None, 'revision': plan['revision']}
    if args.phase == 'execute':
        attempt.mkdir(mode=0o700)  # One commit transport only; failure uses collect.
        with writer_session(attempt, lifecycle_identity) as writer:
            result = {'status': 'unknown'}
            try:
                query = transport(context, request, attempt / 'preflight')
                plan_now, execution_now = source(original)
                if decision(plan_now, execution_now, query, args.operation_id, args.flow_run_id) != expected:
                    raise FlowError('host facts changed after preview')
                record = transport(context, request | {'mode': 'execute', 'decision': expected}, attempt / 'commit')
                result = collect_record(record, expected)
                write_once(record, root / 'recovery-record.json')
            finally:
                atomic_json(attempt / 'execution.json', result)
                writer.close(attempt / 'execution.json')
        return result
    if not inspect_collection(attempt, lifecycle_identity, attempt / 'execution.json')['ready']:
        raise FlowError('recovery controller closure not proven')
    saved = root / 'recovery-record.json'
    if saved.exists():
        return collect_record(read_json(saved), expected)
    commit = attempt / 'commit'
    if not inspect_collection(commit, lifecycle_identity, commit / 'execution.json')['ready']:
        raise FlowError('commit transport closure not proven; do not replay')
    record = transport(context, request | {'mode': 'collect', 'decision': expected}, root / 'collect')
    result = collect_record(record, expected)
    write_once(record, saved)
    return result
