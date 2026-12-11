"""Read and bind original controller evidence for an explicit sync recovery.

This producer library does not authorize a user or expose a CLI. The caller control plane must
resolve the consumed source plan/Job, check current directory and permissions,
and supply its stored binding. Preview and pre-transport use the same reader.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import sys

from deployment_flow_action import BINDING_FIELDS, BINDING_VERSION, bound_evidence, confined
from deployment_flow_cli import require_collection_ready, saved_host
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.evidence import read_json, safe_path
from golurk_flow.deployment_model import file_digest, verify_deployment
from golurk_flow.model import FlowError, digest
from golurk_flow.sync_recovery import checks_for, operation_for, VERSION, validate_decision


def source_evidence(source_root, expected_binding, host_query):
    """No trust in a caller-supplied ready/closed Boolean or a report timestamp."""
    root = safe_path(source_root, directory=True)
    if root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
        raise FlowError('recovery source must be a private service-owned job directory')
    binding_path = safe_path(root / 'operation-binding.json')
    if binding_path.stat().st_uid != os.geteuid() or binding_path.stat().st_mode & 0o077:
        raise FlowError('recovery binding is not private and service-owned')
    binding = read_json(binding_path)
    if (binding != expected_binding or set(binding) != BINDING_FIELDS
            or binding['api_version'] != BINDING_VERSION or binding['action'] != 'deployment_flow'
            or binding['binding_digest'] != digest({k: v for k, v in binding.items() if k != 'binding_digest'})):
        raise FlowError('recovery source differs from the original stored operation binding')
    if set(binding['files']) != {'plan', 'inventory', 'deployment'}:
        raise FlowError('original operation inputs are incomplete')
    files = {}
    for name, item in binding['files'].items():
        if set(item) != {'path', 'sha256'}:
            raise FlowError('invalid original operation input reference')
        files[name] = confined(root, item['path'])
        if file_digest(files[name]) != item['sha256']:
            raise FlowError('original operation input has changed')
    plan = verify_deployment(read_json(files['plan']))
    if (plan['simulation'] or len(plan['targets']) != 1
            or binding['deployment_content_revision'] != plan['revision']
            or binding['implementation_digest'] != plan['implementation_digest']
            or binding['materials_digest'] != digest(plan['input_files'])
            or binding['targets'] != plan['targets'] or binding['environment'] != plan['environment']):
        raise FlowError('original operation identity differs from its frozen plan')
    run, execution = bound_evidence(root, binding, plan)
    require_collection_ready(execution)
    closure = execution['collection']
    if (execution['status'] != 'unknown' or closure['writer_state'] != 'closed'
            or closure['transport_state'] != 'closed' or closure['cleanup_confirmed'] is not True):
        raise FlowError('recovery requires an unknown attempt with proven controller and transport closure')
    node, = plan['targets']
    operation = operation_for(plan, host_query)
    host = execution['hosts'][node]
    if (operation in {'finish_replacement_stopped', 'abort_unstarted_replacement'}
            and host == {'status': 'unknown', 'reason': 'host_result_not_received'}):
        # A killed worker may persist host intent but never send its receipt.
        # The original closed controller must explicitly attest non-receipt;
        # a corrupt/mismatching received result is never replaced by this path.
        from deployment_flow_cli import validate_receipt
        path = run / 'hosts' / (node + '.json')
        if path.exists() or path.is_symlink():
            raise FlowError('original missing host result changed')
        validate_receipt(plan, host_query, node, binding['operation_job_id'], binding['flow_run_id'], binding['incident_id'])
    else:
        saved = saved_host(plan, execution, node, host)
        query_receipt = {k: v for k, v in host_query.items() if k not in {'response', 'reservation', 'reconciliation'}}
        if query_receipt != {k: v for k, v in saved.items() if k not in {'response', 'reservation', 'reconciliation'}}:
            raise FlowError('host query does not refer to the original collected receipt')
    observation = host_query.get('reconciliation', {}).get(
        'replacement_recovery' if operation == 'finish_replacement_stopped' else 'sync_recovery', {})
    checks = observation.get('checks', {})
    if (observation.get('status') != 'host_checks_passed' or set(checks) != checks_for(operation)
            or any(row.get('status') != 'verified' for row in checks.values())):
        raise FlowError('sync recovery requires all original host observations')
    original = checks['original_identity']
    if (original.get('node') != node or original.get('revision') != plan['revision']
            or any(original.get(key) != binding[key] for key in ('flow_run_id', 'operation_job_id'))):
        raise FlowError('sync recovery observation identity differs')
    # The host rechecks the physical receipt and reservation hashes, plus all
    # seven observations, under its lock before committing any recovery.
    return {'operation': operation, 'plan': plan, 'original': {k: original[k] for k in
                ('operation_job_id', 'flow_run_id', 'node', 'revision', 'receipt_sha256', 'reservation_sha256')}
            | {'incident_id': binding['incident_id'], 'binding_digest': binding['binding_digest']},
            'controller_closure': {key: closure[key] for key in
                ('writer_sha256', 'transport_sha256', 'saved_execution_sha256')}}


def bind_decision(source, *, operation_job_id, flow_run_id, platform_binding_digest):
    """Bind verified producer facts to the new, independently authorized Job."""
    value = {'api_version': VERSION,
             'operation_job_id': operation_job_id, 'flow_run_id': flow_run_id,
             'platform_binding_digest': platform_binding_digest, **copy.deepcopy(source)}
    value['artifact_digest'] = digest(value)
    return validate_decision(value)


def recheck_source(decision, source_root, expected_binding, host_query):
    source = source_evidence(source_root, expected_binding, host_query)
    if bind_decision(source, **{k: decision[k] for k in
            ('operation_job_id', 'flow_run_id', 'platform_binding_digest')}) != decision:
        raise FlowError('recovery source changed after preview')
