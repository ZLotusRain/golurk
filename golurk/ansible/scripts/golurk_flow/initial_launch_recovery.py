"""Reviewed abort of an unaccepted initial launch, never adoption of a live PID."""
from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path

from .executor import _execute_plan_locked, _valid_baseline, atomic_json, digest, timestamp
from .model import verify_plan
from .resources import ResourceRefusal, host_gate


def abort_initial_launch(executor, request, *, receipt_sha256, controller_closure, recovery_id):
    """Disable a proven quiescent initial launch and close its failed deployment.

    The controller must freeze its already-closed writer/transport evidence.
    A new operation preserves the original host receipt before any mutation.
    Ordinary execute_plan remains unable to stop an untrusted pending launch.
    """
    if (controller_closure.get('ready') is not True
            or controller_closure.get('writer_state') != 'closed'
            or controller_closure.get('cleanup_confirmed') is not True
            or recovery_id in {request['flow_run_id'], request['operation_id']}):
        raise ResourceRefusal('initial_abort_controller_not_closed')
    executor._identity(request)
    if request['plan'].get('revision') != digest({k: v for k, v in request['plan'].items()
                                                if k != 'revision'}):
        raise ResourceRefusal('initial_abort_plan_changed')
    verify_plan(request['plan']['flow_plan'])
    root = executor.state_dir / 'initial-launch-recoveries' / digest(recovery_id)
    with host_gate(executor.state_dir, manage_reservation=True) as reservation:
        if root.exists():
            recovery = json.loads((root / 'result.json').read_text())
            if (recovery.get('original_receipt_sha256') != receipt_sha256
                    or recovery.get('original_flow_run_id') != request['flow_run_id']
                    or recovery.get('controller_closure') != controller_closure):
                raise ResourceRefusal('initial_abort_identity_already_used')
            if recovery.get('status') == 'success':
                return recovery
            record = executor._load(request, reservation)
            return finish_initial_abort(executor, request, recovery, root, record, reservation)
        record = executor._load(request, reservation)
        original = executor._path(request).read_bytes()
        if hashlib.sha256(original).hexdigest() != receipt_sha256:
            raise ResourceRefusal('initial_abort_receipt_changed')
        stages = record['stages']
        if (stages['instances.apply']['status'] != 'unknown'
                or any(stage['status'] in {'unknown', 'running'} for key, stage in stages.items()
                       if key != 'instances.apply')
                or stages['instances.environment']['status'] != 'success'
                or stages['host.postcheck']['status'] != 'pending'
                or request['plan'].get('hosts', {}).get(request['node'], {}).get('services')):
            raise ResourceRefusal('initial_abort_stage_not_qualified')
        plan = copy.deepcopy(request['plan']['flow_plan'])
        instances = [i for i in plan['instances'] if i['node'] == request['node']]
        pending_instances = []
        records = []
        for instance in instances:
            if instance['desired_state'] != 'running' or any(
                    a.get('enabled', True) and a['action'] != 'evidence.capture'
                    for a in instance.get('before_start', [])):
                raise ResourceRefusal('initial_abort_side_effects_not_qualified')
            path = executor.state_dir / 'instances' / (digest(instance['instance_id']) + '.json')
            previous = json.loads(path.read_text()) if path.exists() else None
            if previous:
                pending = previous.get('pending_launch') or {}
                if (previous.get('trusted_baseline') is not None
                        or previous.get('outcome') != 'unknown'
                        or pending.get('generation') is not None
                        or pending.get('instance') != instance
                        or pending.get('flow_run_id') != request['flow_run_id']):
                    raise ResourceRefusal('initial_abort_instance_not_qualified')
                pending_instances.append(copy.deepcopy(instance))
                records.append((path, previous))
            observed = executor.backend.observe(instance)
            if (observed.get('status') not in {'stopped', 'failed'}
                    or observed.get('pid', 0) != 0
                    or observed.get('supervisor_verified') is not True):
                raise ResourceRefusal('initial_abort_requires_verified_quiescence')
        if len(pending_instances) != 1:
            raise ResourceRefusal('initial_abort_requires_one_failed_initial_launch')
        root.mkdir(parents=True, mode=0o700)
        before = root / 'deployment-before.json'
        atomic_json(before, record)
        if hashlib.sha256(before.read_bytes()).hexdigest() != receipt_sha256:
            raise ResourceRefusal('initial_abort_snapshot_not_exact')
        for path, previous in records:
            atomic_json(root / path.name, previous)
        recovery = {'recovery_id': recovery_id, 'status': 'running',
                    'original_flow_run_id': request['flow_run_id'],
                    'original_receipt_sha256': receipt_sha256,
                    'controller_closure': controller_closure, 'started_at': timestamp(),
                    'business_output': 'not_verified', 'task_losslessness': 'not_verified'}
        destination = root / 'result.json'
        atomic_json(destination, recovery)
        try:
            for instance in plan['instances']:
                instance['desired_state'] = 'maintenance'
                instance['config_digest'] = digest({k: v for k, v in instance.items()
                                                    if k != 'config_digest'})
            plan['revision'] = digest({k: v for k, v in plan.items() if k != 'revision'})
            verify_plan(plan)
            result = _execute_plan_locked(plan, executor.backend, executor.state_dir,
                                          recovery_id, flow_run_id=recovery_id,
                                          node=request['node'], initial_abort=True)
            recovery['stop_result'] = result
            atomic_json(destination, recovery)
            if result['status'] != 'success':
                raise ResourceRefusal('initial_abort_stop_not_confirmed')
            return finish_initial_abort(executor, request, recovery, root, record, reservation)
        except Exception:
            recovery.update(status='unknown', finished_at=timestamp())
            atomic_json(destination, recovery)
            raise

def finish_initial_abort(executor, request, recovery, root, record, reservation):
    """Resume only after every stopped baseline was durably accepted."""
    destination = root / 'result.json'
    original = json.loads((root / 'deployment-before.json').read_text())
    result = recovery.get('stop_result', {})
    if result.get('status') != 'success' or recovery.get('budget_reset_intent'):
        raise ResourceRefusal('initial_abort_reset_requires_review')
    specs = request['plan']['flow_plan']['instances']
    first = None
    for instance in specs:
        if instance['node'] != request['node']:
            continue
        path = executor.state_dir / 'instances' / (digest(instance['instance_id']) + '.json')
        current = json.loads(path.read_text())
        baseline = current.get('trusted_baseline') or {}
        if (current.get('operation_job_id') != recovery['recovery_id']
                or current.get('outcome') != 'success'
                or current.get('pending_launch') is not None
                or baseline.get('desired_state') != 'maintenance'
                or not _valid_baseline(baseline, instance['instance_id'])
                or {k: v for k, v in baseline.get('deployed_instance', {}).items()
                    if k not in {'desired_state', 'config_digest'}}
                != {k: v for k, v in instance.items()
                    if k not in {'desired_state', 'config_digest'}}):
            raise ResourceRefusal('initial_abort_stopped_baseline_changed')
        observed = executor.backend.observe(instance, desired_state='maintenance')
        if (observed.get('status') not in {'stopped', 'failed'}
                or observed.get('pid', 0) != 0
                or observed.get('supervisor_verified') is not True):
            raise ResourceRefusal('initial_abort_requires_verified_quiescence')
        if (root / path.name).exists():
            first = instance
    if first is None or original['stages']['instances.apply']['status'] != 'unknown':
        raise ResourceRefusal('initial_abort_original_missing')
    recovery['budget_reset_intent'] = {'at': timestamp(), 'instance_id': first['instance_id']}
    atomic_json(destination, recovery)
    budget = executor.backend.reset_failed_start_budget(first)
    if (budget.get('status') not in {'stopped', 'failed'}
            or budget.get('pid', 0) != 0
            or budget.get('supervisor_verified') is not True):
        raise ResourceRefusal('initial_abort_budget_reset_unconfirmed')
    recovery['budget_reset'] = budget
    atomic_json(destination, recovery)
    executor._complete(record, 'instances.apply', 'failed',
                       'initial_launch_failed_and_reviewed_disabled',
                       evidence={'recovery_ref': str(destination),
                                 'original_receipt_sha256': recovery['original_receipt_sha256']})
    final = executor._finalize(request, record, reservation)
    if final.get('response', {}).get('reason') != 'terminal_reservation_released':
        raise ResourceRefusal('initial_abort_finalize_unconfirmed')
    recovery.update(status='success', outcome='confirmed_failed',
                    finished_at=timestamp(), reservation_released=True)
    atomic_json(destination, recovery)
    return recovery
