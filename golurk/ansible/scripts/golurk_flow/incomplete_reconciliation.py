"""End a closed, partially applied managed deployment without replaying actions."""
from __future__ import annotations

import hashlib
import re

from .executor import atomic_json, digest, timestamp
from .managed_services import service_stage, validate_service_evidence
from .resources import ResourceRefusal, host_gate


def finish_incomplete(executor, request, *, prior_receipt_sha256, controller_closure, recovery_id):
    closure = controller_closure
    if (closure.get('ready') is not True or closure.get('writer_state') != 'closed'
            or closure.get('transport_state') != 'closed' or closure.get('cleanup_confirmed') is not True
            or any(not re.fullmatch('[0-9a-f]{64}', str(closure.get(key, ''))) for key in
                   ('writer_sha256', 'transport_sha256', 'saved_execution_sha256'))
            or recovery_id in {request['flow_run_id'], request['operation_id']}):
        raise ResourceRefusal('incomplete_controller_closure_unconfirmed')
    from .deployment_model import verify_deployment
    from .deployment_executor import inspect_release

    plan = verify_deployment(request['plan'])
    if plan.get('flow_plan') or plan['simulation']:
        raise ResourceRefusal('incomplete_requires_managed_service_plan')
    executor._identity(request)
    with host_gate(executor.state_dir, manage_reservation=True) as reservation:
        record = executor._load(request, reservation)
        path = executor._path(request)
        if hashlib.sha256(path.read_bytes()).hexdigest() != prior_receipt_sha256:
            raise ResourceRefusal('incomplete_original_receipt_changed')
        if (record['status'] != 'running' or record['stages']['host.postcheck']['status'] != 'pending'
                or any(row['status'] in {'running', 'unknown', 'failed'} for row in record['stages'].values())):
            raise ResourceRefusal('incomplete_stage_intent_unconfirmed')
        services = executor._services(request)
        pending = [s for s in services if record['stages'][service_stage(s)]['status'] == 'pending']
        if not pending or any(record['stages'][service_stage(s)]['status'] not in {'success', 'pending'} for s in services):
            raise ResourceRefusal('incomplete_service_scope_unconfirmed')
        allowed_pending = {service_stage(s) for s in pending} | {'host.postcheck'}
        if any(row['status'] == 'pending' and key not in allowed_pending for key, row in record['stages'].items()):
            raise ResourceRefusal('incomplete_project_stage_not_completed')
        for project in executor._projects(request):
            inspect_release(project)
            executor._verify_dependency(project)
        runtime = executor._service_adapter()
        observations = []
        for service in services:
            stage = record['stages'][service_stage(service)]
            if stage['status'] == 'pending':
                if any(key in stage for key in ('started_at', 'finished_at', 'evidence')):
                    raise ResourceRefusal('incomplete_pending_service_has_intent')
                observations.append(runtime.inspect_absence(service))
                continue
            accepted = stage['evidence']['service']
            observed = runtime.observe(service)
            observed['previous_generation'] = accepted['previous_generation']
            validate_service_evidence(service, observed, require_desired=False)
            if observed['observed_state'] == 'unknown' or (
                observed['observed_state'] == 'running' and observed['generation'] != accepted['generation']
            ):
                raise ResourceRefusal('incomplete_accepted_service_generation_changed')
            observations.append(observed)
        root = executor.state_dir / 'incomplete-reconciliations' / digest(recovery_id)
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
        atomic_json(root / 'before.json', record)
        proof = {'recovery_id': recovery_id, 'prior_receipt_sha256': prior_receipt_sha256,
                 'controller_closure': closure, 'observations': observations,
                 'started_at': timestamp(), 'business_output': 'not_verified'}
        atomic_json(root / 'decision.json', proof)
        executor._complete(record, 'host.postcheck', 'failed', 'closed_controller_incomplete_deployment',
                           evidence={'recovery_ref': str(root / 'decision.json')})
        result = executor._finalize(request, record, reservation)
        atomic_json(root / 'result.json', result)
        if result['response']['reason'] != 'terminal_reservation_released':
            raise ResourceRefusal('incomplete_finalize_unconfirmed')
        return {'status': 'success', 'outcome': 'confirmed_incomplete', 'reservation_released': True,
                'evidence_ref': str(root / 'result.json')}
