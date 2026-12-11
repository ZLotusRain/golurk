"""Settle an already issued managed stop using read-only runtime evidence."""
import hashlib
import re

from .executor import atomic_json, digest, timestamp
from .managed_services import service_stage, validate_service_evidence
from .resources import ResourceRefusal, host_gate


def reconcile_stopped(executor, request, *, prior_receipt_sha256, controller_closure, recovery_id):
    from .deployment_model import verify_deployment
    closure = controller_closure
    if (closure.get('ready') is not True or closure.get('writer_state') != 'closed'
            or closure.get('transport_state') != 'closed' or closure.get('cleanup_confirmed') is not True
            or any(not re.fullmatch('[0-9a-f]{64}', str(closure.get(k, ''))) for k in
                   ('writer_sha256', 'transport_sha256', 'saved_execution_sha256'))
            or recovery_id in {request['flow_run_id'], request['operation_id']}):
        raise ResourceRefusal('managed_stop_controller_closure_unconfirmed')
    plan = verify_deployment(request['plan'])
    if plan.get('flow_plan') or plan['simulation'] or executor._projects(request):
        raise ResourceRefusal('managed_stop_requires_history_only_plan')
    executor._identity(request)
    with host_gate(executor.state_dir, manage_reservation=True) as reservation:
        record = executor._load(request, reservation)
        path = executor._path(request)
        if hashlib.sha256(path.read_bytes()).hexdigest() != prior_receipt_sha256:
            raise ResourceRefusal('managed_stop_original_receipt_changed')
        services = executor._services(request)
        if not services or any(s['operation'] != 'stop' for s in services):
            raise ResourceRefusal('managed_stop_only_stop_actions_allowed')
        uncertain = [s for s in services if record['stages'][service_stage(s)]['status'] == 'unknown']
        if (not uncertain or any(s['status'] == 'running' for s in record['stages'].values())
                or any(record['stages'][service_stage(s)]['status'] not in {'pending', 'unknown', 'success'} for s in services)):
            raise ResourceRefusal('managed_stop_stage_scope_unconfirmed')
        runtime = executor._service_adapter()
        proofs = []
        for service in uncertain:
            stage = record['stages'][service_stage(service)]
            if not stage.get('started_at'):
                raise ResourceRefusal('managed_stop_issued_intent_missing')
            full = runtime.preflight(service)
            observed = runtime._probe(full)
            if (observed['observed_state'] != 'stopped' or observed['generation'] is not None
                    or observed['properties']['UnitFileState'] != 'disabled'):
                raise ResourceRefusal('managed_stop_disabled_empty_state_unconfirmed')
            proofs.append((service, validate_service_evidence(full, runtime._safe(full, observed))))
        root = executor.state_dir / 'managed-stop-reconciliations' / digest(recovery_id)
        root.mkdir(parents=True, mode=0o700, exist_ok=False)
        atomic_json(root / 'before.json', record)
        atomic_json(root / 'decision.json', {'recovery_id': recovery_id, 'prior_receipt_sha256': prior_receipt_sha256,
            'controller_closure': closure, 'observed_at': timestamp(), 'action_replayed': False,
            'services': [proof for _, proof in proofs]})
        for service, proof in proofs:
            executor._complete(record, service_stage(service), 'success', 'issued_stop_observed_disabled_empty',
                evidence={'service': proof, 'recovery_ref': str(root / 'decision.json')})
        return {'status': 'success', 'reconciled': len(proofs), 'action_replayed': False,
                'evidence_ref': str(root / 'decision.json')}
