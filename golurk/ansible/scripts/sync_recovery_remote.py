"""Host entry used only by the bound recovery playbook."""
import os

from golurk_flow.deployment_executor import DeploymentExecutor
from golurk_flow.model import FlowError
from golurk_flow.resources import host_gate
from golurk_flow.sync_recovery import completed_recovery, recover, validate_decision
from golurk_flow.systemd import SystemdBackend


def dispatch(request, executor=None):
    executor = executor or DeploymentExecutor(os.environ.get('GOLURK_STATE_ROOT', '/var/lib/golurk/flow'), backend=SystemdBackend())
    if request['plan']['simulation']:
        raise FlowError('formal recovery refuses simulation')
    mode = request['mode']
    if mode == 'inspect':
        return executor.execute(request | {'command': 'query'})
    decision = validate_decision(request['decision'])
    if (request['plan'] != decision['plan'] or any(request[k] != decision['original'][k]
            for k in ('flow_run_id', 'incident_id', 'node'))
            or request['operation_id'] != decision['original']['operation_job_id']):
        raise FlowError('recovery request and decision differ')
    if mode == 'execute':
        return recover(executor, decision)
    if mode == 'collect':
        with host_gate(executor.state_dir, manage_reservation=True):
            record = completed_recovery(executor.state_dir, request['flow_run_id'])
            if record and record['decision'] != decision:
                raise FlowError('recovery record belongs to another operation')
            return record
    raise FlowError('unsupported host recovery command')
