"""Versioned producer artifacts; consumes compiled plans, never recompiles inventory.

Bindings are explicit assertions supplied by the consumer. Exporting them does
not contact external control planes, register a declaration, or freeze a joint protocol.
"""
from __future__ import annotations

import copy
from datetime import datetime
import re

from .model import FlowError, digest, verify_plan

EXPECTED_VERSION = 'golurk/expected-instances/v1alpha2'
RESULT_VERSION = 'golurk/flow-run-result/v1alpha2'
BINDINGS_VERSION = 'golurk/golurk-flow-bindings/v1alpha2'
INSTANCE_RECORD_VERSION = 'golurk/instance-state/v2'
SOURCE_RESULT_VERSION = 'golurk/flow-result/v1alpha1'
IDENTITY_FIELDS = ('instance_id', 'inventory_alias', 'environment', 'project', 'schema',
                   'worker', 'deployment_group', 'index', 'unit', 'runtime_name', 'entrypoint')
BINDING_FIELDS = ('node_id', 'endpoint_id', 'scope', 'input_mode', 'owner', 'runtime_window')


def _object(value, fields, label):
    if not isinstance(value, dict) or set(value) != set(fields):
        raise FlowError(label + ' has missing or unsupported fields')
    return value


def _text(value, label):
    if not isinstance(value, str) or not value.strip() or len(value) > 4096 or any(c in value for c in '\x00\r\n'):
        raise FlowError(label + ' must be an explicit nonempty single-line string')
    return value


def _time(value, label):
    value = _text(value, label)
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError:
        raise FlowError(label + ' must be an ISO8601 timestamp') from None
    if parsed.utcoffset() is None:
        raise FlowError(label + ' must include a timezone')
    return parsed


def _window(value):
    if not isinstance(value, dict):
        raise FlowError('runtime_window must be an explicit mapping')
    if value.get('kind') == 'always':
        _object(value, {'kind'}, 'runtime_window')
    elif value.get('kind') == 'bounded':
        _object(value, {'kind', 'starts_at', 'ends_at'}, 'runtime_window')
        if _time(value['starts_at'], 'runtime_window.starts_at') >= _time(value['ends_at'], 'runtime_window.ends_at'):
            raise FlowError('runtime_window must end after it starts')
    else:
        raise FlowError('runtime_window.kind must be always or bounded')
    return copy.deepcopy(value)


def instance_identity(instance):
    """Publish existing identity fields, without minting or parsing a new ID."""
    return {key: instance[source] for key, source in (
        ('instance_id', 'instance_id'), ('inventory_alias', 'node'),
        ('environment', 'environment'), ('project', 'project'), ('schema', 'schema'),
        ('worker', 'worker'), ('deployment_group', 'workload'), ('index', 'index'),
        ('unit', 'unit'), ('runtime_name', 'runtime_name'), ('entrypoint', 'entrypoint'))}


def _inputs(plan, bindings):
    verify_plan(plan)
    if type(plan.get('simulation')) is not bool:
        raise FlowError('plan simulation must be an explicit boolean')
    instances = plan.get('instances')
    if not isinstance(instances, list) or not instances:
        raise FlowError('plan requires explicit instances')
    by_id = {}
    for instance in instances:
        identity = instance_identity(instance)
        if identity['instance_id'] in by_id:
            raise FlowError('plan contains duplicate instance IDs')
        by_id[identity['instance_id']] = instance
    _object(bindings, {'api_version', 'flow_content_revision', 'simulation', 'registration', 'instances'}, 'bindings')
    if bindings['api_version'] != BINDINGS_VERSION:
        raise FlowError('unsupported bindings version')
    if bindings['flow_content_revision'] != plan['revision'] or bindings['simulation'] is not plan['simulation']:
        raise FlowError('bindings content revision or simulation differs from the plan')
    registration = _object(bindings['registration'], {'declaration_id', 'revision'}, 'registration')
    _text(registration['declaration_id'], 'registration.declaration_id')
    if type(registration['revision']) is not int or registration['revision'] < 1:
        raise FlowError('registration.revision must be an explicit positive integer supplied by the consumer')
    if not isinstance(bindings['instances'], list):
        raise FlowError('bindings.instances must be a list')
    bound = {}
    nodes = {}
    for row in bindings['instances']:
        _object(row, set(IDENTITY_FIELDS) | set(BINDING_FIELDS), 'instance binding')
        identity = row['instance_id']
        if not isinstance(identity, str) or identity not in by_id or identity in bound:
            raise FlowError('binding references an unknown or duplicate instance')
        expected = instance_identity(by_id[identity])
        if any(type(row[key]) is not type(value) or row[key] != value for key, value in expected.items()):
            raise FlowError('binding identity differs from the compiled instance')
        for key in ('node_id', 'endpoint_id', 'scope', 'input_mode', 'owner'):
            _text(row[key], key)
        if row['input_mode'] not in {'external_seed', 'self_scan', 'finite_batch'}:
            raise FlowError('unsupported explicit input_mode')
        _window(row['runtime_window'])
        node_key = (row['environment'], row['inventory_alias'])
        if nodes.setdefault(node_key, row['node_id']) != row['node_id']:
            raise FlowError('one environment/inventory alias cannot bind to different node IDs')
        bound[identity] = {key: copy.deepcopy(row[key]) for key in BINDING_FIELDS}
    if set(bound) != set(by_id):
        raise FlowError('bindings must cover every compiled instance exactly once')
    return by_id, bound


def _producer_instance(instance):
    return instance_identity(instance) | {
        'loader_identity': {key: instance[key] for key in ('project', 'schema', 'worker')},
        'mode': instance['mode'], 'desired_state': instance['desired_state'],
        'code_digest': instance['code_digest'], 'config_digest': instance['config_digest'],
        'env_digest': instance['env_digest'],
        'environment_ref': {'source': 'host_inventory.golurk_flow_environments',
                            'ref': instance['env_ref'], 'file': instance['env_file'],
                            'keys': sorted(instance['env_keys'])},
    }


def export_expected(plan, bindings):
    """Create a deterministic v1alpha2 artifact from a verified v1alpha1 plan."""
    by_id, bound = _inputs(plan, bindings)
    instances = [_producer_instance(by_id[key]) for key in sorted(by_id)]
    aggregates = {field: digest([{'instance_id': item['instance_id'], field: item[field]} for item in instances])
                  for field in ('code_digest', 'config_digest', 'env_digest')}
    producer = {'api_version': EXPECTED_VERSION, 'protocol_status': 'candidate',
                'producer': 'golurk', 'source_plan_version': plan['api_version'],
                'flow_name': plan['flow_name'], 'flow_content_revision': plan['revision'],
                'environment': plan['environment'], 'simulation': plan['simulation'],
                'loader_validation': plan['loader_validation'],
                'aggregate_digests': aggregates, 'instances': instances}
    result = copy.deepcopy(producer)
    result['producer_content_digest'] = digest(producer)
    result['registration'] = copy.deepcopy(bindings['registration'])
    for item in result['instances']:
        item['consumer_binding'] = bound[item['instance_id']]
    result['artifact_digest'] = digest(result)
    return result


def _runtime(value):
    if value is None:
        return None
    if not isinstance(value, dict):
        raise FlowError('runtime evidence must be a mapping')
    allowed = {'status', 'pid', 'generation', 'identity', 'identity_verified', 'code_digest',
               'config_digest', 'env_digest', 'argv_verified', 'env_verified', 'cgroup_verified',
               'observed_at', 'simulation', 'exit_code', 'restart_count', 'reason',
               'materials_verified', 'supervisor_verified'}
    result = {key: copy.deepcopy(item) for key, item in value.items() if key in allowed}
    # Detailed effective policy/file hashes remain in protected evidence. Export
    # only its verdict and stable reason codes, never arbitrary unit properties.
    supervisor = value.get('supervisor')
    if isinstance(supervisor, dict):
        if supervisor.get('status') not in {'matched', 'drift', 'unknown', 'not_installed', 'simulation'}:
            raise FlowError('unsupported supervisor observation status')
        reasons = supervisor.get('reasons', [])
        if not isinstance(reasons, list) or any(not _reason(code) for code in reasons):
            raise FlowError('supervisor reasons must be stable reason codes')
        result['supervisor'] = {key: copy.deepcopy(supervisor[key]) for key in ('status', 'reasons', 'simulation') if key in supervisor}
    for key, item in result.items():
        if key != 'supervisor' and item is not None and not isinstance(item, (str, bool, int, float)):
            raise FlowError('runtime evidence contains unsupported scalar data')
    if 'pid' in result and result['pid'] is not None and type(result['pid']) is not int:
        raise FlowError('runtime pid must be an integer')
    if 'reason' in result and result['reason'] is not None and not _reason(result['reason']):
        raise FlowError('runtime reason must be a stable reason code')
    return result


def _reason(value):
    return isinstance(value, str) and re.fullmatch(r'[A-Za-z][A-Za-z0-9_.:-]{0,159}', value) is not None


def _accepted(item, instance):
    baseline = item.get('trusted_baseline')
    if baseline is None:
        return None
    if item.get('record_version') != INSTANCE_RECORD_VERSION:
        raise FlowError('trusted baseline requires the supported instance record version')
    from .executor import _valid_baseline
    try:
        valid = _valid_baseline(baseline, instance['instance_id'])
    except (KeyError, TypeError, ValueError, AttributeError):
        valid = False
    if not valid:
        raise FlowError('trusted baseline is invalid')
    spec = baseline['instance']
    if any(spec[key] != instance[key] for key in ('node', 'environment', 'project', 'schema', 'worker', 'workload', 'index')):
        raise FlowError('trusted baseline belongs to another instance identity')
    result = {key: copy.deepcopy(baseline.get(key)) for key in
              ('generation', 'accepted_at', 'operation_job_id', 'flow_run_id', 'evidence_ref', 'acceptance_basis')}
    result['flow_content_revision'] = baseline['revision']
    result['desired_state'] = baseline['desired_state']
    result['declared'] = {key: spec[key] for key in ('entrypoint', 'code_digest', 'config_digest', 'env_digest')}
    deployed = baseline['deployed_instance']
    result['deployed'] = {key: deployed[key] for key in ('entrypoint', 'code_digest', 'config_digest', 'env_digest')}
    result['runtime'] = _runtime(baseline['runtime'])
    return result


def _runtime_verdict(item, instance, accepted, observed):
    if (item.get('record_version') != INSTANCE_RECORD_VERSION or item['outcome'] != 'success'
            or item['status'] != 'postcheck' or not accepted or not observed
            or observed.get('supervisor_verified') is not True):
        return 'not_verified'
    if (accepted['desired_state'] != instance['desired_state']
            or accepted['declared']['config_digest'] != instance['config_digest']
            or accepted['flow_content_revision'] != item.get('revision')
            or accepted['operation_job_id'] != item.get('operation_job_id')
            or accepted['flow_run_id'] != item.get('flow_run_id')):
        return 'not_verified'
    supervision = observed.get('supervisor', {})
    allowed_statuses = {'matched', 'not_installed'}
    if observed.get('simulation') is True:
        allowed_statuses.add('simulation')
    if supervision.get('status') not in allowed_statuses or supervision.get('reasons'):
        return 'not_verified'
    if (instance['desired_state'] in {'maintenance', 'stopped'}
            and observed.get('status') in {'stopped', 'failed'}
            and accepted['runtime'].get('status') in {'stopped', 'failed'}):
        return 'verified_stopped'
    from .executor import _matches
    if (supervision.get('status') != 'not_installed' and accepted['runtime'].get('status') == 'running'
            and _matches(instance, observed) and observed.get('generation') == accepted['generation']
            and accepted['declared']['config_digest'] == instance['config_digest']):
        return 'verified_running'
    return 'not_verified'


def export_result(plan, result, bindings):
    """Export a complete detailed host/all-instance result, never an envelope."""
    by_id, _ = _inputs(plan, bindings)
    expected = export_expected(plan, bindings)
    if not isinstance(result, dict) or result.get('api_version') != SOURCE_RESULT_VERSION:
        raise FlowError('export requires a detailed v1alpha1 instance result, not a controller envelope')
    if (result.get('revision') != plan['revision'] or result.get('simulation') is not plan['simulation']
            or result.get('flow_name') != plan['flow_name']):
        raise FlowError('result content revision, flow identity or simulation differs from the plan')
    node = result.get('node')
    if node is not None and node not in {item['node'] for item in by_id.values()}:
        raise FlowError('result node is outside the compiled plan')
    selected = {key for key, item in by_id.items() if node is None or item['node'] == node}
    rows = result.get('instances')
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise FlowError('result instances must be a list of mappings')
    ids = [row.get('instance_id') for row in rows]
    if any(not isinstance(key, str) for key in ids) or len(ids) != len(set(ids)) or set(ids) != selected:
        raise FlowError('result must cover its exact instance scope once')
    for key in ('operation_job_id', 'flow_run_id', 'evidence_ref'):
        _text(result.get(key), key)
    for key in ('started_at', 'finished_at'):
        _time(result.get(key), key)
    outcomes = {row.get('outcome') for row in rows}
    if not outcomes.issubset({'success', 'failed', 'unknown', 'not_executed'}):
        raise FlowError('unsupported instance outcome')
    aggregate = 'success' if outcomes == {'success'} else 'unknown' if 'unknown' in outcomes else 'failed'
    if result.get('status') != aggregate:
        raise FlowError('result status contradicts instance outcomes')
    expected_by_id = {item['instance_id']: item for item in expected['instances']}
    exported = []
    for row in sorted(rows, key=lambda value: value['instance_id']):
        instance = by_id[row['instance_id']]
        if row.get('status') not in {'not_executed', 'running', 'failed', 'unknown', 'start_handoff', 'postcheck'}:
            raise FlowError('unsupported instance execution state')
        if row['outcome'] == 'success' and row['status'] != 'postcheck':
            raise FlowError('successful instance requires a completed postcheck')
        if row.get('record_version') not in {None, INSTANCE_RECORD_VERSION}:
            raise FlowError('unsupported instance record version')
        if row.get('reason') is not None and not _reason(row['reason']):
            raise FlowError('instance reason must be a stable reason code')
        for key, wanted in (('revision', plan['revision']), ('simulation', plan['simulation']),
                            ('operation_job_id', result['operation_job_id']), ('flow_run_id', result['flow_run_id']),
                            ('config_digest', instance['config_digest']), ('code_digest', instance['code_digest']),
                            ('env_digest', instance['env_digest']), ('desired_state', instance['desired_state'])):
            if key in row and (type(row[key]) is not type(wanted) or row[key] != wanted):
                raise FlowError('instance result correlation differs from its operation')
        if 'instance' in row and row['instance'] != instance:
            raise FlowError('instance result specification differs from the compiled plan')
        accepted = _accepted(row, instance)
        observed = _runtime(row.get('observed_runtime', row.get('runtime')))
        if observed and 'simulation' in observed and observed['simulation'] is not plan['simulation']:
            raise FlowError('observed runtime simulation differs from the plan')
        entry = copy.deepcopy(expected_by_id[row['instance_id']])
        entry.update(execution={'status': row['status'], 'outcome': row['outcome'], 'reason': row.get('reason'),
                                'started_at': row.get('started_at'), 'finished_at': row.get('finished_at')},
                     source_record_version=row.get('record_version', 'legacy_untrusted'),
                     accepted_baseline=accepted, accepted_generation=accepted['generation'] if accepted else None,
                     observed_runtime=observed, observed_generation=observed.get('generation') if observed else None,
                     runtime_verification=_runtime_verdict(row, instance, accepted, observed),
                     evidence_ref=row.get('evidence_ref'),
                     incident_recovery='not_verified', business_output='not_verified', task_losslessness='not_verified')
        exported.append(entry)
    artifact = {'api_version': RESULT_VERSION, 'protocol_status': 'candidate', 'producer': 'golurk',
                'source_result_version': SOURCE_RESULT_VERSION, 'flow_name': plan['flow_name'],
                'flow_content_revision': plan['revision'], 'simulation': plan['simulation'],
                'expected_producer_content_digest': expected['producer_content_digest'],
                'registration': copy.deepcopy(bindings['registration']), 'inventory_alias': node,
                'operation': {key: copy.deepcopy(result.get(key)) for key in
                              ('operation_job_id', 'flow_run_id', 'incident_id', 'status', 'started_at', 'finished_at')},
                'evidence_ref': result['evidence_ref'], 'instances': exported,
                'incident_recovery': 'not_verified', 'business_output': 'not_verified', 'task_losslessness': 'not_verified'}
    artifact['artifact_digest'] = digest(artifact)
    return artifact
