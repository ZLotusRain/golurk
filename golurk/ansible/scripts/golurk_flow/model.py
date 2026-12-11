"""Strict declarative Instance flow compilation; no deployment side effects."""
from __future__ import annotations

import copy
import hashlib
import json
import re
from pathlib import Path, PurePosixPath

API_VERSION = 'golurk/flow-plan/v1alpha1'
NAME = re.compile(r'^[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}$')
IDENT = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
SHA256 = re.compile(r'^[0-9a-f]{64}$')


class FlowError(ValueError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def merge(base, override):
    result = copy.deepcopy(base)
    for key, value in override.items():
        result[key] = merge(result[key], value) if isinstance(result.get(key), dict) and isinstance(value, dict) else copy.deepcopy(value)
    return result


def mapping(value, label):
    if not isinstance(value, dict):
        raise FlowError(f'{label} must be a mapping')
    return value


def keys(value, allowed, label):
    mapping(value, label)
    unknown = set(value) - set(allowed)
    if unknown:
        raise FlowError(f'{label} has unsupported fields: {", ".join(sorted(unknown))}')


def name(value, label, pattern=NAME):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise FlowError(f'{label} is invalid')
    return value


def positive(value, label, minimum=1, maximum=10000):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise FlowError(f'{label} must be an integer between {minimum} and {maximum}')
    return value


def absolute(value, label):
    if not isinstance(value, str) or not value.startswith('/') or '..' in PurePosixPath(value).parts or any(c in value for c in '\n\r\x00'):
        raise FlowError(f'{label} must be an absolute normalized path')
    return value.rstrip('/') or '/'


def actions(values, phase):
    if not isinstance(values, list):
        raise FlowError(f'{phase} must be a list')
    result = []
    allowed = {'evidence.capture', 'logs.prune_rotated'} if phase == 'before_start' else {'verify.runtime_identity', 'verify.configuration'}
    for source in values:
        item = copy.deepcopy(mapping(source, phase))
        if item.get('action') not in allowed:
            raise FlowError(f'{phase} action is not supported')
        if item['action'] == 'logs.prune_rotated':
            keys(item, {'action', 'scope', 'min_age_days', 'max_delete_bytes_per_run'}, phase)
            if item.get('scope') != 'current_instance':
                raise FlowError('log pruning scope must be current_instance')
            item['min_age_days'] = positive(item.get('min_age_days', 7), 'min_age_days', maximum=36500)
            item['max_delete_bytes_per_run'] = positive(item.get('max_delete_bytes_per_run', 1073741824), 'max_delete_bytes_per_run', maximum=1099511627776)
        else:
            keys(item, {'action'}, phase)
        result.append(item)
    if any(x['action'] == 'logs.prune_rotated' for x in result):
        first_prune = next(i for i, x in enumerate(result) if x['action'] == 'logs.prune_rotated')
        if not any(x['action'] == 'evidence.capture' for x in result[:first_prune]):
            raise FlowError('evidence.capture must precede logs.prune_rotated')
    return result


def implementation_manifest():
    root = Path(__file__).resolve().parents[2]
    patterns = ['actions.json', 'scripts/golurk_flow/*.py', 'scripts/deployment_flow*.py',
                'scripts/sync_recovery*.py', 'playbooks/sync_recovery.yml',
                'controller/*.py', 'resolvers/*.py', 'plugins/filter/deployment_flow.py',
                'plugins/callback/deployment_flow_plan.py', 'playbooks/deployment_flow*.yml',
                'tasks/deployment_flow*.yml', 'tasks/deploy_project*.yml',
                'tasks/legacy_*.yml',
                'scripts/flow_remote.py',
                'templates/systemd.service.j2',
                'plugins/inventory/*.py', 'ansible.cfg', 'group_vars/all.yml']
    files = {str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
             for pattern in patterns for path in root.glob(pattern) if path.is_file()}
    return files


def implementation_digest():
    return digest(implementation_manifest())


def resolve_targets(scope, nodes, groups, hostvars, requested_environment=None):
    """Shared target boundary for Instance-only and project+instance plans."""
    keys(scope, {'deploy_env', 'role'}, 'scope')
    environment = str(scope.get('deploy_env', ''))
    role = name(scope.get('role'), 'scope.role', IDENT)
    name(environment, 'scope.deploy_env', IDENT)
    if requested_environment is not None and str(requested_environment) != environment:
        raise FlowError('requested environment differs from flow scope')
    group = f'{role}_{environment}'
    members = set(groups.get(group, []))
    if not nodes or len(nodes) != len(set(nodes)) or not members:
        raise FlowError('target set must be nonempty, unique and have an environment/role group')
    endpoints = {}
    for inventory_host in groups.get('all', []):
        values = hostvars[inventory_host]
        host_environment = values.get('deployment_environment')
        if host_environment is not None:
            endpoint = str(values.get('ansible_host', inventory_host))
            if endpoints.setdefault(endpoint, str(host_environment)) != str(host_environment):
                raise FlowError('effective inventory endpoint is shared across environments')
    connection_keys = {'ansible_host', 'ansible_port', 'ansible_user', 'ansible_connection',
                       'ansible_ssh_host', 'ansible_ssh_port', 'ansible_ssh_user',
                       'ansible_ssh_pass', 'ansible_password', 'ansible_become_password',
                       'ansible_become_user', 'ansible_become', 'ansible_become_method',
                       'ansible_ssh_private_key_file', 'ansible_private_key_file',
                       'ansible_ssh_common_args', 'ansible_ssh_extra_args', 'ansible_ssh_args',
                       'ansible_scp_extra_args', 'ansible_sftp_extra_args',
                       'ansible_ssh_executable', 'ansible_python_interpreter',
                       'ansible_shell_type', 'ansible_shell_executable', 'ansible_ssh_transfer_method'}
    result = {}
    for node in sorted(nodes):
        name(node, 'target host')
        if node not in members or str(hostvars[node].get('deployment_environment', '')) != environment:
            raise FlowError('target is outside the requested environment/role')
        values = hostvars[node]
        result[node] = {'address': str(values.get('ansible_host', node)),
                        'connection_digest': digest({key: values[key] for key in sorted(connection_keys) if key in values})}
    return result


def compile_plan(flow, groups, hostvars, requested_environment=None):
    """Expand only Ansible-resolved env+role members; keep env values out of output."""
    keys(flow, {'apiVersion', 'kind', 'metadata', 'scope', 'defaults', 'workloads', 'placements', 'host_overrides', 'before_start', 'after_start', 'simulation', 'loader', 'rollout'}, 'flow')
    if flow.get('apiVersion') != 'golurk/v1alpha1' or flow.get('kind') != 'InstanceDeploymentFlow':
        raise FlowError('unsupported flow apiVersion/kind')
    metadata = mapping(flow.get('metadata'), 'metadata')
    keys(metadata, {'name'}, 'metadata')
    flow_name = name(metadata.get('name'), 'metadata.name')
    scope = mapping(flow.get('scope'), 'scope')
    keys(scope, {'deploy_env', 'role'}, 'scope')
    environment = str(scope.get('deploy_env', ''))
    if not environment:
        raise FlowError('scope.deploy_env is not a supported environment')
    if requested_environment is not None and str(requested_environment) != environment:
        raise FlowError('requested environment differs from flow scope')
    role = name(scope.get('role'), 'scope.role', IDENT)
    target_group = f'{role}_{environment}'
    members = set(groups.get(target_group, []))
    if not members:
        raise FlowError('environment/role group is empty or missing')
    simulation = flow.get('simulation', False)
    if not isinstance(simulation, bool):
        raise FlowError('simulation must be an explicit boolean')
    loader = flow.get('loader', {'mode': 'formal'})
    keys(loader, {'mode', 'catalog', 'controller_python'}, 'loader')
    if loader.get('mode') not in {'formal', 'fixture'}:
        raise FlowError('loader.mode must be formal or fixture')
    if loader['mode'] == 'fixture' and not simulation:
        raise FlowError('fixture worker catalog requires simulation: true')
    if simulation and loader['mode'] != 'fixture':
        raise FlowError('simulation requires explicit fixture catalog')
    controller_python = loader.get('controller_python')
    if controller_python is not None:
        absolute(controller_python, 'loader.controller_python')
        if simulation:
            raise FlowError('controller_python requires formal Loader validation')
    catalog = loader.get('catalog', [])
    if not isinstance(catalog, list):
        raise FlowError('loader.catalog must be a list')
    for item in catalog:
        keys(item, {'project', 'schema', 'worker'}, 'catalog entry')
    rollout = flow.get('rollout', {})
    keys(rollout, {'serial_hosts', 'stop_on_failure'}, 'rollout')
    if rollout.get('serial_hosts', 1) != 1 or rollout.get('stop_on_failure', True) is not True:
        raise FlowError('this iteration requires serial_hosts: 1 and stop_on_failure: true')
    defaults = mapping(flow.get('defaults', {}), 'defaults')
    workloads = mapping(flow.get('workloads'), 'workloads')
    placements = mapping(flow.get('placements'), 'placements')
    overrides = mapping(flow.get('host_overrides', {}), 'host_overrides')
    if not workloads or not placements:
        raise FlowError('workloads and placements must not be empty')
    if set(overrides) - set(placements):
        raise FlowError('host_overrides contains an unplaced host')
    targets = resolve_targets(scope, list(placements), groups, hostvars, requested_environment)
    instances = []
    for node in sorted(placements):
        name(node, 'placement host')
        assigned = placements[node]
        if node not in members or str(hostvars[node].get('deployment_environment', '')) != environment:
            raise FlowError(f'placement {node} is outside the requested environment/role')
        if not isinstance(assigned, list) or not assigned or len(assigned) != len(set(assigned)):
            raise FlowError(f'placement {node} must contain unique workload names')
        host_overrides = mapping(overrides.get(node, {}), 'host override')
        if set(host_overrides) - set(assigned):
            raise FlowError('host override references an unplaced workload')
        for workload in sorted(assigned):
            name(workload, 'workload')
            if workload not in workloads:
                raise FlowError(f'unknown workload {workload}')
            effective = merge(merge(defaults, mapping(workloads[workload], 'workload')), mapping(host_overrides.get(workload, {}), 'workload override'))
            keys(effective, {'worker', 'processes', 'launch', 'environment', 'mode', 'desired_state', 'instance_states', 'supervisor', 'observation', 'before_start', 'after_start', 'log_root', 'service_user', 'service_group', 'stop_mode'}, 'effective workload')
            worker = name(effective.get('worker'), 'worker', IDENT)
            count = positive(effective.get('processes', 1), 'processes', maximum=1000)
            launch = merge({'project': 'default', 'schema': 'default', 'transport': 'redis', 'pool': 'gevent', 'concurrency': 100, 'loader_python': '/usr/bin/python3'}, mapping(effective.get('launch', {}), 'launch'))
            keys(launch, {'project', 'schema', 'transport', 'pool', 'concurrency', 'entrypoint', 'working_directory', 'loader_python', 'runtime_bin', 'code_manifest', 'loglevel', 'broker_wait_timeout', 'allocator_env', 'allocator_digest'}, 'launch')
            for field in ('project', 'schema', 'transport', 'pool'):
                name(launch[field], f'launch.{field}')
            positive(launch['concurrency'], 'concurrency')
            working_directory = absolute(launch.get('working_directory'), 'working_directory')
            entrypoint = absolute(launch.get('entrypoint'), 'entrypoint')
            if PurePosixPath(entrypoint).name != 'start.sh' or str(PurePosixPath(entrypoint).parent) != working_directory:
                raise FlowError('entrypoint must be start.sh in working_directory')
            absolute(launch['loader_python'], 'loader_python')
            if 'runtime_bin' in launch:
                absolute(launch['runtime_bin'], 'runtime_bin')
            if not simulation:
                if 'runtime_bin' not in launch or 'allocator_digest' not in launch:
                    raise FlowError('formal launch requires explicit runtime_bin and allocator_digest')
                if PurePosixPath(launch['loader_python']).parent != PurePosixPath(launch['runtime_bin']).parent:
                    raise FlowError('loader_python and runtime_bin must belong to the same virtualenv directory')
            allocator_env = absolute(launch.get('allocator_env', '/etc/golurk/allocator.env'), 'allocator_env')
            allocator_digest = launch.get('allocator_digest', 'absent')
            if allocator_digest != 'absent' and (not isinstance(allocator_digest, str) or not SHA256.fullmatch(allocator_digest)):
                raise FlowError('allocator_digest must be sha256 or absent')
            manifest = mapping(launch.get('code_manifest'), 'code_manifest')
            if 'start.sh' not in manifest:
                raise FlowError('code_manifest must include start.sh')
            for path, checksum in manifest.items():
                if not isinstance(path, str) or PurePosixPath(path).is_absolute() or '..' in PurePosixPath(path).parts or not path or not isinstance(checksum, str) or not SHA256.fullmatch(checksum):
                    raise FlowError('code_manifest requires safe relative files and sha256 digests')
            env_config = merge({'source': 'host_inventory.golurk_flow_environments', 'ref': worker, 'root': '/etc/golurk/flows'}, mapping(effective.get('environment', {}), 'environment'))
            keys(env_config, {'source', 'ref', 'root'}, 'environment')
            if env_config['source'] != 'host_inventory.golurk_flow_environments':
                raise FlowError('environment.source must reuse host_inventory.golurk_flow_environments')
            env_ref = name(env_config['ref'], 'environment.ref', IDENT)
            env_root = absolute(env_config['root'], 'environment.root')
            environment_values = hostvars[node].get('golurk_flow_environments', {}).get(env_ref)
            mapping(environment_values, 'assigned Instance environment')
            for key, value in environment_values.items():
                name(key, 'environment key', IDENT)
                if not isinstance(value, str) or any(c in value for c in '\n\r\x00'):
                    raise FlowError('Instance environment values must be literal single-line strings')
                if key in {'GOLURK_ENV', 'GOLURK_ENV_DIR', 'GOLURK_RUNTIME_BIN', 'PYTHONPATH', 'PYTHONHOME', 'PATH', 'BASH_ENV', 'ENV', 'APP', 'GOLURK_ALLOCATOR_ENV'} or key.startswith(('GOLURK_FLOW_', 'MALLOC_')):
                    raise FlowError('Instance environment overrides a reserved launch variable')
            env_digest = digest(environment_values)
            mode = effective.get('mode', 'continuous')
            desired = effective.get('desired_state', 'running')
            if mode not in {'continuous', 'oneshot'} or desired not in {'running', 'stopped', 'maintenance'}:
                raise FlowError('unsupported mode or desired_state')
            instance_states = mapping(effective.get('instance_states', {}), 'instance_states')
            if any(not isinstance(key, str) or key not in {str(i) for i in range(1, count + 1)}
                   or value not in {'running', 'stopped', 'maintenance'}
                   for key, value in instance_states.items()):
                raise FlowError('instance_states requires string indexes within processes and explicit desired states')
            supervisor = merge({'restart_sec': 5, 'start_limit_interval': 'infinity', 'start_limit_burst': 3}, effective.get('supervisor', {}))
            keys(supervisor, {'restart_sec', 'start_limit_interval', 'start_limit_burst'}, 'supervisor')
            if supervisor['start_limit_interval'] != 'infinity':
                raise FlowError('start_limit_interval must be infinity for bounded automatic restarts')
            positive(supervisor['restart_sec'], 'restart_sec', maximum=3600)
            positive(supervisor['start_limit_burst'], 'start_limit_burst', maximum=10)
            observation = merge({'timeout_seconds': 30, 'stability_seconds': 2}, effective.get('observation', {}))
            keys(observation, {'timeout_seconds', 'stability_seconds'}, 'observation')
            for key, value in observation.items():
                positive(value, key, maximum=3600)
            if observation['stability_seconds'] >= observation['timeout_seconds']:
                raise FlowError('stability_seconds must be less than timeout_seconds')
            before = actions(effective.get('before_start', flow.get('before_start', [])), 'before_start')
            after = actions(effective.get('after_start', flow.get('after_start', [{'action': 'verify.runtime_identity'}, {'action': 'verify.configuration'}])), 'after_start')
            log_root = absolute(effective.get('log_root', '/var/log/golurk-flow'), 'log_root')
            for index in range(1, count + 1):
                identity = {'environment': environment, 'node': node, 'workload': workload, 'worker': worker, 'project': launch['project'], 'schema': launch['schema'], 'index': index}
                instance_id = f'{environment}-{node}-{workload}-{worker}-{index}-{digest(identity)[:16]}'
                if len(instance_id) > 180:
                    instance_id = f'{environment}-{node[:24]}-{workload[:24]}-{index}-{digest(identity)[:32]}'
                instance_id = re.sub(r'[^A-Za-z0-9_-]', '_', instance_id)
                env_dir = f'{env_root}/{instance_id}/{env_digest[:16]}'
                log_dir = f'{log_root}/{instance_id}'
                log_file = f'{log_dir}/worker.log'
                runtime_name = f'{instance_id}@{node}'
                argv = [entrypoint, environment, '--proj', launch['project'], '--schema', launch['schema'], 'run', '-w', worker, '-n', runtime_name, '-b', launch['transport'], '-P', launch['pool'], '-c', str(launch['concurrency']), '--logfile', log_file]
                if 'loglevel' in launch:
                    if launch['loglevel'] not in {'DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL'}:
                        raise FlowError('unsupported loglevel')
                    argv += ['--loglevel', launch['loglevel']]
                if 'broker_wait_timeout' in launch:
                    argv += ['--broker-wait-timeout', str(positive(launch['broker_wait_timeout'], 'broker_wait_timeout', maximum=3600))]
                instance = dict(identity, instance_id=instance_id, runtime_name=runtime_name, entrypoint=entrypoint, working_directory=working_directory, loader_python=launch['loader_python'], allocator_env=allocator_env, allocator_digest=allocator_digest, env_ref=env_ref, env_dir=env_dir, env_file=f'{env_dir}/{worker}.env', env_digest=env_digest, env_keys=sorted(environment_values), code_manifest=manifest, code_digest=digest(manifest), argv=argv, unit=f'golurk-flow-{instance_id}.service', log_dir=log_dir, log_file=log_file, mode=mode, desired_state=instance_states.get(str(index), desired), supervisor=supervisor, observation=observation, before_start=before, after_start=after)
                if 'runtime_bin' in launch:
                    instance['runtime_bin'] = launch['runtime_bin']
                if 'stop_mode' in effective:
                    if effective['stop_mode'] not in {'graceful', 'kill'}:
                        raise FlowError('stop_mode must be graceful or kill')
                    instance['stop_mode'] = effective['stop_mode']
                for field in ('service_user', 'service_group'):
                    instance[field] = name(effective.get(field, 'root'), field, IDENT)
                if simulation:
                    match = {'project': launch['project'], 'schema': launch['schema'], 'worker': worker}
                    if catalog.count(match) != 1:
                        raise FlowError('fixture catalog must uniquely resolve project/schema/worker')
                instance['config_digest'] = digest(instance)
                instances.append(instance)
    implementation = implementation_manifest()
    plan = {'api_version': API_VERSION, 'flow_name': flow_name, 'targets': targets,
            'implementation_manifest': implementation, 'implementation_digest': digest(implementation), 'source_digest': digest(flow), 'environment': environment, 'role': role, 'target_group': target_group, 'simulation': simulation, 'loader_validation': 'fixture_catalog' if simulation else 'formal_required', 'instances': instances}
    if controller_python is not None:
        plan['controller_loader_python'] = controller_python
    plan['revision'] = digest(plan)
    return plan


def verify_plan(plan):
    candidate = dict(plan)
    revision = candidate.pop('revision', None)
    if candidate.get('api_version') != API_VERSION or revision != digest(candidate):
        raise FlowError('plan revision mismatch')
    for instance in candidate.get('instances', []):
        config = dict(instance)
        checksum = config.pop('config_digest', None)
        if checksum != digest(config):
            raise FlowError('instance configuration digest mismatch')
    return plan


def deployment_contract(plan):
    hosts = sorted({instance['node'] for instance in plan['instances']})
    return {'roles': {'controller': ['localhost'], 'service': hosts}, 'groups': {'golurk_flow_targets': hosts}, 'host_vars': {host: {'golurk_flow_revision': plan['revision'], 'golurk_flow_instance_ids': json.dumps([x['instance_id'] for x in plan['instances'] if x['node'] == host], separators=(',', ':'))} for host in hosts}}
