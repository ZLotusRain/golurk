"""Concrete foreground Python service; generic foreground Python service policy."""
from pathlib import Path
import hashlib
import re

from .model import FlowError, SHA256, digest, keys, name
from .service_accounts import service_account
from .existing_environment import service_python, environment as venv_environment
from .resources import ResourceRefusal, safe_absolute_path

UNSET = {'PYTHONPATH', 'PYTHONHOME'}
VERSION = 'golurk/python-service-binding/v1'
IDENTITY = {'name', 'node_id', 'inventory_alias', 'environment', 'task_key', 'kind'}
FULL = IDENTITY | {'project', 'unit', 'operation', 'unit_text', 'unit_sha256',
    'release_digest', 'release_path', 'configuration_sha256', 'configuration_files',
    'entry_path', 'entry_sha256', 'module', 'arguments', 'command_argv', 'service_digest', 'service_account'}


def binding_version(service):
    return VERSION


def bounded_run(service):
    return False


def service_name(node, task):
    return 'golurk-managed-' + digest({'node': node, 'task': task})[:20]


def unit_text(service):
    account = service_account(service)
    env = {'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1', 'PYTHONUNBUFFERED': '1'}
    if 'venv_dir' in service:
        env.update(venv_environment(service['venv_dir']))
    # Values are paths validated by venv_path, fixed flags, or bounded safe argv.
    environment = ''.join('Environment="' + k + '=' + v + '"\n' for k, v in sorted(env.items()))
    return ('# Managed by Golurk. Do not edit.\n[Unit]\nDescription=Golurk Python service\n'
        'After=network-online.target\nWants=network-online.target\nStartLimitIntervalSec=60\nStartLimitBurst=3\n'
        '[Service]\nType=simple\nUser=' + account['user'] + '\nGroup=' + account['group'] +
        '\nWorkingDirectory=' + service['release_path'] + '\n' + environment +
        'UnsetEnvironment=PYTHONPATH PYTHONHOME\nExecStart=' + ' '.join(service['command_argv']) +
        '\nRestart=on-failure\nRestartSec=5\nKillMode=control-group\nKillSignal=SIGTERM\n'
        'SendSIGKILL=yes\nTimeoutStopSec=15\nStandardOutput=journal\nStandardError=journal\n'
        '[Install]\nWantedBy=multi-user.target\n')


def validate_planned_service(service, node, environment, node_id):
    from .managed_services import split_replacement
    if isinstance(service, dict) and 'replace_from' in service:
        desired, previous = split_replacement(service)
        validate_planned_service(desired, node, environment, node_id)
        validate_planned_service(previous, node, environment, node_id)
        return service
    if not isinstance(service, dict) or service.get('kind') != 'python':
        raise FlowError('python_service_kind_required')
    name(node_id, 'service node id')
    task = service.get('task_key')
    if not isinstance(task, str) or not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', task):
        raise FlowError('python_service_task_invalid')
    if (service.get('node_id') != node_id or service.get('inventory_alias') != node
            or service.get('environment') != environment or service.get('name') != service_name(node_id, task)
            or service.get('operation') not in {'start', 'stop', 'restart'}
            or not isinstance(service.get('service_digest'), str) or not SHA256.fullmatch(service['service_digest'])):
        raise FlowError('python_service_identity_invalid')
    if service['operation'] == 'stop':
        if set(service) != IDENTITY | {'operation', 'service_digest'}:
            raise FlowError('python_service_stop_requires_history_only')
        return service
    if set(service) != FULL | ({'venv_dir'} if 'venv_dir' in service else set()):
        raise FlowError('python_service_binding_shape_invalid')
    service_account(service)
    release = service['release_path']
    if (not isinstance(release, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', release)
            or '..' in Path(release).parts or str(Path(release)) != release
            or service['unit'] != service['name'] + '.service'):
        raise FlowError('python_service_release_invalid')
    name(service['project'], 'service project')
    if (not isinstance(service['module'], str) or not re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*', service['module'])
            or service['entry_path'] not in {service['module'].replace('.', '/') + '.py', service['module'].replace('.', '/') + '/__main__.py'}
            or not isinstance(service['arguments'], list) or len(service['arguments']) > 64
            or any(not isinstance(v, str) or not re.fullmatch(r'[A-Za-z0-9_./:=,+@-]{1,1024}', v) for v in service['arguments'])
            or service['command_argv'] != [service_python(service), '-m', service['module'], *service['arguments']]):
        raise FlowError('python_service_command_invalid')
    files = service['configuration_files']
    from .release_configuration import _destination_path
    if (not isinstance(files, dict) or not files or len(files) > 128
            or any(not _destination_path(p) or not isinstance(h, str) or not SHA256.fullmatch(h) for p,h in files.items())
            or service['configuration_sha256'] != digest(files)):
        raise FlowError('python_service_configuration_invalid')
    if (any(not isinstance(service[k], str) or not SHA256.fullmatch(service[k]) for k in ('release_digest', 'unit_sha256', 'entry_sha256'))
            or service['unit_text'] != unit_text(service)
            or service['unit_sha256'] != hashlib.sha256(service['unit_text'].encode()).hexdigest()
            or digest({k:v for k,v in service.items() if k not in {'operation','service_digest'}}) != service['service_digest']):
        raise FlowError('python_service_binding_digest_invalid')
    return service


def compile_managed_service(source, projects, node, environment, node_id, template):
    fields = {'kind','node','node_id','task_key','operation'}
    operation = source.get('operation')
    if operation == 'stop':
        keys(source, fields | {'expected_service_digest'}, 'Python service stop')
    else:
        keys(source, fields | {'project','module','arguments','replace_from'}, 'Python service')
    if source.get('node') != node or source.get('node_id') != node_id:
        raise FlowError('python_service_directory_identity_mismatch')
    result = {'name':service_name(node_id,source.get('task_key')), 'kind':'python',
        'node_id':node_id,'inventory_alias':node,'environment':environment,
        'task_key':source.get('task_key'),'operation':operation}
    if operation == 'stop':
        result['service_digest'] = source.get('expected_service_digest')
    else:
        selected = [p for p in projects if p['name'] == source.get('project')]
        if len(selected) != 1:
            raise FlowError('python_service_project_not_selected')
        project = selected[0]
        if (project.get('configuration_layout') != 'files'
                or project['dependency']['action'] not in {'python.venv','python.existing'}):
            raise FlowError('python_service_requires_files_policy_and_python_environment')
        module = source.get('module')
        if not isinstance(module,str):
            raise FlowError('python_service_module_required')
        paths = [p for p in (module.replace('.','/')+'.py',module.replace('.','/')+'/__main__.py') if p in project['manifest']]
        if len(paths) != 1:
            raise FlowError('python_service_entry_not_in_release')
        files = {row['path']:row['sha256'] for row in project.get('configuration_files',[])}
        result.update(project=project['name'],module=module,arguments=source.get('arguments',[]),
            entry_path=paths[0],entry_sha256=project['manifest'][paths[0]],configuration_files=files,
            configuration_sha256=digest(files),release_digest=project['release_digest'],release_path=project['remote_path'],
            service_account=service_account(project),unit=result['name']+'.service')
        if project['dependency']['action'] == 'python.existing':
            result['venv_dir'] = project['dependency']['venv_dir']
        if not isinstance(result['arguments'], list):
            raise FlowError('python_service_arguments_must_be_list')
        result['command_argv'] = [service_python(result),'-m',module,*result['arguments']]
        result['unit_text'] = unit_text(result)
        result['unit_sha256'] = hashlib.sha256(result['unit_text'].encode()).hexdigest()
        result['service_digest'] = digest({k:v for k,v in result.items() if k != 'operation'})
        if 'replace_from' in source:
            import json
            result['replace_from'] = json.loads(json.dumps(source['replace_from']))
    return validate_planned_service(result,node,environment,node_id)


def validate_project_binding(service, project):
    if (project.get('configuration_layout') != 'files'
            or service['configuration_files'] != {row['path']:row['sha256'] for row in project.get('configuration_files',[])}
            or project['manifest'].get(service['entry_path']) != service['entry_sha256']
            or project.get('configuration_group') != service['service_account']['group']):
        raise FlowError('python_service_project_binding_mismatch')


def validate_runtime(service, *, full=True):
    try:
        if full and service.get('operation') == 'stop':
            service = dict(service,operation='start')
        validate_planned_service(service,service['inventory_alias'],service['environment'],service['node_id'])
    except (ValueError,KeyError,TypeError):
        raise ResourceRefusal('python_service_spec_invalid','failed') from None


def check_start(runtime, service):
    files = dict(service['configuration_files'], **{service['entry_path']:service['entry_sha256']})
    for relative, expected in files.items():
        path = safe_absolute_path(str(Path(service['release_path']) / relative))
        if not path.is_file() or path.stat().st_size > 1048576 or hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ResourceRefusal('python_service_start_material_changed','failed')
