"""Sequential project + instance plans using the existing Ansible/Flow boundary.

Unified synchronization accepts prebuilt, checksum-pinned tar/ZIP artifacts only.
Mutable Git/URL/directory acquisition stays in artifact preparation, not in each
host's deployment. No inventory secrets or environment values are exported.
"""
from __future__ import annotations

import copy
import hashlib
from pathlib import Path, PurePosixPath
import tarfile
import stat
import zipfile
import re

from .resources import dependency_paths

from .model import (FlowError, SHA256, absolute, compile_plan, digest,
                    implementation_manifest, keys, mapping, name, positive,
                    resolve_targets, verify_plan)

API_VERSION = 'golurk/deployment-plan/v1alpha1'
INPUT_VERSION = 'golurk/deployment/v1alpha1'
def deployment_contract_definition():
    """The action catalog owns resolver and snapshot declarations."""
    import json
    root = Path(__file__).resolve().parents[2]
    actions = json.loads((root / 'actions.json').read_text())['actions']
    selected = [action['deployment'] for action in actions if action['action'] == 'deployment_flow']
    if len(selected) != 1:
        raise FlowError('deployment action contract is missing or ambiguous')
    return selected[0]



def file_digest(path):
    checksum = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            checksum.update(block)
    return checksum.hexdigest()


def validate_requirements(text, mode='locked'):
    """Validate index requirements or the historical hashed lock grammar."""
    if mode == 'requirements':
        entries = [line.strip() for line in text.splitlines()
                   if line.strip() and not line.lstrip().startswith('#')]
        # Named packages and archive-bound wheels only; no URLs, options or traversal.
        package = r'[A-Za-z0-9][A-Za-z0-9_.-]*(?:\[[A-Za-z0-9_,.-]+\])?'
        pattern = package + r'(?:[ \t]*[<>=!~][A-Za-z0-9.*+,<>=!~ \t-]+)?(?:[ \t]*;[^\r\n]+)?'
        if not entries or any(not re.fullmatch(r'wheels/[A-Za-z0-9][A-Za-z0-9_.+-]*\.whl', line)
                              and (not re.fullmatch(pattern, line) or any(c in line for c in '@:/\\#'))
                              for line in entries):
            raise FlowError('dependency_requirements_not_supported')
        return entries
    if mode != 'locked':
        raise FlowError('dependency_mode_invalid')
    return validate_locked_requirements(text)


def requirements_packages(entries, read_file):
    """Resolve only archive-bound wheel names to their verified distribution identity."""
    from packaging.requirements import Requirement, InvalidRequirement
    from .release_materials import wheel_record
    normalized = []
    try:
        for entry in entries:
            if re.fullmatch(r'wheels/[A-Za-z0-9][A-Za-z0-9_.+-]*\.whl', entry):
                try:
                    data = read_file(entry)
                except (KeyError, FileNotFoundError):
                    raise FlowError('dependency_local_wheel_missing') from None
                wheel = wheel_record(Path(entry).name, data)
                entry = wheel['name'] + '==' + wheel['version']
            normalized.append(str(Requirement(entry)))
    except InvalidRequirement:
        raise FlowError('dependency_requirements_not_supported') from None
    return normalized


def validate_locked_requirements(text):
    """The same small lockfile grammar is checked before transport and install."""
    lines = text.replace('\\\n', ' ').splitlines()
    entries = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith('#')]
    package = r'[A-Za-z0-9][A-Za-z0-9_.-]*(?:\[[A-Za-z0-9_,.-]+\])?==[A-Za-z0-9][A-Za-z0-9_.+!-]*'
    if not entries or any(not re.fullmatch(package + r'(?:\s+--hash=sha256:[a-f0-9]{64})+', line)
                          for line in entries):
        raise FlowError('dependency_lockfile_not_supported')


def _archive_text(path, relative):
    return _archive_bytes(path, relative).decode('utf-8')


def _archive_bytes(path, relative):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            return archive.read(relative)
    with tarfile.open(path, 'r:*') as archive:
        members = [member for member in archive if str(PurePosixPath(member.name)) == relative]
        return archive.extractfile(members[0]).read()


def archive_manifest(path, expected_sha):
    """Inspect every tar member before any host mutation; no links or specials."""
    if not isinstance(expected_sha, str) or not SHA256.fullmatch(expected_sha):
        raise FlowError('archive_sha256 must be a pinned SHA-256')
    path = Path(path)
    if path.is_symlink() or not path.is_file() or file_digest(path) != expected_sha:
        raise FlowError('archive_missing_or_digest_mismatch')
    manifest = {}
    names = set()
    total = 0
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                raw = member.filename
                relative = str(PurePosixPath(raw))
                mode = member.external_attr >> 16
                if (relative == '.' or raw.startswith('/') or '..' in PurePosixPath(raw).parts
                        or any(c in raw for c in '\x00\r\n\\') or relative in names
                        or (stat.S_IFMT(mode) and not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)))
                        or PurePosixPath(relative).parts[0] in {'.venv', '.golurk-release.json'}):
                    raise FlowError('unsafe_or_duplicate_archive_member')
                names.add(relative)
                total += member.file_size
                if len(names) > 100000 or total > 8 * 1024 ** 3:
                    raise FlowError('archive_exceeds_declared_local_limits')
                if not member.is_dir():
                    checksum = hashlib.sha256()
                    with archive.open(member) as stream:
                        for block in iter(lambda: stream.read(1024 * 1024), b''):
                            checksum.update(block)
                    manifest[relative] = checksum.hexdigest()
        allowed_dirs = {str(parent) for item in manifest for parent in PurePosixPath(item).parents}
        if (not manifest or names - set(manifest) - allowed_dirs or any(str(parent) in manifest for item in names
                                for parent in PurePosixPath(item).parents if str(parent) != '.')):
            raise FlowError('archive_file_directory_conflict_or_empty')
        return dict(sorted(manifest.items()))
    try:
        with tarfile.open(path, 'r:*') as archive:
            for member in archive:
                raw = member.name
                relative = str(PurePosixPath(raw))
                if relative == '.' and member.isdir():
                    continue
                if (raw.startswith('/') or '..' in PurePosixPath(raw).parts
                        or any(c in raw for c in '\x00\r\n\\') or relative in names
                        or not (member.isfile() or member.isdir())
                        or PurePosixPath(relative).parts[0] in {'.venv', '.golurk-release.json'}):
                    raise FlowError('unsafe_or_duplicate_archive_member')
                names.add(relative)
                if member.isdir():
                    continue
                total += member.size
                if len(names) > 100000 or total > 8 * 1024 ** 3:
                    raise FlowError('archive_exceeds_declared_local_limits')
                stream = archive.extractfile(member)
                if stream is None:
                    raise FlowError('archive_member_unreadable')
                checksum = hashlib.sha256()
                with stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        checksum.update(block)
                manifest[relative] = checksum.hexdigest()
    except (tarfile.TarError, OSError):
        raise FlowError('invalid_release_archive') from None
    if not manifest:
        raise FlowError('release_archive_has_no_files')
    allowed_dirs = {str(parent) for item in manifest for parent in PurePosixPath(item).parents}
    if names - set(manifest) - allowed_dirs:
        raise FlowError('release_archive_contains_empty_directory')
    # A file must not be the parent of another file/directory.
    if any(str(parent) in manifest for item in names for parent in PurePosixPath(item).parents if str(parent) != '.'):
        raise FlowError('archive_file_directory_conflict')
    return dict(sorted(manifest.items()))


def _read_reference(reference, base, inputs, label):
    import yaml  # Controller-only; the host validator uses only the standard library.
    if not isinstance(reference, str) or not reference or any(c in reference for c in '\x00\r\n'):
        raise FlowError(label + ' requires an explicit file reference')
    candidate = Path(reference)
    path = (candidate if candidate.is_absolute() else base / candidate).resolve(strict=True)
    data = path.read_bytes()
    inputs[str(path)] = hashlib.sha256(data).hexdigest()
    value = yaml.safe_load(data)
    return mapping(value, label), path.parent


def _boolean(value, label):
    if type(value) is not bool:
        raise FlowError(label + ' must be a boolean')
    return value


def _project(source, base, archive_cache):
    keys(source, {'name', 'archive_path', 'archive_sha256', 'release_root', 'dependency', 'configuration_files', 'configuration_layout', 'configuration_group', 'service_account'}, 'release project')
    project_name = name(source.get('name'), 'project name')
    source = copy.deepcopy(source)
    if source.get('configuration_layout') == 'files' :
        source.setdefault('service_account', {'user': 'root', 'group': 'root', 'uid': 0, 'gid': 0})
    if source.get('configuration_layout') == 'files':
        source.setdefault('configuration_group', source['service_account']['group'])
    path = Path(source.get('archive_path', ''))
    path = (path if path.is_absolute() else base / path).resolve(strict=True)
    sha = source.get('archive_sha256')
    cache_key = (str(path), sha)
    if cache_key not in archive_cache:
        archive_cache[cache_key] = archive_manifest(path, sha)
    manifest = archive_cache[cache_key]
    # Synchronization adopts prepared source/lock bytes even without installation.
    # Generic wheelhouse locks bind exact requirements and wheel digests.
    def validate_project_roots(lock):
        from .release_materials import GENERIC_LOCK_VERSION, validate_source_roots
        if lock['api_version'] == GENERIC_LOCK_VERSION:
            if source.get('configuration_layout') != 'files':
                raise FlowError('generic_wheelhouse_requires_files_layout')
            relative = lock['source_requirements']['path']
        else:
            relative = 'requirements/default.txt'
        if relative not in manifest:
            raise FlowError('source_requirements_missing_from_release')
        validate_source_roots(lock, _archive_text(path, relative))

    fixed_lock = None
    if 'wheelhouse-lock.json' in manifest:
        import json
        from .release_materials import validate_lock
        fixed_lock = validate_lock(json.loads(_archive_text(path, 'wheelhouse-lock.json')),
                                   lambda relative: _archive_bytes(path, relative), 'wheelhouse', 'requirements.lock')
        validate_project_roots(fixed_lock)
    release_root = absolute(source.get('release_root'), 'release_root')
    if release_root in {'', '/', '/etc', '/usr', '/var', '/home', '/tmp'}:
        raise FlowError('release_root must be a dedicated deployment directory')
    remote = f'{release_root}/{project_name}/{sha}'
    dependency = copy.deepcopy(source.get('dependency', {'action': 'none'}))
    keys(dependency, {'action', 'python', 'python_version', 'requirements', 'wheelhouse', 'wheelhouse_lock', 'venv_dir', 'strict', 'verify_runtime', 'installer', 'uv_executable', 'mode', 'reinstall_packages'}, 'dependency')
    if dependency.get('action') == 'none':
        if set(dependency) != {'action'}:
            raise FlowError('none dependency action does not take parameters')
    elif dependency.get('action') in {'python.venv', 'python.existing'}:
        interpreter = absolute(dependency.get('python', '/usr/bin/python3'), 'dependency.python')
        requirements = dependency.get('requirements')
        if not isinstance(requirements, str) or requirements not in manifest:
            raise FlowError('dependency requirements must be a declared regular archive file')
        mode = dependency.get('mode', 'locked')
        entries = validate_requirements(_archive_text(path, requirements), mode)
        if mode == 'requirements':
            entries = requirements_packages(entries, lambda name: _archive_bytes(path, name))
        if mode == 'requirements' and (dependency['action'] != 'python.existing'
                                       or 'wheelhouse' in dependency or 'wheelhouse_lock' in dependency):
            raise FlowError('requirements_mode_requires_existing_venv_without_wheelhouse')
        expanded_dependency = {'action': 'python.venv', 'python': interpreter,
                      'requirements': requirements, 'requirements_digest': manifest[requirements],
                      'venv_dir': remote + '/.venv',
                      'verify_runtime': _boolean(dependency.get('verify_runtime', False), 'dependency.verify_runtime')}
        if mode == 'requirements':
            expanded_dependency.update(mode=mode, requirements_data=entries)
        from .release_materials import installer_settings
        expanded_dependency.update(installer_settings(dependency, default='uv'))
        if 'wheelhouse' in dependency or 'wheelhouse_lock' in dependency:
            import json
            from .release_materials import relative_file, validate_lock
            wheelhouse = relative_file(dependency.get('wheelhouse'))
            lock_path = relative_file(dependency.get('wheelhouse_lock'))
            if lock_path not in manifest:
                raise FlowError('wheelhouse_lock_not_in_archive')
            lock = fixed_lock if (fixed_lock is not None and lock_path == 'wheelhouse-lock.json'
                                  and wheelhouse == 'wheelhouse' and requirements == 'requirements.lock') else validate_lock(
                json.loads(_archive_text(path, lock_path)), lambda relative: _archive_bytes(path, relative), wheelhouse, requirements)
            validate_project_roots(lock)
            wheels = {wheelhouse + '/' + row['filename']: row['sha256'] for row in lock['wheels']}
            if {key: value for key, value in manifest.items() if key.startswith(wheelhouse + '/')} != wheels:
                raise FlowError('wheelhouse_contains_unlocked_files')
            expanded_dependency.update(wheelhouse=wheelhouse, wheelhouse_lock=lock_path,
                                       wheelhouse_lock_digest=manifest[lock_path], wheelhouse_lock_data=lock)
        if 'python_version' in dependency:
            from .release_materials import python_version_specifier
            expanded_dependency['python_version'] = python_version_specifier(dependency['python_version'])
        if dependency['action'] == 'python.existing':
            from .existing_environment import venv_path
            venv = venv_path(dependency.get('venv_dir'))
            if ('python_version' not in expanded_dependency or (mode != 'requirements' and 'wheelhouse' not in expanded_dependency)
                    or ('python' in dependency and dependency['python'] != venv + '/bin/python')):
                raise FlowError('existing_venv_requires_range_wheelhouse_and_matching_python')
            strict = _boolean(dependency.get('strict', False), 'dependency.strict')
            if Path(venv) == Path(remote) or Path(remote) in Path(venv).parents or Path(venv) in Path(remote).parents:
                raise FlowError('existing_venv_must_be_separate_from_release')
            expanded_dependency.update(action='python.existing', venv_dir=venv, python=venv + '/bin/python', strict=strict)
            expanded_dependency['verify_runtime'] = expanded_dependency['verify_runtime'] or strict
        elif 'venv_dir' in dependency or 'strict' in dependency:
            raise FlowError('existing_venv_parameters_require_python_existing')
        dependency = expanded_dependency
    else:
        raise FlowError('unsupported named dependency action')
    project = {'name': project_name, 'archive_path': str(path), 'archive_sha256': sha,
            'manifest': manifest, 'release_root': release_root, 'remote_path': remote,
            'dependency': dependency}
    from .project_policy import compile_project_policy
    compile_project_policy(project, source)
    for field in ('configuration_layout', 'configuration_group'):
        if field in source:
            project[field] = source[field]
    from .release_configuration import compile_configuration
    return compile_configuration(project, source.get('configuration_files'), base)


def stages(projects, has_flow, timeout, services=()):
    result = []

    def add(stage_id, scope, enabled=True, budget=timeout):
        result.append({'id': stage_id, 'scope': scope, 'enabled': enabled,
                       'depends_on': [result[-1]['id']] if result else [], 'timeout_seconds': budget})
    add('host.prepare', 'host')
    for project in projects:
        prefix = 'project.' + project['name']
        add(prefix + '.sync', 'project', project['sync'], project['timeout_seconds'])
        add(prefix + '.dependencies', 'project', project['install'], project['timeout_seconds'])
        add(prefix + '.verify', 'project', budget=project['timeout_seconds'])
    add('instances.environment', 'instance', has_flow)
    add('instances.apply', 'instance', has_flow)
    from .managed_services import service_stage
    for service in services:
        add(service_stage(service), 'service')
    add('host.postcheck', 'host')
    return result


def compile_deployment(declaration, groups, hostvars, base_dir, requested_environment=None):
    keys(declaration, {'apiVersion', 'kind', 'metadata', 'scope', 'simulation', 'targets',
                       'projects_config_file', 'projects', 'host_overrides', 'golurk_flow',
                       'timeout_seconds', 'managed_services'}, 'deployment')
    if declaration.get('apiVersion') != INPUT_VERSION or declaration.get('kind') != 'DeploymentFlow':
        raise FlowError('unsupported deployment apiVersion/kind')
    metadata = mapping(declaration.get('metadata'), 'metadata')
    keys(metadata, {'name'}, 'metadata')
    deployment_name = name(metadata.get('name'), 'metadata.name')
    scope = mapping(declaration.get('scope'), 'scope')
    nodes = declaration.get('targets')
    if not isinstance(nodes, list) or any(not isinstance(item, str) for item in nodes):
        raise FlowError('targets must be explicit inventory aliases')
    targets = resolve_targets(scope, nodes, groups, hostvars, requested_environment)
    simulation = _boolean(declaration.get('simulation', False), 'simulation')
    base = Path(base_dir).resolve()
    inputs = {}
    projects = declaration.get('projects', [])
    if not isinstance(projects, list):
        raise FlowError('projects must be an ordered selection list')
    selected = {}
    for project in projects:
        keys(project, {'name', 'sync', 'install', 'timeout_seconds'}, 'project selection')
        project_name = name(project.get('name'), 'project selection name')
        if project_name in selected:
            raise FlowError('duplicate selected project')
        selected[project_name] = copy.deepcopy(project)
    catalog = {}
    archive_cache = {}
    if selected:
        document, catalog_base = _read_reference(declaration.get('projects_config_file'), base, inputs, 'projects catalog')
        keys(document, {'projects'}, 'projects catalog')
        if not isinstance(document.get('projects'), list):
            raise FlowError('projects catalog must be a list')
        for source in document['projects']:
            project_name = name(source.get('name'), 'catalog project name')
            if project_name in catalog:
                raise FlowError('duplicate catalog project')
            # Do not resolve unselected mutable projects or expose their settings.
            catalog[project_name] = _project(source, catalog_base, archive_cache) if project_name in selected else None
        if set(selected) - set(catalog):
            raise FlowError('selected project is not in the explicit catalog')
    elif 'projects_config_file' in declaration:
        raise FlowError('unused projects catalog is not accepted')
    timeout = positive(declaration.get('timeout_seconds', 300), 'timeout_seconds', maximum=3600)
    flow_plan = None
    if declaration.get('golurk_flow') is not None:
        flow, _ = _read_reference(declaration['golurk_flow'], base, inputs, 'golurk_flow')
        flow_plan = compile_plan(flow, groups, hostvars, scope['deploy_env'])
        if (flow_plan['role'] != scope['role'] or flow_plan['simulation'] is not simulation
                or not set(flow_plan['targets']).issubset(targets)):
            raise FlowError('Instance flow scope or simulation differs from deployment')
    services = declaration.get('managed_services', [])
    if not isinstance(services, list) or any(not isinstance(item, dict) or item.get('node') not in targets for item in services):
        raise FlowError('managed_services_must_reference_selected_targets')
    if services and simulation:
        raise FlowError('managed_services_require_explicit_formal_plan')
    if services and timeout < 60:
        raise FlowError('managed_service_host_timeout_must_be_at_least_60_seconds')
    if not selected and flow_plan is None and not services:
        raise FlowError('deployment needs selected projects, a Instance flow or a managed service')
    overrides = mapping(declaration.get('host_overrides', {}), 'host_overrides')
    if set(overrides) - set(targets):
        raise FlowError('host override is outside targets')
    hosts = {}
    for node in targets:
        override = mapping(overrides.get(node, {}), 'host override')
        keys(override, {'projects'}, 'host override')
        project_overrides = mapping(override.get('projects', {}), 'host projects')
        if set(project_overrides) - set(selected):
            raise FlowError('host override references an unselected project')
        expanded = []
        for project_name, selection in selected.items():
            per_host = mapping(project_overrides.get(project_name, {}), 'host project override')
            keys(per_host, {'sync', 'install', 'timeout_seconds'}, 'host project override')
            effective = selection | per_host
            project = copy.deepcopy(catalog[project_name])
            project.update(sync=_boolean(effective.get('sync', True), 'sync'),
                           install=_boolean(effective.get('install', project['dependency']['action'] == 'python.existing'), 'install'),
                           timeout_seconds=positive(effective.get('timeout_seconds', timeout), 'project timeout', maximum=3600))
            if project['install'] and project['dependency']['action'] == 'none':
                raise FlowError('install requires a configured named dependency action')
            expanded.append(project)
        paths = [Path(project['remote_path']) for project in expanded]
        if any(left == right or left in right.parents or right in left.parents
               for index, left in enumerate(paths) for right in paths[index + 1:]):
            raise FlowError('selected project release paths overlap')
        instances = [item for item in (flow_plan or {}).get('instances', []) if item['node'] == node]
        from .managed_services import compile_managed_service
        managed = []
        selected_services = [item for item in services if item['node'] == node]
        if selected_services:
            node_id = hostvars[node].get('deployment_node_id', node)
            name(node_id, 'managed service directory node id')
            targets[node]['node_id'] = node_id
            template = (Path(__file__).resolve().parents[2] / 'templates/systemd.service.j2').read_text()
            managed = [compile_managed_service(item, expanded, node, str(scope['deploy_env']), node_id, template)
                       for item in selected_services]
            if len({item['name'] for item in managed}) != len(managed):
                raise FlowError('duplicate_managed_service_on_host')
        if not expanded and not instances and not managed:
            raise FlowError('deployment target has no project, Flow instance or service: ' + node)
        for instance in instances:
            for project in expanded:
                release = Path(project['remote_path'])
                working = Path(instance['working_directory'])
                if release == working:
                    if any(project['manifest'].get(path) != sha for path, sha in instance['code_manifest'].items()):
                        raise FlowError('Instance code manifest differs from selected release')
                    if project['dependency']['action'] != 'none':
                        venv = project['dependency']['venv_dir']
                        if (instance['loader_python'] != venv + '/bin/python'
                                or instance.get('runtime_bin') != venv + '/bin/python'):
                            raise FlowError('runtime_differs_from_project_virtualenv')
                    if not simulation:
                        values = hostvars[node]['golurk_flow_environments'][instance['env_ref']]
                        if values.get('PYTHONDONTWRITEBYTECODE') != '1':
                            raise FlowError('immutable Python release requires explicit PYTHONDONTWRITEBYTECODE=1')
                elif release in working.parents or working in release.parents:
                    raise FlowError('Instance and project release paths overlap without exact binding')
        hosts[node] = {'projects': expanded, 'services': managed, 'flow_instance_ids': [item['instance_id'] for item in instances],
                       'stages': stages(expanded, bool(instances), timeout, managed),
                       'resources': {'release_dirs': [project['remote_path'] for project in expanded],
                                     'dependency_dirs': [path for project in expanded for path in dependency_paths(project['dependency'])],
                                     'environment_files': [item['env_file'] for item in instances],
                                     'units': [item['unit'] for item in instances] + [item['name'] + '.service' for item in managed]}}
    implementation = implementation_manifest()
    plan = {'api_version': API_VERSION, 'deployment_name': deployment_name,
            'environment': str(scope['deploy_env']), 'role': scope['role'], 'simulation': simulation,
            'target_group': scope['role'] + '_' + str(scope['deploy_env']),
            'targets': targets, 'hosts': hosts, 'flow_plan': flow_plan,
            'source_digest': digest(declaration), 'input_files': inputs,
            'implementation_manifest': implementation, 'implementation_digest': digest(implementation),
            'rollout': {'serial_hosts': 1, 'continue_independent_hosts': True},
            'deployment_contract': deployment_contract_definition()}
    plan['revision'] = digest(plan)
    return verify_deployment(plan)


def verify_deployment(plan):
    if not isinstance(plan, dict) or plan.get('api_version') != API_VERSION:
        raise FlowError('unsupported deployment plan')
    if plan.get('revision') != digest({key: value for key, value in plan.items() if key != 'revision'}):
        raise FlowError('deployment plan revision mismatch')
    if (not plan.get('implementation_manifest')
            or digest(plan['implementation_manifest']) != plan.get('implementation_digest')
            or type(plan.get('simulation')) is not bool or not plan.get('hosts')
            or set(plan['hosts']) != set(plan.get('targets', {}))):
        raise FlowError('deployment plan boundary mismatch')
    flow = plan.get('flow_plan')
    if flow:
        verify_plan(flow)
        if (flow['simulation'] is not plan['simulation'] or flow['environment'] != plan['environment']
                or flow['role'] != plan['role'] or not set(flow['targets']).issubset(plan['targets'])):
            raise FlowError('nested Instance flow scope mismatch')
    for node, host in plan['hosts'].items():
        name(node, 'plan node')
        sequence = host.get('stages', [])
        if not sequence or sequence[0]['id'] != 'host.prepare' or sequence[-1]['id'] != 'host.postcheck':
            raise FlowError('invalid deployment stage sequence')
        if len({item['id'] for item in sequence}) != len(sequence):
            raise FlowError('duplicate deployment stage')
        for index, stage in enumerate(sequence):
            if stage['depends_on'] != ([sequence[index - 1]['id']] if index else []):
                raise FlowError('deployment stages must have sequential dependencies')
        for project in host['projects']:
            name(project['name'], 'project name')
            absolute(project['release_root'], 'release_root')
            if project['release_root'] in {'/', '/etc', '/usr', '/var', '/home', '/tmp'}:
                raise FlowError('release_root must be dedicated')
            from .project_policy import validate_project_policy
            validate_project_policy(project)
            _boolean(project['sync'], 'sync')
            _boolean(project['install'], 'install')
            positive(project['timeout_seconds'], 'project timeout', maximum=3600)
            from .release_configuration import validate_configuration
            expected = f"{project['release_root']}/{project['name']}/{validate_configuration(project)}"
            if project['remote_path'] != expected or not SHA256.fullmatch(project['archive_sha256']):
                raise FlowError('project requires a content-addressed release')
            if project['dependency']['action'] not in {'none', 'python.venv', 'python.existing'}:
                raise FlowError('unsupported dependency action')
            if project['dependency']['action'] != 'none':
                from .release_materials import installer_settings
                installer_settings(project['dependency'])
            if 'verify_runtime' in project['dependency'] and type(project['dependency']['verify_runtime']) is not bool:
                raise FlowError('dependency_runtime_verification_policy_invalid')
            if project['dependency'].get('strict') and project['dependency'].get('verify_runtime') is False:
                raise FlowError('strict_dependencies_require_runtime_verification')
            if project['dependency']['action'] == 'none' and project['install']:
                raise FlowError('none dependency cannot install')
            if project['dependency']['action'] == 'python.venv' and project['dependency']['venv_dir'] != expected + '/.venv':
                raise FlowError('project dependencies must be release-local')
            if project['dependency']['action'] == 'python.existing':
                from .existing_environment import venv_path
                dep = project['dependency']
                venv = venv_path(dep['venv_dir'])
                if (dep['python'] != venv + '/bin/python' or type(dep.get('strict')) is not bool
                        or not isinstance(dep.get('python_version'), str) or not dep['python_version']
                        or (dep.get('mode') != 'requirements' and 'wheelhouse' not in dep)
                        or Path(venv) == Path(expected) or Path(expected) in Path(venv).parents
                        or Path(venv) in Path(expected).parents):
                    raise FlowError('existing_venv_plan_binding_invalid')
            if project['dependency'].get('mode') == 'requirements':
                dep = project['dependency']
                if (dep['action'] != 'python.existing' or 'wheelhouse' in dep or 'wheelhouse_lock' in dep
                        or validate_requirements('\n'.join(dep.get('requirements_data', [])), 'requirements')
                        != dep.get('requirements_data')):
                    raise FlowError('requirements_mode_plan_invalid')
            if 'wheelhouse' in project['dependency']:
                from .release_materials import verify_frozen_wheelhouse
                verify_frozen_wheelhouse(project['dependency'], project['manifest'])
            for relative, checksum in mapping(project['manifest'], 'release manifest').items():
                parts = PurePosixPath(relative)
                if (not parts.parts or parts.is_absolute() or str(parts) != relative or '..' in parts.parts
                        or parts.parts[0] in {'.venv', '.golurk-release.json'}
                        or any(c in relative for c in '\x00\r\n\\') or not SHA256.fullmatch(checksum)):
                    raise FlowError('invalid release manifest')
        has_flow = any(item['node'] == node for item in (flow or {}).get('instances', []))
        from .managed_services import validate_planned_service
        services = host.get('services', [])
        if not isinstance(services, list) or len({item['name'] for item in services}) != len(services):
            raise FlowError('invalid_managed_service_host_scope')
        for service in services:
            validate_planned_service(service, node, plan['environment'], plan['targets'][node].get('node_id'))
            if service['operation'] != 'stop':
                projects = [item for item in host['projects'] if item['name'] == service['project']]
                if (len(projects) != 1 or projects[0]['remote_path'] != service['release_path']
                        or projects[0].get('release_digest') != service['release_digest']
                        or projects[0]['dependency'].get('venv_dir') != service.get('venv_dir', service['release_path'] + '/.venv')
                        or ('venv_dir' in service) != (projects[0]['dependency']['action'] == 'python.existing')
                        or projects[0].get('service_account') != service.get('service_account')):
                    raise FlowError('managed_service_project_binding_mismatch')
                from .project_policy import validate_service_project
                validate_service_project(service, projects[0])
        if not host['projects'] and not has_flow and not services:
            raise FlowError('deployment target has no project or Flow instance: ' + node)
        timeout = positive(sequence[0]['timeout_seconds'], 'host timeout', maximum=3600)
        if sequence != stages(host['projects'], has_flow, timeout, services):
            raise FlowError('deployment stages differ from their declared project/instance scope')
    return plan


def deployment_contract(plan):
    verify_deployment(plan)
    return {'roles': {'controller': ['localhost'], 'deployment': sorted(plan['targets'])},
            'groups': {'deployment_flow_targets': sorted(plan['targets'])},
            'host_vars': {node: {'deployment_plan_ref': 'plans/' + plan['revision'] + '.json'} for node in plan['targets']}}
