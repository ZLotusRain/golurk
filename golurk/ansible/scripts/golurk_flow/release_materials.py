"""Target-specific offline wheel material checks, independent of deployment state.

Host checks consume the frozen, hash-bound lock. Explicit Python ranges use
packaging already supplied by the selected interpreter, pip or ensurepip; the
read-only compatibility probe never installs a checker on the host.
"""
from __future__ import annotations

import email.parser
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile

from .model import FlowError, digest

GENERIC_LOCK_VERSION = 'golurk/wheelhouse-lock/v1'
TARGET_PROBE = """import json,platform,sys,sysconfig
value={'implementation':sys.implementation.name,'python_version':'.'.join(map(str,sys.version_info[:2])),'python_full_version':platform.python_version(),'sys_platform':sys.platform,'machine':platform.machine(),'soabi':sysconfig.get_config_var('SOABI') or '', 'platform_release':platform.release(),'platform_version':platform.version()}
if sys.platform=='linux':value.update(dict(zip(('libc_name','libc_version'),platform.libc_ver())))
if sys.platform=='darwin':value['macos_version']=platform.mac_ver()[0]
print(json.dumps(value,sort_keys=True))
"""
TARGET_KEYS = {'implementation', 'python_version', 'python_full_version', 'sys_platform', 'machine', 'soabi',
               'platform_release', 'platform_version'}
MARKER_KEYS = {'implementation_name', 'implementation_version', 'os_name', 'platform_machine',
               'platform_release', 'platform_python_implementation', 'platform_system', 'platform_version',
               'python_full_version', 'python_version', 'sys_platform'}
INSTALLED_PROBE = """import importlib.metadata,json,re
normalize=lambda value:re.sub('[-_.]+','-',value).lower()
print(json.dumps({normalize(d.metadata['Name']):d.version for d in importlib.metadata.distributions()},sort_keys=True))
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical_name(value):
    return re.sub(r'[-_.]+', '-', value).lower()


def generic_source_roots(text):
    from packaging.requirements import Requirement, InvalidRequirement
    roots = []
    try:
        for raw in text.splitlines():
            line = re.split(r'\s+#', raw, maxsplit=1)[0].strip()
            if not line or line.startswith('#'):
                continue
            item = Requirement(line)
            if item.url:
                raise FlowError('direct_url_dependency_not_allowed')
            value = canonical_name(item.name)
            if item.extras:
                value += '[' + ','.join(sorted(canonical_name(extra) for extra in item.extras)) + ']'
            value += str(item.specifier)
            if item.marker:
                value += '; ' + str(item.marker)
            roots.append(value)
    except InvalidRequirement:
        raise FlowError('source_requirements_invalid') from None
    if not roots:
        raise FlowError('source_requirements_empty')
    return sorted(set(roots))


def validate_source_roots(lock, text):
    if (sha(text.encode()) != lock['source_requirements']['sha256']
            or generic_source_roots(text) != lock['roots']):
        raise FlowError('source_requirements_differ_from_locked_roots')
    verify_closure(lock['wheels'], lock['roots'], lock['marker_environment'], lock['supported_tags'])
    return lock['roots']


def relative_file(value):
    if (not isinstance(value, str) or not value or any(c in value for c in '\x00\r\n\\')
            or PurePosixPath(value).is_absolute() or '..' in PurePosixPath(value).parts
            or str(PurePosixPath(value)) != value):
        raise FlowError('invalid_wheelhouse_relative_path')
    return value


def target_identity(value):
    expected = TARGET_KEYS | ({'libc_name', 'libc_version'} if isinstance(value, dict) and value.get('sys_platform') == 'linux' else {'macos_version'})
    if (not isinstance(value, dict) or set(value) != expected
            or any(not isinstance(item, str) or not item or len(item) > 512 for item in value.values())
            or value['implementation'] != 'cpython'
            or value['sys_platform'] not in {'linux', 'darwin'}
            or not re.fullmatch(r'3\.(?:1[0-9]|[2-9][0-9])', value['python_version'])
            or not re.fullmatch(re.escape(value['python_version']) + r'\.[0-9]+', value['python_full_version'])
            or not value['soabi'].startswith('cpython-' + value['python_version'].replace('.', '') + '-')
            or (value['sys_platform'] == 'darwin' and (value['machine'] not in {'arm64', 'x86_64'}
                or not re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', value['macos_version'])))
            or (value['sys_platform'] == 'linux' and (value['libc_name'] != 'glibc'
                or value['machine'] not in {'x86_64', 'aarch64'}
                or not re.fullmatch(r'[0-9]+\.[0-9]+', value['libc_version'])))):
        raise FlowError('unsupported_dependency_target')
    return value


def validate_markers(target, markers):
    """Bind every standard marker; packaging must not fill missing host values."""
    expected = {'implementation_name': 'cpython', 'implementation_version': target['python_full_version'],
                'os_name': 'posix', 'platform_machine': target['machine'],
                'platform_python_implementation': 'CPython', 'platform_release': target['platform_release'],
                'platform_version': target['platform_version'],
                'platform_system': {'darwin': 'Darwin', 'linux': 'Linux'}[target['sys_platform']],
                'python_full_version': target['python_full_version'], 'python_version': target['python_version'],
                'sys_platform': target['sys_platform']}
    if markers != expected:
        raise FlowError('wheelhouse_target_marker_mismatch')


def python_version_specifier(value):
    """User policy is separate from the platform observed while locking wheels."""
    from packaging.specifiers import InvalidSpecifier, SpecifierSet
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise FlowError('invalid_dependency_python_version')
    try:
        result = str(SpecifierSet(value))
        if not result:
            raise FlowError('invalid_dependency_python_version')
        return result
    except InvalidSpecifier:
        raise FlowError('invalid_dependency_python_version') from None


def verify_runtime_compatibility(dependency, target, markers, tags):
    """Re-evaluate wheel tags, Requires-Python and the whole active closure."""
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version
    target_identity(target)
    if Version(target['python_full_version']) not in SpecifierSet(python_version_specifier(dependency['python_version'])):
        raise FlowError('dependency_python_version_outside_configured_range')
    lock = dependency.get('wheelhouse_lock_data')
    if lock is None:
        return target
    if any(target[key] != lock['target'][key] for key in ('implementation', 'sys_platform', 'machine')):
        raise FlowError('dependency_target_platform_mismatch')
    validate_markers(target, markers)
    validate_target_tags(target, tags)
    verify_closure(lock['wheels'], lock['roots'], markers, tags)
    return target


def probe_dependency_target(dependency, run_command=None):
    """Read-only probe, before sync and immediately before install/reuse/start.

    Old plans retain their original exact-target contract. An explicit version
    range selects the live compatibility probe; it never installs a checker.
    """
    import subprocess
    run_command = run_command or subprocess.run
    options = dict(check=False, timeout=30, capture_output=True,
                   env={'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'})
    if 'python_version' in dependency:
        payload = {'python_version': dependency['python_version']}
        if 'wheelhouse_lock_data' in dependency:
            payload['wheelhouse_lock_data'] = dependency['wheelhouse_lock_data']
        completed = run_command([dependency['python'], '-I', '-B', str(Path(__file__).with_name('dependency_probe.py'))],
                                input=json.dumps(payload).encode(), **options)
        value = json.loads(completed.stdout)
        if not isinstance(value, dict):
            raise FlowError('dependency_target_abi_not_verified')
        if completed.returncode or value.get('status') != 'verified':
            # Public reasons are codes, never the interpreter's stderr or paths.
            reason = value.get('reason', '')
            if not isinstance(reason, str) or not re.fullmatch('[a-z_]{1,96}', reason):
                reason = 'dependency_target_abi_not_verified'
            raise FlowError(reason)
        return target_identity(value['target'])
    if 'wheelhouse' not in dependency:
        return None
    completed = run_command([dependency['python'], '-c', TARGET_PROBE], stdin=subprocess.DEVNULL, **options)
    target = json.loads(completed.stdout)
    if completed.returncode or target != dependency['wheelhouse_lock_data']['target']:
        raise FlowError('dependency_target_abi_not_verified')
    return target


def wheel_record(filename, data):
    """Read wheel metadata without importing or running the distributed code."""
    from packaging.utils import parse_wheel_filename
    try:
        filename_name, filename_version, _, tags = parse_wheel_filename(filename)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            names = set()
            for info in archive.infolist():
                relative_file(info.filename.rstrip('/'))
                mode = info.external_attr >> 16
                if (info.filename in names or (stat.S_IFMT(mode) and not
                        (stat.S_ISREG(mode) or stat.S_ISDIR(mode)))):
                    raise FlowError('unsafe_wheel_member')
                names.add(info.filename)
            metadata = [name for name in names if name.endswith('.dist-info/METADATA')]
            if len(metadata) != 1:
                raise FlowError('wheel_metadata_not_unique')
            value = email.parser.BytesParser().parsebytes(archive.read(metadata[0]))
            name, version = canonical_name(value['Name']), value['Version']
            if name != canonical_name(filename_name) or version != str(filename_version):
                raise FlowError('wheel_filename_metadata_mismatch')
            return {'filename': filename, 'sha256': sha(data), 'name': name, 'version': version,
                    'tags': sorted(str(tag) for tag in tags),
                    'requires_python': value.get('Requires-Python', ''),
                    'requires_dist': value.get_all('Requires-Dist', [])}
    except (ValueError, KeyError, TypeError, zipfile.BadZipFile):
        raise FlowError('invalid_wheel_metadata') from None


def verify_closure(records, roots, marker_environment, supported_tags):
    """Resolve every active METADATA edge, including extras, against exact wheels."""
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.specifiers import SpecifierSet
    from packaging.version import Version
    if (not isinstance(roots, list) or not roots or not isinstance(marker_environment, dict)
            or set(marker_environment) != MARKER_KEYS
            or any(not isinstance(value, str) for value in marker_environment.values())
            or not isinstance(supported_tags, list) or not supported_tags):
        raise FlowError('wheelhouse_closure_inputs_missing')
    packages = {}
    for row in records:
        if row['name'] in packages:
            raise FlowError('wheelhouse_duplicate_distribution:' + row['name'])
        if not set(row['tags']).intersection(supported_tags):
            raise FlowError('wheel_not_compatible_with_target:' + row['filename'])
        if row['requires_python'] and Version(marker_environment['python_full_version']) not in SpecifierSet(row['requires_python']):
            raise FlowError('wheel_python_version_incompatible:' + row['name'])
        packages[row['name']] = row
    visited, extras, queue = set(), {}, [(value, '') for value in roots]
    while queue:
        raw, extra = queue.pop(0)
        try:
            requirement = Requirement(raw)
        except InvalidRequirement:
            raise FlowError('unsupported_wheel_dependency_metadata') from None
        if requirement.url:
            raise FlowError('direct_url_dependency_not_allowed:' + canonical_name(requirement.name))
        if requirement.marker and not requirement.marker.evaluate(marker_environment | {'extra': extra}):
            continue
        name = canonical_name(requirement.name)
        if name not in packages:
            raise FlowError('wheelhouse_missing_distribution:' + name)
        package = packages[name]
        if Version(package['version']) not in requirement.specifier:
            raise FlowError('wheelhouse_version_conflict:' + name)
        requested = {''} | set(requirement.extras)
        new_extras = requested - extras.get(name, set())
        extras.setdefault(name, set()).update(requested)
        visited.add(name)
        for selected_extra in sorted(new_extras):
            queue += [(dependency, selected_extra) for dependency in package['requires_dist']]
    if set(packages) != visited:
        raise FlowError('wheelhouse_contains_unlocked_distribution:' + ','.join(sorted(set(packages) - visited)))
    return sorted(visited)


def validate_target_tags(target, tags):
    """Do not let a lock assert foreign wheels are supported by another OS/CPU."""
    machine = target['machine'].lower()
    python_tag = 'cp' + target['python_version'].replace('.', '')
    python_minor = int(target['python_version'].split('.')[1])
    for value in tags:
        parts = value.split('-')
        if len(parts) != 3:
            raise FlowError('invalid_supported_wheel_tag')
        interpreter, abi, platform = parts
        if interpreter.startswith('cp'):
            stable = (abi == 'abi3' and re.fullmatch(r'cp3[0-9]+', interpreter)
                      and 2 <= int(interpreter[3:]) <= python_minor)
            if not stable and (interpreter != python_tag or abi not in {'none', python_tag}):
                raise FlowError('supported_tag_differs_from_target_abi')
        elif (not re.fullmatch(r'py3[0-9]*', interpreter) or abi != 'none'
              or (interpreter != 'py3' and int(interpreter[3:]) > python_minor)):
            raise FlowError('supported_tag_differs_from_target_abi')
        if platform == 'any':
            continue
        if target['sys_platform'] == 'darwin':
            match = re.fullmatch(r'macosx_([0-9]+)_([0-9]+)_(arm64|x86_64|universal2)', platform)
            if not match or match.group(3) not in {machine, 'universal2'}:
                raise FlowError('supported_tag_differs_from_target_platform')
            if tuple(map(int, match.groups()[:2])) > tuple(map(int, target['macos_version'].split('.')[:2])):
                raise FlowError('supported_tag_requires_newer_macos')
        else:
            if not platform.startswith(('linux_', 'manylinux')) or not platform.endswith('_' + machine):
                raise FlowError('supported_tag_differs_from_target_platform')
            minimum = None
            match = re.fullmatch(r'manylinux_([0-9]+)_([0-9]+)_' + re.escape(machine), platform)
            if match:
                minimum = tuple(map(int, match.groups()))
            else:
                for prefix, version in {'manylinux1_': (2, 5), 'manylinux2010_': (2, 12), 'manylinux2014_': (2, 17)}.items():
                    if platform == prefix + machine:
                        minimum = version
            if minimum and minimum > tuple(map(int, target['libc_version'].split('.'))):
                raise FlowError('supported_tag_requires_newer_glibc')
            if minimum is None and platform != 'linux_' + machine:
                raise FlowError('unsupported_manylinux_platform_tag')


def requirements_text(records):
    return ''.join(f"{row['name']}=={row['version']} --hash=sha256:{row['sha256']}\n"
                   for row in sorted(records, key=lambda item: item['name']))


def validate_lock(lock, read_file, wheelhouse, requirements):
    """Recompute bytes, metadata and dependency closure at plan time."""
    if not isinstance(lock, dict) or lock.get('api_version') != GENERIC_LOCK_VERSION:
        raise FlowError('unsupported_wheelhouse_lock')
    expected = {'api_version', 'target', 'marker_environment', 'supported_tags', 'roots', 'wheels', 'artifact_digest', 'source_requirements'}
    if set(lock) != expected:
        raise FlowError('unsupported_wheelhouse_lock')
    source = lock['source_requirements']
    if (not isinstance(source, dict) or set(source) != {'path', 'sha256'}
            or not isinstance(source['sha256'], str) or not re.fullmatch('[a-f0-9]{64}', source['sha256'])):
        raise FlowError('invalid_source_requirements_binding')
    relative_file(source['path'])
    if lock['artifact_digest'] != digest({key: value for key, value in lock.items() if key != 'artifact_digest'}):
        raise FlowError('wheelhouse_lock_digest_mismatch')
    target_identity(lock['target'])
    validate_target_tags(lock['target'], lock['supported_tags'])
    validate_markers(lock['target'], lock['marker_environment'])
    wheelhouse = relative_file(wheelhouse)
    records = []
    for row in lock['wheels']:
        filename = relative_file(row['filename'])
        if '/' in filename or not filename.endswith('.whl'):
            raise FlowError('wheelhouse_wheel_filename_invalid')
        actual = wheel_record(filename, read_file(wheelhouse + '/' + filename))
        if actual != row:
            raise FlowError('wheelhouse_wheel_digest_or_metadata_drift')
        records.append(actual)
    verify_closure(records, lock['roots'], lock['marker_environment'], lock['supported_tags'])
    if read_file(requirements).decode('utf-8') != requirements_text(records):
        raise FlowError('wheelhouse_lock_requirements_mismatch')
    validate_source_roots(lock, read_file(lock['source_requirements']['path']).decode('utf-8'))
    return lock


def verify_frozen_wheelhouse(dependency, manifest):
    """Host-side shape/hash check; no packaging import or network resolution."""
    lock = dependency.get('wheelhouse_lock_data')
    if not isinstance(lock, dict) or lock.get('api_version') != GENERIC_LOCK_VERSION:
        raise FlowError('wheelhouse_lock_missing_from_plan')
    if lock.get('artifact_digest') != digest({key: value for key, value in lock.items() if key != 'artifact_digest'}):
        raise FlowError('wheelhouse_lock_digest_mismatch')
    target_identity(lock['target'])
    validate_target_tags(lock['target'], lock['supported_tags'])
    validate_markers(lock['target'], lock['marker_environment'])
    directory = relative_file(dependency['wheelhouse'])
    lock_path = relative_file(dependency['wheelhouse_lock'])
    if manifest.get(lock_path) != dependency.get('wheelhouse_lock_digest'):
        raise FlowError('wheelhouse_lock_not_frozen')
    rows = lock.get('wheels')
    if not isinstance(rows, list) or not rows:
        raise FlowError('wheelhouse_wheels_missing')
    wheels = {}
    names = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != {'filename', 'sha256', 'name', 'version', 'tags', 'requires_python', 'requires_dist'}
                or not re.fullmatch('[a-f0-9]{64}', row.get('sha256', ''))):
            raise FlowError('wheelhouse_wheel_record_invalid')
        filename = relative_file(row['filename'])
        if '/' in filename or not filename.endswith('.whl') or row['name'] in names:
            raise FlowError('wheelhouse_duplicate_or_invalid_wheel')
        names.add(row['name'])
        wheels[directory + '/' + filename] = row['sha256']
    if {key: value for key, value in manifest.items() if key.startswith(directory + '/')} != wheels:
        raise FlowError('wheelhouse_plan_manifest_mismatch')
    if sha(requirements_text(rows).encode()) != dependency.get('requirements_digest'):
        raise FlowError('wheelhouse_requirements_not_frozen')
    source = lock.get('source_requirements', {})
    if (set(source) != {'path', 'sha256'} or not source.get('sha256')
            or manifest.get(relative_file(source['path'])) != source['sha256']):
        raise FlowError('source_requirements_not_frozen')
    return lock


def installer_settings(dependency, *, default='pip'):
    """New plans freeze uv; old immutable plans retain their pip semantics."""
    if dependency.get('mode', 'locked') not in {'locked', 'requirements'}:
        raise FlowError('dependency_mode_invalid')
    installer = dependency.get('installer', default)
    if installer not in ('uv', 'pip'):
        raise FlowError('dependency_installer_invalid')
    result = {'installer': installer}
    reinstall = dependency.get('reinstall_packages', [])
    if (not isinstance(reinstall, list) or len(reinstall) > 32
            or any(not isinstance(value, str) or not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', value) for value in reinstall)
            or len(set(reinstall)) != len(reinstall)):
        raise FlowError('dependency_reinstall_packages_invalid')
    if reinstall:
        if installer != 'uv':
            raise FlowError('dependency_reinstall_packages_requires_uv')
        if dependency.get('strict'):
            raise FlowError('dependency_reinstall_packages_requires_mutable_environment')
        if dependency.get('mode', 'locked') == 'locked' and 'wheelhouse' not in dependency:
            raise FlowError('dependency_reinstall_packages_requires_locked_wheelhouse')
        result['reinstall_packages'] = reinstall
    if installer == 'uv':
        executable = dependency.get('uv_executable', 'uv')
        if (not isinstance(executable, str) or (executable != 'uv' and
                (not re.fullmatch(r'/[A-Za-z0-9_./-]+', executable)
                 or '..' in Path(executable).parts or str(Path(executable)) != executable))):
            raise FlowError('dependency_uv_executable_invalid')
        result['uv_executable'] = executable
    elif 'uv_executable' in dependency:
        raise FlowError('dependency_uv_executable_requires_uv')
    return result


def dependency_install_commands(project):
    from .existing_environment import runtime_checks_enabled
    dependency = project['dependency']
    settings = installer_settings(dependency)
    online = dependency.get('mode') == 'requirements'
    offline = 'wheelhouse' in dependency
    if offline:
        verify_frozen_wheelhouse(dependency, project['manifest'])
    python = dependency['venv_dir'] + '/bin/python'
    if settings['installer'] == 'uv':
        base = [settings['uv_executable'], '--no-config', '--no-cache', '--no-python-downloads']
        if offline:
            base.append('--offline')
        install = [*base, 'pip', 'install', '--python', python, '--no-managed-python',
                   '--only-binary=:all:', '--require-hashes', '--no-deps']
        check = [*base, 'pip', 'check', '--python', python, '--no-managed-python']
    else:
        install = [python, '-m', 'pip', '--isolated', 'install', '--no-input', '--no-cache-dir',
                   '--no-compile', '--only-binary=:all:', '--require-hashes', '--no-deps']
        check = [python, '-m', 'pip', '--isolated', 'check']
    if offline:
        install += ['--no-index', '--find-links', str(Path(project['remote_path']) / dependency['wheelhouse'])]
    install += ['-r', str(Path(project['remote_path']) / dependency['requirements'])]
    if online:
        install = [arg for arg in install if arg not in {
            '--no-config', '--no-cache', '--isolated', '--no-cache-dir',
            '--only-binary=:all:', '--require-hashes', '--no-deps'}]
    for package in settings.get('reinstall_packages', []):
        if offline and package not in {row['name'] for row in dependency['wheelhouse_lock_data']['wheels']}:
            raise FlowError('dependency_reinstall_package_not_declared')
        if online:
            from packaging.requirements import Requirement
            if package not in {canonical_name(Requirement(row).name) for row in dependency['requirements_data']}:
                raise FlowError('dependency_reinstall_package_not_declared')
        install += ['--reinstall-package', package]
    commands = [install]
    if runtime_checks_enabled(dependency) and offline:
        commands.append(check)
    if dependency['action'] != 'python.existing':
        create = [dependency['python'], '-m', 'venv', '--copies']
        if settings['installer'] == 'uv':
            create.append('--without-pip')
        commands.insert(0, [*create, dependency['venv_dir']])
    return commands


def offline_install_commands(project):
    verify_frozen_wheelhouse(project['dependency'], project['manifest'])
    return dependency_install_commands(project)


def verify_installed_versions(dependency, values):
    expected = {row['name']: row['version'] for row in dependency['wheelhouse_lock_data']['wheels']}
    if (not isinstance(values, dict) or any(values.get(key) != value for key, value in expected.items())
            or set(values) - set(expected) - {'pip', 'setuptools'}):
        raise FlowError('installed_distribution_set_differs_from_lock')
    return {'packages': expected, 'bootstrap_packages': {key: values[key] for key in ('pip', 'setuptools') if key in values}}
