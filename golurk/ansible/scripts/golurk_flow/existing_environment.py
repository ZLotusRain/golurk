"""Explicit existing venv binding; no discovery or activation shell."""
from __future__ import annotations

import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from .model import FlowError, digest


# Installer preparation in the selected interpreter is part of installation,
# not version/prefix/package compliance checking. Existing pip is left alone.
PIP_BOOTSTRAP = """import importlib.util
if importlib.util.find_spec('pip') is None:
    import ensurepip
    ensurepip.bootstrap()
"""


def runtime_checks_enabled(dependency):
    # New compiled plans always freeze this flag (default false). Preserve the
    # semantics of older immutable plans that predate the opt-out policy.
    return dependency.get('verify_runtime', True) or dependency.get('strict', False)


def venv_path(value):
    if (not isinstance(value, str) or not re.fullmatch(r'/[A-Za-z0-9_./-]+', value)
            or '..' in Path(value).parts or str(Path(value)) != value
            or value in {'/', '/usr', '/usr/local', '/opt', '/home', '/tmp'}):
        raise FlowError('existing_venv_requires_explicit_directory')
    return value


def environment(venv, *, online=False):
    result = {'PATH': venv_path(venv) + '/bin:/usr/local/bin:/usr/bin:/bin', 'VIRTUAL_ENV': venv,
            'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1', 'LANG': 'C.UTF-8'}
    if online:
        keys = {'UV_DEFAULT_INDEX', 'UV_INDEX_URL', 'UV_EXTRA_INDEX_URL', 'UV_CACHE_DIR',
                'UV_SYSTEM_CERTS', 'PIP_INDEX_URL', 'PIP_EXTRA_INDEX_URL', 'PIP_TRUSTED_HOST',
                'PIP_CERT', 'PIP_CACHE_DIR', 'SSL_CERT_FILE', 'REQUESTS_CA_BUNDLE',
                'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
                'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy'}
        result.update({key: os.environ[key] for key in keys if key in os.environ})
    return result


def projected_environment(packages, requirements, lock):
    """Check the locked replacement together with retained distribution metadata.

    Only metadata edges are evaluated. User-selected top-level extras, loaded
    modules, native ABI compatibility and business behavior are not inferred.
    """
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.version import Version, InvalidVersion
    versions = dict(packages)
    edges = dict(requirements)
    for row in lock['wheels']:
        versions[row['name']] = row['version']
        edges[row['name']] = row['requires_dist']
    pending = [(name, '') for name in sorted(versions)]
    # Lock roots may explicitly activate extras. Metadata dependencies can do
    # so too; follow these through retained and replaced packages alike.
    for raw in lock['roots']:
        req = Requirement(raw)
        if not req.marker or req.marker.evaluate({'extra': ''}):
            name = re.sub('[-_.]+', '-', req.name).lower()
            pending.extend((name, extra) for extra in sorted(req.extras))
    visited, conflicts = set(), {}
    while pending:
        name, extra = pending.pop()
        if (name, extra) in visited:
            continue
        visited.add((name, extra))
        if len(visited) > 65536:
            raise FlowError('existing_venv_dependency_projection_limit')
        for raw in edges.get(name, []):
            try:
                req = Requirement(raw)
                if req.marker and not req.marker.evaluate({'extra': extra}):
                    continue
                target = re.sub('[-_.]+', '-', req.name).lower()
                if req.url:
                    issue = {'package': name, 'dependency': target, 'reason': 'direct_url_identity_unverified'}
                elif target not in versions or not req.specifier.contains(Version(versions[target]), prereleases=True):
                    issue = {'package': name, 'dependency': target, 'expected': str(req.specifier),
                             'projected': versions.get(target)}
                else:
                    pending.extend((target, selected) for selected in sorted(req.extras))
                    continue
            except (InvalidRequirement, InvalidVersion):
                # Never expose raw metadata, which can contain credential URLs.
                issue = {'package': name, 'reason': 'invalid_dependency_metadata'}
            conflicts[digest(issue)] = issue
    return {'wheelhouse_digest': lock['artifact_digest'],
            'scope': 'base_requirements_and_explicit_dependency_extras',
            'conflicts': sorted(conflicts.values(), key=lambda value: json.dumps(value, sort_keys=True))}


def snapshot(venv, package_paths=None, *, wheelhouse_lock=None, requirements=None):
    """Runs inside the selected interpreter; captures identity and metadata only."""
    venv = venv_path(venv)
    root = Path(venv)
    cfg = root / 'pyvenv.cfg'
    if (sys.prefix == sys.base_prefix or sys.prefix != venv or sys.executable != venv + '/bin/python'
            or not cfg.is_file() or cfg.is_symlink()):
        raise FlowError('selected_python_is_not_requested_virtualenv')
    executable = Path(sys.executable).resolve(strict=True)
    identity = {'venv_dir': venv, 'python': sys.executable, 'prefix': sys.prefix,
                'base_prefix': sys.base_prefix, 'resolved_python': str(executable),
                'python_sha256': hashlib.sha256(executable.read_bytes()).hexdigest(),
                'pyvenv_cfg_sha256': hashlib.sha256(cfg.read_bytes()).hexdigest()}
    packages, metadata, requirements_metadata, alternatives = {}, {}, {}, {}
    for distribution in importlib.metadata.distributions(path=package_paths):
        name = re.sub('[-_.]+', '-', distribution.metadata['Name']).lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]*', name) or len(packages) >= 4096:
            raise FlowError('existing_venv_distribution_identity_ambiguous')
        record = {filename: hashlib.sha256((distribution.read_text(filename) or '').encode()).hexdigest()
                  for filename in ('METADATA', 'PKG-INFO', 'RECORD', 'direct_url.json')}
        if name in packages:
            # Wheel metadata and editable egg-info can legitimately coexist.
            # Preserve Python's first-discovered metadata choice and bind every
            # alternative; do not uninstall or rewrite user-managed sources.
            alternatives.setdefault(name, []).append({'version': distribution.version, 'metadata': record,
                'location_digest': digest(str(Path(distribution.locate_file('')).resolve()))})
            if len(alternatives[name]) > 32:
                raise FlowError('existing_venv_distribution_identity_ambiguous')
            continue
        packages[name] = distribution.version
        requirements_metadata[name] = distribution.requires or []
        metadata[name] = record
    from packaging.requirements import Requirement, InvalidRequirement
    from packaging.version import Version, InvalidVersion
    conflicts = [{'package': name, 'reason': 'multiple_installed_versions'}
                 for name, variants in alternatives.items() if any(item['version'] != packages[name] for item in variants)]
    for name, values in sorted(requirements_metadata.items()):
        for raw in values:
            try:
                requirement = Requirement(raw)
                if requirement.marker and not requirement.marker.evaluate({'extra': ''}):
                    continue
                target = re.sub('[-_.]+', '-', requirement.name).lower()
                if target not in packages or not requirement.specifier.contains(Version(packages[target]), prereleases=True):
                    conflicts.append({'package': name, 'dependency': target, 'expected': str(requirement.specifier),
                                      'installed': packages.get(target)})
            except (InvalidRequirement, InvalidVersion):
                # Raw dependency metadata can contain private URLs; never copy it to evidence.
                conflicts.append({'package': name, 'reason': 'invalid_dependency_metadata'})
    value = {'identity': identity, 'packages': packages, 'metadata': metadata, 'dependency_conflicts': conflicts, 'alternate_distributions': alternatives}
    if wheelhouse_lock is not None:
        value['projected_environment'] = projected_environment(packages, requirements_metadata, wheelhouse_lock)
    if requirements is not None:
        from packaging.requirements import Requirement
        missing, conflicts = {}, {}
        for raw in requirements:
            req = Requirement(raw)
            if req.marker and not req.marker.evaluate({'extra': ''}):
                continue
            name = re.sub('[-_.]+', '-', req.name).lower()
            if name not in packages:
                missing[name] = str(req.specifier)
            elif not req.specifier.contains(packages[name], prereleases=True):
                conflicts[name] = {'expected': str(req.specifier), 'installed': packages[name]}
        projection = projected_environment(
            packages, requirements_metadata, {'wheels': [], 'roots': requirements, 'artifact_digest': digest(requirements)})
        value['requirements_status'] = {'digest': digest(requirements), 'missing': missing,
                                       'conflicts': conflicts, 'dependency_conflicts': projection['conflicts']}
    return value | {'snapshot_digest': digest(value)}


def validate_snapshot(value, venv):
    required = {'identity', 'packages', 'metadata', 'dependency_conflicts', 'alternate_distributions', 'snapshot_digest'}
    if (not isinstance(value, dict) or set(value) not in (required, required | {'projected_environment'}, required | {'requirements_status'})
            or value['snapshot_digest'] != digest({k: v for k, v in value.items() if k != 'snapshot_digest'})
            or not isinstance(value['alternate_distributions'], dict)
            or not isinstance(value['identity'], dict) or not isinstance(value['dependency_conflicts'], list)
            or value['identity'].get('venv_dir') != venv or value['identity'].get('prefix') != venv
            or value['identity'].get('python') != venv + '/bin/python'
            or not isinstance(value['packages'], dict) or not isinstance(value['metadata'], dict)
            or set(value['packages']) != set(value['metadata'])):
        raise FlowError('existing_venv_probe_identity_invalid')
    if 'projected_environment' in value:
        projection = value['projected_environment']
        if (not isinstance(projection, dict) or set(projection) != {'wheelhouse_digest', 'scope', 'conflicts'}
                or not isinstance(projection['wheelhouse_digest'], str)
                or not re.fullmatch('[a-f0-9]{64}', projection['wheelhouse_digest'])
                or projection['scope'] != 'base_requirements_and_explicit_dependency_extras'
                or not isinstance(projection['conflicts'], list)):
            raise FlowError('existing_venv_projection_invalid')
    return value


def probe(dependency, runner=subprocess.run):
    venv = venv_path(dependency['venv_dir'])
    if dependency['python'] != venv + '/bin/python':
        raise FlowError('existing_venv_interpreter_mismatch')
    payload = {key: dependency[key] for key in ('python_version', 'wheelhouse_lock_data', 'requirements_data') if key in dependency}
    payload['existing_venv'] = venv
    result = runner([dependency['python'], '-I', '-B', str(Path(__file__).with_name('dependency_probe.py'))],
                    input=json.dumps(payload).encode(), capture_output=True, check=False, timeout=30,
                    env=environment(venv))
    value = json.loads(result.stdout)
    if result.returncode or not isinstance(value, dict) or value.get('status') != 'verified':
        reason = value.get('reason') if isinstance(value, dict) else None
        raise FlowError(reason if isinstance(reason, str) and re.fullmatch('[a-z_]{1,96}', reason)
                        else 'existing_venv_probe_unconfirmed')
    observed = validate_snapshot(value['existing_environment'], venv)
    if ('wheelhouse_lock_data' in dependency and observed.get('projected_environment', {}).get('wheelhouse_digest')
            != dependency['wheelhouse_lock_data']['artifact_digest']):
        raise FlowError('existing_venv_projection_missing_or_drift')
    return observed


def differences(dependency, observed):
    if dependency.get('mode') == 'requirements':
        report = observed.get('requirements_status', {})
        if report.get('digest') != digest(dependency['requirements_data']):
            raise FlowError('existing_venv_requirements_probe_missing_or_drift')
        return {'missing': report['missing'], 'conflicts': report['conflicts'],
                'installed_dependency_conflicts': observed['dependency_conflicts'],
                'projected_environment': {'conflicts': report['dependency_conflicts']},
                'compatible': not any((report['missing'], report['conflicts'],
                                      report['dependency_conflicts'], observed['dependency_conflicts']))}
    expected = {row['name']: row['version'] for row in dependency['wheelhouse_lock_data']['wheels']}
    installed = observed['packages']
    missing = {key: version for key, version in expected.items() if key not in installed}
    conflicts = {key: {'expected': version, 'installed': installed[key]} for key, version in expected.items()
                 if key in installed and installed[key] != version}
    projection = observed.get('projected_environment')
    if projection is not None and projection['wheelhouse_digest'] != dependency['wheelhouse_lock_data']['artifact_digest']:
        raise FlowError('existing_venv_projection_missing_or_drift')
    return {'missing': missing, 'conflicts': conflicts,
            'additional_packages': {key: installed[key] for key in sorted(set(installed) - set(expected))},
            'installed_dependency_conflicts': observed['dependency_conflicts'],
            'projected_environment': projection or {'status': 'unknown', 'reason': 'historical_observation_without_projection'},
            'compatible': not missing and not conflicts and not observed['dependency_conflicts']
                          and not (projection and projection['conflicts'])}


def service_python(service):
    return venv_path(service['venv_dir']) + '/bin/python' if 'venv_dir' in service else service['release_path'] + '/.venv/bin/python'


def executable_matches(service, executable):
    if 'venv_dir' in service:
        # Standard venv interpreters may symlink to a base Python outside venv.
        # Its exact resolved path is recorded before launch and compared to /proc.
        venv_path(service['venv_dir'])
        return isinstance(executable, str) and Path(executable).is_absolute() and '..' not in Path(executable).parts
    return Path(executable).is_relative_to(Path(service['release_path']) / '.venv')


class ExistingEnvironmentError(FlowError):
    def __init__(self, reason, evidence, uncertain=False):
        super().__init__(reason)
        self.evidence = evidence
        self.uncertain = uncertain


def ensure(project, runner=subprocess.run, *, expected=None):
    """One bounded dependency stage. Never recreate, relocate or clear the venv."""
    import time
    from .release_materials import dependency_install_commands, installer_settings
    dependency = project['dependency']
    installer = installer_settings(dependency)
    if not runtime_checks_enabled(dependency):
        evidence = {'venv_dir': dependency['venv_dir'], 'python': dependency['python'],
                    'strict': False, 'verify_runtime': False, 'runtime_verification': 'skipped',
                    'mutation_started': False, 'automatic_rollback': False, **installer}
        # No prefix/version/metadata probe or pip check. Prepare only the
        # installer; a failed install is never retried or automatically rolled back.
        deadline = time.monotonic() + project.get('timeout_seconds', 300)
        try:
            commands = dependency_install_commands(project)
            if installer['installer'] == 'pip':
                commands.insert(0, [dependency['python'], '-I', '-B', '-c', PIP_BOOTSTRAP])
            for index, argv in enumerate(commands):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, 0)
                evidence['mutation_started'] = True
                result = runner(argv, check=False, timeout=remaining, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                cwd=project['remote_path'],
                                env=environment(dependency['venv_dir'], online=dependency.get('mode') == 'requirements'))
                if result.returncode:
                    reason = ('existing_venv_pip_bootstrap_failed' if installer['installer'] == 'pip' and index == 0
                              else 'existing_venv_dependency_command_failed')
                    raise ExistingEnvironmentError(reason, evidence)
            return evidence
        except FileNotFoundError:
            raise ExistingEnvironmentError('existing_venv_dependency_executable_missing', evidence) from None
        except (OSError, subprocess.SubprocessError):
            raise ExistingEnvironmentError('existing_venv_dependency_attempt_unconfirmed', evidence, True) from None
    before = probe(dependency, runner)
    diff = differences(dependency, before)
    evidence = {'venv_dir': dependency['venv_dir'], 'python': dependency['python'],
                'strict': dependency['strict'], 'verify_runtime': True, 'runtime_verification': 'checked',
                'before': before, 'differences': diff,
                'mutation_started': False, 'automatic_rollback': False, **installer}
    if expected is not None and before != expected:
        raise ExistingEnvironmentError('existing_venv_changed_after_prepare', evidence)
    if dependency['strict'] and not diff['compatible']:
        raise ExistingEnvironmentError('existing_venv_dependency_differences', evidence)
    if dependency.get('mode') != 'requirements' and diff['projected_environment'].get('conflicts'):
        raise ExistingEnvironmentError('existing_venv_projected_dependency_conflicts', evidence)
    deadline = time.monotonic() + project.get('timeout_seconds', 300)
    try:
        if not dependency['strict'] and (dependency.get('mode') == 'requirements' or not diff['compatible'] or installer.get('reinstall_packages')):
            commands = dependency_install_commands(project)
            if installer['installer'] == 'pip' and 'pip' not in before['packages']:
                commands.insert(0, [dependency['python'], '-m', 'ensurepip'])
            evidence['mutation_started'] = True
            for argv in commands:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, 0)
                completed = runner(argv, check=False, timeout=remaining, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   cwd=project['remote_path'],
                                   env=environment(dependency['venv_dir'], online=dependency.get('mode') == 'requirements'))
                if completed.returncode:
                    raise ExistingEnvironmentError('existing_venv_dependency_command_failed', evidence)
        after = probe(dependency, runner)
        evidence['after'] = after
        evidence['remaining_differences'] = differences(dependency, after)
        if before['identity'] != after['identity']:
            raise ExistingEnvironmentError('existing_venv_identity_changed', evidence, True)
        if not evidence['remaining_differences']['compatible']:
            raise ExistingEnvironmentError('existing_venv_dependency_differences', evidence)
        evidence['runtime_verification'] = 'verified'
        return evidence
    except FileNotFoundError:
        raise ExistingEnvironmentError('existing_venv_dependency_executable_missing', evidence) from None
    except (ExistingEnvironmentError, OSError, ValueError, subprocess.SubprocessError) as exc:
        if 'after' not in evidence:
            try:
                evidence['after'] = probe(dependency, runner)
                evidence['remaining_differences'] = differences(dependency, evidence['after'])
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                evidence['after'] = None
        if isinstance(exc, ExistingEnvironmentError):
            raise
        raise ExistingEnvironmentError('existing_venv_dependency_attempt_unconfirmed', evidence, True) from None


def evidence_summary(evidence):
    """Carry non-secret dependency differences through the normal result collector."""
    if not isinstance(evidence, dict) or 'venv_dir' not in evidence:
        return {}
    result = {key: evidence[key] for key in ('project_name', 'venv_dir', 'python', 'strict',
              'mutation_started', 'automatic_rollback', 'environment_snapshot_digest',
              'verify_runtime', 'runtime_verification', 'installer', 'uv_executable') if key in evidence}
    venv_path(result['venv_dir'])
    for key in ('differences', 'remaining_differences'):
        if key in evidence:
            value = evidence[key]
            # Only the closed package/version report may cross the public boundary;
            # no raw subprocess output, dependency URLs or package metadata.
            def check(item):
                if item is None or type(item) is bool:
                    return
                if isinstance(item, str) and len(item) <= 256 and re.fullmatch(r'[A-Za-z0-9_.+,<>=!~* -]*', item):
                    return
                if isinstance(item, dict) and len(item) <= 4096:
                    for name, child in item.items(): check(name); check(child)
                    return
                if isinstance(item, list) and len(item) <= 4096:
                    for child in item: check(child)
                    return
                raise FlowError('existing_venv_public_evidence_invalid')
            check(value)
            result[key] = value
    for key in ('before', 'after'):
        if isinstance(evidence.get(key), dict):
            result[key + '_snapshot_digest'] = evidence[key]['snapshot_digest']
    return {'dependency': result}
