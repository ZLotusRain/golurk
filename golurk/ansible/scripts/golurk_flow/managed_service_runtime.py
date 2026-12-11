"""Linux boundary for one frozen managed service, under DeploymentExecutor's gate.

This adapter owns no scheduler or lock. Its caller must retain the existing host
reservation and persist stage intent before apply. A submitted action is never
retried here; inconclusive command or process observation is unknown.
"""
from __future__ import annotations

import grp
import hashlib
import json
import os
import pwd
from pathlib import Path
import re
import shlex
import stat
import subprocess
import tempfile
import time

from .executor import atomic_json, digest
from .managed_services import account as service_account, split_replacement, bounded_run, binding_version, policy
from .existing_environment import service_python, executable_matches, environment as venv_environment
from .resources import ResourceRefusal, safe_absolute_path
from .systemd import (_dropin_directories, _duration_usec, _file_evidence,
                      _path_list, _properties)


IDENTITY = ('name', 'node_id', 'inventory_alias', 'environment', 'task_key')
ENVIRONMENT = {'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONNOUSERSITE': '1', 'PYTHONUNBUFFERED': '1'}
EXIT_RESULTS = {'success', 'resources', 'timeout', 'exit-code', 'signal', 'core-dump',
                'watchdog', 'start-limit-hit', 'protocol', 'oom-kill'}
FIELDS = ('LoadState', 'ActiveState', 'SubState', 'MainPID', 'ExecMainPID', 'InvocationID',
          'ControlGroup', 'ExecMainCode', 'ExecMainStatus', 'Result', 'Type', 'User', 'Group',
          'WorkingDirectory', 'ExecStart', 'Environment', 'UnsetEnvironment', 'EnvironmentFiles',
          'Restart', 'RestartUSec', 'StartLimitIntervalUSec', 'StartLimitBurst', 'KillMode',
          'KillSignal', 'SendSIGKILL', 'TimeoutStopUSec', 'UnitFileState', 'FragmentPath',
          'DropInPaths', 'NeedDaemonReload', 'Id', 'Names', 'StartLimitAction', 'FailureAction',
          'SuccessAction')


class ManagedServiceRuntime:
    """Exact fixed unit, same-version starts/restarts, historical-binding stops.

Only Linux cgroup v2 is currently proven. Tests inject runner and temporary
proc/cgroup roots, leaving all policy, file, argv and receipt checks intact.
"""

    def __init__(self, state_dir, unit_dir='/etc/systemd/system', *, runner=subprocess.run,
                 proc_root='/proc', cgroup_root='/sys/fs/cgroup', command_timeout=30,
                 observe_timeout=5):
        self.state_dir = safe_absolute_path(str(state_dir))
        self.unit_dir = safe_absolute_path(str(unit_dir))
        self.proc_root = Path(proc_root)
        self.cgroup_root = Path(cgroup_root)
        self.runner = runner
        self.user_lookup = pwd.getpwnam
        self.group_lookup = grp.getgrnam
        self.command_timeout = command_timeout
        self.observe_timeout = observe_timeout
        self._executable_paths = {}

    def _command(self, arguments, *, mutation=False):
        prefix = 'dispatcher_systemctl_action_' if mutation else 'dispatcher_systemctl_query_'
        try:
            result = self.runner(['/usr/bin/systemctl', *arguments], check=False, capture_output=True,
                                 text=True, timeout=self.command_timeout,
                                 env={'PATH': '/usr/bin:/bin', 'LANG': 'C', 'LC_ALL': 'C'})
            if result.returncode:
                raise ResourceRefusal(prefix + 'nonzero', 'unknown')
            return result.stdout
        except subprocess.TimeoutExpired:
            raise ResourceRefusal(prefix + 'timeout', 'unknown') from None
        except OSError:
            raise ResourceRefusal(prefix + 'unavailable', 'unknown') from None
        except subprocess.SubprocessError:
            raise ResourceRefusal(prefix + 'unconfirmed', 'unknown') from None

    def _state_path(self, name):
        directory = safe_absolute_path(str(self.state_dir / 'managed-services'))
        for path in (self.state_dir, directory):
            if path.exists():
                mode = path.stat()
                if not path.is_dir() or mode.st_uid != os.geteuid() or mode.st_mode & 0o077:
                    raise ResourceRefusal('dispatcher_binding_directory_not_protected', 'failed')
        return directory / (name + '.json')

    def _validate(self, service, *, full=True):
        policy(service).validate_runtime(service, full=full)

    def _resolve(self, service):
        route_fields = ({'kind'} if isinstance(service, dict) and service.get('kind') == 'python' else
                        {'dispatcher_environment'} if isinstance(service, dict) and 'dispatcher_environment' in service else set())
        minimal = set(service) == set(IDENTITY) | route_fields | {'operation', 'service_digest'} if isinstance(service, dict) else False
        self._validate(service, full=not minimal)
        path = self._state_path(service['name'])
        if path.is_symlink():
            raise ResourceRefusal('dispatcher_binding_unsafe', 'failed')
        bound = None
        if path.exists():
            metadata = path.stat()
            if (not path.is_file() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077
                    or metadata.st_size > 2097152):
                raise ResourceRefusal('dispatcher_binding_not_protected', 'failed')
            try:
                record = json.loads(path.read_text())
                if set(record) != {'api_version', 'service', 'executable_path'}:
                    raise ValueError()
                bound = record['service']
                self._validate(bound)
                if record['api_version'] != (binding_version(bound)):
                    raise ValueError()
                executable = record['executable_path']
                if (not isinstance(executable, str) or not Path(executable).is_absolute()
                        or '..' in Path(executable).parts or str(Path(executable)) != executable
                        or not executable_matches(bound, executable)):
                    raise ValueError()
                self._executable_paths[bound['service_digest']] = executable
            except (OSError, ValueError, KeyError, TypeError):
                raise ResourceRefusal('dispatcher_binding_invalid', 'failed') from None
            if (any(bound[key] != service[key] for key in IDENTITY)
                    or ({key for key in ('kind', 'dispatcher_environment') if key in bound}) != route_fields
                    or any(bound[key] != service[key] for key in route_fields)
                    or bound['service_digest'] != service['service_digest']):
                raise ResourceRefusal('dispatcher_service_version_or_target_changed', 'failed')
            if not minimal and {k: v for k, v in bound.items() if k != 'operation'} != {
                    k: v for k, v in service.items() if k != 'operation'}:
                raise ResourceRefusal('dispatcher_service_binding_changed', 'failed')
        if service['operation'] in {'stop', 'restart'} and bound is None:
            raise ResourceRefusal('dispatcher_service_prior_binding_required', 'failed')
        if bound is None:
            executable = Path(service['command_argv'][0]).resolve()
            if not executable_matches(service, str(executable)):
                raise ResourceRefusal('dispatcher_interpreter_outside_release', 'failed')
            self._executable_paths[service['service_digest']] = str(executable)
        return {**(bound or service), 'operation': service['operation']}, bound is not None

    def _properties(self, unit):
        result = _properties(self._command(['show', unit, '--all', '--property=' + ','.join(FIELDS)]))
        # systemctl show omits empty array properties even with --all. Keep
        # loaded ExecStart mandatory; an absent unit has no command to render.
        result.setdefault('EnvironmentFiles', '')
        if result.get('LoadState') == 'not-found':
            result.setdefault('ExecStart', '')
        if not set(FIELDS).issubset(result):
            raise ResourceRefusal('dispatcher_systemd_properties_incomplete', 'unknown')
        return result

    def _resolve_action(self, service):
        try:
            desired, previous = split_replacement(service)
        except (ValueError, AttributeError):
            raise ResourceRefusal('dispatcher_replacement_spec_invalid', 'failed') from None
        if previous is None:
            full, bound = self._resolve(desired)
            return full, bound, None
        self._validate(desired)
        self._validate(previous)
        try:
            full, bound = self._resolve(desired)
        except ResourceRefusal as exc:
            if exc.reason != 'dispatcher_service_version_or_target_changed':
                raise
            old, bound = self._resolve(previous)
            if not bound:
                raise ResourceRefusal('dispatcher_replacement_prior_binding_required', 'failed')
            executable = str(Path(desired['command_argv'][0]).resolve())
            if not executable_matches(desired, executable):
                raise ResourceRefusal('dispatcher_interpreter_outside_release', 'failed')
            self._executable_paths[desired['service_digest']] = executable
            return desired, True, old
        if not bound:
            raise ResourceRefusal('dispatcher_replacement_prior_binding_required', 'failed')
        # A completed transition retains the ordinary idempotent start contract.
        return full, True, None

    @staticmethod
    def _require_stopped_replacement(observed):
        if (observed['missing'] or observed['observed_state'] != 'stopped'
                or observed['generation'] is not None
                or observed['properties']['ActiveState'] != 'inactive'
                or observed['properties']['UnitFileState'] != 'disabled'):
            raise ResourceRefusal('dispatcher_replacement_requires_stopped_disabled_service', 'failed')

    def _disk_and_policy(self, service, properties, *, disk_service=None, allow_reload=False):
        unit = service['unit']
        path = self.unit_dir / unit
        missing = properties['LoadState'] == 'not-found'
        if properties['LoadState'] not in {'loaded', 'not-found'}:
            raise ResourceRefusal('dispatcher_unit_not_loaded', 'failed')
        if (properties['Id'] != unit or properties['Names'].split() != [unit]
                or _path_list(properties['DropInPaths'])
                or _path_list(properties['FragmentPath']) != ([] if missing else [str(path)])
                or properties['NeedDaemonReload'] not in ({'yes', 'no'} if allow_reload else {'no'})):
            raise ResourceRefusal('dispatcher_effective_unit_drift', 'failed')
        manager = _properties(self._command(['show', '--all', '--property=UnitPath']))
        roots = _path_list(manager.get('UnitPath', ''))
        if not roots or str(self.unit_dir) not in roots:
            raise ResourceRefusal('dispatcher_unit_lookup_unavailable', 'unknown')
        for root in map(Path, roots):
            fragment = root / unit
            proof = _file_evidence(fragment)
            if fragment == path and not missing:
                if not proof.get('regular') or proof.get('sha256') != (disk_service or service)['unit_sha256']:
                    raise ResourceRefusal('dispatcher_unit_content_drift', 'failed')
            elif proof['exists']:
                raise ResourceRefusal('dispatcher_unexpected_unit_fragment', 'failed')
            for name in _dropin_directories(unit):
                directory = root / name
                if directory.is_symlink():
                    raise ResourceRefusal('dispatcher_unit_dropin_drift', 'failed')
                if directory.exists():
                    if not directory.is_dir() or any(item.name.endswith('.conf') for item in directory.iterdir()):
                        raise ResourceRefusal('dispatcher_unit_dropin_drift', 'failed')
        if missing:
            return
        account = service_account(service)
        expected = {'Type': 'simple', 'User': account['user'], 'Group': account['group'], 'WorkingDirectory': service['release_path'],
                    'Restart': 'no' if bounded_run(service) else 'on-failure', 'StartLimitBurst': '3', 'KillMode': 'control-group',
                    'SendSIGKILL': 'yes', 'StartLimitAction': 'none', 'FailureAction': 'none', 'SuccessAction': 'none'}
        if (any(properties[key] != value for key, value in expected.items())
                or properties['UnitFileState'] not in ({'disabled'} if bounded_run(service) else {'enabled', 'disabled'})
                or properties['KillSignal'] not in {'15', 'SIGTERM', 'TERM'}
                or any(_duration_usec(properties[key]) != value for key, value in {
                    'RestartUSec': 5000000, 'StartLimitIntervalUSec': 60000000, 'TimeoutStopUSec': 15000000}.items())
                or dict(item.split('=', 1) for item in shlex.split(properties['Environment'])) != (ENVIRONMENT | (venv_environment(service['venv_dir']) if 'venv_dir' in service else {}))
                or set(shlex.split(properties['UnsetEnvironment'])) != policy(service).UNSET
                or properties['EnvironmentFiles']):
            raise ResourceRefusal('dispatcher_effective_policy_drift', 'failed')
        # Generated paths/argv have no quoting, whitespace, specifiers or shell.
        match = re.fullmatch(r'\{ path=([^ ;]+) ; argv\[\]=(.*?) ; ignore_errors=no ; [^{}]*\}', properties['ExecStart'])
        if not match or match[1] != service['command_argv'][0] or shlex.split(match[2]) != service['command_argv']:
            raise ResourceRefusal('dispatcher_effective_command_drift', 'failed')

    def _cgroup_pids(self, service):
        # v1/mixed or uninspectable hierarchies do not prove descendants absent.
        if not (self.cgroup_root / 'cgroup.controllers').is_file():
            raise ResourceRefusal('dispatcher_cgroup_v2_required', 'unknown')
        path = self.cgroup_root / 'system.slice' / service['unit']
        if path.is_symlink():
            raise ResourceRefusal('dispatcher_cgroup_path_unsafe', 'unknown')
        if not path.exists():
            return []
        pids = set()
        def walk_error(error):
            raise error
        for current, dirs, _ in os.walk(path, followlinks=False, onerror=walk_error):
            directory = Path(current)
            if any((directory / child).is_symlink() for child in dirs):
                raise ResourceRefusal('dispatcher_cgroup_path_unsafe', 'unknown')
            raw = (directory / 'cgroup.procs').read_text()
            values = raw.split()
            if any(not value.isdigit() or int(value) <= 0 for value in values):
                raise ResourceRefusal('dispatcher_cgroup_members_unavailable', 'unknown')
            pids.update(map(int, values))
        return sorted(pids)

    def _ticks(self, pid):
        raw = (self.proc_root / str(pid) / 'stat').read_text()
        value = raw[raw.rfind(')') + 2:].split()[19]
        if not value.isdigit():
            raise ValueError()
        return value

    def _python_children(self, service, pid, pids):
        account = service_account(service)
        parents, ticks = {}, {}
        for child in pids:
            if child == pid:
                continue
            process = self.proc_root / str(child)
            raw = (process / 'stat').read_text().rsplit(')', 1)[1].split()
            parents[child] = int(raw[1])
            ticks[child] = self._ticks(child)
            status = (process / 'status').read_text()
            for label, key in (('Uid', 'uid'), ('Gid', 'gid')):
                match = re.search(r'^' + label + r':\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$', status, re.MULTILINE)
                if not match or any(int(value) != account[key] for value in match.groups()):
                    raise ResourceRefusal('python_child_account_drift', 'failed')
        descendants = {pid}
        while parents:
            children = {child for child, parent in parents.items() if parent in descendants}
            if not children:
                raise ResourceRefusal('python_child_ancestry_unconfirmed', 'unknown')
            descendants.update(children)
            parents = {child: parent for child, parent in parents.items() if child not in children}
        return ticks

    def _probe(self, service):
        properties = self._properties(service['unit'])
        self._disk_and_policy(service, properties)
        exit_status = None
        if properties['LoadState'] != 'not-found':
            if (not properties['ExecMainCode'].isdigit() or not properties['ExecMainStatus'].isdigit()
                    or not 0 <= int(properties['ExecMainCode']) <= 6
                    or not 0 <= int(properties['ExecMainStatus']) <= 255
                    or properties['Result'] not in EXIT_RESULTS):
                raise ResourceRefusal('dispatcher_exit_status_unrecognized', 'unknown')
            exit_status = {'code': int(properties['ExecMainCode']), 'status': int(properties['ExecMainStatus']),
                           'result': properties['Result']}
        if not properties['MainPID'].isdigit() or not properties['ExecMainPID'].isdigit():
            raise ResourceRefusal('dispatcher_runtime_pid_unavailable', 'unknown')
        pid = int(properties['MainPID'])
        pids = self._cgroup_pids(service)
        generation = None
        child_ticks = {}
        if not pid:
            if properties['ActiveState'] not in {'inactive', 'failed'} or pids:
                raise ResourceRefusal('dispatcher_stop_or_start_unsettled', 'unknown')
            observed_state = 'stopped'
        else:
            if (properties['ActiveState'] != 'active' or properties['SubState'] != 'running'
                    or pid != int(properties['ExecMainPID']) or pid not in pids
                    or (service.get('kind') != 'python' and pids != [pid])
                    or properties['ControlGroup'] != '/system.slice/' + service['unit']
                    or not re.fullmatch(r'[a-f0-9]{32}', properties['InvocationID'])):
                raise ResourceRefusal('dispatcher_runtime_identity_unconfirmed', 'unknown')
            if service.get('kind') == 'python':
                child_ticks = self._python_children(service, pid, pids)
            process = self.proc_root / str(pid)
            ticks = self._ticks(pid)
            if 'service_account' in service:
                status = (process / 'status').read_text()
                account = service_account(service)
                for label, key in (('Uid', 'uid'), ('Gid', 'gid')):
                    match = re.search(r'^' + label + r':\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$', status, re.MULTILINE)
                    if not match or any(int(value) != account[key] for value in match.groups()):
                        raise ResourceRefusal('dispatcher_process_account_drift', 'failed')
            argv = [item.decode() for item in (process / 'cmdline').read_bytes().split(b'\0') if item]
            environment = dict(item.split('=', 1) for item in (process / 'environ').read_bytes().decode().split('\0') if '=' in item)
            cgroups = (process / 'cgroup').read_text().splitlines()
            # No reads of release/config contents: an existing accepted process
            # remains stoppable after those material files are removed.
            executable = os.readlink(process / 'exe').removesuffix(' (deleted)')
            cwd = os.readlink(process / 'cwd').removesuffix(' (deleted)')
            if (argv != service['command_argv'] or executable != self._executable_paths[service['service_digest']]
                    or cwd != service['release_path'] or cgroups != ['0::' + properties['ControlGroup']]
                    or any(environment.get(key) != value for key, value in (ENVIRONMENT | (venv_environment(service['venv_dir']) if 'venv_dir' in service else {})).items())
                    or any(key in environment for key in policy(service).UNSET)):
                raise ResourceRefusal('dispatcher_process_identity_drift', 'failed')
            boot = (self.proc_root / 'sys/kernel/random/boot_id').read_text().strip()
            if not re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', boot):
                raise ResourceRefusal('dispatcher_boot_identity_unavailable', 'unknown')
            generation = {'pid': pid, 'start_ticks': ticks, 'boot_id': boot, 'invocation_id': properties['InvocationID']}
            if self._ticks(pid) != ticks:
                raise ResourceRefusal('dispatcher_process_changed_during_probe', 'unknown')
            observed_state = 'running'
        if any(self._ticks(child) != ticks for child, ticks in child_ticks.items()):
            raise ResourceRefusal('python_child_changed_during_probe', 'unknown')
        after = self._properties(service['unit'])
        if any(after[key] != properties[key] for key in FIELDS) or self._cgroup_pids(service) != pids:
            raise ResourceRefusal('dispatcher_process_changed_during_probe', 'unknown')
        return {'observed_state': observed_state, 'generation': generation,
                'missing': properties['LoadState'] == 'not-found', 'properties': properties, 'exit': exit_status}

    @staticmethod
    def _safe(service, observation, previous_generation=None):
        result = {key: service[key] for key in (*IDENTITY, 'operation', 'service_digest', 'unit_sha256',
                                               'release_digest', 'configuration_sha256')}
        for key in ('dispatcher_environment', 'kind'):
            if key in service:
                result[key] = service[key]
        if service['operation'] != 'stop' and 'claim_window_seconds' in service:
            result['claim_window_seconds'] = service['claim_window_seconds']
        return {**result, 'observed_state': observation['observed_state'], 'generation': observation['generation'],
                'previous_generation': previous_generation, 'exit': observation.get('exit')}

    def _check_account(self, service):
        account = service_account(service)
        try:
            user = self.user_lookup(account['user'])
            group = self.group_lookup(account['group'])
        except KeyError:
            raise ResourceRefusal('dispatcher_service_account_missing', 'failed') from None
        if 'service_account' in service and (user.pw_uid != account['uid'] or group.gr_gid != account['gid']):
            raise ResourceRefusal('dispatcher_service_account_identity_changed', 'failed')

    def preflight(self, service):
        try:
            full, bound, previous = self._resolve_action(service)
            # Host prepare and the final service boundary both call preflight.
            # Stop uses the historical binding even after account removal.
            if full['operation'] != 'stop':
                self._check_account(full)
            observed = self._probe(previous or full)
            if previous is not None:
                self._require_stopped_replacement(observed)
            if bound == observed['missing']:
                raise ResourceRefusal('dispatcher_existing_unit_not_bound' if not bound
                                      else 'dispatcher_bound_unit_missing', 'failed')
            if full['operation'] == 'restart' and observed['observed_state'] != 'running':
                raise ResourceRefusal('dispatcher_restart_requires_running_use_start', 'failed')
            return full
        except ResourceRefusal:
            raise
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            raise ResourceRefusal('dispatcher_preflight_unconfirmed', 'unknown') from None

    def observe(self, service):
        desired, _ = split_replacement(service)
        full, _ = self._resolve(desired)
        try:
            observation = self._probe(full)
        except (ResourceRefusal, OSError, ValueError, KeyError, TypeError, IndexError):
            observation = {'observed_state': 'unknown', 'generation': None}
        return self._safe(full, observation)

    def inspect_absence(self, service):
        """Fresh proof of an uninstalled service, distinct from stopped history."""
        full, bound = self._resolve(service)
        observation = self._probe(full)
        if bound or not observation['missing']:
            raise ResourceRefusal('dispatcher_service_has_binding_or_unit', 'failed')
        if observation['observed_state'] != 'stopped' or observation['generation'] is not None:
            raise ResourceRefusal('dispatcher_service_absence_unconfirmed')
        return {'service_digest': full['service_digest'], 'unit': full['unit'],
                'binding_present': False, 'unit_present': False, 'cgroup_empty': True}

    def _install(self, service):
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix='.dispatcher-unit-', dir=self.unit_dir)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(service['unit_text'])
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            # First install only. Hard linking never overwrites an unexpected
            # file that appeared between preflight and this atomic publication.
            os.link(temporary, self.unit_dir / service['unit'])
            directory = os.open(self.unit_dir, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            os.unlink(temporary)
        self._command(['daemon-reload'], mutation=True)

    def _wait(self, service, expected, *, previous=None):
        deadline = time.monotonic() + self.observe_timeout
        while True:
            try:
                observed = self._probe(service)
                if observed['observed_state'] == expected:
                    if expected == 'running' and observed['properties']['UnitFileState'] != ('disabled' if bounded_run(service) else 'enabled'):
                        raise ResourceRefusal('dispatcher_start_enable_unconfirmed', 'unknown')
                    if expected == 'stopped':
                        if observed['properties']['UnitFileState'] != 'disabled':
                            raise ResourceRefusal('dispatcher_stop_disable_unconfirmed', 'unknown')
                        if previous:
                            try:
                                if self._ticks(previous['pid']) == previous['start_ticks']:
                                    raise ResourceRefusal('dispatcher_previous_process_still_present', 'unknown')
                            except FileNotFoundError:
                                pass
                    return observed
            except ResourceRefusal as exc:
                if exc.status == 'failed':
                    raise ResourceRefusal(exc.reason, 'unknown') from None
            if time.monotonic() >= deadline:
                raise ResourceRefusal('dispatcher_runtime_transition_unconfirmed', 'unknown')
            time.sleep(0.05)

    def _replace_stopped(self, previous, desired):
        """Replace only a frozen, disabled unit while the caller holds its gate.

        Backups precede both writes. The unit and binding are separate durable
        files: interruption is unknown and retains the caller's reservation;
        this method never auto-restores or starts after a partial replacement.
        """
        binding = self._state_path(previous['name'])
        unit = self.unit_dir / previous['unit']
        old_binding, old_unit = binding.read_bytes(), unit.read_bytes()
        history = safe_absolute_path(str(binding.parent / 'replacements' /
            (previous['service_digest'] + '-' + desired['service_digest'])))
        for directory in (history.parent, history):
            directory.mkdir(mode=0o700, exist_ok=True)
            metadata = directory.stat()
            if not directory.is_dir() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077:
                raise ResourceRefusal('dispatcher_replacement_history_not_protected', 'failed')
        intent = {
            'api_version': 'golurk/stopped-service-replacement/v1',
            'previous_service_digest': previous['service_digest'],
            'service_digest': desired['service_digest'],
            'binding_sha256': hashlib.sha256(old_binding).hexdigest(),
            'unit_sha256': hashlib.sha256(old_unit).hexdigest(),
        }
        for name, raw in [('binding.json', old_binding), ('unit.service', old_unit),
                          ('intent.json', (json.dumps(intent, sort_keys=True, indent=2) + '\n').encode())]:
            path = safe_absolute_path(str(history / name))
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                metadata = path.stat()
                if (not path.is_file() or metadata.st_uid != os.geteuid() or metadata.st_mode & 0o077
                        or path.read_bytes() != raw):
                    raise ResourceRefusal('dispatcher_replacement_history_changed', 'failed')
            else:
                with os.fdopen(fd, 'wb') as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
        for path in (history, history.parent, binding.parent):
            directory = os.open(path, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        fd, temporary = tempfile.mkstemp(prefix='.dispatcher-replacement-', dir=self.unit_dir)
        try:
            with os.fdopen(fd, 'w') as stream:
                stream.write(desired['unit_text'])
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            self._resolve(previous)
            self._require_stopped_replacement(self._probe(previous))
            if binding.read_bytes() != old_binding or unit.read_bytes() != old_unit:
                raise ResourceRefusal('dispatcher_replacement_source_changed', 'failed')
            os.replace(temporary, unit)
            directory = os.open(self.unit_dir, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
            atomic_json(binding, {'api_version': binding_version(desired),
                'service': desired, 'executable_path': self._executable_paths[desired['service_digest']]})
            self._command(['daemon-reload'], mutation=True)
            self._require_stopped_replacement(self._probe(desired))
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def apply(self, service):
        full = self.preflight(service)
        # Re-probe at the mutation boundary; only the caller's retained host
        # gate authorizes side effects. This adapter never steals a reservation.
        full, _, previous = self._resolve_action(service)
        before = self._probe(previous or full)
        if previous is not None:
            self._require_stopped_replacement(before)
        previous_generation = before['generation']
        if full['operation'] == 'restart' and before['observed_state'] != 'running':
            raise ResourceRefusal('dispatcher_restart_requires_running_use_start', 'failed')
        mutated = False
        try:
            if full['operation'] != 'stop':
                self._check_consumer_admission(full)
            if previous is not None:
                mutated = True
                self._replace_stopped(previous, full)
                before = self._probe(full)
            if before['missing']:
                mutated = True
                self.state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
                atomic_json(self._state_path(full['name']), {'api_version': binding_version(full), 'service': full,
                                                           'executable_path': self._executable_paths[full['service_digest']]})
                self._install(full)
                before = self._probe(full)
            operation = full['operation']
            if operation != 'stop':
                self._check_account(full)
            if operation in {'stop', 'restart'}:
                mutated = True
                self._command(['disable', '--now', full['unit']], mutation=True)
                before = self._wait(full, 'stopped', previous=before['generation'])
                if operation == 'stop':
                    return self._safe(full, before, previous_generation)
            if before['observed_state'] == 'running':
                if before['properties']['UnitFileState'] != ('disabled' if bounded_run(full) else 'enabled'):
                    raise ResourceRefusal('dispatcher_running_unit_disabled', 'failed')
                return self._safe(full, before, previous_generation)
            # Installation, a stop during restart, or other preparation may
            # outlive the first observation. Recheck at the actual start edge.
            self._check_account(full)
            self._check_consumer_admission(full)
            mutated = True
            self._command(['disable' if bounded_run(full) else 'enable', full['unit']], mutation=True)
            self._command(['start', full['unit']], mutation=True)
            after = self._wait(full, 'running')
            if (operation == 'restart' and previous_generation
                    and previous_generation['invocation_id'] == after['generation']['invocation_id']):
                raise ResourceRefusal('dispatcher_restart_generation_not_replaced', 'unknown')
            return self._safe(full, after, previous_generation)
        except ResourceRefusal as exc:
            if mutated and exc.status != 'unknown':
                raise ResourceRefusal(exc.reason, 'unknown') from None
            raise
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            raise ResourceRefusal('dispatcher_service_action_unconfirmed', 'unknown') from None

    def _check_consumer_admission(self, service):
        policy(service).check_start(self, service)
