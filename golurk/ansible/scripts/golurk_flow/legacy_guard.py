#!/usr/bin/env python3
"""Legacy ownership admission and durable host leases; no remote process control."""
from __future__ import annotations

import base64
import contextlib
import stat
import hashlib
import json
import os
import tempfile
import uuid
from pathlib import Path
import re
import sys
import subprocess

# Resolve only the operating system's standard directory aliases (macOS /var
# and /etc); never resolve away a symlink inside the protected Flow subtree.
def _default_state_root():
    override = os.environ.get('GOLURK_STATE_ROOT', '').strip()
    if override:
        candidate = Path(override)
        if not candidate.is_absolute() or '..' in candidate.parts or '\x00' in override:
            raise ValueError('invalid_golurk_state_root')
        return candidate
    return Path('/var').resolve() / 'lib/golurk/flow'


CANONICAL_STATE_ROOT = _default_state_root()
STATE_ROOT = CANONICAL_STATE_ROOT
ENV_ROOT = Path('/etc').resolve() / 'golurk/flows'
_resource_api = globals().get('_resource_api')


class GuardRefusal(ValueError):
    pass


def _digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(',', ':')).encode()).hexdigest()


def _path(value):
    if not isinstance(value, str) or not value.startswith('/') or '\x00' in value:
        raise GuardRefusal('invalid_resource_path')
    path = Path(value)
    if '..' in path.parts or any(part.is_symlink() for part in (path, *path.parents)):
        raise GuardRefusal('symlink_or_parent_traversal')
    return path


def _references(value):
    """Include accepted, pending and failed records; none grants legacy writes."""
    paths = set()
    if isinstance(value, dict):
        for key, item in value.items():
            if key == 'env_file':
                paths.add(_path(item))
            elif isinstance(item, (dict, list)):
                paths.update(_references(item))
    elif isinstance(value, list):
        for item in value:
            paths.update(_references(item))
    return paths


def protected_environment_files(state_root=STATE_ROOT):
    root = _path(str(state_root))
    paths = set()
    for subdir in ('instances', 'requests'):
        directory = root / subdir
        _path(str(directory))
        if not directory.exists():
            continue
        if not directory.is_dir():
            raise GuardRefusal('flow_state_not_readable')
        for path in sorted(item for item in directory.iterdir() if item.suffix == '.json'):
            _path(str(path))
            if not path.is_file() or path.stat().st_size > 16 * 1024 * 1024:
                raise GuardRefusal('flow_state_not_readable')
            try:
                paths.update(_references(json.loads(path.read_text())))
            except (OSError, ValueError, TypeError):
                raise GuardRefusal('flow_state_not_readable') from None
    return paths


def _api():
    if _resource_api is not None:
        return _resource_api
    if __package__:
        from . import resources
    else:
        import resources
    return resources


def verify_legacy_resources(targets, *, state_root=STATE_ROOT):
    """Reuse the authoritative instance/deployment receipts, never new claims."""
    if not isinstance(targets, list) or not targets:
        raise GuardRefusal('invalid_resource_request')
    paths = [_path(target) for target in targets]
    api = _api()
    try:
        reservation = api.read_reservation(state_root)
        if reservation and reservation['status'] != 'released':
            raise GuardRefusal('host_reserved_by_unresolved_deployment')
        records = api.registered_resources(state_root)
        if any(any(re.fullmatch(r'[0-9a-f]{64}', part) for part in path.parts) for path in paths):
            raise GuardRefusal('immutable_release_namespace_requires_deployment_flow')
        if any(api.paths_overlap(path, ENV_ROOT) or any(
                re.fullmatch(r'[0-9a-f]{16}', part.name) and re.search(r'-[0-9a-f]{16,32}$', part.parent.name)
                for part in (path, *path.parents)) for path in paths):
            raise GuardRefusal('immutable_environment_namespace_requires_deployment_flow')
        for resource in records:
            if any(api.paths_overlap(path, resource['path']) for path in paths):
                raise GuardRefusal('resource_owned_by_protected_flow')
    except api.ResourceRefusal:
        raise GuardRefusal('resource_registry_unavailable') from None
    return {'status': 'legacy_unmanaged'}


def _environment_values(path):
    if not path.is_file():
        raise GuardRefusal('environment_not_regular')
    values = {}
    for raw in path.read_text().splitlines():
        if not raw or raw.startswith('#'):
            continue
        match = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)='(.*)'", raw)
        if not match or match[1] in values:
            raise GuardRefusal('environment_not_literal')
        values[match[1]] = match[2]
    return values


def _stage_instance(proof, target, values, node):
    if not isinstance(proof, dict) or set(proof) != {'plan', 'instance_id'}:
        raise GuardRefusal('invalid_flow_stage_proof')
    plan = proof['plan']
    if not isinstance(plan, dict) or plan.get('api_version') != 'golurk/flow-plan/v1alpha1':
        raise GuardRefusal('invalid_flow_stage_plan')
    if plan.get('revision') != _digest({key: value for key, value in plan.items() if key != 'revision'}):
        raise GuardRefusal('flow_stage_revision_mismatch')
    matches = [instance for instance in plan.get('instances', [])
               if instance.get('instance_id') == proof['instance_id']]
    if len(matches) != 1:
        raise GuardRefusal('flow_stage_identity_mismatch')
    instance = matches[0]
    if (instance.get('config_digest') != _digest({key: value for key, value in instance.items() if key != 'config_digest'})
            or instance.get('node') != node or instance.get('environment') != plan.get('environment')
            or target != _path(instance.get('env_file'))
            or target.parent != _path(instance.get('env_dir'))
            or target.parent.name != instance.get('env_digest', '')[:16]
            or target.parent.parent.name != instance.get('instance_id')
            or target.name != instance.get('worker', '') + '.env'):
        raise GuardRefusal('flow_stage_identity_mismatch')
    if not isinstance(values, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in values.items()):
        raise GuardRefusal('invalid_environment_values')
    if sorted(values) != instance.get('env_keys') or _digest(values) != instance.get('env_digest'):
        raise GuardRefusal('flow_stage_environment_mismatch')
    return instance


def verify_environment_request(request, *, state_root=STATE_ROOT, env_root=ENV_ROOT):
    if not isinstance(request, dict) or set(request) != {'target', 'state', 'values', 'node', 'flow_stage'}:
        raise GuardRefusal('invalid_environment_request')
    target = _path(request['target'])
    if request['state'] not in {'present', 'absent'}:
        raise GuardRefusal('invalid_environment_state')
    # Ansible versions without native null rendering emit an empty string for
    # an omitted optional proof. This only selects the restrictive legacy path.
    proof = None if request['flow_stage'] == '' else request['flow_stage']
    if proof is not None:
        if request['state'] != 'present':
            raise GuardRefusal('immutable_environment_cannot_be_removed')
        instance = _stage_instance(proof, target, request['values'], request['node'])
        if target.exists():
            actual = _environment_values(target)
            if sorted(actual) != instance['env_keys'] or _digest(actual) != instance['env_digest']:
                raise GuardRefusal('immutable_environment_drift')
            return {'status': 'verified', 'immutable': True}
        return {'status': 'create_missing', 'immutable': True}
    reserved_shape = (re.fullmatch(r'[0-9a-f]{16}', target.parent.name) is not None
                      and re.search(r'-[0-9a-f]{16,32}$', target.parent.parent.name) is not None)
    if target.is_relative_to(_path(str(env_root))) or reserved_shape or target in protected_environment_files(state_root):
        raise GuardRefusal('flow_environment_requires_reviewed_plan')
    if target.exists() and not target.is_file():
        raise GuardRefusal('environment_not_regular')
    verify_legacy_resources([str(target)], state_root=state_root)
    return {'status': 'legacy_unmanaged', 'immutable': False}



def _atomic(path, value):
    path = _path(str(path))
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor, temporary = tempfile.mkstemp(prefix='.' + path.name, dir=path.parent)
    try:
        with os.fdopen(descriptor, 'w') as stream:
            json.dump(value, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _parent_stage(proof, request, reservation, state_root):
    if not isinstance(proof, dict) or set(proof) != {'plan', 'node', 'flow_run_id', 'operation_id', 'stage_id'}:
        raise GuardRefusal('invalid_parent_stage_proof')
    plan = proof['plan']
    if (not isinstance(plan, dict) or plan.get('api_version') != 'golurk/deployment-plan/v1alpha1'
            or type(plan.get('simulation')) is not bool
            or (plan['simulation'] and Path(state_root) == CANONICAL_STATE_ROOT)
            or plan.get('revision') != _digest({k: v for k, v in plan.items() if k != 'revision'})
            or proof['node'] != request['node']):
        raise GuardRefusal('parent_stage_plan_mismatch')
    expected = {'flow_run_id': proof['flow_run_id'], 'operation_job_id': proof['operation_id'],
                'node': proof['node'], 'revision': plan['revision']}
    if (not reservation or reservation.get('status') != 'reserved'
            or any(reservation.get(key) != value for key, value in expected.items())):
        raise GuardRefusal('parent_reservation_mismatch')
    receipt_path = _path(str(Path(state_root) / 'deployments' / (_digest(proof['flow_run_id']) + '.json')))
    if reservation.get('receipt_ref') != str(receipt_path):
        raise GuardRefusal('parent_receipt_reference_mismatch')
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, ValueError):
        raise GuardRefusal('parent_receipt_unavailable') from None
    if (receipt.get('api_version') != 'golurk/deployment-result/v1alpha1'
            or any(receipt.get(key) != value for key, value in expected.items())
            or receipt.get('simulation') is not plan['simulation']
            or receipt.get('stages', {}).get(proof['stage_id'], {}).get('status') != 'running'):
        raise GuardRefusal('parent_stage_not_running')
    host = plan.get('hosts', {}).get(proof['node'], {})
    if request['kind'] == 'archive':
        project = request.get('project', {})
        matches = [item for item in host.get('projects', []) if item.get('name') == project.get('name')]
        if (len(matches) != 1 or proof['stage_id'] != 'project.' + project.get('name', '') + '.sync'
                or any(project.get(key) != matches[0].get(key) for key in ('name', 'remote_path', 'archive_sha256'))
                or project.get('install_policy') != 'never' or project.get('install_commands') != []
                or project.get('clean') is not False
                or any(not (_path(target) == _path(project['remote_path']) or
                            _path(project['remote_path']) in _path(target).parents) for target in request['targets'])):
            raise GuardRefusal('parent_project_scope_mismatch')
        if project['remote_path'] not in receipt.get('resources', {}).get('release_dirs', []):
            raise GuardRefusal('parent_project_resource_mismatch')
    elif request['kind'] == 'environment':
        environment = request.get('environment', {})
        if (proof['stage_id'] != 'instances.environment'
                or environment.get('flow_stage', {}).get('plan') != plan.get('flow_plan')
                or request['targets'] != [environment.get('target')]
                or environment['target'] not in receipt.get('resources', {}).get('environment_files', [])):
            raise GuardRefusal('parent_environment_scope_mismatch')
    else:
        raise GuardRefusal('parent_stage_kind_mismatch')
    return {'mode': 'parent_owned', 'flow_run_id': proof['flow_run_id'], 'status': 'reserved'}


def begin_mutation(request, *, state_root=STATE_ROOT, env_root=ENV_ROOT, check=False):
    """Reserve across Ansible task/process gaps; no TTL and no inferred completion."""
    if (not isinstance(request, dict) or request.get('kind') not in {'archive', 'environment', 'allocator', 'dependency', 'bootstrap'}
            or not isinstance(request.get('node'), str) or not request['node']
            or not isinstance(request.get('targets'), list) or not request['targets']):
        raise GuardRefusal('invalid_mutation_request')
    for target in request['targets']:
        _path(target)
    api = _api()

    def validate(reservation):
        environment = request.get('environment')
        if request['kind'] == 'environment':
            if not isinstance(environment, dict) or request['targets'] != [environment.get('target')]:
                raise GuardRefusal('environment_target_mismatch')
            verify_environment_request(environment, state_root=state_root, env_root=env_root)
        if request.get('flow_stage') is not None and request.get('flow_stage') != '':
            return _parent_stage(request['flow_stage'], request, reservation, state_root)
        if reservation and reservation['status'] != 'released':
            raise GuardRefusal('host_reserved_by_unresolved_deployment')
        records = api.registered_resources(state_root)
        if request['kind'] in {'archive', 'dependency', 'bootstrap'} and records:
            # Legacy install_commands are arbitrary trusted shell. Paths alone
            # cannot prove they leave every registered Flow resource unchanged.
            raise GuardRefusal('legacy_archive_on_flow_host_requires_deployment_flow')
        if request['kind'] != 'environment' or environment.get('flow_stage') is None or environment.get('flow_stage') == '':
            verify_legacy_resources(request['targets'], state_root=state_root)
        return None

    try:
        if check:
            value = validate(api.read_reservation(state_root))
            return value or {'mode': 'check_only', 'status': 'legacy_unmanaged'}
        with api.host_gate(state_root, manage_reservation=True) as reservation:
            parent = validate(reservation)
            if parent:
                return parent
            token = 'legacy-' + uuid.uuid4().hex
            receipt_path = Path(state_root) / 'evidence' / (token + '.json')
            request_digest = _digest({'node': request['node'], 'kind': request['kind'], 'targets': request['targets']})
            receipt = {'api_version': 'golurk/legacy-mutation/v1alpha1', 'status': 'running',
                       'flow_run_id': token, 'request_digest': request_digest,
                       'node': request['node'], 'kind': request['kind'], 'targets': request['targets']}
            _atomic(receipt_path, receipt)
            _atomic(Path(state_root) / 'host-reservation.json', {
                'api_version': 'golurk/host-reservation/v1alpha1', 'status': 'reserved',
                'flow_run_id': token, 'receipt_ref': str(receipt_path), 'request_digest': request_digest})
            return {'mode': 'legacy_owned', 'status': 'reserved', 'flow_run_id': token,
                    'request_digest': request_digest}
    except api.ResourceRefusal:
        raise GuardRefusal('resource_registry_or_host_gate_unavailable') from None


def finish_mutation(lease, status, *, state_root=STATE_ROOT):
    if status not in {'success', 'unknown'} or not isinstance(lease, dict):
        raise GuardRefusal('invalid_lease_completion')
    if lease.get('mode') in {'parent_owned', 'check_only'}:
        return {'status': 'parent_unchanged' if lease['mode'] == 'parent_owned' else 'check_only'}
    token = lease.get('flow_run_id', '')
    if lease.get('mode') != 'legacy_owned' or not re.fullmatch(r'legacy-[0-9a-f]{32}', token):
        raise GuardRefusal('invalid_legacy_lease')
    api = _api()
    try:
        with api.host_gate(state_root, manage_reservation=True) as reservation:
            path = _path(str(Path(state_root) / 'evidence' / (token + '.json')))
            if (not reservation or reservation.get('status') not in {'reserved', 'unknown'}
                    or reservation.get('flow_run_id') != token or reservation.get('receipt_ref') != str(path)
                    or reservation.get('request_digest') != lease.get('request_digest')):
                raise GuardRefusal('legacy_lease_identity_mismatch')
            receipt = json.loads(path.read_text())
            if receipt.get('flow_run_id') != token or receipt.get('request_digest') != lease.get('request_digest'):
                raise GuardRefusal('legacy_lease_receipt_mismatch')
            if receipt.get('kind') == 'source_files':
                raise GuardRefusal('source_files_requires_native_reconciliation')
            if reservation['status'] == 'unknown' and status == 'success':
                raise GuardRefusal('unknown_legacy_lease_requires_reconciliation')
            receipt['status'] = status
            _atomic(path, receipt)
            _atomic(Path(state_root) / 'host-reservation.json', reservation | {
                'status': 'released' if status == 'success' else 'unknown'})
            return {'status': 'released' if status == 'success' else 'unknown'}
    except api.ResourceRefusal:
        raise GuardRefusal('resource_registry_or_host_gate_unavailable') from None


@contextlib.contextmanager
def _preparation_gate(api, state_root):
    with api.host_gate(state_root, manage_reservation=True) as reservation:
        yield reservation


def _retained_service_consumer(pid, *, proc_root=Path('/proc')):
    """Bind a retained service process to its kernel generation and systemd scope."""
    try:
        process = proc_root / str(pid)
        before = (process / 'stat').read_text().rsplit(')', 1)[1].split()[19]
        cgroup = (process / 'cgroup').read_text().strip()
        group = next(line.split(':', 2)[2] for line in cgroup.splitlines() if line.startswith('0::'))
        unit = next(part for part in group.split('/') if part.endswith('.service'))
        if not re.fullmatch(r'[A-Za-z0-9_.@\\-]+\.service', unit):
            raise ValueError('invalid unit')
        result = subprocess.run(['systemctl', 'show', unit, '-p', 'ActiveState,ControlGroup'],
                                capture_output=True, text=True, timeout=15, check=True)
        fields = dict(line.split('=', 1) for line in result.stdout.splitlines() if '=' in line)
        service_group = fields.get('ControlGroup', '')
        if (fields.get('ActiveState') != 'active' or not service_group
                or not (group == service_group or group.startswith(service_group + '/'))):
            raise ValueError('process is not in an active service')
        identity = {'pid': pid, 'start_ticks': before, 'cgroup': cgroup, 'unit': unit,
                    'boot_id': (proc_root / 'sys/kernel/random/boot_id').read_text().strip(),
                    'executable': os.readlink(process / 'exe')}
        if ((process / 'stat').read_text().rsplit(')', 1)[1].split()[19] != before
                or (process / 'cgroup').read_text().strip() != cgroup):
            raise ValueError('process generation changed')
        return identity
    except (OSError, ValueError, IndexError, StopIteration, subprocess.SubprocessError):
        raise GuardRefusal('dependency_reconciliation_unretained_writer') from None


def _retained_service_consumers(consumers):
    return sorted((_retained_service_consumer(item['pid']) for item in consumers), key=lambda item: item['pid'])


def inspect_failed_preparation(lease, *, state_root=STATE_ROOT):
    """Read-only inspection; its exact service generations can be retained on close."""
    if (not isinstance(lease, dict) or lease.get('mode') != 'legacy_owned'
            or not re.fullmatch(r'legacy-[0-9a-f]{32}', lease.get('flow_run_id', ''))):
        raise GuardRefusal('dependency_reconciliation_owner_mismatch')
    api = _api()
    with _preparation_gate(api, state_root) as reservation:
        if (not reservation or reservation.get('status') != 'unknown'
                or reservation.get('flow_run_id') != lease['flow_run_id']
                or reservation.get('request_digest') != lease.get('request_digest')):
            raise GuardRefusal('dependency_reconciliation_owner_mismatch')
        path = Path(state_root) / 'evidence' / (lease['flow_run_id'] + '.json')
        if path.is_symlink() or reservation.get('receipt_ref') != str(path):
            raise GuardRefusal('dependency_reconciliation_owner_mismatch')
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if (receipt.get('status') != 'unknown' or receipt.get('kind') not in {'archive', 'dependency', 'bootstrap'}
                or receipt.get('request_digest') != _digest({key: receipt[key] for key in ('node', 'kind', 'targets')})
                or receipt.get('request_digest') != lease['request_digest']):
            raise GuardRefusal('dependency_reconciliation_receipt_mismatch')
        if api.registered_resources(state_root):
            raise GuardRefusal('dependency_reconciliation_registered_resources')
        consumers = api.live_consumers([_path(value) for value in receipt['targets']])
        return {'lease': lease, 'node': receipt['node'], 'kind': receipt['kind'],
                'prior_receipt_sha256': hashlib.sha256(raw).hexdigest(),
                'retained_consumers': _retained_service_consumers(consumers), 'runtime_ready': False}


def _reconcile_failed_preparation(lease, observation, kind, *, state_root=STATE_ROOT):
    """Close one inspected failed legacy preparation, preserving its unknown receipt.

    Controller closure is an explicit authenticated operator assertion, not a
    host observation. Native consumer and byte checks remain independent gates.
    This does not retry work, grant a new owner or accept a partially installed
    runtime as ready.
    """
    if (not isinstance(lease, dict) or lease.get("mode") != "legacy_owned"
            or not re.fullmatch(r"legacy-[0-9a-f]{32}", lease.get("flow_run_id", ""))
            or not isinstance(observation, dict)
            or set(observation) - {"retained_consumers"} != {"node", "controller_closed", "controller_result_sha256", "prior_receipt_sha256", "controller_outcome", "reason", "files"}
            or observation["controller_closed"] is not True
            or observation["controller_outcome"] != "failed"
            or not isinstance(observation["reason"], str) or not observation["reason"]
            or not isinstance(observation["controller_result_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", observation["controller_result_sha256"])
            or not isinstance(observation["files"], dict) or not observation["files"]):
        raise GuardRefusal("dependency_reconciliation_observation_invalid")
    api = _api()
    try:
        with _preparation_gate(api, state_root) as reservation:
            original = _path(str(Path(state_root) / "evidence" / (lease["flow_run_id"] + ".json")))
            if (not reservation or reservation.get("status") != "unknown"
                    or reservation.get("flow_run_id") != lease["flow_run_id"]
                    or reservation.get("request_digest") != lease.get("request_digest")
                    or reservation.get("receipt_ref") != str(original) or original.is_symlink()):
                raise GuardRefusal("dependency_reconciliation_owner_mismatch")
            raw = original.read_bytes()
            receipt = json.loads(raw)
            if hashlib.sha256(raw).hexdigest() != observation["prior_receipt_sha256"]:
                raise GuardRefusal("dependency_reconciliation_receipt_drift")
            if (receipt.get("status") != "unknown" or receipt.get("kind") != kind
                    or receipt.get("flow_run_id") != lease["flow_run_id"]
                    or receipt.get("request_digest") != lease.get("request_digest")
                    or receipt.get("node") != observation["node"]
                    or receipt.get("request_digest") != _digest({key: receipt[key] for key in ("node", "kind", "targets")})):
                raise GuardRefusal("dependency_reconciliation_receipt_mismatch")
            namespace = 'golurk'
            if receipt.get('api_version') != namespace + '/legacy-mutation/v1alpha1':
                raise GuardRefusal('dependency_reconciliation_namespace_mismatch')
            targets = [_path(value) for value in receipt["targets"]]
            if api.registered_resources(state_root):
                raise GuardRefusal("dependency_reconciliation_registered_resources")
            consumers = api.live_consumers(targets)
            retained = observation.get('retained_consumers')
            if retained is None:
                if consumers:
                    raise GuardRefusal("dependency_reconciliation_active_consumer")
            elif not isinstance(retained, list) or retained != _retained_service_consumers(consumers):
                raise GuardRefusal('dependency_reconciliation_consumer_drift')
            for value, checksum in observation["files"].items():
                path = _path(value)
                if (not any(path == target or target in path.parents for target in targets)
                        or not isinstance(checksum, str) or not re.fullmatch(r"[0-9a-f]{64}", checksum)
                        or not path.is_file()):
                    raise GuardRefusal("dependency_reconciliation_file_scope_invalid")
                before = path.stat()
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
                after = path.stat()
                if (actual != checksum or any(getattr(before, field) != getattr(after, field)
                        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns"))):
                    raise GuardRefusal("dependency_reconciliation_file_drift")
            result = {"api_version": f"{namespace}/legacy-{kind}-reconciliation/v1alpha1",
                      "flow_run_id": lease["flow_run_id"], "request_digest": lease["request_digest"],
                      "status": "confirmed_failed", "prior_receipt_ref": str(original),
                      "prior_receipt_sha256": hashlib.sha256(raw).hexdigest(),
                      "observation": observation, "native_consumers": retained or [], "runtime_ready": False}
            destination = original.with_name(lease["flow_run_id"] + "-reconciled-" + _digest(result)[:16] + ".json")
            if destination.exists():
                raise GuardRefusal("dependency_reconciliation_identity_already_used")
            _atomic(destination, result)
            _atomic(Path(state_root) / "host-reservation.json", reservation | {
                "status": "released", "receipt_ref": str(destination)})
            return {"status": "released", "outcome": "confirmed_failed", "receipt_ref": str(destination),
                    "runtime_ready": False}
    except api.ResourceRefusal:
        raise GuardRefusal("dependency_reconciliation_observation_unavailable") from None


def reconcile_failed_dependency(lease, observation, *, state_root=STATE_ROOT):
    return _reconcile_failed_preparation(lease, observation, 'dependency', state_root=state_root)


def reconcile_failed_archive(lease, observation, *, state_root=STATE_ROOT):
    return _reconcile_failed_preparation(lease, observation, 'archive', state_root=state_root)


def reconcile_failed_bootstrap(lease, observation, *, state_root=STATE_ROOT):
    """Settle an inspected failed caller without accepting its runtime."""
    return _reconcile_failed_preparation(lease, observation, 'bootstrap', state_root=state_root)


def verify_bootstrap_lease(lease, node, *, state_root=STATE_ROOT):
    """Borrow only an active bootstrap lease created by the Ansible wrapper."""
    if not isinstance(lease, dict) or not re.fullmatch(r'legacy-[0-9a-f]{32}', lease.get('flow_run_id', '')):
        raise GuardRefusal('invalid_bootstrap_parent_lease')
    api = _api()
    try:
        with api.host_gate(state_root, manage_reservation=True) as reservation:
            token = lease['flow_run_id']
            path = _path(str(Path(state_root) / 'evidence' / (token + '.json')))
            if (lease.get('mode') != 'legacy_owned' or not reservation or reservation.get('status') != 'reserved'
                    or reservation.get('flow_run_id') != token or reservation.get('receipt_ref') != str(path)
                    or reservation.get('request_digest') != lease.get('request_digest')):
                raise GuardRefusal('bootstrap_parent_lease_mismatch')
            receipt = json.loads(path.read_text())
            if (receipt.get('status') != 'running' or receipt.get('kind') != 'bootstrap'
                    or receipt.get('node') != node or receipt.get('request_digest') != lease.get('request_digest')):
                raise GuardRefusal('bootstrap_parent_receipt_mismatch')
            return {'status': 'verified', 'mode': 'borrowed_bootstrap'}
    except api.ResourceRefusal:
        raise GuardRefusal('resource_registry_or_host_gate_unavailable') from None


def _unit_path(value):
    # Normalize only distro-owned top-level aliases, never a unit symlink.
    path = Path(value)
    for prefix in ('/etc', '/run', '/lib', '/usr/lib'):
        if path == Path(prefix) or Path(prefix) in path.parents:
            return Path(prefix).resolve() / path.relative_to(prefix)
    return path


def verify_service_request(request, *, run=subprocess.run, unit_roots=None):
    roots = tuple(_unit_path(value) for value in (unit_roots or (
        '/etc/systemd/system', '/run/systemd/system', '/usr/lib/systemd/system', '/lib/systemd/system')))
    name = request.get('name')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9_.@-]+', name) or name.startswith('golurk-flow-'):
        raise GuardRefusal('protected_or_invalid_service_name')
    if name.startswith('golurk-managed-'):
        raise GuardRefusal('managed_dispatcher_requires_frozen_service_contract')
    unit = name if name.endswith(('.service', '.timer')) else name + '.service'
    directory = _unit_path(request.get('unit_directory', '/etc/systemd/system'))
    if directory not in roots:
        raise GuardRefusal('unsupported_service_unit_directory')
    destination = _path(str(directory / unit))
    if destination.exists() and not destination.is_file():
        raise GuardRefusal('service_destination_not_regular')
    try:
        result = run(['/usr/bin/systemctl', 'show', unit, '--no-pager',
                      '--property=Id,Names,FragmentPath,LoadState'],
                     capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        raise GuardRefusal('service_identity_unknown') from None
    if result.returncode != 0:
        raise GuardRefusal('service_identity_unknown')
    properties = {}
    for line in result.stdout.splitlines():
        if not line:
            continue
        if '=' not in line:
            raise GuardRefusal('service_identity_unknown')
        key, value = line.split('=', 1)
        if key in properties or key not in {'Id', 'Names', 'FragmentPath', 'LoadState'}:
            raise GuardRefusal('service_identity_unknown')
        properties[key] = value
    if set(properties) != {'Id', 'Names', 'FragmentPath', 'LoadState'}:
        raise GuardRefusal('service_identity_unknown')
    names = properties['Names'].split()
    identities = [properties['Id'], *names, Path(properties['FragmentPath']).name]
    if any(identity.startswith('golurk-flow-') for identity in identities):
        raise GuardRefusal('service_alias_targets_protected_flow')
    if any(identity.startswith('golurk-managed-') for identity in identities):
        raise GuardRefusal('service_alias_targets_managed_dispatcher')
    if properties['LoadState'] == 'not-found':
        if (request.get('allow_missing') is True and not destination.exists() and not properties['FragmentPath']
                and properties['Id'] in {'', unit} and all(value == unit for value in names)):
            return {'status': 'new_unmanaged_unit'}
        raise GuardRefusal('service_identity_unknown')
    if (properties['LoadState'] != 'loaded' or not properties['Id'] or properties['Id'] not in names
            or unit not in names or not properties['FragmentPath']):
        raise GuardRefusal('service_identity_unknown')
    fragment = _path(str(_unit_path(properties['FragmentPath'])))
    if fragment.parent not in roots or not fragment.is_file():
        raise GuardRefusal('service_fragment_unknown')
    return {'status': 'unmanaged_unit_identity_verified'}


def _source_writer(pid=None):
    """Native process generation; unavailable procfs is never proof of exit."""
    boot = str(uuid.UUID(Path('/proc/sys/kernel/random/boot_id').read_text().strip()))
    Path('/proc/self/stat').read_text()
    pid = os.getpid() if pid is None else pid
    try:
        fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    except FileNotFoundError:
        return None
    return {'boot_id': boot, 'pid': pid, 'start_ticks': int(fields[19])}


def _source_read(path):
    path = _path(str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 4 * 1024 ** 2:
            raise GuardRefusal('source_file_not_regular_or_bounded')
        with os.fdopen(os.dup(fd), 'rb') as stream:
            checksum = hashlib.sha256(stream.read(4 * 1024 ** 2 + 1)).hexdigest()
        after, current = os.fstat(fd), path.lstat()
        identity = ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        if any(getattr(before, key) != getattr(other, key) for other in (after, current) for key in identity):
            raise GuardRefusal('source_file_changed_during_observation')
        return {'sha256': checksum, 'mode': stat.S_IMODE(before.st_mode), 'uid': before.st_uid, 'gid': before.st_gid}
    finally:
        os.close(fd)


def _source_manifest(request, *, payload=True):
    expected = {'node', 'source_root', 'files'} | ({'operation'} if payload else set())
    if (not isinstance(request, dict) or set(request) != expected
            or not isinstance(request['node'], str) or not request['node']
            or not isinstance(request['files'], list) or not 1 <= len(request['files']) <= 32):
        raise GuardRefusal('source_files_request_invalid')
    root = _path(request['source_root'])
    broad_roots = {'/', '/root', '/home', '/etc', '/usr', '/usr/local', '/var', '/tmp',
                   '/private', '/private/tmp', '/private/var', '/var/tmp', '/opt', '/srv', '/run'}
    if str(root) != request['source_root'] or str(root) in broad_roots or not root.is_dir():
        raise GuardRefusal('source_root_invalid')
    rows, contents, targets = [], [], []
    for entry in request['files']:
        fields = {'path', 'before_sha256', 'after_sha256', 'mode', 'uid', 'gid'}
        if not isinstance(entry, dict) or set(entry) != fields | ({'content_b64'} if payload else set()):
            raise GuardRefusal('source_file_descriptor_invalid')
        relative = entry['path']
        if (not isinstance(relative, str) or not relative or Path(relative).is_absolute()
                or str(Path(relative)) != relative or '..' in Path(relative).parts):
            raise GuardRefusal('source_file_path_invalid')
        target = _path(str(root / relative))
        if target in targets or not root in target.parents:
            raise GuardRefusal('source_file_scope_invalid')
        if ((entry['before_sha256'] is not None and (not isinstance(entry['before_sha256'], str)
                or not re.fullmatch(r'[0-9a-f]{64}', entry['before_sha256'])))
                or not isinstance(entry['after_sha256'], str) or not re.fullmatch(r'[0-9a-f]{64}', entry['after_sha256'])
                or any(type(entry[key]) is not int or entry[key] < 0 for key in ('mode', 'uid', 'gid'))
                or entry['mode'] > 0o7777):
            raise GuardRefusal('source_file_identity_invalid')
        if payload:
            try:
                content = base64.b64decode(entry['content_b64'], validate=True)
            except (ValueError, TypeError):
                raise GuardRefusal('source_file_payload_invalid') from None
            if len(content) > 4 * 1024 ** 2 or hashlib.sha256(content).hexdigest() != entry['after_sha256']:
                raise GuardRefusal('source_file_payload_digest_mismatch')
            contents.append(content)
        rows.append({key: entry[key] for key in sorted(fields)})
        targets.append(target)
    if sum(map(len, contents)) > 16 * 1024 ** 2:
        raise GuardRefusal('source_files_payload_too_large')
    return {'node': request['node'], 'source_root': str(root), 'files': rows}, targets, contents


def _source_replace(path, content, expected):
    if _source_read(path) != expected:
        raise GuardRefusal('source_file_before_state_drift')
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            os.fchown(stream.fileno(), expected['uid'], expected['gid'])
            os.fchmod(stream.fileno(), expected['mode'])
            stream.flush()
            os.fsync(stream.fileno())
        if _source_read(path) != expected:
            raise GuardRefusal('source_file_before_state_drift')
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _source_new_parent(root, target, expected, *, create=False):
    """Extend only owned directories that other users cannot modify."""
    current = root
    for part in ('', *target.parent.relative_to(root).parts):
        current = current / part if part else current
        _path(str(current))
        if not current.exists():
            if not create:
                continue
            current.mkdir(mode=0o755)
            os.chown(current, expected['uid'], expected['gid'])
        info = current.stat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != expected['uid'] or info.st_gid != expected['gid']
                or info.st_mode & 0o022):
            raise GuardRefusal('source_file_new_parent_not_owned')


def _source_create(root, path, content, expected):
    _source_new_parent(root, path, expected, create=True)
    fd, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(content)
            os.fchown(stream.fileno(), expected['uid'], expected['gid'])
            os.fchmod(stream.fileno(), expected['mode'])
            stream.flush()
            os.fsync(stream.fileno())
        # Publish without replacing a concurrent creator after preflight.
        os.link(temporary, path, follow_symlinks=False)
        os.unlink(temporary)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def source_files(request, *, state_root=STATE_ROOT):
    """Closed file writer: admission never grants an external write lease."""
    manifest, targets, contents = _source_manifest(request)
    request_digest = _digest({'kind': 'source_files', **manifest})
    api = _api()

    def verify_before():
        verify_legacy_resources([str(path) for path in targets], state_root=state_root)
        for path, row in zip(targets, manifest['files']):
            expected = {key: row[key] for key in ('mode', 'uid', 'gid')} | {'sha256': row['before_sha256']}
            if row['before_sha256'] is None:
                if path.exists() or path.is_symlink() or row['mode'] & 0o7022:
                    raise GuardRefusal('source_file_new_state_invalid')
                _source_new_parent(Path(manifest['source_root']), path, expected)
            elif _source_read(path) != expected:
                raise GuardRefusal('source_file_before_state_drift')

    if request['operation'] == 'source_files_check':
        verify_before()
        return {'status': 'verified', 'request_digest': request_digest, 'files': len(targets)}
    if request['operation'] != 'source_files_replace':
        raise GuardRefusal('source_files_operation_invalid')
    with api.host_gate(state_root, manage_reservation=True):
        verify_before()  # Every descriptor and pre-state passes before the first write.
        writer = _source_writer()
        if writer is None:
            raise GuardRefusal('source_writer_identity_unavailable')
        token = 'legacy-' + uuid.uuid4().hex
        receipt_path = _path(str(Path(state_root) / 'evidence' / (token + '.json')))
        receipt = {'api_version': 'golurk/legacy-mutation/v1alpha1', 'status': 'running',
                   'kind': 'source_files', 'flow_run_id': token, 'request_digest': request_digest,
                   'node': manifest['node'], 'targets': [str(path) for path in targets],
                   'manifest': manifest, 'writer': writer, 'completed': []}
        reservation = {'api_version': 'golurk/host-reservation/v1alpha1', 'status': 'reserved',
                       'flow_run_id': token, 'receipt_ref': str(receipt_path), 'request_digest': request_digest}
        _atomic(receipt_path, receipt)
        _atomic(Path(state_root) / 'host-reservation.json', reservation)
        try:
            for path, row, content in zip(targets, manifest['files'], contents):
                expected = {key: row[key] for key in ('mode', 'uid', 'gid')} | {'sha256': row['before_sha256']}
                if row['before_sha256'] is None:
                    _source_create(Path(manifest['source_root']), path, content, expected)
                else:
                    _source_replace(path, content, expected)
                if _source_read(path) != expected | {'sha256': row['after_sha256']}:
                    raise GuardRefusal('source_file_after_state_drift')
                receipt['completed'].append(row['path'])
                _atomic(receipt_path, receipt)
            for path, row in zip(targets, manifest['files']):
                expected = {key: row[key] for key in ('mode', 'uid', 'gid')} | {'sha256': row['after_sha256']}
                if _source_read(path) != expected:
                    raise GuardRefusal('source_file_after_state_drift')
            receipt['status'] = 'success'
            _atomic(receipt_path, receipt)
            _atomic(Path(state_root) / 'host-reservation.json', reservation | {'status': 'released'})
        except Exception:
            _atomic(receipt_path, receipt | {'status': 'unknown'})
            _atomic(Path(state_root) / 'host-reservation.json', reservation | {'status': 'unknown'})
            raise GuardRefusal('source_files_incomplete_requires_reconciliation') from None
        return {'status': 'success', 'flow_run_id': token, 'request_digest': request_digest,
                'receipt_ref': str(receipt_path), 'files': len(targets)}


def reconcile_source_files(request, *, state_root=STATE_ROOT):
    if (not isinstance(request, dict) or request.get('operation') != 'source_files_reconcile'
            or set(request) != {'operation', 'node', 'flow_run_id', 'request_digest', 'receipt_sha256'}
            or not re.fullmatch(r'legacy-[0-9a-f]{32}', request.get('flow_run_id', ''))):
        raise GuardRefusal('source_files_reconciliation_invalid')
    api = _api()
    with api.host_gate(state_root, manage_reservation=True) as reservation:
        path = _path(str(Path(state_root) / 'evidence' / (request['flow_run_id'] + '.json')))
        if not path.is_file() or path.stat().st_nlink != 1 or path.stat().st_size > 1024 ** 2:
            raise GuardRefusal('source_files_receipt_not_regular_or_bounded')
        raw = path.read_bytes()
        receipt = json.loads(raw)
        if (hashlib.sha256(raw).hexdigest() != request['receipt_sha256'] or receipt.get('kind') != 'source_files'
                or not reservation or reservation.get('status') not in {'reserved', 'unknown'}
                or reservation.get('receipt_ref') != str(path)
                or any(receipt.get(key) != request[key] or reservation.get(key) != request[key]
                       for key in ('flow_run_id', 'request_digest')) or receipt.get('node') != request['node']):
            raise GuardRefusal('source_files_reconciliation_owner_mismatch')
        manifest, targets, _ = _source_manifest(receipt['manifest'], payload=False)
        if (manifest['node'] != request['node']
                or request['request_digest'] != _digest({'kind': 'source_files', **manifest})
                or receipt['targets'] != [str(value) for value in targets]):
            raise GuardRefusal('source_files_reconciliation_scope_mismatch')
        records = api.registered_resources(state_root)
        if any(api.paths_overlap(target, row['path']) for target in targets for row in records):
            raise GuardRefusal('resource_owned_by_protected_flow')
        writer = receipt['writer']
        if (not isinstance(writer, dict) or set(writer) != {'boot_id', 'pid', 'start_ticks'}
                or type(writer['pid']) is not int or writer['pid'] < 1
                or type(writer['start_ticks']) is not int or writer['start_ticks'] < 1
                or str(uuid.UUID(writer['boot_id'])) != writer['boot_id']):
            raise GuardRefusal('source_files_writer_identity_invalid')
        if _source_writer(writer['pid']) == writer:
            raise GuardRefusal('source_files_original_writer_active')
        states, checksums = [], []
        for target, row in zip(targets, manifest['files']):
            try:
                observed = _source_read(target)
            except FileNotFoundError:
                if row['before_sha256'] is not None:
                    raise
                checksums.append(None)
                states.append('before')
                continue
            if any(observed[key] != row[key] for key in ('mode', 'uid', 'gid')):
                raise GuardRefusal('source_file_metadata_drift')
            state = 'after' if observed['sha256'] == row['after_sha256'] else 'before'
            if state == 'before' and observed['sha256'] != row['before_sha256']:
                raise GuardRefusal('source_file_unrecognized_bytes')
            checksums.append(observed['sha256'])
            states.append('unchanged' if row['before_sha256'] == row['after_sha256'] else state)
        all_after = all(checksum == row['after_sha256'] for checksum, row in zip(checksums, manifest['files']))
        all_before = all(checksum == row['before_sha256'] for checksum, row in zip(checksums, manifest['files']))
        outcome = 'success' if all_after else 'before_state_verified' if all_before else 'partial'
        result = {'outcome': outcome, 'flow_run_id': receipt['flow_run_id'], 'request_digest': request['request_digest'],
                  'prior_receipt_sha256': request['receipt_sha256'], 'states': states}
        if outcome == 'partial':
            return result | {'status': 'unknown'}
        destination = path.with_name(path.stem + '-reconciled-' + _digest(result)[:16] + '.json')
        _atomic(destination, result | {'status': 'success' if outcome == 'success' else 'failed'})
        _atomic(Path(state_root) / 'host-reservation.json', reservation | {'status': 'released', 'receipt_ref': str(destination)})
        return result | {'status': 'released'}


def main():
    try:
        if sys.version_info < (3, 9):
            raise GuardRefusal('python_3_9_required_before_admission')
        request = json.load(sys.stdin)
        if isinstance(request, dict) and set(request) == {'operation', 'targets'} and request['operation'] == 'resource_mutation':
            result = verify_legacy_resources(request['targets'])
        elif isinstance(request, dict) and request.get('operation') in {'mutation_begin', 'mutation_check'}:
            result = begin_mutation(request, check=request['operation'] == 'mutation_check')
        elif isinstance(request, dict) and request.get('operation') in {'source_files_check', 'source_files_replace'}:
            result = source_files(request)
        elif isinstance(request, dict) and request.get('operation') == 'source_files_reconcile':
            result = reconcile_source_files(request)
        elif isinstance(request, dict) and request.get('operation') == 'service_identity':
            result = verify_service_request(request)
        elif isinstance(request, dict) and request.get('operation') == 'bootstrap_borrow':
            result = verify_bootstrap_lease(request.get('lease'), request.get('node'))
        elif isinstance(request, dict) and request.get('operation') == 'mutation_inspect_failed_preparation':
            result = inspect_failed_preparation(request.get('lease'))
        elif isinstance(request, dict) and request.get('operation') == 'mutation_reconcile_failed_archive':
            if type(request.get('legacy_namespace', False)) is not bool:
                raise GuardRefusal('legacy_namespace_selection_invalid')
            if request.get('legacy_namespace'):
                raise GuardRefusal('retired_namespace_requires_explicit_retirement')
            result = reconcile_failed_archive(request.get('lease'), request.get('observation'))
        elif isinstance(request, dict) and request.get('operation') == 'mutation_reconcile_failed_dependency':
            result = reconcile_failed_dependency(request.get('lease'), request.get('observation'))
        elif isinstance(request, dict) and request.get('operation') == 'mutation_reconcile_failed_bootstrap':
            result = reconcile_failed_bootstrap(request.get('lease'), request.get('observation'))
        elif isinstance(request, dict) and request.get('operation') == 'mutation_finish':
            result = finish_mutation(request.get('lease'), request.get('status'))
        else:
            result = verify_environment_request(request)
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception as exc:
        # Never propagate parser text, environment values, or unexpected errors.
        reason = str(exc) if isinstance(exc, GuardRefusal) else 'legacy_guard_unavailable'
        print(json.dumps({'status': 'refused', 'reason': reason}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
