#!/usr/bin/env python3
"""Bound recovery transport. Inspect/collect never replay the committing action."""
from __future__ import annotations

import base64
import io
import os
from pathlib import Path
import re
import shutil
import sys
import uuid
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.evidence import read_json, safe_path, write_once
from golurk_flow.controller_evidence import inspect_collection, writer_session
from golurk_flow.deployment_model import file_digest
from golurk_flow.executor import atomic_json
from golurk_flow.model import FlowError, digest
from golurk_flow.process_lifecycle import run_ansible_owned
from golurk_flow.sync_recovery import checks_for, RECORD_VERSION, validate_decision, summary
from sync_recovery_controller import source_evidence, bind_decision, recheck_source

ROOT = Path(__file__).resolve().parent.parent
VERSION = 'golurk/recovery-operation-binding/v1alpha1'
# No extracted producer code is installed into the application or its venv.
BOOTSTRAP = '''import base64,hashlib,json,os,sys,tempfile,zipfile
from pathlib import Path
p=json.load(sys.stdin)
b=base64.b64decode(p['runtime'],validate=True)
assert hashlib.sha256(b).hexdigest()==p['runtime_sha256']
with tempfile.TemporaryDirectory(prefix='golurk-recovery-') as d:
 os.chmod(d,0o700)
 z=Path(d)/'runtime.zip';z.write_bytes(b);z.chmod(0o600)
 with zipfile.ZipFile(z) as archive:
  for name in archive.namelist():
   assert not name.startswith('/') and '..' not in Path(name).parts
  archive.extractall(d)
 sys.dont_write_bytecode=True
 sys.path.insert(0,d)
 from sync_recovery_remote import dispatch
 print(json.dumps(dispatch(p['request'])))
'''


def runtime_package():
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w', zipfile.ZIP_DEFLATED) as archive:
        # The source is a filesystem namespace package; zipimport needs an
        # explicit package entry for this temporary, self-contained runtime.
        if not (ROOT / 'scripts/golurk_flow/__init__.py').exists():
            archive.writestr(zipfile.ZipInfo('golurk_flow/__init__.py'), b'')
        paths = [ROOT / 'scripts/sync_recovery_remote.py', *sorted((ROOT / 'scripts/golurk_flow').glob('*.py'))]
        for path in paths:
            safe_path(path)
            info = zipfile.ZipInfo(path.relative_to(ROOT / 'scripts').as_posix())
            archive.writestr(info, path.read_bytes())
    payload = stream.getvalue()
    import hashlib
    return {'runtime': base64.b64encode(payload).decode(), 'runtime_sha256': hashlib.sha256(payload).hexdigest()}


def transport(binding, request, directory):
    """Existing owned Ansible transport, exact single host, private response only."""
    directory.mkdir(mode=0o700)
    node = next(iter(binding['original_binding']['targets']))
    if not re.fullmatch(r'[A-Za-z0-9_.-]+', node):
        raise FlowError('invalid recovery target')
    inventory = safe_path(binding['inventory'])
    if file_digest(inventory) != binding['inventory_sha256']:
        raise FlowError('recovery inventory changed')
    result_path = directory / 'host.json'
    parameters = {'recovery_target': node, 'recovery_bootstrap': BOOTSTRAP,
                  'recovery_payload': runtime_package() | {'request': request}, 'recovery_result': str(result_path)}
    write_once(parameters, directory / 'parameters.json')
    identity = {key: binding[key] for key in ('operation_job_id', 'flow_run_id')}
    identity |= {'incident_id': None, 'revision': binding['original_binding']['deployment_content_revision']}
    with writer_session(directory, identity) as writer:
        writer.expect_transport()
        code = run_ansible_owned([shutil.which('ansible-playbook'), str(ROOT / 'playbooks/sync_recovery.yml'),
                                  '-i', str(inventory), '--limit', node, '--extra-vars', '@' + str(directory / 'parameters.json')],
                                 os.environ | {'ANSIBLE_STDOUT_CALLBACK': 'default'}, ROOT, binding['timeout_seconds'],
                                 lifecycle_dir=directory, identity=identity, capture=True)
        atomic_json(directory / 'execution.json', {'returncode': code['returncode'], 'interrupted': code['interrupted']})
        writer.close(directory / 'execution.json')
    closure = inspect_collection(directory, identity, directory / 'execution.json')
    if not closure['ready'] or code['returncode'] or code['interrupted']:
        raise FlowError('recovery transport unconfirmed; do not replay')
    return read_json(safe_path(result_path))


def load_binding(path):
    path = safe_path(path)
    if path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077:
        raise FlowError('recovery binding must be private and service-owned')
    value = read_json(path)
    if value.get('api_version') != VERSION or value.get('binding_digest') != digest({k: v for k, v in value.items() if k != 'binding_digest'}):
        raise FlowError('recovery binding changed')
    return value


def host_request(binding, mode):
    source = binding.get('source')
    if source:
        plan = source['plan']
    else:
        original = binding['original_binding']
        from deployment_flow_action import confined
        path = confined(safe_path(binding['source_root'], directory=True), original['files']['plan']['path'])
        if file_digest(path) != original['files']['plan']['sha256']:
            raise FlowError('original plan changed')
        plan = read_json(path)
    original = binding['original_binding']
    return {'mode': mode, 'plan': plan, 'operation_id': original['operation_job_id'],
            'flow_run_id': original['flow_run_id'], 'incident_id': original['incident_id'], 'node': next(iter(original['targets']))}


def inspect_source(binding, directory):
    query = transport(binding, host_request(binding, 'inspect'), directory)
    source = source_evidence(binding['source_root'], binding['original_binding'], query)
    operation = source['operation']
    semantics = ('完成半换版文件一致性并保持停止；不安装、不启动，原未知结论保留'
                 if operation == 'finish_replacement_stopped' else
                 '终止尚未开始换版的同步尝试，保留原服务停止状态；不安装、不启动，原未知结论保留'
                 if operation == 'abort_unstarted_replacement' else
                 '终止未启动的同步尝试；不安装、不启动，原未知结论保留')
    return {'source': source, 'host_query': query, 'operation': operation, 'semantics': semantics}


def decision_for(binding):
    return bind_decision(binding['source'], operation_job_id=binding['operation_job_id'],
                         flow_run_id=binding['flow_run_id'], platform_binding_digest=binding['binding_digest'])


def collect_record(binding, record):
    if not record:
        raise FlowError('recovery receipt not received')
    decision = decision_for(binding)
    if (record.get('api_version') != RECORD_VERSION or record.get('state') != 'committed' or record.get('decision') != decision
            or record.get('artifact_digest') != digest({k: v for k, v in record.items() if k != 'artifact_digest'})):
        raise FlowError('recovery receipt binding differs')
    validate_decision(record['decision'])
    checks, original = record.get('host_checks', {}), decision['original']
    reservation = record.get('original_reservation', {})
    if (set(checks) != checks_for(decision['operation']) or any(row.get('status') != 'verified' for row in checks.values())
            or any(checks['original_identity'].get(key) != original[key] for key in
                   ('operation_job_id', 'flow_run_id', 'node', 'revision', 'receipt_sha256', 'reservation_sha256'))
            or reservation.get('status') != 'reserved'
            or any(reservation.get(key) != original[key] for key in ('operation_job_id', 'flow_run_id', 'node', 'revision'))):
        raise FlowError('recovery receipt host observations differ')
    return summary(record)


def run(mode, path, output):
    binding = load_binding(path)
    root = path.parent
    if mode == 'inspect':
        result = inspect_source(binding, root / ('inspect-' + uuid.uuid4().hex))
    elif mode == 'verify':
        # Local immutable source/closure recheck. Fresh host checks run again at
        # execution and inside the committing host lock, not from cached flags.
        result = source_evidence(binding['source_root'], binding['original_binding'], binding['host_query'])
    elif mode == 'execute':
        attempt = root / 'recovery-attempt'
        attempt.mkdir(mode=0o700)  # Exclusive claim; never silently replay.
        identity = {key: binding[key] for key in ('operation_job_id', 'flow_run_id')}
        identity |= {'incident_id': None, 'revision': binding['original_binding']['deployment_content_revision']}
        with writer_session(attempt, identity) as writer:
            try:
                query = transport(binding, host_request(binding, 'inspect'), attempt / 'preflight')
                decision = decision_for(binding)
                recheck_source(decision, binding['source_root'], binding['original_binding'], query)
                write_once(decision, attempt / 'decision.json')
                record = transport(binding, host_request(binding, 'execute') | {'decision': decision}, attempt / 'commit')
                result = collect_record(binding, record)
                write_once(record, root / 'recovery-record.json')
            finally:
                atomic_json(attempt / 'execution.json', {'attempt_finished': True})
                writer.close(attempt / 'execution.json')
    elif mode == 'closed':
        attempt = root / 'recovery-attempt'
        identity = {key: binding[key] for key in ('operation_job_id', 'flow_run_id')}
        identity |= {'incident_id': None, 'revision': binding['original_binding']['deployment_content_revision']}
        closures = {}
        for name in ('', 'preflight', 'commit'):
            directory = attempt / name
            if name and not directory.exists():
                continue
            proof = inspect_collection(directory, identity, directory / 'execution.json')
            if not proof['ready']:
                raise FlowError('previous recovery writer or transport closure unconfirmed')
            closures[name or 'controller'] = proof
        result = {'binding_digest': binding['binding_digest'], 'closures': closures}
    elif mode == 'collect':
        saved = root / 'recovery-record.json'
        if saved.exists():
            result = collect_record(binding, read_json(saved))
        else:
            # A reply may be lost after the single atomic host commit. Collect
            # only that record, and only after the owning transport has closed.
            attempt = root / 'recovery-attempt/commit'
            identity = {key: binding[key] for key in ('operation_job_id', 'flow_run_id')}
            identity |= {'incident_id': None, 'revision': binding['original_binding']['deployment_content_revision']}
            if not inspect_collection(attempt, identity, attempt / 'execution.json')['ready']:
                raise FlowError('recovery controller closure not proven')
            record = transport(binding, host_request(binding, 'collect') | {'decision': decision_for(binding)},
                               root / ('collect-' + uuid.uuid4().hex))
            result = collect_record(binding, record)
            write_once(record, saved)
    else:
        raise FlowError('unsupported recovery operation')
    atomic_json(output, result)
    return result


if __name__ == '__main__':
    try:
        if len(sys.argv) != 4:
            raise FlowError('recovery requires mode, private binding and output')
        run(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))
    except Exception:
        print('Recovery boundary unconfirmed; original attempt remains unknown', file=sys.stderr)
        raise SystemExit(2)
