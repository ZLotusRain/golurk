#!/usr/bin/env python3
"""Plan, apply and inspect one finite deployment chain through existing Ansible."""
from __future__ import annotations

import argparse
import copy
import json
import hashlib
import io
import os
from pathlib import Path
from golurk_flow.existing_environment import evidence_summary
import re
import shutil
import subprocess
import stat
import sys
import tarfile
import tempfile
import uuid
import zipfile

from golurk_flow.deployment_model import file_digest, verify_deployment
from golurk_flow.executor import timestamp
from golurk_flow.model import FlowError, digest
from golurk_flow.controller_evidence import (COLLECTION_VERSION, inspect_collection, writer_session)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.ansible import active_workspace, context_inventory
from controller.workspace import build_ansible_env
from controller.evidence import safe_path, read_document, read_json, write_once
from controller.planning import build_deployment_plan
from controller.transport import (freeze_runtime, run_transport,
                             validate_host_receipt, write_json)

RESULT_VERSION = 'golurk/deployment-execution/v1alpha1'
REQUEST_VERSION = 'golurk/deployment-request/v1alpha1'


def identity(operation_id, run_id, incident_id=None):
    for label, value, pattern in (
            ('operation', operation_id, r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}'),
            ('run', run_id, r'[A-Za-z0-9][A-Za-z0-9-]{0,99}'),
            ('incident', incident_id, r'[A-Za-z0-9][A-Za-z0-9_.-]{0,99}')):
        if label == 'incident' and value is None:
            continue
        if not isinstance(value, str) or not re.fullmatch(pattern, value):
            raise FlowError('invalid ' + label + ' reference')
    return operation_id, run_id, incident_id


def execution_identity(value):
    return {key: value.get(key) for key in ('operation_job_id', 'flow_run_id', 'incident_id', 'revision')}


def require_collection_ready(result):
    if result.get('collection', {}).get('ready') is not True:
        raise FlowError('local writer closure is not proven; query partial saved evidence instead')


def execution_inputs(plan, args):
    run_id = getattr(args, 'flow_run_id', None)
    if run_id is None:
        run_id = str(uuid.uuid4())
    identity(args.operation_id, run_id, args.incident_id)
    if type(args.timeout_seconds) is not int or not 1 <= args.timeout_seconds <= 86400:
        raise FlowError('transport timeout out of bounds')
    generations = read_json(args.expected_generations) if args.expected_generations else {}
    ids = {item['instance_id'] for item in (plan.get('flow_plan') or {}).get('instances', [])}
    if (not isinstance(generations, dict) or not set(generations).issubset(ids)
            or any(not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', value)
                   for value in generations.values())):
        raise FlowError('expected generations must reference frozen instances')
    declaration = safe_path(args.deployment)
    inventory = safe_path(args.inventory)
    result_root = safe_path(args.result_dir, directory=True, existing=False)
    if result_root.exists() and not result_root.is_dir():
        raise FlowError('result root must be a directory')
    run_dir = result_root / run_id
    if run_dir.exists() or run_dir.is_symlink():
        raise FlowError('run identity already exists; use query/export, never execute again')
    if getattr(args, 'output', None):
        output = safe_path(args.output, existing=False)
        if output.exists():
            raise FlowError('execute output already exists')
        if output.is_relative_to(run_dir):
            raise FlowError('execute output cannot overwrite controlled run evidence')
    return run_id, run_dir, generations, declaration, inventory



def freeze_archives(plan, destination):
    """Copy each already pinned archive once, for every host to consume."""
    destination = Path(destination)
    destination.mkdir(parents=True, mode=0o700, exist_ok=True)
    result = {}
    for host in plan['hosts'].values():
        for project in host['projects']:
            if not project['sync']:
                continue
            sha = project['archive_sha256']
            source = Path(project['archive_path'])
            if source.is_symlink() or file_digest(source) != sha:
                raise FlowError('archive changed after plan/check')
            if sha not in result:
                target = destination / (sha + ('.zip' if zipfile.is_zipfile(source) else '.tar'))
                shutil.copyfile(source, target)
                target.chmod(0o600)
                if file_digest(target) != sha:
                    raise FlowError('archive changed during freezing')
                result[sha] = str(target)
    return result


def validate_receipt(plan, value, node, operation_id, run_id, incident_id=None):
    if (not isinstance(value, dict) or value.get('api_version') != 'golurk/deployment-result/v1alpha1'
            or value.get('revision') != plan['revision'] or value.get('node') != node
            or value.get('operation_job_id') != operation_id or value.get('flow_run_id') != run_id
            or value.get('incident_id') != incident_id
            or value.get('simulation') is not plan['simulation']
            or value.get('status') not in {'success', 'failed', 'unknown', 'running'}):
        raise FlowError('host receipt identity mismatch')
    stages = value.get('stages')
    expected = {item['id'] for item in plan['hosts'][node]['stages']}
    if not isinstance(stages, dict) or set(stages) != expected:
        raise FlowError('host receipt stage scope mismatch')
    if any(not isinstance(stage, dict) or stage.get('status') not in {'pending', 'running', 'success', 'failed', 'skipped', 'unknown'}
           for stage in stages.values()):
        raise FlowError('host receipt contains an unsupported stage status')
    if value['status'] == 'success' and any(stage['status'] not in {'success', 'skipped'} for stage in stages.values()):
        raise FlowError('host success contradicts stage evidence')
    apply = stages['instances.apply']
    evidence = apply.get('evidence', {})
    if not isinstance(evidence, dict):
        raise FlowError('invalid instance stage evidence')
    flow_result = evidence.get('flow_result')
    if flow_result is not None:
        if not plan.get('flow_plan'):
            raise FlowError('unexpected instance evidence for project-only deployment')
        validate_host_receipt(plan['flow_plan'], flow_result, node, operation_id, run_id)
        if flow_result.get('incident_id') != incident_id or any(
                item.get('incident_id') != incident_id for item in flow_result.get('instances', []) if 'incident_id' in item):
            raise FlowError('nested incident reference mismatch')
        if apply['status'] != flow_result['status']:
            raise FlowError('instance stage contradicts its detailed result')
    elif apply['status'] == 'success':
        raise FlowError('successful instance stage requires its detailed evidence')
    from golurk_flow.managed_services import service_stage, validate_service_evidence
    for service in plan['hosts'][node].get('services', []):
        step = stages[service_stage(service)]
        if step.get('scope') != 'service':
            raise FlowError('managed service stage scope mismatch')
        detail = step.get('evidence', {})
        if not isinstance(detail, dict):
            raise FlowError('managed service stage evidence invalid')
        if step['status'] == 'success':
            validate_service_evidence(service, detail.get('service'))
        elif 'service' in detail:
            validate_service_evidence(service, detail['service'], require_desired=False)
        if value['status'] == 'success' and step['status'] != 'success':
            raise FlowError('host success requires explicit managed service evidence')
    return value


def collect_receipts(plan, run_dir, envelope, *, interrupted=False, returncode=0, finished_at=None):
    envelope = copy.deepcopy(envelope)
    for node in plan['targets']:
        receipt_path = Path(run_dir) / 'hosts' / (node + '.json')
        try:
            document, checksum = read_document(receipt_path)
            receipt = validate_receipt(plan, document, node,
                                       envelope['operation_job_id'], envelope['flow_run_id'], envelope.get('incident_id'))
            response = receipt.get('response', {})
            if not isinstance(response, dict):
                raise FlowError('invalid host response')
            status = receipt['status']
            if status == 'running' or response.get('status') == 'unknown':
                status = 'unknown'
            elif response.get('status') == 'failed':
                status = 'failed'
            envelope['hosts'][node] = {'status': status, 'result_ref': str(receipt_path), 'result_sha256': checksum,
                                       'steps': {key: {field: item.get(field) for field in
                                                       ('status', 'reason', 'scope', 'started_at', 'finished_at', 'evidence_ref')} |
                                                evidence_summary(item.get('evidence')) |
                                                ({'service': item['evidence']['service']}
                                                 if item.get('scope') == 'service' and 'service' in item.get('evidence', {}) else {})
                                                 for key, item in receipt['stages'].items()}}
        except FileNotFoundError:
            envelope['hosts'][node] = {'status': 'unknown', 'reason': 'host_result_not_received'}
        except (ValueError, TypeError, KeyError, OSError):
            envelope['hosts'][node] = {'status': 'unknown', 'reason': 'host_receipt_not_verified'}
    statuses = {item['status'] for item in envelope['hosts'].values()}
    envelope['status'] = ('unknown' if interrupted or 'unknown' in statuses else
                          'success' if returncode == 0 and statuses == {'success'} else 'failed')
    envelope.update(finished_at=finished_at or timestamp(), incident_recovery='not_verified',
                    business_output='not_verified', task_losslessness='not_verified')
    return envelope


def freeze_host_runtime(plan, runtime, destination):
    """Pack only the reviewed host executor, never configs or arbitrary files."""
    manifest = plan.get('implementation_manifest', {})
    if not manifest or digest(manifest) != plan.get('implementation_digest'):
        raise FlowError('host runtime implementation manifest changed')
    selected = {'scripts/deployment_flow_remote.py', 'scripts/flow_remote.py'}
    selected.update(path for path in manifest if re.fullmatch(r'scripts/golurk_flow/[A-Za-z_][A-Za-z0-9_]*\.py', path))
    if not selected.issubset(manifest) or len(selected) <= 2:
        raise FlowError('host runtime entry or modules missing')
    runtime = safe_path(runtime, directory=True)
    payloads, members = {}, {}
    for relative in sorted(selected):
        source = safe_path(runtime / relative)
        info = source.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 1024 * 1024:
            raise FlowError('host runtime source is not a bounded independent regular file')
        payload = source.read_bytes()
        if hashlib.sha256(payload).hexdigest() != manifest[relative]:
            raise FlowError('host runtime source bytes changed')
        member = relative.removeprefix('scripts/')
        members[member], payloads[member] = manifest[relative], payload
    destination = safe_path(destination, existing=False)
    with destination.open('xb') as stream:
        os.fchmod(stream.fileno(), 0o600)
        with tarfile.open(fileobj=stream, mode='w', format=tarfile.USTAR_FORMAT) as archive:
            directory = tarfile.TarInfo('golurk_flow')
            directory.type, directory.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(directory)
            for name, payload in payloads.items():
                member = tarfile.TarInfo(name)
                member.mode, member.size = 0o600, len(payload)
                archive.addfile(member, io.BytesIO(payload))
        stream.flush()
        os.fsync(stream.fileno())
    return {'path': str(destination), 'sha256': file_digest(destination), 'members': members}


def execute_ansible(plan, args):
    verify_deployment(plan)
    if plan['simulation']:
        raise FlowError('formal execution refuses simulation; use the isolated validation driver')
    run_id, run_dir, generations, declaration, inventory = execution_inputs(plan, args)
    binary = shutil.which('ansible-playbook')
    if not binary:
        raise FlowError('ansible-playbook must be installed')
    request = {'api_version': REQUEST_VERSION, 'revision': plan['revision'],
               'operation_job_id': args.operation_id, 'flow_run_id': run_id,
               'incident_id': args.incident_id, 'simulation': False,
               'deployment': str(declaration), 'inventory': str(inventory),
               'expected_generations': generations, 'timeout_seconds': args.timeout_seconds,
               'platform_binding_digest': getattr(args, 'platform_binding_digest', None),
               'collection_protocol': COLLECTION_VERSION}
    # Exclusive mkdir is the identity claim. A crash at any later point cannot authorize replay.
    run_dir.mkdir(parents=True, mode=0o700)
    write_once(request, run_dir / 'request.json')
    write_once(plan, run_dir / 'plan.json')
    envelope = {'api_version': RESULT_VERSION, 'revision': plan['revision'], 'simulation': False,
                'operation_job_id': args.operation_id, 'flow_run_id': run_id,
                'incident_id': args.incident_id, 'started_at': timestamp(), 'status': 'running',
                'request_digest': digest(request), 'evidence_ref': str(run_dir), 'hosts': {},
                'cross_host_atomic': False}
    write_json(envelope, run_dir / 'execution.json')
    with writer_session(run_dir, execution_identity(envelope)) as writer:
        try:
            runtime = freeze_runtime(plan, run_dir / 'runtime/ansible')
            host_runtime = freeze_host_runtime(plan, runtime, run_dir / 'runtime/host-runtime.tar')
            write_once(host_runtime, run_dir / 'runtime/host-runtime.json')
            archives = freeze_archives(plan, run_dir / 'artifacts')
            from golurk_flow.release_configuration import freeze_configurations
            configurations = freeze_configurations(plan, run_dir / 'configurations')
            parameters = {'deployment_file': str(declaration), 'deploy_env': plan['environment'],
                          'expected_deployment_revision': plan['revision'], 'deployment_operation_id': args.operation_id,
                          'deployment_run_id': run_id, 'deployment_result_directory': str(run_dir / 'hosts'),
                          'deployment_runtime_archive': host_runtime,
                          'deployment_frozen_archives': archives, 'deployment_frozen_configurations': configurations, 'deployment_incident_id': args.incident_id,
                          'deployment_expected_generations': generations}
            command = [binary, str(runtime / 'playbooks/deployment_flow_apply.yml'), '--tags', 'plan,apply',
                       '-i', str(inventory), '--extra-vars', json.dumps(parameters)]
            with tempfile.TemporaryDirectory(prefix='golurk-deployment-apply-') as temporary:
                workspace = active_workspace(runtime)
                environment = build_ansible_env(workspace, runtime)
                environment.update(ANSIBLE_STDOUT_CALLBACK='default', ANSIBLE_LOCAL_TEMP=temporary)
                overlay = context_inventory(runtime, workspace, plan['environment'], Path(temporary) / 'workspace.golurk-context.yml')
                command.extend(['-i', str(overlay)])
                writer.expect_transport()
                returncode, interrupted = run_transport(command, environment, runtime, args.timeout_seconds,
                    lifecycle_dir=run_dir, identity=execution_identity(envelope))
            result = collect_receipts(plan, run_dir, envelope, interrupted=interrupted, returncode=returncode)
        except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError):
            result = collect_receipts(plan, run_dir, envelope, interrupted=True)
            result['controller_reason'] = 'execution_interrupted_or_material_unavailable'
        write_json(result, run_dir / 'execution.json')
        writer.close(run_dir / 'execution.json')
    return saved_execution(run_dir)[1]


def export_handoff(plan, envelope, bindings):
    """Minimal outer step artifact; keep the existing v1alpha2 producer unchanged."""
    from golurk_flow.handoff import export_expected, export_result
    verify_deployment(plan)
    if 'collection' in envelope:
        require_collection_ready(envelope)
    if (envelope.get('api_version') != RESULT_VERSION or envelope.get('revision') != plan['revision']
            or envelope.get('simulation') is not plan['simulation'] or set(envelope.get('hosts', {})) != set(plan['targets'])):
        raise FlowError('deployment envelope differs from frozen plan')
    result = {'api_version': 'golurk/deployment-handoff/v1alpha1', 'protocol_status': 'candidate',
              'simulation': plan['simulation'], 'deployment_content_revision': plan['revision'],
              'execution': copy.deepcopy(envelope), 'expected': None, 'run_results': {},
              'incident_recovery': 'not_verified', 'business_output': 'not_verified', 'task_losslessness': 'not_verified'}
    identity(envelope.get('operation_job_id'), envelope.get('flow_run_id'), envelope.get('incident_id'))
    for node, host in envelope['hosts'].items():
        if 'result_ref' in host:
            saved_host(plan, envelope, node, host)
    if envelope.get('status') == 'success' and any(host.get('status') != 'success' for host in envelope['hosts'].values()):
        raise FlowError('envelope success contradicts host evidence')
    flow = plan.get('flow_plan')
    if flow:
        result['expected'] = export_expected(flow, bindings)
        for node, host in envelope['hosts'].items():
            if 'result_ref' not in host:
                continue
            receipt = saved_host(plan, envelope, node, host)
            flow_result = receipt['stages']['instances.apply'].get('evidence', {}).get('flow_result')
            if flow_result:
                result['run_results'][node] = export_result(flow, flow_result, bindings)
    elif bindings is not None:
        raise FlowError('project-only deployment has no instance consumer bindings')
    result['artifact_digest'] = digest(result)
    return result



def saved_host(plan, envelope, node, host):
    root = safe_path(envelope.get('evidence_ref', ''), directory=True)
    expected = root / 'hosts' / (node + '.json')
    if Path(host['result_ref']) != expected:
        raise FlowError('host reference escapes the controlled result directory')
    receipt = read_json(expected)
    if host.get('result_sha256') and file_digest(expected) != host['result_sha256']:
        raise FlowError('saved host evidence bytes changed')
    receipt = validate_receipt(plan, receipt, node, envelope['operation_job_id'], envelope['flow_run_id'],
                               envelope.get('incident_id'))
    observed = receipt['status']
    response = receipt.get('response', {})
    if not isinstance(response, dict):
        raise FlowError('invalid saved response')
    if observed == 'running' or response.get('status') == 'unknown':
        observed = 'unknown'
    elif response.get('status') == 'failed':
        observed = 'failed'
    if host.get('status') != observed:
        raise FlowError('saved host summary contradicts receipt')
    return receipt


def saved_execution_header(run_dir):
    run_dir = safe_path(run_dir, directory=True)
    plan = verify_deployment(read_json(run_dir / 'plan.json'))
    result, execution_checksum = read_document(run_dir / 'execution.json')
    identity(result.get('operation_job_id'), result.get('flow_run_id'), result.get('incident_id'))
    if (result.get('revision') != plan['revision'] or result.get('api_version') != RESULT_VERSION
            or result.get('simulation') is not plan['simulation']
            or result.get('status') not in {'running', 'success', 'failed', 'unknown'}):
        raise FlowError('saved operation does not match its plan')
    if 'request_digest' in result:
        request = read_json(run_dir / 'request.json')
        if (request.get('api_version') != REQUEST_VERSION or digest(request) != result['request_digest']
                or run_dir.name != result['flow_run_id'] or any(request.get(key) != result.get(key) for key in
                    ('revision', 'simulation', 'operation_job_id', 'flow_run_id', 'incident_id'))):
            raise FlowError('saved request identity differs from the execution')
    # Historical records remain readable; they gain no platform causality claim.
    if result.get('evidence_ref') not in (None, str(run_dir)):
        raise FlowError('saved execution refers to a different result directory')
    result['evidence_ref'] = str(run_dir)
    return plan, result, execution_checksum


def saved_execution(run_dir):
    run_dir = safe_path(run_dir, directory=True)
    plan, result, execution_checksum = saved_execution_header(run_dir)
    collection = inspect_collection(run_dir, execution_identity(result), run_dir / 'execution.json')
    if collection.get('ready') and collection.get('saved_execution_sha256') != execution_checksum:
        collection.update(ready=False, reason='controller_snapshot_changed')
    for node, host in result.get('hosts', {}).items():
        if node not in plan['targets'] or not isinstance(host, dict):
            raise FlowError('saved host scope differs from plan')
        if 'result_ref' in host:
            if host['result_ref'] != str(run_dir / 'hosts' / (node + '.json')):
                raise FlowError('host reference escapes the controlled result directory')
            if collection['ready']:
                saved_host(plan, result, node, host)
    if result['status'] == 'running' and collection['ready']:
        collection.update(ready=False, reason='controller_final_execution_missing')
    if not collection['ready'] or result['status'] == 'running':
        # The files remain diagnostic evidence while writers may still advance.
        # No immutable handoff can be made from this partial view.
        result = collect_receipts(plan, run_dir, result, interrupted=True,
                                  finished_at=result.get('started_at', 'not_exported'))
        result.pop('finished_at', None)
        result['controller_reason'] = ('controller_completion_not_saved' if collection['ready']
                                       else 'local_writer_closure_not_proven')
    if set(result.get('hosts', {})) != set(plan['targets']):
        raise FlowError('saved host scope is incomplete')
    result['collection'] = collection
    return plan, result


def validate_sealed_handoff(plan, execution, bindings, package, run_dir):
    """Validate an existing immutable package without reclassifying live files."""
    from golurk_flow.handoff import export_expected
    verify_deployment(plan)
    if (not isinstance(package, dict) or package.get('api_version') != 'golurk/deployment-handoff/v1alpha1'
            or package.get('artifact_digest') != digest({key: value for key, value in package.items() if key != 'artifact_digest'})
            or package.get('simulation') is not plan['simulation']
            or package.get('deployment_content_revision') != plan['revision']):
        raise FlowError('sealed package integrity differs from the frozen plan')
    saved = package.get('execution')
    if (not isinstance(saved, dict) or saved.get('api_version') != RESULT_VERSION
            or saved.get('revision') != plan['revision'] or saved.get('simulation') is not plan['simulation']
            or any(saved.get(key) != execution.get(key) for key in ('operation_job_id', 'flow_run_id', 'incident_id'))
            or saved.get('status') not in {'success', 'failed', 'unknown'}
            or set(saved.get('hosts', {})) != set(plan['targets'])
            or saved.get('evidence_ref') != str(run_dir)):
        raise FlowError('sealed package operation identity differs')
    for node, host in saved['hosts'].items():
        if not isinstance(host, dict) or host.get('status') not in {'success', 'failed', 'unknown'}:
            raise FlowError('sealed host outcome is invalid')
        if 'result_ref' in host and host['result_ref'] != str(run_dir / 'hosts' / (node + '.json')):
            raise FlowError('sealed package references a different run')
    if saved['status'] == 'success' and any(host['status'] != 'success' for host in saved['hosts'].values()):
        raise FlowError('sealed success contradicts host outcomes')
    flow = plan.get('flow_plan')
    expected = export_expected(flow, bindings) if flow else None
    if package.get('expected') != expected or (not flow and bindings is not None):
        raise FlowError('sealed expected artifact differs from registered bindings')
    results = package.get('run_results')
    if not isinstance(results, dict) or set(results) - set(plan['targets']) or (not flow and results):
        raise FlowError('sealed instance evidence scope differs')
    for node, nested in results.items():
        if (not isinstance(nested, dict) or nested.get('api_version') != 'golurk/flow-run-result/v1alpha2'
                or nested.get('artifact_digest') != digest({key: value for key, value in nested.items() if key != 'artifact_digest'})
                or nested.get('inventory_alias') != node or nested.get('simulation') is not plan['simulation']
                or nested.get('flow_content_revision') != flow['revision']
                or any(nested.get('operation', {}).get(key) != execution.get(key)
                       for key in ('operation_job_id', 'flow_run_id', 'incident_id'))):
            raise FlowError('sealed nested evidence identity differs')
    return package

def main(argv=None):
    parser = argparse.ArgumentParser(prog="golurk", description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    for operation in ('plan', 'execute'):
        command = commands.add_parser(operation)
        command.add_argument('--deployment', required=True)
        command.add_argument('--inventory', required=True)
        command.add_argument('--output')
        if operation == 'plan':
            command.add_argument('--environment')
        else:
            command.add_argument('--plan', required=True)
            command.add_argument('--operation-id', required=True)
            command.add_argument('--flow-run-id')
            command.add_argument('--result-dir', required=True)
            command.add_argument('--incident-id')
            command.add_argument('--expected-generations')
            command.add_argument('--timeout-seconds', type=int, default=1800)
    recovery = commands.add_parser('recover', help='inspect, explicitly abort or collect one CLI-origin source sync')
    recovery.add_argument('--phase', choices=('inspect', 'execute', 'collect'), required=True)
    recovery.add_argument('--run-dir', required=True)
    recovery.add_argument('--inventory', required=True)
    recovery.add_argument('--operation-id', required=True)
    recovery.add_argument('--flow-run-id', required=True)
    recovery.add_argument('--result-dir', required=True)
    recovery.add_argument('--timeout-seconds', type=int, default=600)
    recovery.add_argument('--output')
    query = commands.add_parser('query' , help='read the saved controller receipt; never retries a host action')
    query.add_argument('--run-dir', required=True)
    query.add_argument('--output')
    export = commands.add_parser('export-handoff')
    export.add_argument('--run-dir', required=True)
    export.add_argument('--bindings')
    export.add_argument('--output')
    args = parser.parse_args(argv)
    try:
        if args.command == 'recover':
            from sync_recovery_cli import run
            result = run(args)
        elif args.command == 'plan':
            result = build_deployment_plan(args.deployment, args.inventory, args.environment)
        elif args.command == 'execute':
            # Reject unsafe identities and paths before even invoking controller plan/check.
            if args.flow_run_id is None:
                args.flow_run_id = str(uuid.uuid4())
            identity(args.operation_id, args.flow_run_id, args.incident_id)
            plan = verify_deployment(read_json(args.plan))
            execution_inputs(plan, args)
            fresh = build_deployment_plan(args.deployment, args.inventory, plan['environment'], plan['revision'])
            if fresh != plan:
                raise FlowError('deployment differs from the reviewed plan')
            result = execute_ansible(plan, args)
        else:
            run_dir = safe_path(args.run_dir, directory=True)
            sealed = (args.command == 'export-handoff' and args.output
                      and safe_path(args.output, existing=False).exists())
            if sealed:
                plan, result, _ = saved_execution_header(run_dir)
            else:
                plan, result = saved_execution(run_dir)
            if args.command == 'query':
                result = copy.deepcopy(result) | {'query_semantics': 'saved_controller_evidence_only_no_live_refresh'}
            else:
                bindings = read_json(args.bindings) if args.bindings else None
                if sealed:
                    result = validate_sealed_handoff(plan, result, bindings, read_json(args.output), run_dir)
                else:
                    require_collection_ready(result)
                    result = export_handoff(plan, result, bindings)
        if args.output:
            if args.command in {'query', 'export-handoff'} and safe_path(args.output, existing=False).is_relative_to(run_dir):
                raise FlowError('collection output must not overwrite source evidence')
            write_once(result, args.output)
        else:
            write_json(result)
        return 1 if args.command == 'execute' and result['status'] != 'success' else 0
    except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError):
        print('Unified deployment rejected or unconfirmed; inspect the protected plan/receipt without exposing secrets.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
