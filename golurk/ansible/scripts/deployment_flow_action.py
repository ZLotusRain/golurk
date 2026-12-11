#!/usr/bin/env python3
"""Bound control-plane adapter. Identity comes only from a server-frozen private file.

This verifies integrity and scope, not caller authorization. The server must finish
registration and persist the operation binding before placing the job in queue.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import os
import re
from pathlib import Path
import sys
import subprocess
from types import SimpleNamespace

from deployment_flow_cli import (
    execute_ansible,
    execution_inputs,
    export_handoff,
    identity,
    saved_execution,
    saved_execution_header,
    require_collection_ready,
    validate_sealed_handoff,
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from controller.evidence import read_json, safe_path, write_once
from controller.planning import ROOT, build_deployment_plan
from golurk_flow.deployment_model import file_digest, verify_deployment
from golurk_flow.handoff import export_expected
from golurk_flow.model import FlowError, digest

BINDING_VERSION = 'golurk/operation-binding/v1alpha1'
ACTION = 'deployment_flow'
BINDING_FIELDS = {'api_version', 'action', 'action_digest', 'deployment_content_revision',
                  'implementation_digest', 'materials_digest', 'parameters', 'environment', 'targets',
                  'operation_job_id', 'flow_run_id', 'incident_id', 'timeout_seconds', 'files',
                  'consumer_bindings', 'expected_generations', 'policies', 'binding_digest'}


def action_definition():
    catalog = read_json(ROOT / 'actions.json')
    selected = [item for item in catalog['actions'] if item['action'] == ACTION]
    if len(selected) != 1:
        raise FlowError('registered deployment action is missing or ambiguous')
    return selected[0]


def confined(root, reference):
    if not isinstance(reference, str) or not reference or Path(reference).is_absolute() or '..' in Path(reference).parts:
        raise FlowError('binding requires a relative controlled reference')
    path = safe_path(root / reference)
    if not path.is_relative_to(root):
        raise FlowError('binding reference escapes the controlled task directory')
    return path


def load_binding(root, reference, expected_sha256):
    root = safe_path(root, directory=True)
    # A private, service-owned root is a prerequisite, not proof of user authorization.
    if root.stat().st_uid != os.geteuid() or root.stat().st_mode & 0o077:
        raise FlowError('server task root must be private and owned by the executing service')
    path = confined(root, reference)
    if path.stat().st_uid != os.geteuid() or path.stat().st_mode & 0o077:
        raise FlowError('server binding must be private and service-owned')
    if not isinstance(expected_sha256, str) or file_digest(path) != expected_sha256:
        raise FlowError('server binding file digest mismatch')
    binding = read_json(path)
    if not isinstance(binding, dict) or set(binding) != BINDING_FIELDS:
        raise FlowError('operation binding has missing or unsupported fields')
    if binding['api_version'] != BINDING_VERSION or binding['action'] != ACTION:
        raise FlowError('operation binding version or action mismatch')
    identity(binding['operation_job_id'], binding['flow_run_id'], binding['incident_id'])
    unsigned = {key: value for key, value in binding.items() if key != 'binding_digest'}
    if digest(unsigned) != binding['binding_digest']:
        raise FlowError('operation binding digest mismatch')
    files = binding['files']
    if not isinstance(files, dict) or set(files) != {'plan', 'deployment', 'inventory'}:
        raise FlowError('operation binding requires its three frozen input files')
    paths = {}
    for name, item in files.items():
        if not isinstance(item, dict) or set(item) != {'path', 'sha256'}:
            raise FlowError('invalid frozen input reference')
        paths[name] = confined(root, item['path'])
        if file_digest(paths[name]) != item['sha256']:
            raise FlowError('frozen input bytes changed')
    plan = verify_deployment(read_json(paths['plan']))
    if plan['simulation']:
        raise FlowError('registered action refuses simulated declarations')
    if (binding['action_digest'] != digest(action_definition())
            or binding['deployment_content_revision'] != plan['revision']
            or binding['implementation_digest'] != plan['implementation_digest']
            or binding['materials_digest'] != digest(plan['input_files'])
            or binding['environment'] != plan['environment'] or binding['targets'] != plan['targets']):
        raise FlowError('operation binding differs from the reviewed action, plan or connection identities')
    parameters = binding['parameters']
    if (not isinstance(parameters, dict) or set(parameters) != {'deployment_file', 'deploy_env'}
            or parameters['deploy_env'] != plan['environment']
            or not isinstance(parameters['deployment_file'], str)):
        raise FlowError('normalized action parameters are incomplete')
    from controller.inputs import declaration_path
    expected_declaration = declaration_path(parameters['deployment_file'], ROOT, bound=True)
    if paths['deployment'] != expected_declaration:
        raise FlowError('normalized deployment parameter differs from the frozen declaration')
    if type(binding['timeout_seconds']) is not int or not 1 <= binding['timeout_seconds'] <= 86400:
        raise FlowError('bound timeout out of range')
    flow = plan.get('flow_plan')
    ids = {item['instance_id'] for item in (flow or {}).get('instances', [])}
    generations, policies = binding['expected_generations'], binding['policies']
    if not isinstance(generations, dict) or set(generations) != ids or not isinstance(policies, dict) or set(policies) != ids:
        raise FlowError('per-instance generations and policies must be explicit and complete')
    for value in generations.values():
        if value is not None and (not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,200}', value)):
            raise FlowError('invalid expected generation')
    for policy in policies.values():
        if not isinstance(policy, dict) or 'minimum_output_qps' not in policy:
            raise FlowError('minimum_output_qps must be an explicit reviewed value or null')
        value = policy['minimum_output_qps']
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
            raise FlowError('invalid reviewed output policy')
    if flow:
        export_expected(flow, binding['consumer_bindings'])
    elif binding['consumer_bindings'] is not None:
        raise FlowError('sync-only operation must not invent a instance registration')
    return root, binding, plan, paths


def bound_evidence(root, binding, plan, *, sealed=False):
    run_dir = root / 'results' / binding['flow_run_id']
    if sealed:
        saved_plan, result, _ = saved_execution_header(run_dir)
    else:
        saved_plan, result = saved_execution(run_dir)
    if saved_plan != plan or any(result.get(key) != binding[key] for key in
                                ('operation_job_id', 'flow_run_id', 'incident_id')):
        raise FlowError('saved operation is not the bound task')
    request = read_json(run_dir / 'request.json')
    if request.get('platform_binding_digest') != binding['binding_digest']:
        raise FlowError('saved request is not associated with the server binding')
    return run_dir, result


def collect(root, binding, plan):
    """Publish only after local closure, or return the identical sealed package."""
    output = safe_path(root / 'collection' / (binding['flow_run_id'] + '.json'), existing=False)
    run_dir, result = bound_evidence(root, binding, plan, sealed=output.exists())
    if output.exists():
        package = validate_sealed_handoff(plan, result, binding['consumer_bindings'], read_json(output), run_dir)
        if package.get('operation_binding') != binding:
            raise FlowError('sealed operation binding differs from this task')
        return package, output
    require_collection_ready(result)
    package = export_handoff(plan, result, binding['consumer_bindings'])
    package['operation_binding'] = copy.deepcopy(binding)
    package.pop('artifact_digest')
    package['artifact_digest'] = digest(package)
    write_once(package, output)
    return package, output


def run_bound(mode, root, reference, expected_sha256, *, deployment_file=None, environment=None):
    if mode not in {'execute', 'collect', 'query'}:
        raise FlowError('unsupported bound action mode')
    root, binding, plan, paths = load_binding(root, reference, expected_sha256)
    if deployment_file is not None and deployment_file != binding['parameters']['deployment_file']:
        raise FlowError('action deployment parameter drift')
    if environment is not None and environment != binding['environment']:
        raise FlowError('action environment drift')
    if mode == 'query':
        _, result = bound_evidence(root, binding, plan)
        return result | {'query_semantics': 'saved_controller_evidence_only_no_live_refresh',
                         'platform_binding_digest': binding['binding_digest']}, None
    if mode == 'execute':
        # Every authorization assertion and input hash is checked before any result-directory write.
        run_dir = root / 'results' / binding['flow_run_id']
        if run_dir.exists() or run_dir.is_symlink():
            raise FlowError('bound run already exists; collect saved evidence without executing again')
        fresh = build_deployment_plan(paths['deployment'], paths['inventory'], plan['environment'], plan['revision'])
        if fresh != plan:
            raise FlowError('reviewed plan drifted before execution')
        generation_file = root / 'bound-expected-generations.json'
        args = SimpleNamespace(deployment=str(paths['deployment']), inventory=str(paths['inventory']),
            operation_id=binding['operation_job_id'], flow_run_id=binding['flow_run_id'],
            incident_id=binding['incident_id'], timeout_seconds=binding['timeout_seconds'],
            expected_generations=None, result_dir=str(root / 'results'),
            platform_binding_digest=binding['binding_digest'], output=None)
        execution_inputs(plan, args)
        write_once({key: value for key, value in binding['expected_generations'].items() if value is not None}, generation_file)
        args.expected_generations = str(generation_file)
        execute_ansible(plan, args)
    return collect(root, binding, plan)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('execute', 'collect', 'query'))
    parser.add_argument('--deployment-file')
    parser.add_argument('--environment')
    args = parser.parse_args(argv)
    try:
        package, output = run_bound(args.mode, os.environ['GOLURK_JOB_ROOT'],
            os.environ['GOLURK_BINDING_FILE'], os.environ['GOLURK_BINDING_SHA256'],
            deployment_file=args.deployment_file, environment=args.environment)
        if args.mode == 'query':
            # Diagnostic saved state; this is not an immutable collection pointer.
            print(json.dumps(package, sort_keys=True))
            return 0
        # Deliberately no payload, logs, or credentials in Ansible stdout.
        print(json.dumps({'api_version': 'golurk/collection-pointer/v1alpha1',
            'flow_run_id': package['execution']['flow_run_id'], 'operation_job_id': package['execution']['operation_job_id'],
            'path': str(output.relative_to(Path(os.environ['GOLURK_JOB_ROOT']))),
            'sha256': file_digest(output), 'artifact_digest': package['artifact_digest']}, sort_keys=True))
        return 0 if package['execution']['status'] == 'success' else 1
    except (ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError):
        print('Bound deployment rejected or collection unconfirmed; retain the controlled task evidence.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
