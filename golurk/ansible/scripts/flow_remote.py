#!/usr/bin/env python3
"""Synchronous host entry; run only by the reviewed Ansible flow apply playbook."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys

from golurk_flow.executor import atomic_json, digest, execute_plan
from golurk_flow.model import verify_plan
from golurk_flow.systemd import SystemdBackend, _read_environment_file


def verify_environment(instance):
    """Inspect an immutable env reference without repairing or printing its values."""
    path = Path(instance['env_file'])
    if not path.is_absolute() or any(part.is_symlink() for part in (path, *path.parents)):
        raise ValueError('environment path must not contain symlinks')
    if not path.exists():
        return {'status': 'absent'}
    values = _read_environment_file(path)
    if sorted(values) != sorted(instance['env_keys']) or digest(values) != instance['env_digest']:
        raise ValueError('immutable environment reference has drifted')
    return {'status': 'verified', 'env_digest': instance['env_digest']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument('--request')
    operation.add_argument('--verify-environment', metavar='INSTANCE_JSON')
    parser.add_argument('--result')
    parser.add_argument('--state-dir')
    args = parser.parse_args(argv)
    try:
        if sys.version_info < (3, 9):
            raise ValueError('host_python_39_required')
        if args.verify_environment is not None:
            print(json.dumps(verify_environment(json.loads(args.verify_environment)), sort_keys=True))
            return 0
        if not args.result or not args.state_dir:
            raise ValueError('request execution requires result and state directories')
        request = json.loads(Path(args.request).read_text())
        plan = verify_plan(request['plan'])
        if plan['simulation']:
            raise ValueError('simulation plans cannot enter the systemd backend')
        if request['expected_revision'] != plan['revision']:
            raise ValueError('frozen revision mismatch')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', request['operation_id']):
            raise ValueError('invalid operation reference')
        if request['node'] not in {instance['node'] for instance in plan['instances']}:
            raise ValueError('host is outside frozen plan')
        result = execute_plan(plan, SystemdBackend(), args.state_dir, request['operation_id'],
                              node=request['node'], incident_id=request.get('incident_id'),
                              flow_run_id=request.get('flow_run_id'),
                              expected_generations=request.get('expected_generations'))
        atomic_json(args.result, result)
        # Detailed evidence stays in protected result files, not Ansible output.
        print(json.dumps({'status': result['status'], 'result_ref': args.result,
                          'revision': plan['revision'], 'simulation': False}))
        return 0 if result['status'] == 'success' else 1
    except Exception:
        print('Instance flow host execution refused or failed; inspect protected operation evidence', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
