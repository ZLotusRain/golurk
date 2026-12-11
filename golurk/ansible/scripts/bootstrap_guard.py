#!/usr/bin/env python3
"""Bootstrap transport adapter: reuse the host reservation before initialization.

Control sources travel over the existing SSH stdin, never a downloaded runtime.
Only the reservation helper is elevated; bootstrap retains the invoking user.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile


class BootstrapRefusal(RuntimeError):
    pass


def invoke_guard(payload, request):
    sources = payload['guard_sources']
    code = ("import json,sys,types\n"
            "_resource_api=types.ModuleType('bootstrap_resources')\n"
            "exec(" + repr(sources['resources']) + ",_resource_api.__dict__)\n"
            "sys.stdin=open(sys.argv[1])\n"
            "exec(" + repr(sources['legacy_guard']) + ")\n")
    # sudo reads only its password from stdin; Python reads a private request
    # file, so cached/NOPASSWD sudo cannot consume or confuse the JSON stream.
    with tempfile.TemporaryDirectory(prefix='golurk-bootstrap-control-') as temporary:
        request_path = Path(temporary) / 'request.json'
        request_path.write_text(json.dumps(request))
        request_path.chmod(0o600)
        command = ['/usr/bin/python3', '-c', code, str(request_path)]
        password = payload.get('environment', {}).get('BOOTSTRAP_SUDO_PASSWORD', '')
        if os.geteuid() != 0:
            command = ['sudo', '-S', '-p', ''] + command if password else ['sudo', '-n'] + command
        try:
            result = subprocess.run(command, input=(password + '\n') if password else '',
                                    text=True, capture_output=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired):
            raise BootstrapRefusal('bootstrap_guard_unavailable') from None
        if result.returncode:
            raise BootstrapRefusal('bootstrap_admission_refused')
        try:
            return json.loads(result.stdout)
        except ValueError:
            raise BootstrapRefusal('bootstrap_guard_receipt_invalid') from None


def run_body(script, environment):
    return subprocess.run(['/bin/bash', '-s'], input=script, text=True,
                          env=os.environ | environment).returncode


def run_payload(payload, *, guard=invoke_guard, body=run_body):
    if sys.version_info < (3, 9):
        raise BootstrapRefusal('python_3_9_required_before_admission')
    if (not isinstance(payload, dict) or payload.get('version') != 'golurk/bootstrap-control/v1'
            or not isinstance(payload.get('script'), str)):
        raise BootstrapRefusal('invalid_bootstrap_control')
    inherited = payload.get('lease')
    if inherited:
        guard(payload, {'operation': 'bootstrap_borrow', 'lease': inherited, 'node': payload['node']})
        lease = inherited
    else:
        lease = guard(payload, {'operation': 'mutation_begin', 'kind': 'bootstrap',
                                'node': payload['node'], 'targets': payload['targets'], 'flow_stage': None})
    try:
        # Requirements are materialized only after the admission, in a private
        # control directory; bootstrap may remove its own copy after installing.
        with tempfile.TemporaryDirectory(prefix='golurk-bootstrap-input-') as temporary:
            script = payload['script']
            if payload.get('requirements') is not None:
                path = Path(temporary) / 'requirements.txt'
                path.write_text(payload['requirements'])
                path.chmod(0o600)
                script = script.replace('run_bootstrap\n',
                    'REMOTE_REQUIREMENTS=' + shlex.quote(str(path)) + '\nrun_bootstrap\n')
            status = body(script, payload.get('environment', {}))
        if status != 0:
            raise BootstrapRefusal('bootstrap_body_failed')
    except BaseException:
        try:
            guard(payload, {'operation': 'mutation_finish', 'lease': lease, 'status': 'unknown'})
        except Exception:
            pass  # A missing connection leaves the original reserved evidence.
        raise
    if not inherited:
        guard(payload, {'operation': 'mutation_finish', 'lease': lease, 'status': 'success'})
    return 0


def build_payload(args):
    root = Path(args.root)
    sources = root / 'ansible/scripts/golurk_flow'
    return {'version': 'golurk/bootstrap-control/v1', 'node': args.node,
            'targets': args.target, 'script': Path(args.script).read_text(),
            'requirements': Path(args.requirements).read_text() if args.requirements else None,
            'lease': json.loads(os.environ['GOLURK_BOOTSTRAP_LEASE']) if os.environ.get('GOLURK_BOOTSTRAP_LEASE') else None,
            'environment': {'BOOTSTRAP_SUDO_PASSWORD': os.environ.get('BOOTSTRAP_SUDO_PASSWORD', '')},
            'guard_sources': {name: (sources / (name + '.py')).read_text() for name in ('resources', 'legacy_guard')},
            'launcher_source': (root / 'ansible/scripts/bootstrap_guard.py').read_text()}


def main():
    if sys.version_info < (3, 9):
        print('Protected bootstrap requires system Python 3.9 or newer before admission.', file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='operation', required=True)
    build = sub.add_parser('build')
    for name in ('root', 'script', 'node'):
        build.add_argument('--' + name, required=True)
    build.add_argument('--target', action='append', required=True)
    build.add_argument('--requirements')
    execute = sub.add_parser('execute')
    execute.add_argument('payload')
    args = parser.parse_args()
    try:
        if args.operation == 'build':
            print(json.dumps(build_payload(args)))
            return 0
        return run_payload(json.loads(Path(args.payload).read_text()))
    except Exception:
        print('Bootstrap admission or execution failed; preserve its host reservation and inspect the evidence.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
