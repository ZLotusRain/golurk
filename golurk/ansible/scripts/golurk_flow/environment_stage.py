"""Materialize frozen instance environments under their existing parent reservation."""
from __future__ import annotations

import grp
import json
import os
from pathlib import Path
import pwd
import subprocess
import sys
import tempfile

from .deployment_model import verify_deployment
from .legacy_guard import STATE_ROOT, _parent_stage, verify_environment_request
from .resources import host_gate
from flow_remote import verify_environment


def materialize(payload, state_root=STATE_ROOT):
    proof = payload['proof']
    plan = verify_deployment(proof['plan'])
    node = proof['node']
    if proof['stage_id'] != 'instances.environment' or node not in plan['hosts']:
        raise ValueError('environment_stage_scope_invalid')
    instances = [item for item in plan['flow_plan']['instances'] if item['node'] == node]
    if not instances:
        raise ValueError('environment_stage_instances_missing')
    prepared = []
    written = 0
    with host_gate(state_root, manage_reservation=True) as reservation:
        # Admit the entire selection before the first filesystem mutation.
        for instance in instances:
            values = payload['values'][instance['env_ref']]
            environment = {
                'target': instance['env_file'], 'state': 'present', 'values': values,
                'node': node, 'flow_stage': {'plan': plan['flow_plan'], 'instance_id': instance['instance_id']},
            }
            request = {'kind': 'environment', 'node': node,
                       'targets': [instance['env_file']], 'environment': environment}
            _parent_stage(proof, request, reservation, state_root)
            verify_environment_request(environment, state_root=state_root)
            verify_environment(instance)
            group_id = grp.getgrnam(instance['service_group']).gr_gid
            user_id = pwd.getpwnam(instance['service_user']).pw_uid
            prepared.append((instance, environment, group_id, user_id))
        for instance, environment, group_id, user_id in prepared:
            path = Path(instance['env_file'])
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                verify_environment(instance)
                descriptor, temporary = tempfile.mkstemp(prefix='.environment-', dir=path.parent)
                try:
                    with os.fdopen(descriptor, 'w') as stream:
                        os.fchown(stream.fileno(), os.geteuid(), group_id)
                        os.fchmod(stream.fileno(), 0o640)
                        for key, value in environment['values'].items():
                            stream.write(f"{key}='{value}'\n")
                        stream.flush()
                        os.fsync(stream.fileno())
                    # Exclusive publication preserves any concurrent existing file.
                    try:
                        os.link(temporary, path, follow_symlinks=False)
                        written += 1
                    except FileExistsError:
                        verify_environment(instance)
                finally:
                    os.unlink(temporary)
                directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            verify_environment_request(environment, state_root=state_root)
            verify_environment(instance)
            if user_id == os.geteuid():
                if not os.access(path, os.R_OK):
                    raise ValueError('environment_not_readable')
            else:
                subprocess.run(['/usr/sbin/runuser', '-u', instance['service_user'], '--',
                                '/usr/bin/test', '-r', str(path)], check=True, timeout=30,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return {'status': 'success', 'verified': len(prepared), 'written': written}


def main():
    try:
        result = materialize(json.load(sys.stdin))
        print(json.dumps(result, sort_keys=True))
        return 0
    except Exception:
        print('Environment batch unconfirmed; preserve the parent stage receipt.', file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
