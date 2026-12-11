"""Finite controller-owned process groups, supervised through an exclusive FD lease.

The guardian never performs deployments itself. An unreaped anchor owns the child
PGID until cleanup has been observed, so a recycled PID is never a kill target.
Only this module's private pipe can authorize launch; no environment bypass exists.
"""
from __future__ import annotations

import base64
import hashlib
import shlex
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid

VERSION = 'golurk/transport-lifecycle/v1alpha1'
FILE = 'transport-lifecycle.json'
MAX_PACKET = 64 * 1024 * 1024
CLEANUP_SECONDS = 4


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _atomic(path, value):
    path = Path(path)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        os.chmod(temporary, 0o600)
        json.dump(value, handle, sort_keys=True)
        handle.write('\n')
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024 * 1024:
        raise ValueError('invalid lifecycle evidence')
    return json.loads(path.read_text())


def inspect_transport(run_dir, identity):
    """Read-only proof; absence, malformed state and identity mismatch stay unknown."""
    try:
        value = _read(Path(run_dir) / FILE)
        if (not isinstance(value, dict) or value.get('api_version') != VERSION
                or value.get('identity') != identity
                or not isinstance(value.get('token'), str)
                or len(value['token']) != 32):
            raise ValueError('lifecycle identity differs')
        if value.get('state') != 'closed' or value.get('cleanup_confirmed') is not True:
            return value | {'cleanup_confirmed': False}
        return value
    except (OSError, ValueError, TypeError):
        return {'api_version': VERSION, 'state': 'unknown', 'cleanup_confirmed': False,
                'reason': 'transport_lifecycle_not_verified'}


def _send(sock, value):
    payload = json.dumps(value, separators=(',', ':')).encode()
    sock.sendall(len(payload).to_bytes(8, 'big') + payload)


def _receive(sock):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            chunk = sock.recv(min(65536, size - len(data)))
            if not chunk:
                return None
            data.extend(chunk)
        return bytes(data)
    header = exact(8)
    if header is None:
        return None
    size = int.from_bytes(header, 'big')
    if size > MAX_PACKET:
        raise ValueError('private control message exceeds limit')
    content = exact(size)
    return json.loads(content) if content is not None else None


def _members(pgid):
    result = subprocess.run(['/bin/ps', '-axo', 'pid=,ppid=,pgid=,stat='],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=2, check=True)
    members = []
    for line in result.stdout.decode('ascii', 'strict').splitlines():
        parts = line.split()
        if len(parts) != 4:
            raise ValueError('process observation malformed')
        pid, ppid, group = map(int, parts[:3])
        if group == pgid and not parts[3].startswith('Z'):
            members.append(pid)
    return members


def _cleanup(anchor):
    """The anchor is not reaped before our final group observation."""
    pgid = anchor.pid
    try:
        os.killpg(pgid, signal.SIGTERM)
    except OSError:
        pass
    time.sleep(.2)
    try:
        os.killpg(pgid, signal.SIGKILL)
    except OSError:
        pass
    confirmed = False
    deadline = time.monotonic() + 2
    try:
        while time.monotonic() < deadline:
            if not _members(pgid):
                confirmed = True
                break
            time.sleep(.025)
    except (OSError, ValueError, subprocess.SubprocessError):
        confirmed = False
    # wait() only after signaling is finished; never signal a reaped PID/group.
    try:
        anchor.wait(timeout=1)
    except subprocess.TimeoutExpired:
        confirmed = False
    return confirmed


def _anchor(fd):
    lease = socket.socket(fileno=fd)
    request = _receive(lease)
    if request is None:
        return
    # Only the anchor ignores TERM; exec resets caught dispositions in its child.
    signal.signal(signal.SIGTERM, lambda *_: None)
    signal.signal(signal.SIGINT, lambda *_: None)
    output = (os.fdopen(request['capture_fd'], 'w+b', buffering=0)
              if request.get('capture_fd') is not None else
              tempfile.TemporaryFile() if request['capture'] else None)
    try:
        try:
            process = subprocess.Popen(request['command'], cwd=request['cwd'], env=request['environment'],
                                       stdin=subprocess.DEVNULL, stdout=output or subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, close_fds=True)
            _send(lease, {'event': 'started', 'pid': process.pid})
            returncode = process.wait()
            captured = None
            if output is not None:
                output.seek(0)
                content = output.read(32 * 1024 * 1024 + 1)
                if len(content) > 32 * 1024 * 1024:
                    _send(lease, {'event': 'completed', 'returncode': None, 'reason': 'capture_limit_exceeded'})
                else:
                    captured = base64.b64encode(content).decode('ascii')
                    _send(lease, {'event': 'completed', 'returncode': returncode, 'stdout': captured})
            else:
                _send(lease, {'event': 'completed', 'returncode': returncode})
        except OSError:
            _send(lease, {'event': 'completed', 'returncode': None, 'reason': 'command_start_failed'})
        # Even after normal completion hold the PGID identity until guardian cleanup.
        while lease.recv(1):
            pass
    finally:
        if output:
            output.close()
        lease.close()


def _guardian(fd, directory):
    lease = socket.socket(fileno=fd)
    path = Path(directory) / FILE
    record = _read(path)
    anchor = None
    child = None
    result = None
    reason = 'controller_lease_closed_before_launch'
    interrupted = True
    signal.signal(signal.SIGTERM, lambda *_: None)
    signal.signal(signal.SIGINT, lambda *_: None)
    try:
        request = _receive(lease)
        if request is None or request.get('token') != record['token']:
            return
        # If cancellation/EOF is already queued, do not launch any command.
        if select.select([lease], [], [], 0)[0]:
            return
        parent, child = socket.socketpair()
        anchor = subprocess.Popen([sys.executable, '-I', str(Path(__file__).resolve()), '--anchor', str(child.fileno())],
                                  pass_fds=((child.fileno(), request['capture_fd'])
                                            if request.get('capture_fd') is not None else (child.fileno(),)),
                                  close_fds=True, start_new_session=True,
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        child.close()
        child = parent
        _send(child, request)
        record.update(state='running', anchor_pid=anchor.pid, guardian_pid=os.getpid(), started_at=_now())
        _atomic(path, record)
        deadline = time.monotonic() + request['timeout']
        reason = 'transport_timeout'
        while time.monotonic() < deadline:
            ready = select.select([lease, child], [], [], min(.05, max(0, deadline-time.monotonic())))[0]
            if lease in ready:
                # Any controller packet is cancellation; EOF also revokes ownership.
                lease.recv(65536)
                reason = 'controller_lease_revoked'
                break
            if child in ready:
                message = _receive(child)
                if message is None:
                    reason = 'anchor_exited_without_completion'
                    break
                if message.get('event') == 'completed':
                    result = message
                    interrupted = message.get('returncode') is None
                    reason = message.get('reason', 'command_completed')
                    break
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        reason = 'guardian_boundary_unavailable'
    finally:
        record.update(state='stopping', interrupted=interrupted, reason=reason)
        try:
            _atomic(path, record)
        except (OSError, ValueError):
            pass  # Persistence failure must not prevent owned process cleanup.
        confirmed = _cleanup(anchor) if anchor is not None else True
        record.update(state='closed' if confirmed else 'unknown', cleanup_confirmed=confirmed,
                      returncode=result.get('returncode') if result else None, finished_at=_now())
        if not confirmed:
            record['reason'] = 'owned_process_cleanup_not_confirmed'
        try:
            _atomic(path, record)
            try:
                _send(lease, {'record': record, 'stdout': result.get('stdout') if result else None})
            except OSError:
                pass
        except (OSError, ValueError):
            pass  # Missing terminal proof remains unknown at the collection gate.
        if child is not None:
            child.close()
        lease.close()


SSH_OPTIONS = ['-o', 'ControlMaster=no', '-o', 'ControlPersist=no', '-o', 'ControlPath=none']


def owned_ssh_tools():
    """Immutable private shims preserve connection argv and forbid local masters.

    Stable content-addressed paths are required: Ansible includes the effective
    executable in the frozen connection identity. This cache contains no secrets,
    run state or permissions to execute a deployment.
    """
    descriptors = {}
    for name in ('ssh', 'scp', 'sftp'):
        binary = Path('/usr/bin') / name
        if not binary.is_absolute() or not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError('controlled system SSH tool is unavailable')
        resolved = binary.resolve(strict=True)
        text = '#!/bin/sh\nexec ' + ' '.join(shlex.quote(value) for value in [str(resolved), *SSH_OPTIONS]) + ' "$@"\n'
        descriptors[name] = {'executable': str(resolved),
                             'executable_sha256': hashlib.sha256(resolved.read_bytes()).hexdigest(),
                             'wrapper_sha256': hashlib.sha256(text.encode()).hexdigest(), 'source': text}
    policy = {'mode': 'owned_ssh_no_persistent_master/v1', 'options': SSH_OPTIONS,
              'tools': {name: {key: value for key, value in item.items() if key != 'source'}
                        for name, item in descriptors.items()}}
    checksum = hashlib.sha256(json.dumps(policy, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    base = Path(tempfile.gettempdir()).resolve() / ('golurk-owned-ssh-' + str(os.getuid()))
    directory = base / checksum
    if any(parent.is_symlink() for parent in (base, *base.parents)):
        raise ValueError('SSH shim parent is a symlink')
    for parent in (base, directory):
        try:
            parent.mkdir(mode=0o700)
        except FileExistsError:
            pass
        if (parent.is_symlink() or not parent.is_dir() or parent.stat().st_uid != os.getuid()
                or parent.stat().st_mode & 0o777 != 0o700):
            raise ValueError('SSH shim directory is not exclusively owned')
    for name, item in descriptors.items():
        path = directory / name
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o500)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, 'wb') as handle:
                handle.write(item['source'].encode())
                handle.flush()
                os.fsync(handle.fileno())
        if (path.is_symlink() or not path.is_file() or path.stat().st_uid != os.getuid()
                or path.stat().st_mode & 0o777 != 0o500
                or hashlib.sha256(path.read_bytes()).hexdigest() != item['wrapper_sha256']
                or path.resolve() == Path(item['executable'])):
            raise ValueError('SSH shim bytes or ownership differ')
        policy['tools'][name]['wrapper'] = str(path)
    return policy


def run_ansible_owned(command, environment, cwd, timeout, **options):
    """Only controller-built Ansible commands use this fixed connection policy."""
    policy = owned_ssh_tools()
    variables = {'ansible_' + name + '_executable': item['wrapper']
                 for name, item in policy['tools'].items()}
    # Ansible merges extra-vars left-to-right; this final block overrides
    # inventory/plugin/settings executables without altering -F/ProxyJump argv.
    controlled = [*command, '--extra-vars', json.dumps(variables, sort_keys=True)]
    return run_owned(controlled, environment, cwd, timeout, policy=policy, **options)


def run_owned(command, environment, cwd, timeout, *, lifecycle_dir=None, identity=None, capture=False, policy=None):
    """Start one guardian, retain the sole lease, and return only verified cleanup.

    The detached guardian owns the anchor before user code starts, including the
    Popen-return window. Parent SIGKILL closes the FD without relying on handlers.
    Signal handling is scoped to this call and restored before return.
    """
    if threading.current_thread() is not threading.main_thread():
        raise ValueError('owned process transport requires the controller main thread')
    temporary = tempfile.TemporaryDirectory(prefix='golurk-owned-transport-') if lifecycle_dir is None else None
    directory = Path(temporary.name if temporary else lifecycle_dir)
    path = directory / FILE
    if directory.is_symlink() or not directory.is_dir() or path.exists() or path.is_symlink():
        if temporary:
            temporary.cleanup()
        raise ValueError('transport lifecycle identity already exists or is unsafe')
    token = uuid.uuid4().hex
    record = {'api_version': VERSION, 'identity': identity, 'token': token,
              'state': 'starting', 'cleanup_confirmed': False, 'created_at': _now(),
              'controller_pid': os.getpid(), 'reason': 'guardian_not_started',
              'local_transport_policy': policy}
    _atomic(path, record)
    parent, child = socket.socketpair()
    guardian = None
    capture_fd = None
    stopped = False
    handlers = {}
    def on_stop(*_):
        nonlocal stopped
        stopped = True
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        handlers[signum] = signal.signal(signum, on_stop)
    try:
        if capture and lifecycle_dir is not None:
            capture_fd = os.open(directory / 'transport-output.private.log',
                                 os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
        guardian = subprocess.Popen([sys.executable, '-I', str(Path(__file__).resolve()), '--guardian',
                                     str(child.fileno()), str(directory)],
                                    pass_fds=((child.fileno(), capture_fd) if capture_fd is not None else (child.fileno(),)),
                                    close_fds=True, start_new_session=True, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        child.close()
        request = {'token': token, 'command': list(command), 'environment': dict(environment),
                   'cwd': str(cwd), 'timeout': timeout, 'capture': capture, 'capture_fd': capture_fd}
        if not stopped:
            _send(parent, request)
        else:
            parent.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + timeout + CLEANUP_SECONDS + 3
        revoked = stopped
        while time.monotonic() < deadline:
            if stopped and not revoked:
                parent.shutdown(socket.SHUT_WR)
                revoked = True
                deadline = min(deadline, time.monotonic() + CLEANUP_SECONDS + 2)
            if select.select([parent], [], [], .05)[0]:
                message = _receive(parent)
                if message:
                    proof = inspect_transport(directory, identity)
                    good = proof.get('cleanup_confirmed') is True
                    return {'returncode': proof.get('returncode'),
                            'interrupted': stopped or proof.get('interrupted', True) or not good,
                            'cleanup_confirmed': good, 'proof': proof,
                            'stdout': (os.pread(capture_fd, 32 * 1024 * 1024, 0) if capture_fd is not None
                                       else base64.b64decode(message.get('stdout') or ''))}
                break
        return {'returncode': None, 'interrupted': True, 'cleanup_confirmed': False,
                'proof': inspect_transport(directory, identity),
                'stdout': os.pread(capture_fd, 32 * 1024 * 1024, 0) if capture_fd is not None else b''}
    except (OSError, ValueError, subprocess.SubprocessError):
        return {'returncode': None, 'interrupted': True, 'cleanup_confirmed': False,
                'proof': inspect_transport(directory, identity),
                'stdout': os.pread(capture_fd, 32 * 1024 * 1024, 0) if capture_fd is not None else b''}
    finally:
        parent.close()
        child.close()
        if capture_fd is not None:
            os.close(capture_fd)
        if guardian is not None:
            try:
                guardian.wait(timeout=CLEANUP_SECONDS + 2)
            except subprocess.TimeoutExpired:
                pass  # Never kill the only remaining cleanup owner.
        for signum, previous in handlers.items():
            signal.signal(signum, previous)
        # Unknown guardian state remains available for diagnostics; do not remove
        # its path while a delayed guardian may still need to record cleanup.
        if temporary:
            if inspect_transport(directory, identity).get('cleanup_confirmed'):
                temporary.cleanup()
            else:
                temporary._finalizer.detach()


if __name__ == '__main__':
    if len(sys.argv) == 4 and sys.argv[1] == '--guardian':
        _guardian(int(sys.argv[2]), sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == '--anchor':
        _anchor(int(sys.argv[2]))
    else:
        raise SystemExit(2)
