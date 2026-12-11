"""Bounded read-only Linux process evidence for a selected shared virtualenv."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import time


def inspect_usage(venv_dir, *, proc_root='/proc', max_processes=4096, max_bytes=64 * 1024 * 1024):
    venv = Path(venv_dir)
    if not venv.is_absolute() or '..' in venv.parts or str(venv) != venv_dir or venv_dir == '/':
        raise ValueError('usage_requires_absolute_venv')
    python = venv / 'bin/python'
    if not python.is_file():
        raise ValueError('usage_selected_python_missing')
    base = str(python.resolve(strict=True)); proc = Path(proc_root)
    if not 1 <= max_processes <= 4096 or not 1 <= max_bytes <= 64 * 1024 * 1024:
        raise ValueError('usage_limit_invalid')
    total = 0; examined = 0; incomplete = 0; rows = []; reasons = set()
    def read(path, limit):
        nonlocal total
        count = min(limit + 1, max_bytes - total)
        if count <= 0: raise ValueError('byte_budget_exhausted')
        with path.open('rb') as stream: raw = stream.read(count)
        total += len(raw)
        if len(raw) > limit or count < limit + 1 and len(raw) == count:
            raise ValueError('process_file_or_budget_limit')
        return raw
    def identity(path):
        raw = read(path / 'stat', 8192).decode()
        fields = raw[raw.rfind(')') + 2:].split()
        if not fields[19].isdigit() or not fields[1].isdigit():
            raise ValueError('process_generation_unavailable')
        return fields[19], int(fields[1])
    try: boot = (proc / 'sys/kernel/random/boot_id').read_text().strip()
    except OSError: boot = None; reasons.add('boot_identity_unavailable')
    selected = sorted((p for p in proc.iterdir() if p.name.isdigit()), key=lambda p: int(p.name))
    if len(selected) > max_processes: reasons.add('process_count_limit')
    for path in selected[:max_processes]:
        if total >= max_bytes: reasons.add('byte_budget_exhausted'); break
        examined += 1
        try:
            start, parent = identity(path)
            # Kernel threads have no userspace executable or argv; they cannot use a venv.
            argv_raw = read(path / 'cmdline', 262144)
            if not argv_raw: continue
            executable = os.readlink(path / 'exe').removesuffix(' (deleted)')
            argv = argv_raw.split(b'\0'); prefix = (venv_dir + '/').encode()
            argv_reference = any(value.startswith(prefix) for value in argv if value)
            shared_base = executable == base
            if not argv_reference and not shared_base: continue
            environment = read(path / 'environ', 262144).split(b'\0')
            declared = b'VIRTUAL_ENV=' + venv_dir.encode() in environment
            maps = read(path / 'maps', 1048576)
            loaded = any(len(parts := line.split(None, 5)) == 6 and parts[5].startswith(prefix)
                         for line in maps.splitlines())
            status = read(path / 'status', 65536)
            ids = {}
            for line in status.splitlines():
                key, _, value = line.partition(b':')
                if key in (b'Uid', b'Gid'):
                    values = value.split()
                    if len(values) != 4 or not all(v.isdigit() for v in values): raise ValueError('process_ids_unavailable')
                    ids[key.decode().lower()] = list(map(int, values))
            if set(ids) != {'uid', 'gid'}: raise ValueError('process_ids_unavailable')
            # A login session scope is not an independently managed service.
            # Unit names are hints until matched against the manager's own facts.
            control = {'status': 'unknown', 'service_unit_hints': [], 'session_scope_hints': [],
                       'cgroup_sha256': None, 'service_owner_verified': False}
            try:
                cgroup = read(path / 'cgroup', 65536)
                for line in cgroup.decode().splitlines():
                    group = line.split(':', 2)[2]
                    for part in group.split('/'):
                        if re.fullmatch(r'[A-Za-z0-9_.@-]{1,160}\.service', part):
                            control['service_unit_hints'].append(part)
                        elif re.fullmatch(r'session-[0-9]+\.scope', part):
                            control['session_scope_hints'].append(part)
                if read(path / 'cgroup', 65536) != cgroup:
                    raise ValueError('process_control_scope_changed')
                for key in ('service_unit_hints', 'session_scope_hints'):
                    control[key] = sorted(set(control[key]))
                control.update(status='observed', cgroup_sha256=hashlib.sha256(cgroup).hexdigest())
            except (OSError, ValueError, IndexError, UnicodeError):
                control.update(status='unknown', service_unit_hints=[], session_scope_hints=[])
                reasons.add('process_control_scope_unavailable_or_changed')
            if (identity(path) != (start, parent)
                    or os.readlink(path / 'exe').removesuffix(' (deleted)') != executable
                    or read(path / 'cmdline', 262144) != argv_raw):
                raise ValueError('process_generation_changed')
            evidence = {'argv_references_venv': argv_reference, 'virtual_env_declared': declared,
                        'loaded_mapping_in_venv': loaded, 'same_base_interpreter': shared_base}
            rows.append({'pid': int(path.name), 'parent_pid': parent, 'start_ticks': start, 'boot_id': boot,
                         'control_scope': control,
                         'command_sha256': hashlib.sha256(argv_raw).hexdigest(), **ids, 'evidence': evidence,
                         'classification': 'loaded_venv_mapping' if loaded else 'declared_venv' if argv_reference or declared
                                           else 'shared_interpreter_only'})
        except (OSError, ValueError, IndexError, UnicodeError):
            incomplete += 1; reasons.add('unreadable_changed_or_bounded_process')
    counts = {key: sum(row['classification'] == key for row in rows)
              for key in ('loaded_venv_mapping', 'declared_venv', 'shared_interpreter_only')}
    return {'api_version': 'golurk/venv-usage-observation/v1alpha1', 'observed_at_unix': time.time(),
            'venv_dir': venv_dir, 'resolved_python': base, 'status': 'partial' if reasons else 'observed',
            'processes_examined': examined, 'incomplete_processes': incomplete, 'bytes_read': total,
            'limits': {'max_processes': max_processes, 'max_bytes': max_bytes}, 'reasons': sorted(reasons),
            'counts': counts, 'processes': rows, 'execution_allowed': False, 'safe_to_update': None,
            'scope': 'point_in_time_process_evidence_not_complete_venv_ownership_or_quiescence',
            'notes': ['Declarations are not proof of loaded Python modules.',
                      'A shared base interpreter alone does not identify a virtualenv.',
                      'A mapped library proves that file was mapped, not complete package identity.',
                      'Cgroup membership and reparenting to PID 1 do not prove service ownership.',
                      'Pure-Python imports and future processes may be invisible; no automatic service stop.']}
