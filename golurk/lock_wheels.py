"""Freeze a supplied wheel closure for this interpreter; never resolve or install."""
from pathlib import Path
import argparse
import json
import subprocess
import sys


def main(argv):
    from packaging.markers import default_environment
    from packaging.tags import sys_tags
    from golurk_flow.model import FlowError, digest
    from golurk_flow.release_materials import (GENERIC_LOCK_VERSION, TARGET_PROBE, generic_source_roots,
        requirements_text, sha, validate_lock, wheel_record)
    parser = argparse.ArgumentParser(prog='golurk lock-wheels')
    parser.add_argument('--wheelhouse', required=True, type=Path)
    parser.add_argument('--source', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error('output exists; refusing to overwrite')
    paths = sorted(args.wheelhouse.iterdir())
    if not paths or any(not p.is_file() or p.is_symlink() or p.suffix != '.whl' for p in paths):
        parser.error('wheelhouse must contain only regular wheels')
    data = {p.name: p.read_bytes() for p in paths}
    source = args.source.read_bytes()
    records = [wheel_record(name, raw) for name, raw in data.items()]
    lock = {'api_version': GENERIC_LOCK_VERSION,
            'target': json.loads(subprocess.check_output([sys.executable, '-I', '-B', '-c', TARGET_PROBE])),
            'marker_environment': default_environment(), 'supported_tags': [str(tag) for tag in sys_tags()],
            'roots': generic_source_roots(source.decode()), 'wheels': records,
            'source_requirements': {'path': 'requirements.in', 'sha256': sha(source)}}
    lock['artifact_digest'] = digest(lock)
    payload = {'wheelhouse/' + name: raw for name, raw in data.items()}
    payload.update({'requirements.in': source, 'requirements.lock': requirements_text(records).encode()})
    try:
        validate_lock(lock, payload.__getitem__, 'wheelhouse', 'requirements.lock')
    except FlowError as error:
        parser.error(str(error))
    args.output.mkdir(parents=True, mode=0o700)
    for name, raw in payload.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    (args.output / 'wheelhouse-lock.json').write_text(json.dumps(lock, indent=2) + '\n')
    print(json.dumps({'output': str(args.output.absolute()), 'artifact_digest': lock['artifact_digest'],
                      'target': lock['target'], 'distributions': len(records)}))
    return 0
