"""Read-only compatibility check under the selected application interpreter.

Executed by absolute path with -I -B. Reuse packaging already supplied by the
interpreter, pip or its bundled ensurepip wheel; never install it on the host.
"""
from __future__ import annotations

import importlib
import json
from pathlib import Path
import platform
import sys
import sysconfig


def load_packaging():
    try:
        return importlib.import_module('packaging')
    except ImportError:
        pass
    try:
        package = importlib.import_module('pip._vendor.packaging')
    except ImportError:
        try:
            import ensurepip
            wheels = sorted((Path(ensurepip.__file__).parent / '_bundled').glob('pip-*.whl'))
            if len(wheels) != 1:
                raise ImportError('bundled checker unavailable')
            sys.path.insert(0, str(wheels[0]))
            package = importlib.import_module('pip._vendor.packaging')
        except (ImportError, OSError, TypeError):
            raise ImportError('compatibility checker unavailable') from None
    # Existing release validation imports packaging lazily. Its vendored copy
    # implements the same public APIs and is scoped to this short-lived probe.
    sys.modules['packaging'] = package
    return package


def runtime_target():
    value = {'implementation': sys.implementation.name,
             'python_version': '.'.join(map(str, sys.version_info[:2])),
             'python_full_version': platform.python_version(), 'sys_platform': sys.platform,
             'machine': platform.machine(), 'soabi': sysconfig.get_config_var('SOABI') or '',
             'platform_release': platform.release(), 'platform_version': platform.version()}
    if sys.platform == 'linux':
        value.update(dict(zip(('libc_name', 'libc_version'), platform.libc_ver())))
    if sys.platform == 'darwin':
        value['macos_version'] = platform.mac_ver()[0]
    return value


def main():
    package_paths = list(sys.path)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from golurk_flow.model import FlowError
    from golurk_flow.release_materials import verify_runtime_compatibility
    try:
        load_packaging()
        from packaging.markers import default_environment
        from packaging.tags import sys_tags
        dependency = json.load(sys.stdin)
        existing = None
        if 'existing_venv' in dependency:
            from golurk_flow.existing_environment import snapshot
            existing = snapshot(dependency['existing_venv'], package_paths,
                                wheelhouse_lock=dependency.get('wheelhouse_lock_data'),
                                requirements=dependency.get('requirements_data'))
        target = verify_runtime_compatibility(dependency, runtime_target(), default_environment(),
                                              [str(tag) for tag in sys_tags()])
    except ImportError:
        result = {'status': 'unknown', 'reason': 'dependency_compatibility_checker_unavailable'}
    except FlowError as exc:
        result = {'status': 'failed', 'reason': str(exc).split(':', 1)[0]}
    except (ValueError, TypeError, KeyError, OSError):
        result = {'status': 'unknown', 'reason': 'dependency_target_abi_not_verified'}
    else:
        result = {'status': 'verified', 'target': target}
        if existing is not None:
            result['existing_environment'] = existing
    print(json.dumps(result, sort_keys=True))
    return 0 if result['status'] == 'verified' else 2


if __name__ == '__main__':
    raise SystemExit(main())
