"""Finite host deployment stages, reusing Flow and Ansible side-effect boundaries.

Receipts describe one synchronous operation. They do not schedule retries,
recover lost workers, steal reservations, or run arbitrary install commands.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess

from .executor import (STATE_VERSION, _matches, _safe_observation, _valid_baseline,
                       atomic_json, digest, execute_plan, timestamp)
from .resources import (dependency_paths, ResourceRefusal, host_gate, live_consumers, paths_overlap,
                        registered_resources, safe_absolute_path)


RESULT_VERSION = "golurk/deployment-result/v1alpha1"
DEPENDENCY_RECEIPT = ".golurk-release.json"
SAFE_REFERENCE = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
SHA = re.compile(r"[a-f0-9]{64}\Z")
TERMINAL = {"success", "skipped", "failed"}
GOOD = {"success", "skipped"}


def file_digest(path):
    checksum = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(block)
    return checksum.hexdigest()


def _manifest(project):
    manifest = project.get("manifest")
    if not isinstance(manifest, dict) or not manifest:
        raise ResourceRefusal("release_manifest_invalid", "failed")
    for relative, checksum in manifest.items():
        parts = PurePosixPath(relative)
        if (parts.is_absolute() or str(parts) != relative or ".." in parts.parts
                or parts.parts[0] in {".venv", DEPENDENCY_RECEIPT}
                or any(char in relative for char in "\x00\r\n\\")
                or not isinstance(checksum, str) or not SHA.fullmatch(checksum)):
            raise ResourceRefusal("release_manifest_invalid", "failed")
    return manifest


def inspect_release(project, *, allow_empty=False):
    """Compare the complete source tree, not only a selected startup script."""
    path = safe_absolute_path(project["remote_path"])
    manifest = _manifest(project)
    if not path.exists():
        if allow_empty:
            return "empty"
        raise ResourceRefusal("deployed_release_missing", "failed")
    if not path.is_dir():
        raise ResourceRefusal("release_path_not_directory", "failed")
    files = {}
    directories = set()
    allowed_dirs = {str(parent) for relative in manifest for parent in PurePosixPath(relative).parents}
    for current, dirs, names in os.walk(path, followlinks=False):
        base = Path(current)
        if base == path and ".venv" in dirs:
            if (path / ".venv").is_symlink():
                raise ResourceRefusal("release_dependency_path_unsafe", "failed")
            dirs.remove(".venv")
        for name in dirs:
            item = base / name
            if item.is_symlink():
                raise ResourceRefusal("release_contains_symlink", "failed")
            relative = item.relative_to(path).as_posix()
            directories.add(relative)
            if relative not in allowed_dirs:
                raise ResourceRefusal("release_contains_unknown_directory", "failed")
        for name in names:
            item = base / name
            if item.is_symlink() or not item.is_file():
                raise ResourceRefusal("release_contains_nonregular_file", "failed")
            relative = item.relative_to(path).as_posix()
            if relative == DEPENDENCY_RECEIPT:
                continue
            if relative not in manifest:
                raise ResourceRefusal("release_contains_unknown_file", "failed")
            files[relative] = file_digest(item)
    if not files and not directories and not list(path.iterdir()) and allow_empty:
        return "empty"
    if files != manifest:
        raise ResourceRefusal("deployed_release_drift", "failed")
    return "verified"


def _venv_manifest(path):
    """Freeze installed files; symlinks may only resolve inside this venv."""
    path = safe_absolute_path(str(path))
    if not path.is_dir():
        raise ResourceRefusal("dependency_environment_missing", "failed")
    executable = path / "bin/python"
    configuration = path / "pyvenv.cfg"
    if (not executable.is_file() or not executable.stat().st_mode & 0o111
            or configuration.is_symlink() or not configuration.is_file()):
        raise ResourceRefusal("dependency_environment_incomplete", "failed")
    result = {}
    for current, dirs, files in os.walk(path, followlinks=False):
        for name in list(dirs) + files:
            item = Path(current) / name
            relative = item.relative_to(path).as_posix()
            if item.is_symlink():
                target = item.resolve(strict=True)
                if path != target and path not in target.parents:
                    raise ResourceRefusal("dependency_symlink_escapes_release", "failed")
                result[relative] = {"link": os.readlink(item)}
                if name in dirs:
                    dirs.remove(name)
            elif item.is_file():
                result[relative] = {"sha256": file_digest(item), "executable": bool(item.stat().st_mode & 0o111)}
            elif not item.is_dir():
                raise ResourceRefusal("dependency_contains_nonregular_file", "failed")
    return result


def _dependency_identity(project):
    return digest({"manifest": project["manifest"], "archive_sha256": project["archive_sha256"],
                   "remote_path": project["remote_path"], "dependency": project["dependency"]})


def verify_dependency(project, runtime=None):
    from .existing_environment import runtime_checks_enabled
    root = safe_absolute_path(project["remote_path"])
    dependency = project["dependency"]
    receipt_path = root / DEPENDENCY_RECEIPT
    if dependency["action"] == "none":
        if (root / ".venv").exists() or receipt_path.exists():
            raise ResourceRefusal("unexpected_dependency_artifacts", "failed")
        return {"status": "not_required"}
    if receipt_path.is_symlink() or not receipt_path.is_file():
        raise ResourceRefusal("dependency_receipt_missing", "failed")
    try:
        receipt = json.loads(receipt_path.read_text())
    except (OSError, ValueError):
        raise ResourceRefusal("dependency_receipt_invalid", "failed") from None
    if not runtime_checks_enabled(dependency):
        if (receipt.get('api_version') != 'golurk/dependency-receipt/v1alpha1'
                or receipt.get('identity') != _dependency_identity(project)
                or receipt.get('runtime_verification') != 'skipped'):
            raise ResourceRefusal('dependency_receipt_drift', 'failed')
        return {'status': 'verified', 'receipt_ref': str(receipt_path), 'receipt_digest': file_digest(receipt_path),
                'venv_dir': dependency['venv_dir'], 'python': dependency['venv_dir'] + '/bin/python',
                'verify_runtime': False, 'runtime_verification': 'skipped',
                **{key: dependency[key] for key in ('installer', 'uv_executable') if key in dependency}}
    if dependency['action'] == 'python.existing':
        from .existing_environment import probe, differences
        runtime = runtime or probe(dependency)
        if (receipt.get('api_version') != 'golurk/dependency-receipt/v1alpha1'
                or receipt.get('identity') != _dependency_identity(project)
                or receipt.get('existing_environment') != runtime
                or not differences(dependency, runtime)['compatible']):
            raise ResourceRefusal('existing_venv_receipt_drift', 'failed')
        return {'status': 'verified', 'receipt_ref': str(receipt_path), 'receipt_digest': file_digest(receipt_path),
                'venv_dir': dependency['venv_dir'], 'python': dependency['python'],
                'environment_snapshot_digest': runtime['snapshot_digest'],
                **{key: dependency[key] for key in ('installer', 'uv_executable') if key in dependency}}
    python = Path(dependency["python"])
    if (receipt.get("api_version") != "golurk/dependency-receipt/v1alpha1"
            or receipt.get("identity") != _dependency_identity(project)
            or not python.is_file() or receipt.get("base_python_digest") != file_digest(python)
            or receipt.get("venv_manifest") != _venv_manifest(Path(dependency["venv_dir"]))):
        raise ResourceRefusal("dependency_receipt_drift", "failed")
    return {"status": "verified", "receipt_ref": str(receipt_path),
            "receipt_digest": file_digest(receipt_path)}


def _requirements(project):
    dependency = project["dependency"]
    relative = dependency.get("requirements")
    if (relative not in project["manifest"]
            or dependency.get("requirements_digest") != project["manifest"][relative]):
        raise ResourceRefusal("dependency_requirements_not_frozen", "failed")
    path = Path(project["remote_path"]) / relative
    if not path.is_file() or file_digest(path) != dependency["requirements_digest"]:
        raise ResourceRefusal("dependency_requirements_drift", "failed")
    # Share the controller's small lockfile grammar; no arbitrary pip options.
    from .deployment_model import validate_requirements, requirements_packages
    try:
        entries = validate_requirements(path.read_text(), dependency.get('mode', 'locked'))
        if dependency.get('mode') == 'requirements':
            entries = requirements_packages(entries, lambda name: (Path(project['remote_path']) / name).read_bytes())
            if entries != dependency['requirements_data']:
                raise ValueError('requirements metadata drift')
    except ValueError:
        raise ResourceRefusal("dependency_lockfile_not_supported", "failed") from None
    return path


def _wheelhouse_materials(project):
    dependency = project['dependency']
    if 'wheelhouse' not in dependency:
        return
    from .release_materials import verify_frozen_wheelhouse
    try:
        lock = verify_frozen_wheelhouse(dependency, project['manifest'])
        path = Path(project['remote_path']) / dependency['wheelhouse_lock']
        if (file_digest(path) != dependency['wheelhouse_lock_digest']
                or json.loads(path.read_text()) != lock):
            raise ValueError()
    except (ValueError, OSError, KeyError, TypeError):
        raise ResourceRefusal('wheelhouse_materials_drift', 'failed') from None


def _environment_check(instances):
    from .systemd import _read_environment_file
    for instance in instances:
        path = safe_absolute_path(instance["env_file"])
        if not path.is_file():
            raise ResourceRefusal("deployed_environment_missing", "failed")
        values = _read_environment_file(path)
        if sorted(values) != sorted(instance["env_keys"]) or digest(values) != instance["env_digest"]:
            raise ResourceRefusal("deployed_environment_drift", "failed")


class DeploymentExecutor:
    def __init__(self, state_dir, *, backend=None, run_command=None, consumer_probe=None,
                 flow_executor=execute_plan, environment_verifier=None, service_runtime=None):
        self.state_dir = Path(state_dir)
        self.backend = backend
        self.run_command = run_command or subprocess.run
        self.consumer_probe = consumer_probe
        self.flow_executor = flow_executor
        self.environment_verifier = environment_verifier
        self.service_runtime = service_runtime

    def _dependency_target(self, project):
        from .existing_environment import runtime_checks_enabled
        if not runtime_checks_enabled(project['dependency']):
            return {'status': 'skipped', 'reason': 'runtime_verification_disabled'}
        from .model import FlowError
        from .release_materials import probe_dependency_target
        try:
            return probe_dependency_target(project['dependency'], self.run_command)
        except FlowError as exc:
            reason = str(exc)
            status = 'unknown' if reason == 'dependency_compatibility_checker_unavailable' else 'failed'
            raise ResourceRefusal(reason, status) from None
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            raise ResourceRefusal('dependency_target_abi_not_verified', 'failed') from None

    def _path(self, request):
        return self.state_dir / "deployments" / (digest(request["flow_run_id"]) + ".json")

    def _identity(self, request):
        for key in ("flow_run_id", "operation_id", "node"):
            if not isinstance(request.get(key), str) or not SAFE_REFERENCE.fullmatch(request[key]):
                raise ResourceRefusal("invalid_operation_reference", "failed")
        if request.get("incident_id") is not None and not SAFE_REFERENCE.fullmatch(str(request["incident_id"])):
            raise ResourceRefusal("invalid_incident_reference", "failed")

    def _load(self, request, reservation, *, require_owner=True):
        path = self._path(request)
        if path.is_symlink() or not path.is_file():
            raise ResourceRefusal("deployment_receipt_missing")
        record = json.loads(path.read_text())
        if (record.get("flow_run_id") != request["flow_run_id"]
                or record.get("operation_job_id") != request["operation_id"]
                or record.get("incident_id") != request.get("incident_id")
                or record.get("node") != request["node"]
                or record.get("revision") != request["plan"]["revision"]):
            raise ResourceRefusal("deployment_operation_identity_mismatch")
        if require_owner and (not reservation or reservation["status"] == "released"
                              or reservation["flow_run_id"] != request["flow_run_id"]
                              or reservation.get("revision") != record["revision"]):
            raise ResourceRefusal("deployment_reservation_not_owned")
        return record

    def _save(self, record):
        now = timestamp()
        for stage_id, stage in record["stages"].items():
            stage.setdefault("evidence_ref", record["evidence_ref"] + "#/stages/" + stage_id)
            if stage["status"] in TERMINAL:
                stage.setdefault("started_at", stage.get("finished_at", now))
                stage.setdefault("finished_at", now)
                if stage["status"] == "skipped":
                    stage.setdefault("decision_at", stage["started_at"])
        statuses = {stage["status"] for stage in record["stages"].values()}
        record["status"] = ("unknown" if "unknown" in statuses else "failed" if "failed" in statuses
                            else "success" if statuses <= GOOD else "running")
        record["updated_at"] = timestamp()
        atomic_json(record["evidence_ref"], record)

    @staticmethod
    def _response(record, status="success", stage_status=None, reason=None):
        value = copy.deepcopy(record)
        value["response"] = {"status": status, "stage_status": stage_status, "reason": reason}
        return value

    def _refusal(self, request, exc):
        # Never overwrite an existing receipt or a different owner's evidence.
        persist = request.get("command") != "query"
        try:
            if not persist and not self.state_dir.exists():
                return self._refused_record(request, exc, self._path(request))
            with host_gate(self.state_dir, manage_reservation=True) as reservation:
                if self._path(request).exists():
                    record = self._load(request, reservation, require_owner=False)
                    return self._response(record, exc.status, "blocked", exc.reason)
                record = self._refused_record(request, exc, self._path(request))
                if persist:
                    atomic_json(record["evidence_ref"], record)
                return record
        except Exception:
            # The gate may be held by a live process: never overwrite its main
            # receipt. An independently named refusal still preserves evidence.
            path = self.state_dir / "deployments" / "refused" / (digest([
                request.get("flow_run_id"), request.get("operation_id"),
                request.get("plan", {}).get("revision"), exc.reason]) + ".json")
            record = self._refused_record(request, exc, path)
            if persist:
                atomic_json(path, record)
            return record

    @staticmethod
    def _refused_record(request, exc, path):
        plan = request.get("plan", {})
        specs = plan.get("hosts", {}).get(request.get("node"), {}).get("stages", [])
        now = timestamp()
        return {"api_version": RESULT_VERSION, "status": exc.status,
                "flow_run_id": request.get("flow_run_id"), "operation_job_id": request.get("operation_id"),
                "incident_id": request.get("incident_id"),
                "node": request.get("node"), "environment": plan.get("environment"),
                "revision": plan.get("revision"), "simulation": bool(plan.get("simulation")),
                "started_at": now, "finished_at": now, "evidence_ref": str(path),
                "stages": {item["id"]: {"status": exc.status if item["id"] == "host.prepare" else "skipped",
                                         "scope": item["scope"],
                                         "decision_at": now, "started_at": now,
                                         **({"finished_at": now} if item["id"] != "host.prepare" or exc.status != "unknown" else {}),
                                         "evidence_ref": str(path) + "#/stages/" + item["id"],
                                         "reason": exc.reason if item["id"] == "host.prepare" else "host_preflight_not_accepted",
                                         **({'evidence': exc.evidence} if item['id'] == 'host.prepare' and hasattr(exc, 'evidence') else {})}
                           for item in specs},
                "response": {"status": exc.status, "stage_status": "blocked", "reason": exc.reason}}

    def execute(self, request):
        try:
            self._identity(request)
            command = request.get("command")
            from .deployment_model import verify_deployment
            try:
                verify_deployment(request["plan"])
            except (ValueError, KeyError, TypeError):
                raise ResourceRefusal("frozen_plan_validation_failed", "failed") from None
            if (self.backend is not None
                    and bool(getattr(self.backend, "simulation", False)) != request["plan"]["simulation"]):
                raise ResourceRefusal("simulation_boundary_mismatch", "failed")
            if self.environment_verifier is not None and not request["plan"]["simulation"]:
                raise ResourceRefusal("formal_environment_verifier_override_forbidden", "failed")
            if request["node"] not in request["plan"]["hosts"]:
                raise ResourceRefusal("host_outside_frozen_plan", "failed")
            if request.get("expected_revision", request["plan"]["revision"]) != request["plan"]["revision"]:
                raise ResourceRefusal("frozen_revision_mismatch", "failed")
            if command == "query":
                if not self.state_dir.exists():
                    raise ResourceRefusal("deployment_receipt_missing")
                with host_gate(self.state_dir, manage_reservation=True) as reservation:
                    record = self._load(request, reservation, require_owner=False)
                    result = self._response(record, record["status"], "observed", "read_only_reconciliation")
                    result["reservation"] = reservation
                    result["reconciliation"] = self._reconcile(request)
                    from .sync_reconciliation import inspect_sync
                    result["reconciliation"]["sync_recovery"] = inspect_sync(self, request, record, reservation)
                    from .service_replacement_recovery import inspect_replacement
                    result["reconciliation"]["replacement_recovery"] = inspect_replacement(self, request, record, reservation)
                    from .sync_recovery import completed_recovery, summary
                    recovered = completed_recovery(self.state_dir, request["flow_run_id"])
                    if recovered:
                        result["reconciliation"]["sync_recovery_receipt"] = summary(recovered)
                    return result
            if command == "begin":
                return self._begin(request)
            if command == "dependencies":
                return self._dependencies(request)
            if command == "verify":
                return self._verify(request)
            if command == "flow":
                return self._flow(request)
            if command == "service":
                return self._service(request)
            with host_gate(self.state_dir, manage_reservation=True) as reservation:
                record = self._load(request, reservation)
                if command == "stage-begin":
                    return self._stage_begin(request, record, request["stage_id"], external=True)
                if command == "stage-finish":
                    return self._stage_finish(request, record)
                if command == "finalize":
                    return self._finalize(request, record, reservation)
                raise ResourceRefusal("unsupported_deployment_command", "failed")
        except ResourceRefusal as exc:
            return self._refusal(request, exc)
        except Exception:
            # A lost fsync, subprocess boundary or parser failure is not proof
            # that a side effect did not happen. Preserve reservation/receipts.
            return self._refusal(request, ResourceRefusal("deployment_boundary_unconfirmed"))

    def _projects(self, request):
        return request["plan"]["hosts"][request["node"]]["projects"]

    def _instances(self, request):
        return [item for item in (request["plan"].get("flow_plan") or {}).get("instances", [])
                if item["node"] == request["node"]]

    def _services(self, request):
        return request["plan"]["hosts"][request["node"]].get("services", [])

    def _service_adapter(self):
        if self.service_runtime is None:
            from .managed_service_runtime import ManagedServiceRuntime
            self.service_runtime = ManagedServiceRuntime(self.state_dir)
        return self.service_runtime

    def _service(self, request):
        from .managed_services import service_stage, validate_service_evidence
        selected = [item for item in self._services(request) if item['name'] == request.get('service_name')]
        if len(selected) != 1 or 'service_operation' in request:
            raise ResourceRefusal('service_outside_frozen_plan', 'failed')
        service, = selected
        stage_id = service_stage(service)
        # Hold the same host flock through the real side effect and its receipt.
        # The durable reservation covers gaps between separate Ansible tasks.
        with host_gate(self.state_dir, manage_reservation=True) as reservation:
            record = self._load(request, reservation)
            response = self._stage_begin(request, record, stage_id)
            if response['response']['stage_status'] != 'ready':
                return response
            try:
                runtime = self._service_adapter()
                bound = runtime.preflight(service)
                if service['operation'] != 'stop':
                    project, = [item for item in self._projects(request) if item['name'] == service['project']]
                    inspect_release(project)
                    self._verify_dependency(project)
                evidence = validate_service_evidence(bound, runtime.apply(service))
                return self._complete(record, stage_id, 'success', 'managed_service_state_verified',
                                      evidence={'service': evidence})
            except ResourceRefusal as exc:
                return self._complete(record, stage_id, exc.status, exc.reason)
            except Exception:
                return self._complete(record, stage_id, 'unknown', 'managed_service_boundary_unconfirmed')

    def _check_environment(self, request, instances=None):
        instances = self._instances(request) if instances is None else instances
        if self.environment_verifier is not None:
            result = self.environment_verifier(instances)
            if result is not True:
                raise ResourceRefusal("simulation_environment_fixture_unverified", "failed")
        else:
            _environment_check(instances)

    def _check_runtime(self, request):
        evidence = []
        for instance in self._instances(request):
            path = self.state_dir / "instances" / (digest(instance["instance_id"]) + ".json")
            try:
                state = json.loads(path.read_text())
                trusted = state.get("trusted_baseline")
                if (state.get("record_version") != STATE_VERSION
                        or not _valid_baseline(trusted, instance["instance_id"])
                        or trusted["instance"]["config_digest"] != instance["config_digest"]):
                    raise ResourceRefusal("postcheck_trusted_runtime_missing")
                observed = self.backend.observe(trusted["deployed_instance"], desired_state=trusted["desired_state"])
                if observed.get("supervisor_verified") is False:
                    raise ResourceRefusal("supervisor_configuration_drift", "failed")
                if observed.get("supervisor_verified") is not True or observed.get("status") == "unknown":
                    raise ResourceRefusal("postcheck_runtime_observation_unavailable")
                if observed.get("status") == "running":
                    if (trusted["runtime"]["status"] != "running"
                            or observed.get("generation") != trusted["generation"]
                            or not _matches(trusted["deployed_instance"], observed)):
                        raise ResourceRefusal("postcheck_runtime_generation_or_configuration_drift", "failed")
                elif observed.get("status") == "stopped" and instance["desired_state"] in {"stopped", "maintenance"}:
                    pass
                elif observed.get("status") == "stopped" and instance["mode"] == "oneshot":
                    if observed.get("exit_code") is None:
                        raise ResourceRefusal("postcheck_oneshot_exit_unconfirmed")
                    if observed["exit_code"] != 0:
                        raise ResourceRefusal("postcheck_oneshot_exit_failed", "failed")
                else:
                    raise ResourceRefusal("postcheck_runtime_not_running", "failed")
                evidence.append({"instance_id": instance["instance_id"], "runtime": _safe_observation(observed)})
            except ResourceRefusal:
                raise
            except Exception:
                raise ResourceRefusal("postcheck_runtime_observation_unavailable") from None
        return evidence

    def _reconcile(self, request):
        """Fresh facts only: never repair, accept a generation, or release a gate."""
        result = {"observed_at": timestamp(), "semantics": "read_only_no_acceptance_or_retry",
                  "projects": [], "instances": [], "services": []}
        for project in self._projects(request):
            item = {"name": project["name"]}
            try:
                inspect_release(project)
                item.update(status="verified", dependency=self._verify_dependency(project))
            except ResourceRefusal as exc:
                item.update(status=exc.status, reason=exc.reason)
            except Exception:
                item.update(status="unknown", reason="resource_observation_unavailable")
            result["projects"].append(item)
        for instance in self._instances(request):
            item = {"instance_id": instance["instance_id"], "accepted_generation": None}
            try:
                path = self.state_dir / "instances" / (digest(instance["instance_id"]) + ".json")
                state = json.loads(path.read_text()) if path.exists() else {}
                trusted = state.get("trusted_baseline")
                valid = (state.get("record_version") == STATE_VERSION
                         and _valid_baseline(trusted, instance["instance_id"]))
                spec = trusted["deployed_instance"] if valid else instance
                desired = trusted["desired_state"] if valid else instance["desired_state"]
                item["accepted_generation"] = trusted["generation"] if valid else None
                observed = self.backend.observe(spec, desired_state=desired)
                item["observed_runtime"] = _safe_observation(observed)
                item["generation_matches_accepted"] = (observed.get("generation") == trusted["generation"]
                                                        if valid and observed.get("generation") else None)
            except Exception:
                item["observed_runtime"] = {"status": "unknown", "reason": "runtime_observation_unavailable"}
            result["instances"].append(item)
        for service in self._services(request):
            try:
                result['services'].append(self._service_adapter().observe(service))
            except ResourceRefusal as exc:
                result['services'].append({'name': service['name'], 'operation': service['operation'],
                                           'service_digest': service['service_digest'],
                                           'observed_state': 'unknown', 'reason': exc.reason})
        return result

    def _project(self, request):
        for project in self._projects(request):
            if project["name"] == request.get("project_name"):
                return project
        raise ResourceRefusal("project_outside_frozen_plan", "failed")

    def _existing_environment(self, project, *, require_match):
        from .existing_environment import probe, differences
        try:
            observed = probe(project['dependency'], self.run_command)
        except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
            raise ResourceRefusal('existing_venv_probe_unconfirmed', 'unknown') from None
        diff = differences(project['dependency'], observed)
        projected_conflicts = (project['dependency'].get('mode') != 'requirements'
                               and diff['projected_environment'].get('conflicts'))
        if (require_match and not diff['compatible']) or projected_conflicts:
            reason = ('existing_venv_dependency_differences' if require_match else
                      'existing_venv_projected_dependency_conflicts')
            refusal = ResourceRefusal(reason, 'failed')
            refusal.evidence = {'project_name': project['name'], 'venv_dir': project['dependency']['venv_dir'],
                                'strict': project['dependency']['strict'], 'mutation_started': False, 'differences': diff,
                                'environment_snapshot_digest': observed['snapshot_digest']}
            raise refusal
        return observed

    def _verify_dependency(self, project):
        from .existing_environment import runtime_checks_enabled
        runtime = None
        if False:
            runtime = self._dependency_target(project)
        elif project['dependency']['action'] == 'python.existing' and runtime_checks_enabled(project['dependency']):
            runtime = self._existing_environment(project, require_match=True)
        else:
            self._dependency_target(project)
        _wheelhouse_materials(project)
        evidence = verify_dependency(project, runtime)
        if evidence["status"] == "not_required":
            return evidence
        # The release's own marker is not a trust root. A prior, successful
        # dependency stage in protected host state must witness its exact hash.
        for path in (self.state_dir / "deployments").glob("*.json"):
            if path.is_symlink():
                raise ResourceRefusal("resource_state_unreadable")
            try:
                record = json.loads(path.read_text())
                stage = record.get("stages", {}).get("project." + project["name"] + ".dependencies", {})
                previous = stage.get("evidence", {})
                if (stage.get("status") == "success"
                        and previous.get("receipt_ref") == evidence["receipt_ref"]
                        and previous.get("receipt_digest") == evidence["receipt_digest"]):
                    return evidence
            except (OSError, ValueError, AttributeError):
                raise ResourceRefusal("resource_state_unreadable") from None
        raise ResourceRefusal("dependency_receipt_has_no_accepted_witness", "failed")

    def _assert_unused(self, request, project):
        resource = project["remote_path"]
        for path in (self.state_dir / "instances").glob("*.json"):
            if path.is_symlink():
                raise ResourceRefusal("resource_state_unreadable")
            try:
                record = json.loads(path.read_text())
                trusted = record.get("trusted_baseline")
                pending = record.get("pending_launch")
                specs = [record.get("instance"), (trusted or {}).get("instance"),
                         (trusted or {}).get("deployed_instance"), (pending or {}).get("instance")]
                conflicts = [spec for spec in specs if isinstance(spec, dict)
                             and any(paths_overlap(resource, spec[key]) for key in
                                     ("working_directory", "loader_python", "runtime_bin") if spec.get(key))]
                if not conflicts:
                    continue
                if (record.get("record_version") != STATE_VERSION or pending
                        or record.get("outcome") != "success"
                        or not _valid_baseline(trusted, conflicts[0]["instance_id"])):
                    raise ResourceRefusal("resource_has_unresolved_consumer")
                if self.backend is None:
                    raise ResourceRefusal("resource_consumer_observation_unavailable")
                observed = self.backend.observe(trusted["deployed_instance"], desired_state=trusted["desired_state"])
                if observed.get("status") != "stopped" or observed.get("supervisor_verified") is not True:
                    raise ResourceRefusal("resource_has_active_or_unknown_consumer")
            except ResourceRefusal:
                raise
            except Exception:
                raise ResourceRefusal("resource_state_unreadable") from None
        probe = self.consumer_probe or live_consumers
        if probe([resource]):
            raise ResourceRefusal("resource_has_active_or_unknown_consumer")

    def _validate_resources(self, request):
        registered_resources(self.state_dir)  # Reject unreadable or redirected ownership state.
        projects = self._projects(request)
        paths = [safe_absolute_path(project["remote_path"]) for project in projects]
        if any(paths_overlap(left, right) for index, left in enumerate(paths) for right in paths[index + 1:]):
            raise ResourceRefusal("shared_release_resource_conflict", "failed")
        existing = {}
        for project in projects:
            if project['dependency']['action'] == 'python.existing':
                from .existing_environment import runtime_checks_enabled
                if runtime_checks_enabled(project['dependency']):
                    observed = self._existing_environment(project, require_match=project['dependency']['strict'] or not project['install'])
                    existing.setdefault('_existing_environments', {})[project['name']] = observed
            else:
                self._dependency_target(project)
            state = inspect_release(project, allow_empty=project["sync"])
            existing[project["name"]] = state
            dependency = project["dependency"]
            if dependency["action"] not in {"none", "python.venv", "python.existing"}:
                raise ResourceRefusal("unsupported_dependency_action", "failed")
            needs_dependency = False
            if dependency["action"] == "python.venv":
                if dependency["venv_dir"] != project["remote_path"] + "/.venv":
                    raise ResourceRefusal("shared_dependency_resource_conflict", "failed")
                if not Path(dependency["python"]).is_absolute():
                    raise ResourceRefusal("dependency_interpreter_not_absolute", "failed")
                if (Path(project["remote_path"]) / DEPENDENCY_RECEIPT).exists():
                    self._verify_dependency(project)
                elif (Path(project["remote_path"]) / ".venv").exists():
                    raise ResourceRefusal("unmanaged_dependency_environment", "failed")
                elif project["install"]:
                    needs_dependency = True
                else:
                    raise ResourceRefusal("dependency_receipt_missing", "failed")
            elif dependency['action'] == 'python.existing':
                if not project['install']:
                    self._verify_dependency(project)
            elif state == "verified":
                self._verify_dependency(project)
            if state == "empty" or needs_dependency:
                self._assert_unused(request, project)
        # Environment staging may create only missing immutable references.
        for instance in self._instances(request):
            if self.environment_verifier is not None:
                self._check_environment(request, [instance])
                continue
            path = safe_absolute_path(instance["env_file"])
            if path.exists():
                self._check_environment(request, [instance])
        existing['_managed_services'] = [self._service_adapter().preflight(item) for item in self._services(request)]
        return existing

    def _begin(self, request):
        with host_gate(self.state_dir, manage_reservation=True) as reservation:
            if reservation and reservation["status"] != "released":
                if reservation["flow_run_id"] != request["flow_run_id"]:
                    raise ResourceRefusal("host_reserved_by_unresolved_deployment")
                record = self._load(request, reservation)
                uncertain = any(item["status"] in {"running", "unknown"} for item in record["stages"].values())
                return self._response(record, "unknown" if uncertain else "success", "existing",
                                      "reentry_requires_read_only_reconciliation" if uncertain else "existing_receipt")
            if self._path(request).exists():
                record = self._load(request, reservation, require_owner=False)
                return self._response(record, record["status"], "completed", "operation_already_finalized")
            preflight_started = timestamp()
            existing = self._validate_resources(request)
            stage_specs = request["plan"]["hosts"][request["node"]]["stages"]
            record = {"api_version": RESULT_VERSION, "operation_job_id": request["operation_id"],
                      "flow_run_id": request["flow_run_id"], "incident_id": request.get("incident_id"),
                      "revision": request["plan"]["revision"], "node": request["node"],
                      "environment": request["plan"]["environment"], "simulation": request["plan"]["simulation"],
                      "started_at": timestamp(), "evidence_ref": str(self._path(request)),
                      "resources": {"release_dirs": sorted({project["remote_path"] for project in self._projects(request)} |
                                                            {item['release_path'] for item in existing['_managed_services']}),
                                    "dependency_dirs": sorted({path for project in self._projects(request)
                                                               for path in dependency_paths(project["dependency"])} |
                                                              {item.get('venv_dir', item['release_path'] + '/.venv') for item in existing['_managed_services']}),
                                    "environment_files": [item["env_file"] for item in self._instances(request)],
                                    "allocator_files": sorted({item["allocator_env"] for item in self._instances(request)
                                                               if item.get("allocator_env")}),
                                    **({'service_unit_files': [str(self._service_adapter().unit_dir / item['unit'])
                                                               for item in existing['_managed_services']]}
                                       if existing['_managed_services'] else {})},
                      "stages": {item["id"]: {"status": "pending", "scope": item["scope"]}
                                 for item in stage_specs}}
            record["stages"]["host.prepare"].update(status="success", reason="whole_host_preflight_verified",
                                                   started_at=preflight_started, finished_at=timestamp())
            prepared = {}
            if existing.get('_existing_environments'):
                prepared['existing_environments'] = existing['_existing_environments']
            if existing.get('_native_addons'):
                prepared['native_addons'] = existing['_native_addons']
            if prepared:
                record['stages']['host.prepare']['evidence'] = prepared
            for project in self._projects(request):
                if existing[project["name"]] == "verified":
                    record["stages"]["project." + project["name"] + ".sync"].update(
                        status="skipped", reason="immutable_release_already_verified")
            for item in stage_specs:
                if not item["enabled"]:
                    record["stages"][item["id"]].update(status="skipped", reason="disabled_in_frozen_plan")
            # Reserve first: a crash before the receipt write fails closed.
            atomic_json(self.state_dir / "host-reservation.json",
                        {"api_version": "golurk/host-reservation/v1alpha1", "status": "reserved",
                         "flow_run_id": request["flow_run_id"], "operation_job_id": request["operation_id"],
                         "node": request["node"], "revision": request["plan"]["revision"],
                         "receipt_ref": str(self._path(request)), "created_at": timestamp()})
            self._save(record)
            return self._response(record, "success", "ready", "host_reserved")

    def _stage_begin(self, request, record, stage_id, *, external=False):
        specs = {item["id"]: item for item in request["plan"]["hosts"][request["node"]]["stages"]}
        if stage_id not in specs or stage_id in {"host.prepare", "host.postcheck"}:
            raise ResourceRefusal("stage_outside_frozen_plan", "failed")
        if external and stage_id != "instances.environment" and not stage_id.endswith(".sync"):
            raise ResourceRefusal("stage_requires_named_executor", "failed")
        stage = record["stages"][stage_id]
        if stage["status"] in GOOD:
            return self._response(record, "success", stage["status"], "stage_already_completed")
        if stage["status"] in {"running", "unknown"}:
            return self._response(record, "unknown", stage["status"], "stage_attempt_requires_read_only_reconciliation")
        if stage["status"] == "failed":
            return self._response(record, "failed", "failed", "stage_attempt_failed")
        # Disabled stages are marked skipped at preflight.  They cannot act as
        # an acceptance bridge over an earlier write whose receipt is missing.
        # The frozen host plan is sequential, so every preceding stage must be
        # accepted before another pending stage may acquire mutation intent.
        preceding = list(specs)[:list(specs).index(stage_id)]
        prior_states = [record["stages"][parent]["status"] for parent in preceding]
        if any(status in {"running", "unknown"} for status in prior_states):
            return self._response(record, "unknown", "blocked", "prior_stage_requires_read_only_reconciliation")
        if any(status not in GOOD for status in prior_states):
            return self._response(record, "failed", "blocked", "stage_dependencies_not_accepted")
        if stage_id.endswith(".sync"):
            project = next(item for item in self._projects(request) if "project." + item["name"] + ".sync" == stage_id)
            if inspect_release(project, allow_empty=True) != "empty":
                # It changed after preflight; no first-writer intent owns it.
                raise ResourceRefusal("release_changed_after_preflight")
            self._assert_unused(request, project)
        stage.update(status="running", started_at=timestamp(), reason="stage_intent_persisted")
        self._save(record)
        return self._response(record, "success", "ready", "stage_intent_persisted")

    def _complete(self, record, stage_id, status, reason, *, evidence=None):
        stage = record["stages"][stage_id]
        stage.update(status=status, reason=reason)
        stage["observation_ended_at" if status == "unknown" else "finished_at"] = timestamp()
        if evidence is not None:
            stage["evidence"] = evidence
        self._save(record)
        return self._response(record, status if status in {"failed", "unknown"} else "success", status, reason)

    def _stage_finish(self, request, record):
        stage_id = request.get("stage_id")
        stage = record["stages"].get(stage_id)
        if (not stage or (stage_id != "instances.environment" and not stage_id.endswith(".sync"))
                or request.get("status") not in {"success", "failed", "unknown"}):
            raise ResourceRefusal("invalid_external_stage_completion", "failed")
        if stage["status"] in GOOD:
            return self._response(record, "success", stage["status"], "stage_already_completed")
        if stage["status"] != "running":
            raise ResourceRefusal("stage_completion_without_owned_intent")
        status = request["status"]
        external_step = request.get('external_step')
        if external_step is not None and external_step not in {
                'source_validation', 'archive_sync', 'configuration_parent', 'configuration_copy',
                'release_verification', 'unclassified'}:
            raise ResourceRefusal('invalid_external_stage_step', 'failed')
        # Caller messages are not emitted: only fixed safe reason codes.
        reason = {"success": "external_stage_verified", "failed": "external_stage_failed",
                  "unknown": "external_stage_completion_unconfirmed"}[status]
        if status == "success":
            try:
                if stage_id == "instances.environment":
                    self._check_environment(request)
                else:
                    project = next(item for item in self._projects(request)
                                   if "project." + item["name"] + ".sync" == stage_id)
                    inspect_release(project)
            except ResourceRefusal as exc:
                status, reason = exc.status, exc.reason
        evidence = ({'external_stage': {'step': external_step, 'reported_status': request['status']}}
                    if external_step is not None else None)
        return self._complete(record, stage_id, status, reason, evidence=evidence)

    def _begin_internal(self, request, stage_id):
        with host_gate(self.state_dir, manage_reservation=True) as reservation:
            record = self._load(request, reservation)
            response = self._stage_begin(request, record, stage_id)
            return record, response

    def _end_internal(self, request, stage_id, status, reason, evidence=None):
        with host_gate(self.state_dir, manage_reservation=True) as reservation:
            record = self._load(request, reservation)
            if record["stages"][stage_id]["status"] != "running":
                raise ResourceRefusal("stage_intent_changed_during_execution")
            return self._complete(record, stage_id, status, reason, evidence=evidence)

    def _existing_dependencies(self, request, project, stage_id):
        from .existing_environment import ensure, ExistingEnvironmentError, runtime_checks_enabled
        checked = runtime_checks_enabled(project['dependency'])
        status, reason, evidence = 'success', ('existing_venv_verified' if checked else 'dependencies_installed_runtime_unchecked'), None
        try:
            inspect_release(project)
            _requirements(project)
            _wheelhouse_materials(project)
            record = json.loads(self._path(request).read_text())
            prepared = record['stages']['host.prepare']['evidence']['existing_environments'][project['name']] if checked else None
            evidence = ensure(project, self.run_command, expected=prepared)
            receipt = {'api_version': 'golurk/dependency-receipt/v1alpha1',
                       'identity': _dependency_identity(project),
                       'flow_run_id': request['flow_run_id'], 'created_at': timestamp()}
            if checked:
                receipt['existing_environment'] = evidence['after']
            else:
                receipt['runtime_verification'] = 'skipped'
            atomic_json(Path(project['remote_path']) / DEPENDENCY_RECEIPT, receipt)
            evidence.update(verify_dependency(project, evidence.get('after')))
        except ExistingEnvironmentError as exc:
            status, reason, evidence = ('unknown' if exc.uncertain else 'failed'), str(exc), exc.evidence
        except ResourceRefusal as exc:
            status, reason = exc.status, exc.reason
            evidence = getattr(exc, 'evidence', evidence)
        except (ValueError, KeyError, OSError, subprocess.SubprocessError):
            status, reason = 'unknown', 'existing_venv_dependency_boundary_unconfirmed'
        return self._end_internal(request, stage_id, status, reason, evidence)

    def _native_dependencies(self, request, project, stage_id):
        return self._end_internal(request, stage_id, 'failed', 'unsupported_dependency_action', None)

    def _dependencies(self, request):
        from .existing_environment import runtime_checks_enabled
        project = self._project(request)
        stage_id = "project." + project["name"] + ".dependencies"
        _, response = self._begin_internal(request, stage_id)
        if response["response"]["stage_status"] != "ready":
            return response
        if False:
            return self._native_dependencies(request, project, stage_id)
        if project['dependency']['action'] == 'python.existing':
            return self._existing_dependencies(request, project, stage_id)
        status, reason, evidence = "success", "dependencies_verified", None
        mutation_started = False
        try:
            inspect_release(project)
            dependency = project["dependency"]
            receipt_path = Path(project["remote_path"]) / DEPENDENCY_RECEIPT
            if dependency["action"] == "none" or receipt_path.exists():
                evidence = self._verify_dependency(project)
            else:
                self._assert_unused(request, project)
                if Path(dependency["venv_dir"]).exists():
                    raise ResourceRefusal("unmanaged_dependency_environment", "failed")
                lockfile = _requirements(project)
                self._dependency_target(project)
                _wheelhouse_materials(project)
                python = Path(dependency["python"])
                checked = runtime_checks_enabled(dependency)
                if checked and not python.is_file():
                    raise ResourceRefusal("dependency_interpreter_missing", "failed")
                before = file_digest(python) if checked else None
                from .existing_environment import environment
                from .release_materials import dependency_install_commands
                commands = dependency_install_commands(project)
                timeout = project.get("timeout_seconds", 300)
                import time
                deadline = time.monotonic() + timeout
                mutation_started = True
                for argv in commands:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError()
                    completed = self.run_command(argv, check=False, timeout=remaining,
                                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                                 stderr=subprocess.DEVNULL, cwd=project["remote_path"],
                                                 env=environment(dependency['venv_dir']))
                    if completed.returncode != 0:
                        raise ResourceRefusal("dependency_command_failed", "failed")
                distribution_evidence = None
                if 'wheelhouse' in dependency and checked:
                    from .release_materials import INSTALLED_PROBE, verify_installed_versions
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError()
                    installed = self.run_command([dependency['venv_dir'] + '/bin/python', '-c', INSTALLED_PROBE],
                                                 check=False, timeout=remaining, stdin=subprocess.DEVNULL,
                                                 capture_output=True, cwd=project['remote_path'],
                                                 env={'PATH': '/usr/bin:/bin', 'PYTHONDONTWRITEBYTECODE': '1'})
                    try:
                        if installed.returncode:
                            raise ValueError()
                        distribution_evidence = verify_installed_versions(dependency, json.loads(installed.stdout))
                    except (ValueError, TypeError):
                        raise ResourceRefusal('installed_distribution_set_differs_from_lock', 'failed') from None
                inspect_release(project)
                if checked and before != file_digest(python):
                    raise ResourceRefusal("dependency_interpreter_changed", "failed")
                receipt = {"api_version": "golurk/dependency-receipt/v1alpha1",
                           "identity": _dependency_identity(project),
                           "flow_run_id": request["flow_run_id"], "created_at": timestamp()}
                if checked:
                    receipt.update(base_python_digest=before, venv_manifest=_venv_manifest(Path(dependency['venv_dir'])))
                else:
                    receipt['runtime_verification'] = 'skipped'
                    reason = 'dependencies_installed_runtime_unchecked'
                if distribution_evidence is not None:
                    receipt['offline_installation'] = distribution_evidence
                atomic_json(receipt_path, receipt)
                evidence = verify_dependency(project)
        except ResourceRefusal as exc:
            status, reason = exc.status, exc.reason
        except (TimeoutError, subprocess.TimeoutExpired):
            status, reason = "unknown", "dependency_timeout_requires_read_only_reconciliation"
        except Exception:
            status, reason = ("unknown" if mutation_started else "failed"), "dependency_boundary_unconfirmed"
        return self._end_internal(request, stage_id, status, reason, evidence)

    def _verify(self, request):
        project = self._project(request)
        stage_id = "project." + project["name"] + ".verify"
        _, response = self._begin_internal(request, stage_id)
        if response["response"]["stage_status"] != "ready":
            return response
        try:
            inspect_release(project)
            evidence = self._verify_dependency(project)
            return self._end_internal(request, stage_id, "success", "release_and_dependencies_verified", evidence)
        except ResourceRefusal as exc:
            return self._end_internal(request, stage_id, exc.status, exc.reason)

    def _flow(self, request):
        stage_id = "instances.apply"
        _, response = self._begin_internal(request, stage_id)
        if response["response"]["stage_status"] != "ready":
            return response
        try:
            for project in self._projects(request):
                inspect_release(project)
                self._verify_dependency(project)
            self._check_environment(request)
            if self.backend is None:
                raise ResourceRefusal("runtime_backend_unavailable")
            result = self.flow_executor(request["plan"]["flow_plan"], self.backend, self.state_dir,
                                        request["operation_id"], flow_run_id=request["flow_run_id"],
                                        node=request["node"], incident_id=request.get("incident_id"),
                                        expected_generations=request.get("expected_generations"),
                                        reservation_owner=request["flow_run_id"])
            return self._end_internal(request, stage_id, result["status"], "instance_flow_" + result["status"],
                                      {"flow_result": result})
        except ResourceRefusal as exc:
            return self._end_internal(request, stage_id, exc.status, exc.reason)
        except Exception:
            return self._end_internal(request, stage_id, "unknown", "instance_flow_boundary_unconfirmed")

    def _finalize(self, request, record, reservation):
        stages = record["stages"]
        if any(stage["status"] in {"running", "unknown"}
               for key, stage in stages.items() if key != "host.postcheck"):
            return self._response(record, "unknown", "blocked", "unresolved_stage_reservation_retained")
        failed = any(stage["status"] == "failed" for stage in stages.values())
        if not failed and any(stage["status"] == "pending" for key, stage in stages.items() if key != "host.postcheck"):
            return self._response(record, "failed", "blocked", "deployment_has_incomplete_stages")
        if failed:
            for stage in stages.values():
                if stage["status"] == "pending":
                    stage.update(status="skipped", reason="previous_stage_failed")
            stages["host.postcheck"].update(status="failed", reason="deployment_failed_no_launch_retry")
        else:
            stages["host.postcheck"].update(status="running", started_at=timestamp())
            self._save(record)
            try:
                for project in self._projects(request):
                    inspect_release(project)
                    self._verify_dependency(project)
                self._check_environment(request)
                runtime = self._check_runtime(request)
                from .managed_services import validate_service_evidence
                try:
                    from .managed_services import service_stage
                    services = []
                    for item in self._services(request):
                        accepted = record['stages'][service_stage(item)]['evidence']['service']
                        observed = self._service_adapter().observe(item)
                        if observed.get('observed_state') == 'unknown':
                            raise ResourceRefusal('managed_service_postcheck_observation_unavailable')
                        observed['previous_generation'] = accepted['previous_generation']
                        validate_service_evidence(item, observed, require_desired=False)
                        if item['operation'] != 'stop' and observed['observed_state'] == 'stopped':
                            raise ResourceRefusal('managed_service_postcheck_not_running', 'failed')
                        if observed.get('generation') != accepted['generation']:
                            raise ResourceRefusal('managed_service_postcheck_generation_changed')
                        services.append(validate_service_evidence(item, observed))
                except ValueError:
                    raise ResourceRefusal('managed_service_postcheck_evidence_unconfirmed') from None
                if any(item['observed_state'] != ('stopped' if spec['operation'] == 'stop' else 'running')
                       for item, spec in zip(services, self._services(request))):
                    raise ResourceRefusal('managed_service_postcheck_state_unconfirmed')
                stages["host.postcheck"].update(status="success", reason="declared_materials_and_runtime_verified",
                                               evidence={"instances": runtime, **({"services": services} if services else {})})
            except ResourceRefusal as exc:
                stages["host.postcheck"].update(status=exc.status, reason=exc.reason)
                self._save(record)
                if exc.status == "unknown":
                    return self._response(record, "unknown", "blocked", "postcheck_unconfirmed_reservation_retained")
        record["finished_at"] = timestamp()
        self._save(record)
        released = dict(reservation, status="released", released_at=timestamp(), result_status=record["status"])
        atomic_json(self.state_dir / "host-reservation.json", released)
        return self._response(record, record["status"], "completed", "terminal_reservation_released")


def execute_request(request, state_dir, **kwargs):
    return DeploymentExecutor(state_dir, **kwargs).execute(request)
