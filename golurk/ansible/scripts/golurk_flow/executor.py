"""Finite, synchronous instance operations; no monitor or recovery scheduler."""
from __future__ import annotations

import contextlib
import copy
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import uuid


RESULT_VERSION = "golurk/flow-result/v1alpha1"
STATE_VERSION = "golurk/instance-state/v2"


def digest(value):
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def timestamp():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def atomic_json(path, value):
    """Persist a whole record before its associated side effect."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _safe_observation(observation):
    # A backend must never leak argv/environment contents or command stderr here.
    allowed = {"status", "pid", "generation", "identity", "identity_verified",
               "code_digest", "config_digest", "env_digest", "argv_verified",
               "env_verified", "cgroup_verified", "observed_at", "simulation",
               "exit_code", "restart_count", "reason", "materials_verified",
               "supervisor_verified", "supervisor"}
    return {key: value for key, value in observation.items() if key in allowed}


def _matches(instance, observed, *, require_supervisor=True):
    return (observed.get("status") == "running"
            and observed.get("identity") == instance["instance_id"]
            and all(observed.get(key) is True for key in
                    ("identity_verified", "argv_verified", "env_verified", "cgroup_verified"))
            and (not require_supervisor or observed.get("supervisor_verified") is True)
            and observed.get("pid", 0) > 0 and bool(observed.get("generation"))
            and all(observed.get(key) == instance[key] for key in
                    ("code_digest", "config_digest", "env_digest")))


def _fingerprint(instance):
    return digest({key: instance[key] for key in
                   ("config_digest", "code_digest", "env_digest", "desired_state", "mode")})


def _valid_spec(instance, identity):
    return (isinstance(instance, dict) and instance.get("instance_id") == identity
            and instance.get("config_digest") == digest({key: value for key, value in instance.items()
                                                        if key != "config_digest"}))


def _valid_baseline(value, identity):
    if not isinstance(value, dict):
        return False
    instance = value.get("instance")
    deployed = value.get("deployed_instance")
    runtime = value.get("runtime", {})
    if (not _valid_spec(instance, identity) or not _valid_spec(deployed, identity)
            or value.get("fingerprint") != _fingerprint(instance)
            or value.get("desired_state") != instance["desired_state"]
            or not value.get("accepted_at") or not value.get("evidence_ref")
            or runtime.get("supervisor_verified") is not True):
        return False
    if runtime.get("status") == "running":
        return (_matches(deployed, runtime) and value.get("generation") == runtime.get("generation"))
    return runtime.get("status") in {"stopped", "failed"}


def _supervisor_problem(observed):
    if observed.get("supervisor_verified") is False:
        return "failed", "supervisor_configuration_drift"
    if observed.get("supervisor_verified") is not True:
        return "unknown", "supervisor_observation_unavailable"
    return None


@contextlib.contextmanager
def _instance_lock(state_dir, instance_id):
    lock_path = state_dir / "locks" / (digest(instance_id) + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with lock_path.open("a+") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("instance_locked") from None
        try:
            yield
        finally:
            fcntl.flock(stream, fcntl.LOCK_UN)


def _default_action(instance, action, evidence_dir, *, recovery=False):
    name = action["action"]
    if name == "logs.prune_rotated":
        from .logs import prune_rotated
        return prune_rotated(instance, action, evidence_dir, recovery=recovery)
    if name in {"evidence.capture", "evidence.capture_if_incident"}:
        # Runtime evidence is captured unconditionally by the executor beforehand.
        return {"status": "captured", "evidence_ref": str(evidence_dir)}
    raise ValueError("unsupported_before_start_action")


def execute_plan(plan, backend, state_dir, operation_id, *, incident_id=None,
                 flow_run_id=None, expected_generations=None, action_runner=None,
                 clock=time.monotonic, sleep=time.sleep, node=None, reservation_owner=None):
    """Share the host gate with project/environment deployment for the full run."""
    from .model import verify_plan
    from .resources import ResourceRefusal, host_gate
    verify_plan(plan)
    flow_run_id = flow_run_id or str(uuid.uuid4())
    try:
        with host_gate(state_dir, reservation_owner=reservation_owner):
            return _execute_plan_locked(
                plan, backend, state_dir, operation_id, incident_id=incident_id,
                flow_run_id=flow_run_id, expected_generations=expected_generations,
                action_runner=action_runner, clock=clock, sleep=sleep, node=node)
    except ResourceRefusal as exc:
        result = {"api_version": RESULT_VERSION, "operation_job_id": operation_id,
                  "incident_id": incident_id, "flow_run_id": flow_run_id,
                  "flow_name": plan["flow_name"], "revision": plan["revision"],
                  "simulation": bool(plan.get("simulation")), "node": node,
                  "status": "unknown", "reason": exc.reason, "finished_at": timestamp(),
                  "instances": [{"instance_id": item["instance_id"], "status": "not_executed",
                                 "outcome": "unknown", "reason": exc.reason,
                                 "operation_job_id": operation_id, "flow_run_id": flow_run_id,
                                 "incident_id": incident_id}
                                for item in plan.get("instances", [])
                                if node is None or item["node"] == node]}
        path = Path(state_dir) / "operations" / (digest([operation_id, flow_run_id, "host-gate-refused"]) + ".json")
        result["evidence_ref"] = str(path)
        atomic_json(path, result)
        return result


def _execute_plan_locked(plan, backend, state_dir, operation_id, *, incident_id=None,
                         flow_run_id=None, expected_generations=None, action_runner=None,
                         clock=time.monotonic, sleep=time.sleep, node=None, initial_abort=False, reviewed_stop=False):
    """Execute a previously verified plan, recording finite per-instance facts.

    backend: observe(instance), apply(instance), stop(instance). observe must
    independently prove the actual process; apply returning is only a handoff.
    No exception text is persisted because remote commands may contain secrets.
    """
    from .model import verify_plan
    verify_plan(plan)
    instances = [item for item in plan.get("instances", []) if node is None or item["node"] == node]
    ids = [instance["instance_id"] for instance in instances]
    if len(ids) != len(set(ids)) or not ids:
        raise ValueError("invalid_instance_set")
    for instance in instances:
        if instance.get("config_digest") != digest({key: value for key, value in instance.items()
                                                    if key != "config_digest"}):
            raise ValueError("plan_configuration_drift")
    if bool(plan.get("simulation")) != bool(getattr(backend, "simulation", False)):
        raise ValueError("simulation_boundary_mismatch")
    state_dir = Path(state_dir)
    state_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    flow_run_id = flow_run_id or str(uuid.uuid4())
    result = {"api_version": RESULT_VERSION, "operation_job_id": operation_id,
              "incident_id": incident_id, "flow_run_id": flow_run_id,
              "flow_name": plan["flow_name"], "revision": plan["revision"],
              "simulation": bool(plan.get("simulation")), "started_at": timestamp(),
              "node": node,
              "instances": [], "status": "running"}
    operation_path = state_dir / "operations" / (digest([operation_id, flow_run_id]) + ".json")
    atomic_json(operation_path, result)
    failed = False
    for instance in instances:
        if failed:
            result["instances"].append({"instance_id": instance["instance_id"],
                                        "status": "not_executed", "outcome": "not_executed",
                                        "reason": "previous_instance_not_accepted",
                                        "operation_job_id": operation_id, "flow_run_id": flow_run_id,
                                        "incident_id": incident_id})
            continue
        try:
            with _instance_lock(state_dir, instance["instance_id"]):
                item = _execute_instance(plan, instance, backend, state_dir, result,
                                         (expected_generations or {}).get(instance["instance_id"]),
                                         action_runner or _default_action, clock, sleep, initial_abort=initial_abort, reviewed_stop=reviewed_stop)
        except Exception as exc:
            # Lock refusal is a known no-op; other failures remain unknown.
            reason = "instance_locked" if str(exc) == "instance_locked" else "executor_error"
            status = "not_executed" if reason == "instance_locked" else "unknown"
            item = {"instance_id": instance["instance_id"], "status": status,
                    "outcome": status, "reason": reason, "operation_job_id": operation_id,
                    "flow_run_id": flow_run_id, "incident_id": incident_id}
        result["instances"].append(item)
        failed = item.get("outcome") != "success"
        atomic_json(operation_path, result)
    outcomes = {item["outcome"] for item in result["instances"]}
    result["status"] = ("success" if outcomes == {"success"} else
                        "unknown" if "unknown" in outcomes else "failed")
    result["finished_at"] = timestamp()
    result["evidence_ref"] = str(operation_path)
    atomic_json(operation_path, result)
    return result


def _execute_instance(plan, instance, backend, state_dir, operation, expected_generation,
                      action_runner, clock, sleep, *, initial_abort=False, reviewed_stop=False):
    identity = instance["instance_id"]
    record_path = state_dir / "instances" / (digest(identity) + ".json")
    previous = json.loads(record_path.read_text()) if record_path.exists() else None
    fingerprint = _fingerprint(instance)
    recovery = bool(previous and previous.get("outcome") != "success")
    trusted = None
    legacy = None
    trust_error = None
    pending = None
    if previous:
        if previous.get("record_version") == STATE_VERSION:
            candidate = previous.get("trusted_baseline")
            if candidate is not None:
                if _valid_baseline(candidate, identity):
                    trusted = copy.deepcopy(candidate)
                else:
                    trust_error = "trusted_baseline_invalid"
            pending = copy.deepcopy(previous.get("pending_launch"))
            if pending and (not _valid_spec(pending.get("instance"), identity)
                            or pending.get("fingerprint") != _fingerprint(pending["instance"])
                            or pending.get("started_from", {}).get("status") != "stopped"
                            or pending.get("predecessor_generation") != (trusted or {}).get("generation")):
                trust_error = "pending_launch_invalid"
                pending = None
        elif previous.get("record_version") is not None:
            trust_error = "unsupported_instance_record_version"
        else:
            # A v1 failure's runtime is evidence, never an accepted baseline.
            old_spec = previous.get("instance")
            old_runtime = previous.get("runtime", {})
            if (previous.get("outcome") == "success" and previous.get("status") == "postcheck"
                    and all(previous.get(key) for key in
                            ("revision", "operation_job_id", "flow_run_id", "evidence_ref"))
                    and previous.get("reason") in {"runtime_verified", "already_running_verified"}
                    and _valid_spec(old_spec, identity)
                    and previous.get("fingerprint") == _fingerprint(old_spec)
                    and _matches(old_spec, old_runtime, require_supervisor=False)):
                legacy = previous
            else:
                trust_error = "legacy_trusted_baseline_unavailable"
    record = {"api_version": RESULT_VERSION, "record_version": STATE_VERSION,
              "instance_id": identity, "operation_job_id": operation["operation_job_id"],
              "incident_id": operation["incident_id"], "flow_run_id": operation["flow_run_id"],
              "revision": plan["revision"], "fingerprint": fingerprint,
              "config_digest": instance["config_digest"], "code_digest": instance["code_digest"],
              "env_digest": instance["env_digest"], "desired_state": instance["desired_state"],
              "mode": instance["mode"], "simulation": operation["simulation"], "instance": instance,
              "trusted_baseline": trusted, "pending_launch": pending,
              "status": "not_executed", "outcome": "not_executed", "started_at": timestamp(),
              "steps": [], "action_intents": copy.deepcopy((previous or {}).get("action_intents", {})),
              "business_output": "not_verified", "task_losslessness": "not_verified",
              "verification_limits": ["declared_code_manifest_only",
                                      "runtime_dependencies_not_attested", "no_continuous_monitoring"]}
    evidence_dir = state_dir / "evidence" / digest([operation["flow_run_id"], identity])
    record["evidence_ref"] = str(evidence_dir)
    evidence_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    if previous:
        atomic_json(evidence_dir / "previous.json", previous)
        record["previous_record_ref"] = str(evidence_dir / "previous.json")
    continuation = bool(pending and pending["fingerprint"] == fingerprint
                        and instance["desired_state"] == "running")
    reviewed_abort = bool(initial_abort and pending and not trusted and not trust_error
                          and not pending.get("generation")
                          and instance["desired_state"] == "maintenance"
                          and {k: v for k, v in pending["instance"].items()
                               if k not in {"desired_state", "config_digest"}}
                          == {k: v for k, v in instance.items()
                              if k not in {"desired_state", "config_digest"}})
    observation_instance = (pending["instance"] if continuation or reviewed_abort else
                            trusted["deployed_instance"] if trusted else
                            legacy["instance"] if legacy else instance)
    observation_desired_state = ("running" if continuation or reviewed_abort else
                                 trusted["desired_state"] if trusted else None)
    if (reviewed_stop and trusted and not pending
            and instance["desired_state"] == "maintenance"
            and (previous or {}).get("reason") == "operation_timeout_observe_before_retry"
            and any(step.get("step") == "bounded_graceful_stop" for step in previous.get("steps", []))):
        observation_desired_state = "maintenance"
    stop_options = {}
    if instance.get("stop_mode") == "kill":
        stop_options["force"] = True
    mutation_started = False
    launch_issued_this_call = False
    acceptance_persistence_failed = False
    last_verified_runtime = None
    acceptance_basis = "initial_exact_match" if previous is None else "trusted_generation_reverified"

    def save(status, step, outcome=None, reason=None, observed=None):
        nonlocal last_verified_runtime
        record["status"] = status
        if outcome:
            record["outcome"] = outcome
        if reason:
            record["reason"] = reason
        if observed is not None:
            safe = _safe_observation(observed)
            # runtime remains a backward-compatible alias; it is never trusted.
            record["observed_runtime"] = safe
            record["runtime"] = safe
            if _matches(observation_instance, safe):
                last_verified_runtime = safe
                launch = record.get("pending_launch")
                if (launch_issued_this_call and launch and launch["fingerprint"] == fingerprint
                        and launch.get("generation") is None):
                    launch["generation"] = safe["generation"]
                    launch["first_verified_runtime"] = safe
        record["steps"].append({"step": step, "status": status, "at": timestamp(),
                                **({"reason": reason} if reason else {})})
        if outcome == "success":
            # Persist acceptance evidence before publishing a new trusted pointer.
            atomic_json(evidence_dir / "result.json", record)
            atomic_json(record_path, record)
        else:
            atomic_json(record_path, record)
            atomic_json(evidence_dir / "result.json", record)

    def finish(status, outcome, reason, observed=None):
        nonlocal acceptance_persistence_failed
        prior_trusted = copy.deepcopy(record.get("trusted_baseline"))
        prior_pending = copy.deepcopy(record.get("pending_launch"))
        if outcome == "success":
            runtime = _safe_observation(observed or {})
            generation = ((last_verified_runtime or {}).get("generation")
                          or (record.get("trusted_baseline") or {}).get("generation"))
            record["trusted_baseline"] = {
                "instance": instance, "deployed_instance": observation_instance,
                "desired_state": instance["desired_state"], "runtime": runtime,
                "generation": generation, "fingerprint": fingerprint,
                "revision": plan["revision"], "accepted_at": timestamp(),
                "operation_job_id": operation["operation_job_id"], "flow_run_id": operation["flow_run_id"],
                "evidence_ref": str(evidence_dir), "acceptance_basis": acceptance_basis}
            record["pending_launch"] = None
        record["finished_at"] = timestamp()
        try:
            save(status, "postcheck", outcome, reason, observed)
        except Exception:
            if outcome == "success":
                record["trusted_baseline"] = prior_trusted
                record["pending_launch"] = prior_pending
                acceptance_persistence_failed = True
            raise
        return record

    def observe():
        return _safe_observation(backend.observe(observation_instance,
                                                 desired_state=observation_desired_state))

    def supervisor_refusal(observed):
        problem = _supervisor_problem(observed)
        if problem:
            status, reason = problem
            return finish(status, status, reason, observed)
        return None

    def observe_after_error():
        try:
            return observe()
        except Exception:
            return {"status": "unknown", "observed_at": timestamp()}

    try:
        save("running", "observing_before_mutation")
        observed = observe()
        atomic_json(evidence_dir / "before.json", observed)
        if observed.get("status") == "unknown":
            return finish("unknown", "unknown", "observation_unavailable", observed)
        if trust_error:
            return finish("unknown", "unknown", trust_error, observed)
        if legacy:
            if (observed.get("generation") != legacy["runtime"]["generation"]
                    or not _matches(legacy["instance"], observed)):
                return finish("unknown", "unknown", "legacy_success_requires_same_generation_proof", observed)
            trusted = {"instance": legacy["instance"], "deployed_instance": legacy["instance"],
                       "desired_state": legacy["instance"]["desired_state"], "runtime": observed,
                       "generation": observed["generation"], "fingerprint": legacy["fingerprint"],
                       "revision": legacy["revision"], "accepted_at": timestamp(),
                       "operation_job_id": legacy["operation_job_id"], "flow_run_id": legacy["flow_run_id"],
                       "evidence_ref": record["previous_record_ref"], "acceptance_basis": "legacy_success_reverified"}
            record["trusted_baseline"] = trusted
            acceptance_basis = "legacy_success_reverified"
        # An explicit expected generation can only tighten an accepted baseline.
        if (expected_generation and trusted and trusted.get("generation")
                and expected_generation != trusted["generation"]):
            return finish("failed", "failed", "expected_generation_conflicts_with_trusted_baseline", observed)
        if expected_generation and observed.get("generation") != expected_generation:
            return finish("failed", "failed", "generation_changed_requires_review", observed)
        if pending and reviewed_abort:
            if (observed.get("status") not in {"stopped", "failed"}
                    or observed.get("pid", 0) != 0
                    or observed.get("supervisor_verified") is not True):
                return finish("unknown", "unknown", "initial_abort_requires_verified_quiescence", observed)
            acceptance_basis = "reviewed_initial_launch_abort"
        elif pending:
            if not continuation:
                return finish("unknown", "unknown", "pending_launch_requires_reconciliation", observed)
            if not pending.get("generation"):
                return finish("unknown", "unknown", "pending_launch_generation_unavailable", observed)
            if observed.get("generation") != pending["generation"]:
                return finish("failed", "failed", "generation_changed_requires_review", observed)
            acceptance_basis = "pending_launch_same_generation_postcheck"
        elif trusted and observed.get("status") == "running":
            if (not trusted.get("generation") or observed.get("generation") != trusted["generation"]
                    or trusted["runtime"].get("status") != "running"):
                return finish("failed", "failed", "generation_changed_requires_review", observed)
        elif previous and not trusted:
            return finish("unknown", "unknown", "trusted_baseline_unavailable", observed)
        if observed.get("status") == "running" and not observed.get("identity_verified"):
            return finish("failed", "failed", "runtime_identity_mismatch", observed)
        refused = supervisor_refusal(observed)
        if refused:
            return refused
        same = bool(trusted and trusted["fingerprint"] == fingerprint)

        if instance["desired_state"] in {"stopped", "maintenance"}:
            if observed.get("status") == "running" and not trusted:
                return finish("unknown", "unknown", "trusted_baseline_unavailable", observed)
            if observed.get("status") == "running" and not _matches(observation_instance, observed):
                return finish("failed", "failed", "runtime_configuration_drift", observed)
            save("running", "bounded_authorized_kill_stop" if stop_options else "bounded_graceful_stop", observed=observed)
            mutation_started = True
            backend.stop(observation_instance, expected_generation=observed.get("generation"),
                         desired_state=observation_desired_state, **stop_options)
            observation_desired_state = instance["desired_state"]
            observed = observe()
            if observed.get("status") not in {"stopped", "failed"}:
                return finish("unknown", "unknown", "stop_not_confirmed", observed)
            refused = supervisor_refusal(observed)
            if refused:
                return refused
            acceptance_basis = "trusted_stop_confirmed" if trusted else "initial_disabled_state_verified"
            return finish("postcheck", "success", "desired_" + instance["desired_state"], observed)

        if _matches(instance, observed):
            return _observe_stability(instance, observe, observed, clock, sleep, save, finish,
                                      already_running=True)

        if same:
            if instance["mode"] == "oneshot" and observed.get("status") == "stopped":
                return finish("postcheck", "success", "oneshot_already_launched_completion_unverified", observed)
            reason = ("runtime_configuration_drift" if observed.get("status") == "running"
                      else "previous_attempt_not_running_manual_review_required")
            return finish("failed", "failed", reason, observed)
        if recovery or pending:
            return finish("unknown", "unknown", "unresolved_previous_operation_requires_review", observed)
        if observed.get("status") == "running":
            if not trusted or not _matches(observation_instance, observed):
                return finish("failed", "failed", "unmanaged_or_changed_runtime", observed)
            save("running", "bounded_authorized_kill_stop" if stop_options else "bounded_graceful_stop", observed=observed)
            mutation_started = True
            backend.stop(observation_instance, expected_generation=observed.get("generation"),
                         desired_state=observation_desired_state, **stop_options)
            observation_desired_state = "stopped"
            observed = observe()
            if observed.get("status") != "stopped":
                return finish("unknown", "unknown", "stop_not_confirmed", observed)
            refused = supervisor_refusal(observed)
            if refused:
                return refused
        if observed.get("status") != "stopped":
            return finish("unknown", "unknown", "start_requires_confirmed_stopped_state", observed)

        for index, action in enumerate(instance.get("before_start", [])):
            if action.get("enabled", True) is False:
                continue
            action_key = digest([fingerprint, index, action])
            if action_key in record["action_intents"]:
                continue
            record["action_intents"][action_key] = {"status": "intent", "at": timestamp()}
            save("running", "before_start_intent")
            action_result = action_runner(instance, action, evidence_dir, recovery=recovery)
            record["action_intents"][action_key] = {"status": "finished", "result": action_result}
            save("running", "before_start_finished")
            if action_result.get("status") in {"failed", "unknown"}:
                return finish("failed", "failed", "before_start_not_accepted", observed)
        record["pending_launch"] = {
            "instance": instance, "fingerprint": fingerprint, "started_from": observed,
            "generation": None, "predecessor_generation": (trusted or {}).get("generation"),
            "operation_job_id": operation["operation_job_id"], "flow_run_id": operation["flow_run_id"],
            "evidence_ref": str(evidence_dir), "requested_at": timestamp()}
        save("start_handoff", "start_requested", observed=observed)
        observation_instance = instance
        observation_desired_state = "running"
        mutation_started = True
        launch_issued_this_call = True
        acceptance_basis = "authorized_launch_postcheck"
        backend.apply(instance)
        observed = observe()
        return _observe_stability(instance, observe, observed, clock, sleep, save, finish)
    except TimeoutError:
        return finish("unknown", "unknown", "operation_timeout_observe_before_retry", observe_after_error())
    except Exception as exc:
        if acceptance_persistence_failed:
            return finish("unknown", "unknown", "acceptance_persistence_unconfirmed", observe_after_error())
        if type(exc).__name__ == "TimeoutExpired":
            return finish("unknown", "unknown", "operation_timeout_observe_before_retry", observe_after_error())
        safe_reasons = {"generation_changed_before_stop", "stop_observation_unavailable",
                        "deployed_code_drift", "deployed_environment_drift", "allocator_profile_drift",
                        "unexpected_allocator_profile", "simulation_process_probe_unavailable",
                        "supervisor_configuration_drift", "supervisor_observation_unavailable"}
        reason = str(exc) if str(exc) in safe_reasons else "boundary_error:" + type(exc).__name__
        if reason == "supervisor_observation_unavailable":
            return finish("unknown", "unknown", reason, observe_after_error())
        if reason == "supervisor_configuration_drift":
            return finish("failed", "failed", reason, observe_after_error())
        if mutation_started and str(exc) not in safe_reasons:
            return finish("unknown", "unknown", reason, observe_after_error())
        return finish("failed", "failed", reason)


def _observe_stability(instance, observe, observed, clock, sleep, save, finish,
                       already_running=False):
    policy = instance.get("observation", {})
    timeout = float(policy.get("timeout_seconds", 30))
    stable = float(policy.get("stability_seconds", 2))
    if not (0 <= stable <= timeout <= 3600) or timeout <= 0:
        return finish("failed", "failed", "invalid_observation_window", observed)
    deadline = clock() + timeout
    since = None
    generation = observed.get("generation")
    verified_launch = False
    save("postcheck", "observing_runtime", observed=observed)
    while True:
        now = clock()
        if observed.get("status") == "unknown":
            return finish("unknown", "unknown", "observation_unavailable", observed)
        problem = _supervisor_problem(observed)
        if problem:
            status, reason = problem
            return finish(status, status, reason, observed)
        if observed.get("status") in {"stopped", "failed"}:
            if instance["mode"] == "oneshot" and observed.get("exit_code") == 0:
                if verified_launch:
                    return finish("postcheck", "success", "oneshot_process_exited_scope_completion_unverified", observed)
                return finish("unknown", "unknown", "oneshot_exit_without_verified_runtime", observed)
            return finish("failed", "failed", "process_exited_before_acceptance", observed)
        if generation and observed.get("generation") != generation:
            return finish("failed", "failed", "generation_changed_during_observation", observed)
        if _matches(instance, observed):
            verified_launch = True
            since = now if since is None else since
            generation = observed["generation"]
            if now - since >= stable:
                for action in instance.get("after_start", []):
                    name = action.get("action")
                    if name not in {"verify.runtime_identity", "verify.configuration", "verify.configuration_and_output_contract"}:
                        return finish("failed", "failed", "unsupported_after_start_action", observed)
                    save("postcheck", name, observed=observed)
                return finish("postcheck", "success",
                              "already_running_verified" if already_running else "runtime_verified", observed)
        else:
            since = None
        if now >= deadline:
            return finish("unknown", "unknown", "runtime_postcheck_timeout", observed)
        sleep(min(0.25, max(0.001, deadline - now)))
        observed = observe()
