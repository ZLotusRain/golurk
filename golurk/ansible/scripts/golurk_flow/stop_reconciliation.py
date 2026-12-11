"""Review an already issued stop, preserving the unknown controller receipt."""

from __future__ import annotations

import copy
import hashlib
import json

from .executor import (
    _execute_plan_locked,
    _valid_baseline,
    atomic_json,
    digest,
    timestamp,
)
from .model import verify_plan
from .resources import ResourceRefusal, host_gate
from .systemd import SystemdBackend


class ReviewedStopBackend(SystemdBackend):
    def stop(self, instance, *, expected_generation=None, desired_state=None):
        return super().stop(
            instance,
            expected_generation=expected_generation,
            desired_state=desired_state,
            force=True,
        )


def reconcile_stop(
    executor,
    request,
    *,
    original_sha256,
    controller_closure,
    recovery_id,
    force_stop_authorized=False,
):
    if (
        not force_stop_authorized
        or controller_closure.get("ready") is not True
        or controller_closure.get("writer_state") != "closed"
        or controller_closure.get("cleanup_confirmed") is not True
        or recovery_id in {request["flow_run_id"], request["operation_id"]}
    ):
        raise ResourceRefusal("stop_reconciliation_not_authorized")
    if request["plan"].get("revision") != digest(
        {k: v for k, v in request["plan"].items() if k != "revision"}
    ):
        raise ResourceRefusal("stop_reconciliation_plan_changed")
    executor._identity(request)
    root = executor.state_dir / "stop-reconciliations" / digest(recovery_id)
    with host_gate(executor.state_dir, manage_reservation=True) as reservation:
        if root.exists():
            raise ResourceRefusal("stop_reconciliation_identity_already_used")
        record = executor._load(request, reservation)
        raw = executor._path(request).read_bytes()
        if hashlib.sha256(raw).hexdigest() != original_sha256:
            raise ResourceRefusal("stop_reconciliation_receipt_changed")
        if record["stages"]["instances.apply"]["status"] != "unknown" or any(
            v["status"] in {"running", "unknown"}
            for k, v in record["stages"].items()
            if k != "instances.apply"
        ):
            raise ResourceRefusal("stop_reconciliation_stage_not_qualified")
        plan = copy.deepcopy(request["plan"]["flow_plan"])
        verify_plan(plan)
        records = []
        interrupted = []
        for instance in plan["instances"]:
            if instance["node"] != request["node"]:
                continue
            path = (
                executor.state_dir
                / "instances"
                / (digest(instance["instance_id"]) + ".json")
            )
            current = json.loads(path.read_text())
            baseline = current.get("trusted_baseline")
            if (
                not _valid_baseline(baseline, instance["instance_id"])
                or current.get("pending_launch")
                or baseline["desired_state"] != "running"
            ):
                raise ResourceRefusal("stop_reconciliation_baseline_not_qualified")
            deployed = baseline["deployed_instance"]
            if current.get("outcome") == "unknown":
                if (
                    current.get("flow_run_id") != request["flow_run_id"]
                    or current.get("reason") != "operation_timeout_observe_before_retry"
                    or not any(
                        s.get("step") == "bounded_graceful_stop"
                        for s in current.get("steps", [])
                    )
                ):
                    raise ResourceRefusal("stop_reconciliation_intent_not_qualified")
                observed = executor.backend.observe(
                    deployed, desired_state="maintenance"
                )
                if (
                    observed.get("status") not in {"stopped", "failed"}
                    or observed.get("pid", 0) != 0
                ):
                    raise ResourceRefusal(
                        "stop_reconciliation_stopped_state_unconfirmed"
                    )
                interrupted.append(instance["instance_id"])
            elif current.get("outcome") == "success":
                observed = executor.backend.observe(deployed)
                if (
                    observed.get("status") != "running"
                    or observed.get("identity_verified") is not True
                    or observed.get("generation") != baseline["generation"]
                ):
                    raise ResourceRefusal("stop_reconciliation_generation_changed")
            else:
                raise ResourceRefusal("stop_reconciliation_unresolved_instance")
            if observed.get("supervisor_verified") is not True:
                raise ResourceRefusal("stop_reconciliation_supervisor_not_matched")
            replacement = copy.deepcopy(baseline["instance"])
            replacement["desired_state"] = "maintenance"
            replacement["config_digest"] = digest(
                {k: v for k, v in replacement.items() if k != "config_digest"}
            )
            instance.clear()
            instance.update(replacement)
            records.append((path, current))
        if len(interrupted) != 1:
            raise ResourceRefusal("stop_reconciliation_requires_one_interrupted_stop")
        plan["revision"] = digest({k: v for k, v in plan.items() if k != "revision"})
        verify_plan(plan)
        root.mkdir(mode=0o700, parents=True)
        atomic_json(root / "deployment-before.json", record)
        for path, current in records:
            atomic_json(root / path.name, current)
        result = {
            "recovery_id": recovery_id,
            "status": "running",
            "original_sha256": original_sha256,
            "controller_closure": controller_closure,
            "force_stop_authorized": True,
            "started_at": timestamp(),
            "business_output": "not_verified",
            "task_losslessness": "not_verified",
            "reset_intents": [],
        }
        output = root / "result.json"
        atomic_json(output, result)
        stopped = _execute_plan_locked(
            plan,
            executor.backend,
            executor.state_dir,
            recovery_id,
            flow_run_id=recovery_id,
            node=request["node"],
            reviewed_stop=True,
        )
        result["stop_result"] = stopped
        atomic_json(output, result)
        if stopped["status"] != "success":
            raise ResourceRefusal("stop_reconciliation_not_confirmed")
        for instance in plan["instances"]:
            if instance["node"] != request["node"]:
                continue
            result["reset_intents"].append(instance["instance_id"])
            atomic_json(output, result)
            accepted = json.loads(
                (
                    executor.state_dir
                    / "instances"
                    / (digest(instance["instance_id"]) + ".json")
                ).read_text()
            )
            observed = executor.backend.reset_failed_start_budget(
                accepted["trusted_baseline"]["deployed_instance"]
            )
            if (
                observed.get("status") != "stopped"
                or observed.get("supervisor_verified") is not True
            ):
                raise ResourceRefusal("stop_reconciliation_budget_reset_unconfirmed")
        executor._complete(
            record,
            "instances.apply",
            "failed",
            "reviewed_stop_completed_and_units_disabled",
            evidence={"recovery_ref": str(output)},
        )
        final = executor._finalize(request, record, reservation)
        if final["response"]["reason"] != "terminal_reservation_released":
            raise ResourceRefusal("stop_reconciliation_finalize_unconfirmed")
        result.update(
            status="success",
            outcome="confirmed_failed",
            reservation_released=True,
            finished_at=timestamp(),
        )
        atomic_json(output, result)
        return result
