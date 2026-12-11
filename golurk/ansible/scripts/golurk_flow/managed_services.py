"""Generic managed service dispatch, shared identity and receipts."""
from __future__ import annotations

import re

from .model import FlowError
from .service_accounts import service_account

IDENTITY_FIELDS = {"name", "node_id", "inventory_alias", "environment", "task_key"}


def policy(service):
    kind = service.get("kind")
    if kind == "python":
        from . import python_service

        return python_service
    raise FlowError("unsupported_managed_service_kind")


def bounded_run(service):
    return policy(service).bounded_run(service)


def binding_version(service):
    return policy(service).binding_version(service)


def account(service):
    return service_account(service, legacy_default=False)


def compile_managed_service(source, *args):
    if source.get("kind") == "python":
        from .python_service import compile_managed_service as compile_service

        return compile_service(source, *args)
    raise FlowError("unsupported_managed_service_kind")


def validate_planned_service(service, *args):
    if service.get("kind") == "python":
        from .python_service import validate_planned_service as validate

        return validate(service, *args)
    raise FlowError("unsupported_managed_service_kind")


def service_stage(service):
    return "service." + service["name"] + "." + service["operation"]


def split_replacement(service):
    """Separate a frozen stopped-service transition from the durable identity."""
    desired = {key: value for key, value in service.items() if key != "replace_from"}
    previous = service.get("replace_from")
    if previous is None and "replace_from" not in service:
        return desired, None
    if (
        not isinstance(previous, dict)
        or "replace_from" in previous
        or desired.get("operation") != "start"
        or previous.get("operation") not in {"start", "restart"}
        or previous.get("service_digest") == desired.get("service_digest")
        or previous.get("release_path") == desired.get("release_path")
        or any(
            previous.get(key) != desired.get(key)
            for key in IDENTITY_FIELDS | {"kind", "service_account", "unit", "project"}
        )
    ):
        raise FlowError("managed_service_replacement_requires_same_identity_new_release")
    if desired.get("venv_dir") != previous.get("venv_dir"):
        from .existing_environment import service_python

        if service_python(desired) == service_python(previous):
            raise FlowError("managed_service_replacement_requires_consistent_virtualenv")
    return desired, previous


def validate_service_evidence(service, evidence, *, require_desired=True):
    """Validate host-reported managed service evidence against frozen binding."""
    if not isinstance(evidence, dict):
        raise FlowError("managed_service_evidence_invalid")
    expected_name = service["name"]
    if evidence.get("name") != expected_name or evidence.get("unit") != expected_name + ".service":
        raise FlowError("managed_service_evidence_identity_mismatch")
    if require_desired and evidence.get("status") != "verified":
        raise FlowError("managed_service_evidence_not_verified")
    return evidence
