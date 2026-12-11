"""Generic project configuration policies; file transport stays in release_configuration.

All generic Golurk projects use ``configuration_layout: files`` with an explicit
``configuration_group`` and optional ``service_account``.
"""
from __future__ import annotations

import re

from .model import FlowError


def validate_configuration_policy(project):
    profile = project.get("configuration_layout", "files")
    if profile != "files":
        raise FlowError("unsupported_configuration_layout")
    if project.get("configuration_files"):
        group = project.get("configuration_group")
        if not isinstance(group, str) or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", group):
            raise FlowError("generic_configuration_group_required")


def compile_project_policy(project, source):
    from .service_accounts import service_account

    if "service_account" in source:
        project["service_account"] = service_account(source)


def validate_project_policy(project):
    from .service_accounts import service_account

    if "service_account" in project:
        service_account(project)


def validate_service_project(service, project):
    if service.get("kind") == "python":
        from .python_service import validate_project_binding

        return validate_project_binding(service, project)
    raise FlowError("unsupported_managed_service_kind")
