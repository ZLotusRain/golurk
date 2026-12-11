"""Frozen OS account identity shared by concrete service policies."""
from __future__ import annotations

import re

from .model import FlowError


def service_account(source, *, legacy_default=False):
    if "service_account" not in source:
        return {"user": "root", "group": "root", "uid": 0, "gid": 0}
    value = source["service_account"]
    if (
        not isinstance(value, dict)
        or set(value) != {"user", "group", "uid", "gid"}
        or any(
            not isinstance(value[key], str)
            or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", value[key])
            for key in ("user", "group")
        )
        or any(
            type(value[key]) is not int or not 0 <= value[key] < 2**32 - 1
            for key in ("uid", "gid")
        )
    ):
        raise FlowError("managed_service_account_requires_names_and_numeric_identity")
    return dict(value)
