"""Declarative multi-environment workspace loader for Golurk.

A workspace is rooted at a directory containing ``golurk.yml``. It acts as the
single source of truth for environments, inventory topology, shared variables,
application catalogs, optional workspace playbooks, and gitignored ``.local/``
credential overrides.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import tempfile
from typing import Any

import yaml

WORKSPACE_API_VERSION = "golurk/workspace/v2"
WORKSPACE_FILENAME = "golurk.yml"
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_ENV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]{0,63}$")


class WorkspaceError(ValueError):
    """Raised when a Golurk workspace manifest is missing or invalid."""


class _UniqueLoader(yaml.SafeLoader):
    pass


def _unique_mapping(loader, node):
    explicit = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node)
        if key in explicit:
            raise yaml.YAMLError("Duplicate YAML key")
        explicit.add(key)
    loader.flatten_mapping(node)
    return loader.construct_mapping(node)


_UniqueLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping
)


def read_yaml(path):
    try:
        return yaml.load(Path(path).read_text(encoding="utf-8"), Loader=_UniqueLoader)
    except (yaml.YAMLError, TypeError):
        raise WorkspaceError(
            f"Invalid YAML or duplicate key in {Path(path).name}"
        ) from None


@dataclass(frozen=True)
class EnvironmentSpec:
    name: str
    inventory: Path
    vars_file: Path | None = None
    local_vars_file: Path | None = None


@dataclass(frozen=True)
class Workspace:
    root: Path
    name: str
    environments: dict[str, EnvironmentSpec]
    vars_file: Path | None = None
    profiles_file: Path | None = None
    profiles_local_file: Path | None = None
    local_dir: Path | None = None
    artifacts_dir: Path | None = None
    ssh_config: Path | None = None
    catalogs: dict[str, Path] = field(default_factory=dict)
    playbooks_dir: Path | None = None
    roles: tuple[str, ...] = ()
    credentials_file: Path | None = None

    def require_environment(self, env_name: str) -> EnvironmentSpec:
        key = str(env_name)
        if key not in self.environments:
            known = ", ".join(sorted(self.environments)) or "(none)"
            raise WorkspaceError(
                f"Unknown environment {key!r} in workspace {self.name!r}. Registered: {known}"
            )
        return self.environments[key]

    def resolve_inventory(self) -> Path:
        """Return an Ansible inventory file compatible with the golurk plugin."""
        base_dir = self.local_dir or (self.root / ".local")
        base_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if base_dir.is_symlink() or base_dir.stat().st_mode & 0o077:
            raise WorkspaceError("Local override directory must be private (0700)")
        gen_dir = base_dir / ".generated"
        if gen_dir.is_symlink():
            raise WorkspaceError("Generated inventory directory must not be a symlink")
        gen_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        out = gen_dir / "inventory.golurk.yml"
        doc: dict[str, Any] = {
            "plugin": "golurk",
            "vars": {
                "golurk_workspace_root": str(self.root),
                "golurk_config_root": str(self.root),
            },
            "environments": {},
            "roles": list(self.roles),
        }
        if self.credentials_file is not None:
            doc["credentials_file"] = str(self.credentials_file)
        if self.vars_file is not None:
            doc["vars_file"] = str(self.vars_file)
        if self.profiles_file is not None:
            doc["profiles_file"] = str(self.profiles_file)
        if self.profiles_local_file is not None:
            doc["profiles_local_file"] = str(self.profiles_local_file)
        for env_name, spec in self.environments.items():
            entry: dict[str, Any] = {"inventory": str(spec.inventory)}
            if spec.vars_file is not None:
                entry["vars"] = str(spec.vars_file)
            if spec.local_vars_file is not None:
                entry["local_vars"] = str(spec.local_vars_file)
            doc["environments"][env_name] = entry
        with tempfile.NamedTemporaryFile(
            mode="w", dir=gen_dir, prefix="inventory-", delete=False, encoding="utf-8"
        ) as stream:
            temporary = Path(stream.name)
            try:
                stream.write(yaml.safe_dump(doc, sort_keys=False, allow_unicode=True))
                stream.flush()
                os.fsync(stream.fileno())
                os.replace(temporary, out)
            finally:
                temporary.unlink(missing_ok=True)
        return out

    def ansible_parameters(self) -> dict[str, Any]:
        values = {
            "golurk_workspace_root": str(self.root),
            "golurk_config_root": str(self.root),
        }
        for kind in ("projects", "fastapi", "nginx"):
            if kind not in self.catalogs:
                continue
            path = self.catalogs[kind]
            if kind != "projects" and path.is_dir():
                path = path / (kind + ".yml")
            values[kind + "_config_file"] = str(path)
        return values

    def group_variables(self, assets_root: Path) -> dict[str, dict[str, Any]]:
        """Preserve Ansible's group/host precedence for any authoritative inventory."""
        common = read_yaml(assets_root / "group_vars/all.yml") or {}
        if self.vars_file:
            common.update(read_yaml(self.vars_file) or {})
        common.update(self.ansible_parameters())
        common.update(
            golurk_root=str(assets_root), golurk_environments=list(self.environments)
        )
        groups = {"all": common}
        for name, spec in self.environments.items():
            variables = {"deployment_environment": name}
            for path in (spec.vars_file, spec.local_vars_file):
                if path is None or path == spec.local_vars_file and not path.exists():
                    continue
                document = read_yaml(path)
                if not isinstance(document, dict):
                    raise WorkspaceError(
                        f"Environment {name} variables must be a mapping"
                    )
                if {"deployment_environment", "golurk_environments"} & document.keys():
                    raise WorkspaceError(
                        "Environment variables cannot override inventory identity"
                    )
                variables.update(document)
            groups["env_" + name] = variables
            topology = read_yaml(spec.inventory)
            role_variables = topology.get("roles", {})
            if not isinstance(role_variables, dict) or set(role_variables) - set(
                self.roles
            ):
                raise WorkspaceError(f"Unknown role variables in {name}")
            for role in self.roles:
                values = role_variables.get(role, {})
                if not isinstance(values, dict):
                    raise WorkspaceError(f"Role {role} variables must be a mapping")
                groups[f"{role}_{name}"] = values
        return groups

    def catalog_variables(self, kind: str, names: list[str]) -> dict[str, Any]:
        catalog = self.catalogs[kind]
        if not names or any(not _NAME_RE.fullmatch(name) for name in names):
            raise WorkspaceError(f"Select valid {kind} application names")
        files = (
            [catalog / (name + ".yml") for name in names]
            if catalog.is_dir()
            else [catalog]
        )
        if any(
            not file.is_file()
            or (catalog.is_dir() and file.resolve().parent != catalog.resolve())
            for file in files
        ):
            raise WorkspaceError(f"Unknown {kind} application")
        if kind == "pm2" and len(files) > 1:
            raise WorkspaceError("Select one PM2 catalog per invocation")
        merged: dict[str, Any] = {}
        for file in files:
            document = read_yaml(file)
            if not isinstance(document, dict):
                raise WorkspaceError(f"{kind} catalog must contain a mapping")
            for key, value in document.items():
                if key == "services":
                    if not isinstance(value, list):
                        raise WorkspaceError("services must be a list")
                    merged.setdefault(key, []).extend(value)
                elif key in merged and merged[key] != value:
                    raise WorkspaceError(f"Conflicting {kind} catalog setting: {key}")
                else:
                    merged[key] = value
        return merged

    def effective_ssh_config(self) -> Path | None:
        if self.ssh_config is not None and self.ssh_config.is_file():
            return self.ssh_config
        if self.local_dir is not None:
            candidate = self.local_dir / "ssh_config"
            if candidate.is_file():
                return candidate
        return None


def _resolve_child(
    root: Path, relative: Any, *, label: str, must_exist: bool = False
) -> Path | None:
    if relative is None or relative == "":
        return None
    if not isinstance(relative, str):
        raise WorkspaceError(f"{label} must be a relative path string")
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts:
        raise WorkspaceError(f"{label} must stay inside workspace root: {relative!r}")
    target = root / rel
    if target.is_symlink():
        raise WorkspaceError(f"{label} must not be a symlink: {relative!r}")
    resolved = target.resolve()
    if resolved != root and root not in resolved.parents:
        raise WorkspaceError(f"{label} escapes workspace root: {relative!r}")
    if must_exist and not target.exists():
        raise WorkspaceError(f"{label} not found: {target}")
    return target


def _check_keys(value, allowed, label):
    if any(not isinstance(key, str) for key in value):
        raise WorkspaceError(f"{label} fields must be strings")
    unknown = set(value) - set(allowed)
    if unknown:
        raise WorkspaceError(f"Unknown {label} fields: {', '.join(sorted(unknown))}")


def load_workspace(path: Path | str) -> Workspace:
    candidate = Path(path).expanduser().resolve()
    if candidate.is_dir():
        manifest_path = candidate / WORKSPACE_FILENAME
    else:
        manifest_path = candidate
    if not manifest_path.is_file():
        raise WorkspaceError(f"Workspace manifest not found: {manifest_path}")
    root = manifest_path.parent
    raw = read_yaml(manifest_path)
    if not isinstance(raw, dict):
        raise WorkspaceError(
            f"Workspace manifest must be a YAML mapping: {manifest_path}"
        )

    _check_keys(
        raw,
        {
            "apiVersion",
            "name",
            "environments",
            "defaults",
            "catalogs",
            "extensions",
            "roles",
        },
        "workspace",
    )
    api_version = raw.get("apiVersion", WORKSPACE_API_VERSION)
    if api_version != WORKSPACE_API_VERSION:
        raise WorkspaceError(
            f"Unsupported workspace apiVersion {api_version!r}; expected {WORKSPACE_API_VERSION!r}"
        )

    ws_name = str(raw.get("name", root.name))
    if not _NAME_RE.fullmatch(ws_name):
        raise WorkspaceError(f"Invalid workspace name: {ws_name!r}")

    defaults = raw.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise WorkspaceError("defaults must be a YAML mapping")

    _check_keys(
        defaults,
        {
            "local_overrides_dir",
            "artifacts_dir",
            "vars_file",
            "profiles_file",
            "profiles_local_file",
            "credentials_file",
            "ssh_config",
        },
        "defaults",
    )
    local_dir = _resolve_child(
        root,
        defaults.get("local_overrides_dir", ".local"),
        label="defaults.local_overrides_dir",
    )
    if local_dir is None:
        raise WorkspaceError(
            "defaults.local_overrides_dir must be a workspace directory"
        )
    artifacts_dir = _resolve_child(
        root,
        defaults.get("artifacts_dir", ".local/runs"),
        label="defaults.artifacts_dir",
    )
    vars_file = _resolve_child(
        root, defaults.get("vars_file"), label="defaults.vars_file", must_exist=True
    )
    profiles_file = _resolve_child(
        root,
        defaults.get("profiles_file"),
        label="defaults.profiles_file",
        must_exist=True,
    )
    profiles_local_file = _resolve_child(
        root,
        defaults.get(
            "profiles_local_file",
            str((local_dir / "profiles.local.yml").relative_to(root)),
        ),
        label="defaults.profiles_local_file",
    )
    ssh_config = _resolve_child(
        root, defaults.get("ssh_config"), label="defaults.ssh_config"
    )

    raw_envs = raw.get("environments")
    if not isinstance(raw_envs, dict) or not raw_envs:
        raise WorkspaceError("environments must be a non-empty mapping in golurk.yml")

    environments: dict[str, EnvironmentSpec] = {}
    for env_key, entry in raw_envs.items():
        env_name = str(env_key)
        if not _ENV_RE.fullmatch(env_name):
            raise WorkspaceError(f"Invalid environment name: {env_name!r}")
        if isinstance(entry, str):
            inv_path = _resolve_child(
                root, entry, label=f"environments.{env_name}", must_exist=True
            )
            v_file = None
            lv_file = (
                local_dir / "secrets" / f"{env_name}.yml"
                if local_dir is not None
                else None
            )
        elif isinstance(entry, dict):
            _check_keys(
                entry, {"inventory", "vars", "local_vars"}, f"environment {env_name}"
            )
            inv_path = _resolve_child(
                root,
                entry.get("inventory"),
                label=f"environments.{env_name}.inventory",
                must_exist=True,
            )
            v_file = _resolve_child(
                root,
                entry.get("vars"),
                label=f"environments.{env_name}.vars",
                must_exist=True,
            )
            lv_file = _resolve_child(
                root,
                entry.get(
                    "local_vars",
                    str((local_dir / "secrets" / f"{env_name}.yml").relative_to(root)),
                ),
                label=f"environments.{env_name}.local_vars",
            )
        else:
            raise WorkspaceError(f"environments.{env_name} must be a path or mapping")
        if inv_path is None:
            raise WorkspaceError(f"environments.{env_name}.inventory is required")
        environments[env_name] = EnvironmentSpec(
            name=env_name,
            inventory=inv_path,
            vars_file=v_file,
            local_vars_file=lv_file,
        )

    raw_catalogs = raw.get("catalogs") or {}
    if not isinstance(raw_catalogs, dict):
        raise WorkspaceError("catalogs must be a YAML mapping")
    _check_keys(
        raw_catalogs,
        {"projects", "fastapi", "nginx", "pm2", "services", "flows"},
        "catalogs",
    )
    catalogs: dict[str, Path] = {}
    for key, rel in raw_catalogs.items():
        resolved = _resolve_child(root, rel, label=f"catalogs.{key}")
        if resolved is not None:
            catalogs[str(key)] = resolved

    extensions = raw.get("extensions") or {}
    if not isinstance(extensions, dict):
        raise WorkspaceError("extensions must be a YAML mapping")
    _check_keys(extensions, {"playbooks_dir"}, "extensions")
    playbooks_dir = _resolve_child(
        root, extensions.get("playbooks_dir"), label="extensions.playbooks_dir"
    )
    roles = raw.get("roles")
    if (
        not isinstance(roles, list)
        or not roles
        or any(
            not isinstance(r, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", r)
            for r in roles
        )
    ):
        raise WorkspaceError("roles must be a non-empty list of role names")
    if len(set(roles)) != len(roles):
        raise WorkspaceError("roles must be unique")
    credentials_file = _resolve_child(
        root,
        defaults.get(
            "credentials_file", str((local_dir / "credentials.yml").relative_to(root))
        ),
        label="defaults.credentials_file",
    )

    return Workspace(
        root=root,
        name=ws_name,
        environments=environments,
        vars_file=vars_file,
        profiles_file=profiles_file,
        profiles_local_file=profiles_local_file,
        local_dir=local_dir,
        artifacts_dir=artifacts_dir,
        ssh_config=ssh_config,
        catalogs=catalogs,
        playbooks_dir=playbooks_dir,
        roles=tuple(roles),
        credentials_file=credentials_file,
    )


def discover_workspace(
    explicit: Path | str | None = None,
    cwd: Path | None = None,
) -> Workspace | None:
    """Locate a Golurk workspace via explicit path, GOLURK_WORKSPACE, or CWD lookup."""
    if explicit is not None:
        return load_workspace(explicit)
    env_path = os.environ.get("GOLURK_WORKSPACE")
    if env_path:
        return load_workspace(env_path)
    start = (cwd or Path.cwd()).resolve()
    for directory in (start, *start.parents):
        for manifest in (
            directory / WORKSPACE_FILENAME,
            directory / "deploy" / WORKSPACE_FILENAME,
        ):
            if manifest.is_file():
                return load_workspace(manifest)
    return None


def build_ansible_env(workspace: Workspace | None, assets_root: Path) -> dict[str, str]:
    """Assemble clean environment variables for invoking Ansible from Golurk."""
    env = dict(os.environ)
    env.update(
        {
            "ANSIBLE_CONFIG": str(assets_root / "ansible.cfg"),
            "ANSIBLE_INVENTORY_PLUGINS": str(assets_root / "plugins" / "inventory"),
            "ANSIBLE_CALLBACK_PLUGINS": str(assets_root / "plugins" / "callback"),
            "ANSIBLE_FILTER_PLUGINS": str(assets_root / "plugins" / "filter"),
            "ANSIBLE_NOCOWS": "1",
            "ANSIBLE_DUPLICATE_YAML_DICT_KEY": "error",
            "ANSIBLE_RETRY_FILES_ENABLED": "false",
            "GOLURK_ROOT": str(assets_root),
        }
    )
    if workspace is not None:
        env["GOLURK_WORKSPACE"] = str(workspace.root)
        env["GOLURK_CONFIG_ROOT"] = str(workspace.root)
        ssh_cfg = workspace.effective_ssh_config()
        if ssh_cfg is not None:
            existing_args = env.get(
                "ANSIBLE_SSH_ARGS",
                "-o ControlMaster=auto -o ControlPersist=5m -o ServerAliveInterval=30 -o ServerAliveCountMax=4",
            )
            if "-F " not in existing_args:
                env["ANSIBLE_SSH_ARGS"] = f"{existing_args} -F {ssh_cfg}"
    return env
