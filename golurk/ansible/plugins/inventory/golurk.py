from __future__ import annotations

import os
import re
from pathlib import Path

from ansible.errors import AnsibleParserError
from ansible.plugins.inventory import BaseInventoryPlugin


DOCUMENTATION = r"""
name: golurk
plugin_type: inventory
short_description: Load Golurk multi-environment inventory files
description:
  - Loads each host once with explicit registered role membership.
  - Enforces unique host and endpoint membership per environment.
  - Creates aggregate role, environment, and target groups automatically.
  - Supports optional local profile overrides so secrets stay out of Git.
options:
  plugin:
    description: Token that identifies this inventory plugin.
    required: true
    choices: [golurk]
  roles:
    description: Registered role names; topology references outside this list fail.
    required: true
    type: list
    elements: str
  credentials_file:
    description: Private file with credential profiles and host-to-profile mapping.
    required: false
    type: path
  environments:
    description: >-
      Environment names mapped to host topology files, or mappings with
      inventory (required), vars and local_vars (optional) file paths.
    required: true
    type: dict
  profiles_file:
    description: Optional YAML mapping of reusable host connection profiles.
    required: false
    type: path
  profiles_local_file:
    description: Optional local-only YAML mapping merged over profiles_file if present.
    required: false
    type: path
  vars_file:
    description: Optional YAML file loaded into the all group.
    required: false
    type: path
  vars:
    description: Optional inline variables merged into the all group.
    required: false
    type: dict
"""


class InventoryModule(BaseInventoryPlugin):
    NAME = "golurk"
    _config_keys = {
        "environments",
        "plugin",
        "profiles_file",
        "profiles_local_file",
        "vars",
        "vars_file",
        "roles",
        "credentials_file",
    }
    _env_entry_keys = {"inventory", "vars", "local_vars"}
    _protected_vars = {"deployment_environment", "inventory_dir", "inventory_file", "deployment_roles", "golurk_environments"}
    _name_pattern = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
    _loose_name_pattern = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_]*$")
    _accepted_suffixes = (
        ".golurk.yml",
        ".golurk.yaml",
        "inventory.yml",
        "inventory.yaml",
    )

    def verify_file(self, path):
        if not super().verify_file(path):
            return False
        basename = os.path.basename(path)
        return basename in ("inventory.yml", "inventory.yaml") or path.endswith(
            self._accepted_suffixes
        )

    def parse(self, inventory, loader, path, cache=True):
        super().parse(inventory, loader, path, cache)
        config = self._load_mapping(loader, path, "inventory")
        if config.get("plugin") != self.NAME:
            raise AnsibleParserError(f"[golurk] {path} must define plugin: {self.NAME}")
        self._reject_unknown_keys("inventory", config, self._config_keys)

        self.inventory_file = path
        self.inventory_dir = os.path.dirname(path)

        base_profiles = self._load_optional_mapping(
            loader, path, config.get("profiles_file"), "profiles", must_exist=True
        )
        local_profiles = self._load_optional_mapping(
            loader, path, config.get("profiles_local_file"), "profiles_local", must_exist=False
        )
        self.profiles = {}
        for source_label, table in (("profile", base_profiles), ("local profile", local_profiles)):
            for name, values in table.items():
                self._validate_name(source_label, name, allow_numeric=True)
                self._validate_vars(f"{source_label} {name}", values)
                if source_label == "profile" and set(values) & {"ansible_password", "ansible_become_password"}:
                    raise AnsibleParserError("[golurk] Passwords must be in local credentials")
                merged = dict(self.profiles.get(name, {}))
                merged.update(values)
                self.profiles[name] = merged

        all_vars = self._load_mapping(loader, str(Path(__file__).resolve().parents[2] / "group_vars/all.yml"), "framework defaults")
        all_vars.update(self._load_optional_mapping(
            loader, path, config.get("vars_file"), "vars", must_exist=True
        ))
        inline_vars = config.get("vars", {})
        self._validate_vars("vars", inline_vars)
        all_vars.update(inline_vars)
        for name, value in all_vars.items():
            inventory.set_variable("all", name, value)

        environments = config.get("environments")
        if not isinstance(environments, dict) or not environments:
            raise AnsibleParserError("[golurk] environments must be a non-empty mapping")

        inventory.set_variable("all", "golurk_environments", list(environments))
        self.host_environments = {}
        self.endpoint_environments = {}
        self.endpoint_hosts = {}
        self.group_origins = {"target_servers": ("aggregate", "target_servers")}
        inventory.add_group("target_servers")

        self.roles = config.get("roles")
        if not isinstance(self.roles, list) or not self.roles or any(not isinstance(r, str) for r in self.roles) or len(set(self.roles)) != len(self.roles):
            raise AnsibleParserError("[golurk] roles must be a non-empty unique list")
        for role in self.roles:
            self._validate_name("role", role)
            if role in {"target_servers", "all", "ungrouped"}:
                raise AnsibleParserError("[golurk] Reserved aggregate role name")
        credential_path = config.get("credentials_file")
        if credential_path and os.path.exists(credential_path):
            info = os.stat(credential_path, follow_symlinks=False)
            if os.path.islink(credential_path) or info.st_mode & 0o077 or os.stat(os.path.dirname(credential_path)).st_mode & 0o077:
                raise AnsibleParserError("[golurk] Credentials require private file and parent permissions (0600/0700)")
        credentials = self._load_optional_mapping(loader, path, config.get("credentials_file"), "credentials", must_exist=False)
        self._reject_unknown_keys("credentials", credentials, {"profiles", "hosts"})
        self.credentials = credentials.get("profiles", {})
        self.host_credentials = credentials.get("hosts", {})
        if not isinstance(self.credentials, dict) or not isinstance(self.host_credentials, dict):
            raise AnsibleParserError("[golurk] credentials profiles and hosts must be mappings")
        for name, values in self.credentials.items():
            self._validate_vars("credential profile", values)
            self._reject_unknown_keys("credential profile", values, {"ansible_password", "ansible_become_password", "ansible_ssh_private_key_file"})
        self.private_addresses = {}
        for environment, entry in environments.items():
            environment = str(environment)
            self._validate_name("environment", environment, allow_numeric=True)
            source, env_vars_file, env_local_vars_file = self._parse_env_entry(environment, entry)
            source_path = loader.path_dwim_relative(self.inventory_dir, "", source)
            topology = self._load_mapping(loader, source_path, f"environment {environment}")
            self._reject_unknown_keys("topology", topology, {"defaults", "roles", "hosts"})
            defaults = topology.get("defaults", {})
            if not isinstance(defaults, dict):
                raise AnsibleParserError("[golurk] topology defaults must be a mapping")
            self._reject_unknown_keys("topology defaults", defaults, {"profile", "vars"})
            self._validate_vars("topology default vars", defaults.get("vars", {}))
            default_profile = defaults.get("profile")
            self._validate_profile(default_profile, environment)
            role_vars = topology.get("roles", {})
            if not isinstance(role_vars, dict) or set(role_vars) - set(self.roles):
                raise AnsibleParserError(f"[golurk] Unknown role in {environment}")
            env_group = f"env_{environment}"
            self._add_group(inventory, env_group, ("environment", environment))
            inventory.set_variable(env_group, "deployment_environment", environment)
            for file_ref, must_exist, label in (
                (env_vars_file, True, f"environment {environment} vars"),
                (env_local_vars_file, False, f"environment {environment} local vars"),
            ):
                values = self._load_optional_mapping(loader, path, file_ref, label, must_exist=must_exist)
                self._validate_vars(label, values)
                for key, value in values.items():
                    inventory.set_variable(env_group, key, value)
            for role in self.roles:
                values = role_vars.get(role, {})
                self._validate_vars(f"role {role}", values)
                self._add_role_environment(inventory, role, environment, values)
            hosts = topology.get("hosts")
            if not isinstance(hosts, dict):
                raise AnsibleParserError(f"[golurk] hosts in {environment} must be a mapping")
            for host, values in hosts.items():
                if not isinstance(host, str) or not isinstance(values, dict):
                    raise AnsibleParserError("[golurk] host definitions must be named mappings")
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", host) or host in {"localhost", "all", "ungrouped"}:
                    raise AnsibleParserError("[golurk] Invalid or reserved host alias")
                values = values.copy()
                roles = values.pop("roles", None)
                if not isinstance(roles, list) or not roles or any(r not in self.roles for r in roles) or len(set(roles)) != len(roles):
                    raise AnsibleParserError(f"[golurk] Invalid or unknown roles for {host}")
                profile = values.pop("profile", default_profile)
                self._validate_profile(profile, host)
                merged = dict(self.profiles.get(profile, {}))
                merged.update(defaults.get("vars", {}))
                merged.update(values)
                merged.setdefault("deployment_node_id", host)
                private = merged.get("private_ip")
                if private:
                    key = (environment, str(private))
                    previous = self.private_addresses.setdefault(key, host)
                    if previous != host:
                        raise AnsibleParserError(f"[golurk] Duplicate private_ip in {environment}: {previous}, {host}")
                credential = self.host_credentials.get(host)
                if credential is not None:
                    if not isinstance(credential, str) or credential not in self.credentials:
                        raise AnsibleParserError(f"[golurk] Missing credential profile for {host}")
                    merged.update(self.credentials[credential])
                if os.environ.get("GOLURK_REQUIRE_CREDENTIALS") == "1" and not any(isinstance(merged.get(k), str) and merged[k].strip() for k in ("ansible_password", "ansible_ssh_private_key_file")):
                    raise AnsibleParserError(f"[golurk] Missing credentials for {host}; configure password profile or explicit SSH key")
                self._add_host(inventory, host, environment, f"target_servers_{environment}", merged)
                inventory.set_variable(host, "deployment_roles", roles)
                for role in roles:
                    inventory.add_host(host, group=f"{role}_{environment}")
        if set(self.host_credentials) - set(self.host_environments):
            raise AnsibleParserError("[golurk] Credentials reference unknown hosts")

    def _parse_env_entry(self, environment, entry):
        if isinstance(entry, str) and entry:
            return entry, None, None
        if isinstance(entry, dict):
            self._reject_unknown_keys(f"environment {environment}", entry, self._env_entry_keys)
            source = entry.get("inventory")
            if not isinstance(source, str) or not source:
                raise AnsibleParserError(
                    f"[golurk] Inventory source for {environment} must define a non-empty inventory path"
                )
            return source, entry.get("vars"), entry.get("local_vars")
        raise AnsibleParserError(
            f"[golurk] Inventory source for {environment} must be a file path or mapping"
        )

    def _add_role_environment(self, inventory, role, environment, variables):
        role_environment = f"{role}_{environment}"
        target_environment = f"target_servers_{environment}"
        environment_group = f"env_{environment}"
        self._add_group(inventory, role, ("role", role))
        self._add_group(inventory, role_environment, ("role_environment", role, environment))
        self._add_group(inventory, target_environment, ("target_environment", environment))
        inventory.add_child(role, role_environment)
        inventory.add_child("target_servers", target_environment)
        inventory.add_child(environment_group, target_environment)
        inventory.add_child(target_environment, role_environment)
        for name, value in variables.items():
            inventory.set_variable(role_environment, name, value)

    def _add_host(self, inventory, host, environment, group, host_vars):
        if host_vars is None:
            host_vars = {}
        if not isinstance(host_vars, dict):
            raise AnsibleParserError(f"[golurk] Variables for host {host} must be a mapping")
        host_vars = host_vars.copy()
        profile = host_vars.pop("profile", None)
        self._validate_profile(profile, f"host {host}")
        self._validate_vars(f"host {host}", host_vars)

        self._record_environment(self.host_environments, host, environment, f"Host {host}")
        endpoint = str(host_vars.get("ansible_host", host))
        self._record_environment(
            self.endpoint_environments, endpoint, environment, f"Endpoint {endpoint}"
        )

        previous = self.endpoint_hosts.setdefault(endpoint, host)
        if previous != host:
            raise AnsibleParserError(f"[golurk] Endpoint shared by {previous} and {host}")
        inventory.add_host(host, group=group)
        inventory.set_variable(host, "inventory_file", self.inventory_file)
        inventory.set_variable(host, "inventory_dir", self.inventory_dir)
        for name, value in {**self.profiles.get(profile, {}), **host_vars}.items():
            inventory.set_variable(host, name, value)

    def _load_optional_mapping(self, loader, config_path, source, label, *, must_exist=True):
        if not source:
            return {}
        path = loader.path_dwim_relative(os.path.dirname(config_path), "", source)
        if not must_exist and not os.path.exists(path):
            return {}
        return self._load_mapping(loader, path, label)

    @staticmethod
    def _load_mapping(loader, path, label):
        value = loader.load_from_file(path)
        if value is None:
            return {}
        if not isinstance(value, dict):
            raise AnsibleParserError(f"[golurk] {label} file must contain a mapping: {path}")
        return value

    def _add_group(self, inventory, name, origin):
        previous = self.group_origins.setdefault(name, origin)
        if previous != origin:
            raise AnsibleParserError(
                f"[golurk] Generated group {name} is ambiguous: {previous} conflicts with {origin}"
            )
        inventory.add_group(name)

    @staticmethod
    def _record_environment(registry, key, environment, label):
        previous = registry.setdefault(key, environment)
        if previous != environment:
            raise AnsibleParserError(f"[golurk] {label} belongs to both {previous} and {environment}")

    def _validate_profile(self, profile, location):
        if profile is not None and profile not in self.profiles:
            raise AnsibleParserError(f"[golurk] Unknown profile {profile} for {location}")

    def _validate_vars(self, location, values):
        if not isinstance(values, dict):
            raise AnsibleParserError(f"[golurk] {location} must be a mapping")
        if any(not isinstance(name, str) for name in values):
            raise AnsibleParserError(f"[golurk] Variable names in {location} must be strings")
        protected = self._protected_vars.intersection(values)
        if protected:
            names = ", ".join(sorted(protected))
            raise AnsibleParserError(f"[golurk] {location} cannot override plugin variables: {names}")

    @staticmethod
    def _reject_unknown_keys(location, values, allowed):
        unknown = set(values) - allowed
        if unknown:
            raise AnsibleParserError(f"[golurk] Unknown keys in {location}: {', '.join(sorted(unknown))}")

    def _validate_name(self, kind, value, allow_numeric=False):
        value = str(value)
        pattern = self._loose_name_pattern if allow_numeric else self._name_pattern
        if not pattern.fullmatch(value):
            raise AnsibleParserError(f"[golurk] Invalid {kind} name: {value}")
