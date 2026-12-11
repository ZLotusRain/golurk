"""Actual Linux process proof and an explicitly separate local substitute."""
from __future__ import annotations

import hashlib
import grp
import json
import os
from pathlib import Path
import re
import shlex
import stat
from decimal import Decimal, InvalidOperation
import pwd
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from .executor import atomic_json, digest, timestamp


def _unit_argument(value):
    value = str(value)
    if any(character in value for character in "\x00\r\n"):
        raise ValueError("invalid_unit_value")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _unit_directory(value):
    # WorkingDirectory is one literal path, not an ExecStart argument list.
    value = str(value)
    if not value.startswith('/') or value != value.strip() or any(c in value for c in "\x00\r\n\\"):
        raise ValueError('invalid_unit_directory')
    return value.replace('%', '%%')


def render_unit(instance):
    """One foreground process, finite crash starts, no login shell inheritance."""
    argv = instance["argv"]
    if not argv or argv[0] != instance["entrypoint"] or "crawl" not in argv:
        raise ValueError("foreground_start_sh_required")
    if any(arg in {"multi", "--detach", "-D"} for arg in argv):
        raise ValueError("background_launch_forbidden")
    supervisor = instance.get("supervisor", {})
    if supervisor.get("start_limit_interval", "infinity") != "infinity":
        raise ValueError("finite_lifetime_start_budget_required")
    burst = int(supervisor.get("start_limit_burst", 3))
    restart_sec = float(supervisor.get("restart_sec", 5))
    if not 1 <= burst <= 10 or not 1 <= restart_sec <= 3600:
        raise ValueError("invalid_supervisor_budget")
    environment = {"GOLURK_ENV": instance["environment"], "GOLURK_ENV_DIR": instance["env_dir"],
                   "GOLURK_FLOW_INSTANCE_ID": instance["instance_id"],
                   "GOLURK_FLOW_CONFIG_DIGEST": instance["config_digest"],
                   "GOLURK_FLOW_CODE_DIGEST": instance["code_digest"],
                   "GOLURK_FLOW_ENV_DIGEST": instance["env_digest"]}
    if instance.get("runtime_bin"):
        environment["GOLURK_RUNTIME_BIN"] = instance["runtime_bin"]
    if instance.get("allocator_env"):
        environment["GOLURK_ALLOCATOR_ENV"] = instance["allocator_env"]
    # env values remain exclusively in the existing start.sh literal env reader.
    lines = ["# Managed by golurk InstanceDeploymentFlow", "[Unit]",
             "Description=Golurk Flow " + instance["instance_id"],
             "After=network-online.target", "Wants=network-online.target",
             "StartLimitIntervalSec=infinity", "StartLimitBurst=" + str(burst),
             "[Service]", "Type=simple", "User=" + instance.get("service_user", "root"),
             "Group=" + instance.get("service_group", "root"),
             "WorkingDirectory=" + _unit_directory(instance["working_directory"])]
    lines.extend("Environment=" + _unit_argument(key + "=" + value)
                 for key, value in environment.items())
    if instance.get("env_keys"):
        lines.append("UnsetEnvironment=" + " ".join(instance["env_keys"]))
    lines += ["ExecStart=" + " ".join(_unit_argument(arg) for arg in argv),
              "Restart=" + ("on-failure" if instance["mode"] == "continuous" else "no"),
              "RestartSec=" + str(restart_sec), "KillMode=control-group", "KillSignal=SIGTERM",
              "SendSIGKILL=no", "TimeoutStopSec=60", "StandardOutput=journal",
              "StandardError=journal", "[Install]", "WantedBy=multi-user.target", ""]
    return "\n".join(lines)


def _read_environment_file(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError("invalid_environment_file")
    values = {}
    for line in path.read_text().splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        match = re.fullmatch(r"\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)", line)
        if not match:
            raise ValueError("invalid_environment_file")
        value = match[2].strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[match[1]] = value
    return values


def verify_materials(instance):
    """Read deployed artifacts, never install or duplicate env rendering logic."""
    root = Path(instance["working_directory"]).resolve()
    manifest = instance.get("code_manifest", {})
    if not manifest or digest(manifest) != instance["code_digest"]:
        raise ValueError("missing_or_changed_code_manifest")
    for relative, expected in manifest.items():
        path = (root / relative).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            raise ValueError("code_manifest_path_invalid")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("deployed_code_drift")
    environment = _read_environment_file(instance["env_file"])
    if sorted(environment) != sorted(instance["env_keys"]) or digest(environment) != instance["env_digest"]:
        raise ValueError("deployed_environment_drift")
    allocator = Path(instance["allocator_env"])
    if allocator.is_symlink():
        raise ValueError("allocator_symlink_forbidden")
    if instance["allocator_digest"] == "absent":
        if allocator.exists():
            raise ValueError("unexpected_allocator_profile")
    elif not allocator.is_file() or hashlib.sha256(allocator.read_bytes()).hexdigest() != instance["allocator_digest"]:
        raise ValueError("allocator_profile_drift")
    return environment


def _runtime_prefix_verified(prefix, executable_path, runtime):
    runtime_path = Path(runtime)
    if not runtime_path.is_absolute() or not runtime_path.is_file():
        return False
    executable = executable_path.resolve()
    if prefix == [runtime] and executable == runtime_path.resolve():
        return True
    with runtime_path.open('rb') as stream:
        first_line = stream.readline(4096).decode(errors='replace').strip()
    if not first_line.startswith('#!'):
        return False
    interpreter = first_line[2:].split()
    # Standard Python console-script shebangs only. env/shell launchers do not
    # identify a specific interpreter and require a separately approved design.
    if len(interpreter) != 1 or Path(interpreter[0]).name in {'env', 'sh', 'bash', 'dash', 'zsh'}:
        return False
    return (len(prefix) == 2 and prefix[1] == runtime
            and Path(prefix[0]).resolve() == Path(interpreter[0]).resolve() == executable)


# Only these manager properties enter evidence. Never include Environment,
# ExecStart, unit contents, or arbitrary command diagnostics.
SUPERVISOR_FIELDS = (
    "Restart", "RestartUSec", "StartLimitIntervalUSec", "StartLimitBurst",
    "KillMode", "KillSignal", "SendSIGKILL", "TimeoutStopUSec", "UnitFileState",
    "FragmentPath", "DropInPaths", "NeedDaemonReload", "Names", "Id",
    "StartLimitAction", "FailureAction", "SuccessAction",
)


def _properties(output):
    result = {}
    for line in output.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        if key in result:
            raise ValueError("duplicate_systemd_property")
        result[key] = value
    return result


def _duration_usec(value):
    """Normalize systemctl show's time spans; bare D-Bus numbers are usec."""
    if value in {"infinity", "18446744073709551615"}:
        return "infinity"
    if re.fullmatch(r"[0-9]+", value):
        return int(value)
    scales = {"us": 1, "µs": 1, "μs": 1, "ms": 1000, "s": 1000000,
              "min": 60000000, "h": 3600000000, "d": 86400000000}
    pieces = list(re.finditer(r"([0-9]+(?:\.[0-9]+)?)\s*(us|µs|μs|ms|min|s|h|d)", value))
    if not pieces or "".join(value[m.start():m.end()] for m in pieces).replace(" ", "") != value.replace(" ", ""):
        raise ValueError("unrecognized_systemd_duration")
    total = sum(Decimal(match[1]) * scales[match[2]] for match in pieces)
    if total != total.to_integral_value():
        raise ValueError("fractional_microsecond_duration")
    return int(total)


def _path_list(value):
    # Do not guess escaped systemctl paths. Unsupported forms fail closed.
    if "\\" in value:
        raise ValueError("unrecognized_systemd_path_escape")
    values = shlex.split(value)
    result = []
    for item in values:
        if not item.startswith("/") or any(c in item for c in "\x00\r\n"):
            raise ValueError("unrecognized_systemd_path")
        result.append(str(Path(item)))
    return result


def _dropin_directories(unit):
    stem = unit.removesuffix(".service")
    names = {unit + ".d", "service.d"}
    names.update(stem[:position + 1] + ".service.d"
                 for position, character in enumerate(stem) if character == "-")
    return sorted(names)


def _file_evidence(path):
    result = {"path": str(path), "exists": False, "symlink": False}
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return result
    result["exists"] = True
    result["symlink"] = stat.S_ISLNK(metadata.st_mode)
    if not stat.S_ISREG(metadata.st_mode):
        result["regular"] = False
        return result
    result["regular"] = True
    if metadata.st_size > 1048576:
        raise ValueError("unit_file_too_large")
    result["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _expected_supervisor(instance, desired_state=None):
    desired = desired_state or instance["desired_state"]
    return {"Type": "simple", "Restart": "on-failure" if instance["mode"] == "continuous" else "no",
            "RestartUSec": int(Decimal(str(instance["supervisor"]["restart_sec"])) * 1000000),
            "StartLimitIntervalUSec": "infinity",
            "StartLimitBurst": int(instance["supervisor"]["start_limit_burst"]),
            "KillMode": "control-group", "KillSignal": 15, "SendSIGKILL": False,
            "TimeoutStopUSec": 60000000,
            "UnitFileState": "enabled" if desired == "running" and instance["mode"] == "continuous" else "disabled",
            "NeedDaemonReload": False, "StartLimitAction": "none", "FailureAction": "none", "SuccessAction": "none"}


class SystemdBackend:
    simulation = False

    def __init__(self, unit_dir="/etc/systemd/system", *, proc_root="/proc",
                 command_timeout=30, runner=subprocess.run):
        self.unit_dir = Path(unit_dir)
        self.proc_root = Path(proc_root)
        self.command_timeout = command_timeout
        self.runner = runner

    def _command(self, arguments, *, timeout=None):
        return self.runner(arguments, check=True, capture_output=True, text=True,
                           timeout=self.command_timeout if timeout is None else timeout)

    def _unit(self, instance):
        unit = instance["unit"]
        if not re.fullmatch(r"golurk-flow-[A-Za-z0-9_.-]+\.service", unit):
            raise ValueError("invalid_unit_name")
        return unit

    def _supervisor(self, instance, properties, *, desired_state=None):
        """Compare loaded policy and all relevant on-disk sources separately.

        Flow v1 permits one managed fragment and no drop-ins. UnitPath comes
        from the running manager, including runtime/generator/vendor paths;
        scanning it also finds overrides not yet reflected by daemon-reload.
        """
        expected = _expected_supervisor(instance, desired_state)
        evidence = {"expected": expected, "effective": {}, "disk": {}, "reasons": []}
        drift, unknown = [], []
        effective = evidence["effective"]
        enums = {
            "Type": {"simple", "exec", "forking", "oneshot", "dbus", "notify", "notify-reload", "idle"},
            "Restart": {"no", "always", "on-success", "on-failure", "on-abnormal", "on-watchdog", "on-abort"},
            "KillMode": {"control-group", "mixed", "process", "none"},
            "UnitFileState": {"enabled", "enabled-runtime", "linked", "linked-runtime", "alias", "masked", "masked-runtime", "static", "disabled", "indirect", "generated", "transient", "bad"},
            "StartLimitAction": {"none", "reboot", "reboot-force", "reboot-immediate", "poweroff", "poweroff-force", "poweroff-immediate", "exit", "exit-force", "soft-reboot", "soft-reboot-force"},
        }
        enums["FailureAction"] = enums["StartLimitAction"]
        enums["SuccessAction"] = enums["StartLimitAction"]
        not_found = properties.get("LoadState") == "not-found"
        if properties.get("LoadState") not in {"loaded", "not-found"}:
            if "LoadState" in properties:
                drift.append("unit_not_loaded")
            else:
                unknown.append("missing_LoadState")
        # A missing unit has no policy to compare, but its source absence still
        # must be proven; otherwise apply could overwrite unknown disk state.
        for key, wanted in expected.items():
            if not_found and key != "NeedDaemonReload":
                continue
            if key not in properties:
                unknown.append("missing_" + key)
                continue
            raw = properties[key]
            try:
                if key.endswith("USec"):
                    value = _duration_usec(raw)
                elif key == "StartLimitBurst":
                    if not re.fullmatch(r"[0-9]+", raw):
                        raise ValueError("invalid_integer")
                    value = int(raw)
                elif key in {"NeedDaemonReload", "SendSIGKILL"}:
                    value = {"yes": True, "no": False, "true": True, "false": False, "1": True, "0": False}[raw]
                elif key == "KillSignal":
                    value = 15 if raw in {"15", "SIGTERM", "TERM"} else int(raw)
                else:
                    if raw not in enums[key]:
                        raise ValueError("invalid_enum")
                    value = raw
                effective[key] = value
                if value != wanted:
                    drift.append("effective_" + key + "_mismatch")
            except (ValueError, KeyError, InvalidOperation):
                effective[key] = None
                unknown.append("unrecognized_" + key)
        unit = self._unit(instance)
        expected_path = self.unit_dir / unit
        expected_hash = hashlib.sha256(render_unit(instance).encode()).hexdigest()
        evidence["disk"]["expected_fragment_sha256"] = expected_hash
        for key in ("FragmentPath", "DropInPaths"):
            try:
                if key not in properties:
                    raise ValueError("missing_source_property")
                paths = _path_list(properties[key])
                if key == "FragmentPath":
                    if (not_found and paths) or (not not_found and paths != [str(expected_path)]):
                        drift.append("fragment_path_mismatch")
                    effective[key] = paths[0] if len(paths) == 1 else ""
                else:
                    effective[key] = paths
                    if paths:
                        drift.append("loaded_drop_ins_not_declared")
            except ValueError:
                effective[key] = None
                unknown.append("unrecognized_" + key)
        # Aliased units can load another name's drop-ins. Flow does not create
        # aliases, so accepting extra names would weaken the disk scan.
        if not not_found:
            for key in ("Id", "Names"):
                raw = properties.get(key)
                if raw is None:
                    unknown.append("missing_" + key)
                elif raw.split() != [unit]:
                    drift.append("unit_alias_not_declared")
                    effective[key] = "unrecognized_alias"
                else:
                    effective[key] = raw
        try:
            manager = _properties(self._command(["systemctl", "show", "--all", "--property=UnitPath"]).stdout)
            paths = _path_list(manager["UnitPath"])
            if not paths or str(self.unit_dir) not in paths:
                raise ValueError("managed_directory_not_in_UnitPath")
            evidence["disk"]["lookup_paths"] = paths
            fragment = _file_evidence(expected_path)
            evidence["disk"]["fragment"] = fragment
            if not_found:
                if fragment["exists"]:
                    drift.append("unloaded_unit_file")
            elif (not fragment.get("regular") or fragment.get("sha256") != expected_hash):
                drift.append("fragment_content_mismatch")
            candidates, drop_ins = [], []
            for root in map(Path, paths):
                other = root / unit
                if other != expected_path:
                    candidate = _file_evidence(other)
                    if candidate["exists"]:
                        candidates.append(candidate)
                        drift.append("alternate_fragment_not_declared")
                for directory_name in _dropin_directories(unit):
                    directory = root / directory_name
                    if directory.is_symlink():
                        drop_ins.append({"path": str(directory), "exists": True, "symlink": True})
                        continue
                    try:
                        files = list(directory.iterdir())
                    except FileNotFoundError:
                        continue
                    for path in sorted(files):
                        if path.name.endswith(".conf"):
                            drop_ins.append(_file_evidence(path))
            evidence["disk"].update(fragment_candidates=candidates, drop_ins=drop_ins)
            if drop_ins:
                drift.append("disk_drop_ins_not_declared")
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            unknown.append("unit_source_scan_unavailable")
        evidence["reasons"] = sorted(set(drift + unknown))
        verified = False if drift else None if unknown else True
        evidence["status"] = "drift" if drift else "unknown" if unknown else "not_installed" if not_found else "matched"
        return {"supervisor_verified": verified, "supervisor": evidence}

    def apply(self, instance):
        environment_values = verify_materials(instance)
        # Runtime preflight is handled by managed service policies before unit launch.
        log_dir = Path(instance["log_dir"])
        if log_dir.is_symlink():
            raise ValueError("symlink_log_directory_forbidden")
        log_dir.mkdir(parents=True, exist_ok=True, mode=0o750)
        os.chown(log_dir, pwd.getpwnam(instance.get("service_user", "root")).pw_uid,
                 grp.getgrnam(instance.get("service_group", "root")).gr_gid)
        unit = self._unit(instance)
        content = render_unit(instance)
        self.unit_dir.mkdir(parents=True, exist_ok=True)
        path = self.unit_dir / unit
        if path.is_symlink():
            raise ValueError("symlink_unit_forbidden")
        fd, temporary = tempfile.mkstemp(prefix=".golurk-flow-", dir=self.unit_dir)
        try:
            with os.fdopen(fd, "w") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, 0o644)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
        self._command(["systemctl", "daemon-reload"])
        # Never reset-failed on retries: the host's finite start budget remains spent.
        self._command(["systemctl", "enable" if instance["mode"] == "continuous" else "disable", unit])
        self._command(["systemctl", "start", "--no-block", unit])

    def stop(self, instance, *, expected_generation=None, desired_state=None, force=False):
        # Explicit stop cancels pending systemd restart before checking post-state.
        observed = self.observe(instance, desired_state=desired_state)
        if observed.get("supervisor_verified") is not True:
            raise RuntimeError("supervisor_configuration_drift" if observed.get("supervisor_verified") is False
                               else "supervisor_observation_unavailable")
        if observed["status"] == "unknown":
            raise RuntimeError("stop_observation_unavailable")
        if observed.get("reason") == "unit_not_found":
            return
        if observed["status"] == "running" and (not observed.get("identity_verified")
                or not expected_generation or observed.get("generation") != expected_generation):
            raise RuntimeError("generation_changed_before_stop")
        unit = self._unit(instance)
        if force:
            self._command(["systemctl", "disable", unit])
            self._command(["systemctl", "stop", "--no-block", unit])
            try:
                self._command(["systemctl", "kill", "--kill-who=all", "--signal=SIGKILL", unit])
            except subprocess.CalledProcessError:
                # The stop can finish between handoff and kill. Verify below.
                pass
        try:
            self._command(["systemctl", "disable", "--now", unit],
                          timeout=max(self.command_timeout, 75))
        except subprocess.CalledProcessError:
            if not force:
                raise
        if force:
            settled = self.observe(instance, desired_state="maintenance")
            group = _properties(self._command(["systemctl", "show", unit,
                                               "--property=ControlGroup"]).stdout).get("ControlGroup")
            members = self.proc_root.parent / "sys/fs/cgroup" / str(group or "").lstrip("/") / "cgroup.procs"
            if (settled.get("status") not in {"stopped", "failed"}
                    or settled.get("pid", 0) != 0 or settled.get("supervisor_verified") is not True
                    or (group and members.exists() and members.read_text().strip())):
                raise RuntimeError("stop_not_confirmed")
            if settled["status"] == "failed":
                self.reset_failed_start_budget(instance)

    def reset_failed_start_budget(self, instance):
        """Explicit reviewed recovery only, after disabling an initial failed unit."""
        observed = self.observe(instance, desired_state="maintenance")
        if (observed.get("status") not in {"stopped", "failed"}
                or observed.get("pid", 0) != 0
                or observed.get("supervisor_verified") is not True):
            raise RuntimeError("initial_abort_requires_verified_quiescence")
        if observed["status"] == "stopped":
            return observed | {"budget_reset_effect": "not-required"}
        self._command(["systemctl", "reset-failed", self._unit(instance)])
        return self.observe(instance, desired_state="maintenance")

    def observe(self, instance, *, desired_state=None):
        result = {"status": "unknown", "observed_at": timestamp(), "simulation": False,
                  "supervisor_verified": None, "supervisor": {"status": "unknown", "reasons": ["systemd_query_unavailable"]}}
        try:
            fields = ["LoadState", "ActiveState", "SubState", "Type", "MainPID", "ExecMainPID",
                      "ControlGroup", "InvocationID", "ExecMainStatus", "NRestarts"] + list(SUPERVISOR_FIELDS)
            output = self._command(["systemctl", "show", self._unit(instance),
                                    "--all", "--property=" + ",".join(fields)]).stdout
            properties = _properties(output)
            result.update(self._supervisor(instance, properties, desired_state=desired_state))
            if properties.get("LoadState") == "not-found":
                if result["supervisor_verified"] is True:
                    return {**result, "status": "stopped", "reason": "unit_not_found"}
                return {**result, "reason": "unit_absence_not_proven"}
            required = {"MainPID", "ExecMainPID", "ActiveState", "SubState", "InvocationID", "ExecMainStatus", "NRestarts"}
            if not required.issubset(properties) or properties.get("LoadState") != "loaded":
                return {**result, "reason": "runtime_properties_unavailable"}
            active_state = properties["ActiveState"]
            pid, exec_pid = int(properties["MainPID"]), int(properties["ExecMainPID"])
            exit_code, restarts = int(properties["ExecMainStatus"]), int(properties["NRestarts"])
            if min(pid, exec_pid, restarts) < 0:
                return {**result, "reason": "runtime_properties_unavailable"}
            result.update(pid=pid, exit_code=exit_code, restart_count=restarts)
            if not pid:
                if active_state not in {"inactive", "failed"}:
                    return {**result, "reason": "unit_state_not_settled"}
                return {**result, "status": "failed" if active_state == "failed" else "stopped",
                        "generation": properties["InvocationID"] or None}
            if active_state != "active" or not properties["InvocationID"]:
                return {**result, "reason": "unit_state_not_settled"}
            process = self.proc_root / str(pid)
            stat = (process / "stat").read_text()
            ticks = stat[stat.rfind(")") + 2:].split()[19]
            generation = properties.get("InvocationID", "") + ":" + str(pid) + ":" + ticks
            environment = dict(part.split("=", 1) for part in (process / "environ").read_bytes()
                               .decode().split("\0") if "=" in part)
            command = [part.decode() for part in (process / "cmdline").read_bytes().split(b"\0") if part]
            cgroups = [line.split(":", 2)[-1] for line in (process / "cgroup").read_text().splitlines()]
            unit_cgroup = properties.get("ControlGroup")
            cgroup_verified = bool(unit_cgroup) and unit_cgroup in cgroups
            identity = environment.get("GOLURK_FLOW_INSTANCE_ID")
            identity_verified = (identity == instance["instance_id"] and cgroup_verified
                                 and pid == int(properties.get("ExecMainPID", 0))
                                 and properties.get("Type") == "simple")
            expected_args = instance["argv"][2:]
            executable = process / "exe"
            runtime = instance.get("runtime_bin")
            if not runtime:
                return {**result, "status": "unknown", "reason": "runtime_path_unavailable"}
            # A configured runtime executable must appear in argv.
            prefix = command[:-len(expected_args)] if expected_args else []
            runtime_proven = _runtime_prefix_verified(prefix, executable, runtime)
            argv_verified = (bool(expected_args) and command[-len(expected_args):] == expected_args
                             and runtime_proven)
            expected_environment = verify_materials(instance)
            observed_environment = {key: environment.get(key) for key in instance["env_keys"]}
            env_digest = digest(observed_environment)
            env_verified = (observed_environment == expected_environment
                            and environment.get("GOLURK_ENV") == instance["environment"]
                            and environment.get("GOLURK_ENV_DIR") == instance["env_dir"]
                            and environment.get("GOLURK_ALLOCATOR_ENV") == instance["allocator_env"])
            result.update(status="running" if properties.get("ActiveState") == "active" else "unknown",
                          generation=generation, identity=identity, identity_verified=identity_verified,
                          code_digest=environment.get("GOLURK_FLOW_CODE_DIGEST"),
                          config_digest=environment.get("GOLURK_FLOW_CONFIG_DIGEST"),
                          env_digest=env_digest, argv_verified=argv_verified,
                          env_verified=env_verified, cgroup_verified=cgroup_verified,
                          materials_verified=True)
            # Detect a PID replacement while /proc was being read.
            after = (process / "stat").read_text()
            if after[after.rfind(")") + 2:].split()[19] != ticks:
                return {**result, "status": "unknown", "reason": "process_changed_during_probe",
                        "observed_at": timestamp(), "simulation": False}
            return result
        except (OSError, ValueError, subprocess.SubprocessError):
            return {**result, "status": "unknown", "reason": "runtime_probe_unavailable"}


class ExplicitSimulationBackend:
    """Local sleeping Python processes; no systemd, network or env loading.

    Survives separate CLI invocations using token-checked process records. Every
    observation says simulation=true; these proofs are not Linux acceptance.
    """
    simulation = True

    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.children = []

    def _path(self, instance):
        return self.directory / (digest(instance["instance_id"]) + ".json")

    @staticmethod
    def _alive(record):
        try:
            result = subprocess.run(["ps", "-p", str(record["pid"]), "-o", "command="],
                                    check=True, capture_output=True, text=True, timeout=5)
            return record["token"] in result.stdout and "golurk_flow_simulation" in result.stdout
        except subprocess.CalledProcessError as exc:
            return False if exc.returncode == 1 and not exc.stderr.strip() else None
        except (OSError, subprocess.SubprocessError):
            return None

    def observe(self, instance, *, desired_state=None):
        proof = {"supervisor_verified": True, "supervisor": {"status": "simulation",
                 "simulation": True, "expected": _expected_supervisor(instance, desired_state), "reasons": []}}
        path = self._path(instance)
        if not path.exists():
            return {"status": "stopped", "simulation": True, "observed_at": timestamp(), **proof}
        record = json.loads(path.read_text())
        alive = self._alive(record)
        if alive is None:
            return {"status": "unknown", "simulation": True, "observed_at": timestamp(),
                    "reason": "simulation_process_probe_unavailable"}
        if not alive:
            return {"status": "stopped", "simulation": True, "observed_at": timestamp(),
                    "generation": record["generation"], "exit_code": None, **proof}
        return {key: value for key, value in record.items() if key != "token"} | {
            "status": "running", "observed_at": timestamp(), "simulation": True,
            "identity_verified": True, "argv_verified": True, "env_verified": True,
            "cgroup_verified": True, "materials_verified": True, **proof}

    def apply(self, instance):
        status = self.observe(instance)["status"]
        if status == "unknown":
            raise RuntimeError("simulation_process_probe_unavailable")
        if status == "running":
            raise RuntimeError("simulation_process_already_running")
        token = str(uuid.uuid4())
        command = [sys.executable, "-c", "import time; time.sleep(86400)",
                   "golurk_flow_simulation", token, instance["instance_id"]]
        child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True)
        self.children.append(child)
        atomic_json(self._path(instance), {"pid": child.pid, "token": token,
                    "generation": token, "identity": instance["instance_id"],
                    **{key: instance[key] for key in ("code_digest", "config_digest", "env_digest")}})
        # Popen can return before ps exposes the exec'd token on macOS. Wait
        # only for the child launched by this call; never accept another PID or
        # relax the executor's subsequent stability/generation observation.
        record = {"pid": child.pid, "token": token}
        deadline = time.monotonic() + 5
        while True:
            alive = self._alive(record)
            if alive is True:
                return
            if alive is None:
                raise RuntimeError("simulation_process_probe_unavailable")
            if child.poll() is not None or time.monotonic() >= deadline:
                raise TimeoutError("simulation_child_start_unconfirmed")
            time.sleep(0.02)

    def stop(self, instance, *, expected_generation=None, desired_state=None):
        path = self._path(instance)
        if not path.exists():
            return
        record = json.loads(path.read_text())
        if expected_generation is not None and expected_generation != record["generation"]:
            raise RuntimeError("generation_changed_before_stop")
        alive = self._alive(record)
        if alive is None:
            raise RuntimeError("simulation_process_probe_unavailable")
        if alive:
            os.kill(record["pid"], signal.SIGTERM)
            for child in self.children:
                if child.pid == record["pid"]:
                    child.wait(timeout=5)
            deadline = time.monotonic() + 5
            while True:
                current = self._alive(record)
                if current is False:
                    break
                if current is None:
                    raise RuntimeError("simulation_process_probe_unavailable")
                if time.monotonic() >= deadline:
                    raise TimeoutError("simulation_stop_timeout")
                time.sleep(0.05)
        path.unlink()

    def cleanup(self):
        for path in self.directory.glob("*.json"):
            record = json.loads(path.read_text())
            self.stop({"instance_id": record["identity"]}, expected_generation=record["generation"])
