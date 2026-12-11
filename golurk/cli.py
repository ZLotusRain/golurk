"""Unified Golurk CLI for multi-environment workspaces, safe deployments, and frozen flows."""
from __future__ import annotations

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import yaml

from .ansible.controller.ansible import context_inventory
from .ansible.controller.workspace import Workspace, WorkspaceError, build_ansible_env, discover_workspace

FLOW_SUBCOMMANDS = ("plan", "execute", "query", "recover", "export-handoff")


def assets() -> Path:
    installed = Path(__file__).resolve().parent / "ansible"
    if not installed.is_dir():
        raise RuntimeError(f"Golurk Ansible assets directory is missing: {installed}")
    return installed


def _require_workspace(explicit: str | None) -> Workspace:
    ws = discover_workspace(explicit)
    if ws is None:
        raise WorkspaceError(
            "No golurk.yml workspace found. Run inside a workspace directory, "
            "pass -w/--workspace, or set GOLURK_WORKSPACE."
        )
    return ws


def _target_limit(environment: str | None, role: str | None, limit: str | None) -> str | None:
    parts = [limit or "all"]
    if environment:
        parts.append(f"&env_{environment}")
    if role:
        parts.append(f"&{role}")
    return ":".join(parts)


def _selected_hosts(workspace, environment, role, limit, env):
    if role is not None and role not in workspace.roles:
        raise WorkspaceError(f"Unknown role: {role}")
    pattern = _target_limit(environment, role, limit)
    binary = shutil.which("ansible")
    if not binary:
        raise WorkspaceError("ansible not found in PATH")
    proc = subprocess.run([binary, "-i", str(workspace.resolve_inventory()), pattern, "--list-hosts"],
                          env=env, capture_output=True, text=True, cwd=str(assets()))
    if proc.returncode:
        raise WorkspaceError("Inventory or target selection rejected; run golurk validate")
    hosts = [line.strip() for line in proc.stdout.splitlines()[1:] if line.strip()]
    if not hosts:
        raise WorkspaceError("Target selection is empty within the requested environment and role")
    return hosts


def _run_ansible_playbook(
    playbook: Path,
    *,
    workspace: Workspace,
    environment: str | None = None,
    role: str | None = None,
    limit: str | None = None,
    tags: str | None = None,
    check: bool = True,
    extra_vars: dict | None = None,
    skip_env_limit: bool = False,
) -> int:
    binary = shutil.which("ansible-playbook")
    if not binary:
        print("ERROR: ansible-playbook not found in PATH.", file=sys.stderr)
        return 2
    assets_root = assets()
    inventory = workspace.resolve_inventory()
    env = build_ansible_env(workspace, assets_root)

    payload = {
        **workspace.ansible_parameters(),
        "golurk_root": str(assets_root),
        "golurk_workspace_root": str(workspace.root),
        "golurk_config_root": str(workspace.root),
    }
    if environment is not None:
        payload["deploy_env"] = environment
    if extra_vars:
        for key in ("deploy_env", "golurk_root", "golurk_workspace_root", "golurk_config_root"):
            if key in extra_vars and extra_vars[key] != payload.get(key):
                raise WorkspaceError(f"--extra cannot override workspace scope: {key}")
        payload.update(extra_vars)
    for kind, selector in (("pm2", "pm2_app_names"), ("services", "service_names")):
        if kind not in workspace.catalogs or selector not in payload:
            continue
        selected_names = [name.strip() for name in payload[selector].split(",") if name.strip()]
        payload = workspace.catalog_variables(kind, selected_names) | payload

    with tempfile.TemporaryDirectory(prefix="golurk-select-") as temporary:
        env["ANSIBLE_LOCAL_TEMP"] = temporary
        selected = _selected_hosts(workspace, environment, role, limit, env)
    if skip_env_limit:
        selected.append("localhost")
    cmd = [binary, str(playbook), "-i", str(inventory), "--limit", ",".join(selected)]
    if tags:
        cmd.extend(["--tags", tags])
    if check:
        cmd.append("--check")
    with tempfile.TemporaryDirectory(prefix="golurk-ansible-") as tmpdir:
        if environment is not None:
            overlay = context_inventory(assets_root, workspace, environment, Path(tmpdir) / 'workspace.golurk-context.yml')
            cmd.extend(['-i', str(overlay)])
        parameters = Path(tmpdir) / "vars.json"
        parameters.write_text(json.dumps(payload, ensure_ascii=False))
        parameters.chmod(0o600)
        cmd.extend(["--extra-vars", "@" + str(parameters)])
        env["ANSIBLE_LOCAL_TEMP"] = tmpdir
        proc = subprocess.run(cmd, env=env, cwd=str(assets_root))
        return proc.returncode


def _cmd_init(args: argparse.Namespace) -> int:
    destination = Path(args.directory).expanduser().resolve()
    if destination.exists():
        print(f"ERROR: destination already exists: {destination}", file=sys.stderr)
        return 2
    for sub in (
        "environments",
        "inventory/servers",
        "apps/fastapi/apps",
        "apps/fastapi/environments",
        "apps/nginx/sites",
        "apps/nginx/environments",
        "flows",
        ".local/secrets",
        ".local/runs",
    ):
        (destination / sub).mkdir(parents=True, exist_ok=True)
    os.chmod(destination / ".local", 0o700)

    ws_name = args.name or destination.name
    (destination / "golurk.yml").write_text(
        f"""apiVersion: golurk/workspace/v2
name: {ws_name}

roles: [app_servers]

environments:
  dev:
    inventory: inventory/servers/dev.yml
    vars: environments/dev.yml
  prod:
    inventory: inventory/servers/prod.yml
    vars: environments/prod.yml

defaults:
  vars_file: environments/common.yml
  profiles_file: inventory/profiles.yml
  profiles_local_file: .local/profiles.local.yml
  local_overrides_dir: .local
  artifacts_dir: .local/runs

catalogs:
  projects: projects.yml
  fastapi: apps/fastapi
  nginx: apps/nginx
  flows: flows
""",
        encoding="utf-8",
    )
    (destination / "environments/common.yml").write_text(
        "base_dir: /opt/golurk\ncoderoot_dir: /opt/golurk/apps\nvenv_dir: /opt/golurk/venv\n",
        encoding="utf-8",
    )
    (destination / "environments/dev.yml").write_text("play_serial: 2\n", encoding="utf-8")
    (destination / "environments/prod.yml").write_text("play_serial: 1\n", encoding="utf-8")
    (destination / "inventory/profiles.yml").write_text(
        "default:\n  ansible_user: root\n  ansible_port: 22\n  ansible_python_interpreter: /usr/bin/python3\n  ansible_connection: ssh\n", encoding="utf-8"
    )
    (destination / "inventory/servers/dev.yml").write_text(
        "defaults:\n  profile: default\nhosts:\n  dev-app-01:\n    ansible_host: 127.0.0.1\n    roles: [app_servers]\n",
        encoding="utf-8",
    )
    (destination / "inventory/servers/prod.yml").write_text(
        "defaults:\n  profile: default\nhosts:\n  prod-app-01:\n    ansible_host: 10.0.0.10\n    roles: [app_servers]\n",
        encoding="utf-8",
    )
    (destination / "projects.yml").write_text("projects: []\n", encoding="utf-8")
    (destination / ".gitignore").write_text(
        ".local/\n*.local.yml\n*.secrets.yml\njump.pass\nssh_config*\n", encoding="utf-8"
    )
    print(destination)
    return 0


def _cmd_env(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    print(f"Workspace: {ws.name} ({ws.root})")
    for env_name, spec in ws.environments.items():
        vars_label = str(spec.vars_file.relative_to(ws.root)) if spec.vars_file else "-"
        inv_label = str(spec.inventory.relative_to(ws.root))
        print(f"  - {env_name:10s}  inventory={inv_label}  vars={vars_label}")
    return 0


def _cmd_hosts(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    if args.env:
        ws.require_environment(args.env)
    if args.role and args.role not in ws.roles:
        raise WorkspaceError(f"Unknown role: {args.role}")
    binary = shutil.which("ansible-inventory")
    if not binary:
        print("ERROR: ansible-inventory not found in PATH.", file=sys.stderr)
        return 2
    assets_root = assets()
    inventory = ws.resolve_inventory()
    env = build_ansible_env(ws, assets_root)
    if args.graph:
        target = f"{args.role}_{args.env}" if args.role and args.env else (args.role or (f"env_{args.env}" if args.env else "all"))
        cmd = [binary, "-i", str(inventory), "--graph", target]
        return subprocess.run(cmd, env=env, cwd=str(assets_root)).returncode

    proc = subprocess.run(
        [binary, "-i", str(inventory), "--list"],
        env=env,
        cwd=str(assets_root),
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr)
        return proc.returncode
    data = json.loads(proc.stdout)
    hostvars = data.get("_meta", {}).get("hostvars", {})
    group_name = f"{args.role}_{args.env}" if args.role and args.env else (args.role or (f"env_{args.env}" if args.env else "target_servers"))
    hosts = sorted(_collect_group_hosts(data, group_name))
    if not hosts:
        print(f"(no hosts in {group_name})")
        return 0
    for host in hosts:
        hv = hostvars.get(host, {})
        addr = hv.get("ansible_host", host)
        h_env = hv.get("deployment_environment", "-")
        print(f"{host:28s}  env={h_env:8s}  host={addr}  roles={','.join(hv.get('deployment_roles', []))}")
    return 0


def _collect_group_hosts(data: dict, group_name: str, seen: set[str] | None = None) -> set[str]:
    if seen is None:
        seen = set()
    if group_name in seen or group_name not in data:
        return set()
    seen.add(group_name)
    entry = data[group_name]
    result = set(entry.get("hosts", []))
    for child in entry.get("children", []):
        result.update(_collect_group_hosts(data, child, seen))
    return result


def _cmd_validate(args):
    ws = _require_workspace(args.workspace)
    env = build_ansible_env(ws, assets())
    env["GOLURK_REQUIRE_CREDENTIALS"] = "1" if args.credentials else "0"
    with tempfile.TemporaryDirectory(prefix="golurk-validate-") as temporary:
        env["ANSIBLE_LOCAL_TEMP"] = temporary
        proc = subprocess.run(["ansible-inventory", "-i", str(ws.resolve_inventory()), "--list"],
                              env=env, capture_output=True, text=True)
    if proc.returncode:
        # Plugin messages can contain credentials from YAML parser diagnostics.
        details = re.findall(r"\[golurk\] ([^\n]+)", proc.stderr)
        message = details[0].strip() if details else "Invalid YAML or inventory; check topology and local file permissions"
        print("ERROR: " + message, file=sys.stderr)
        return 2
    data = json.loads(proc.stdout)
    warnings = []
    profiles = yaml.safe_load(ws.profiles_file.read_text()) if ws.profiles_file else {}
    for name, spec in ws.environments.items():
        doc = yaml.safe_load(spec.inventory.read_text())
        for host, values in doc["hosts"].items():
            defaults = dict(profiles.get(values.get("profile", doc.get("defaults", {}).get("profile")), {}))
            defaults.update(doc.get("defaults", {}).get("vars", {}))
            for key, value in values.items():
                if (key == "deployment_node_id" and value == host) or (key in defaults and defaults[key] == value):
                    warnings.append(f"{name}/{host}: redundant {key}")
    for warning in warnings:
        print("WARNING: " + warning)
    print(f"Validated {ws.name}: {len(ws.environments)} environments, {len(data.get('_meta', {}).get('hostvars', {}))} hosts")
    return 1 if warnings else 0


def _cmd_check(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    ws.require_environment(args.env)
    playbooks = {
        "ssh": "playbooks/checks/ssh_check.yml",
        "proxy": "playbooks/checks/proxy_check.yml",
        "sources": "playbooks/checks/sources_check.yml",
        "node-ip": "playbooks/checks/node_private_ip_check.yml",
        "hostname": "playbooks/system/hostname.yml",
    }
    pb = assets() / playbooks[args.kind]
    extra = {}
    if args.serial:
        extra["play_serial"] = args.serial
    return _run_ansible_playbook(
        pb,
        workspace=ws,
        environment=args.env,
        role=args.role,
        limit=args.limit,
        check=False,
        extra_vars=extra,
    )


def _cmd_deploy(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    ws.require_environment(args.env)
    assets_root = assets()
    extra: dict = {}
    if args.serial:
        extra["play_serial"] = args.serial

    kind = args.kind
    tags = args.only
    if kind == "fastapi":
        pb = assets_root / "playbooks/deploy_fastapi.yml"
        if not args.app:
            print("ERROR: --app is required for deploy fastapi", file=sys.stderr)
            return 2
        extra["app_name"] = args.app
        if not args.apply and not tags:
            tags = "plan"
    elif kind == "projects":
        pb = assets_root / "playbooks/deploy_projects.yml"
        if args.projects:
            extra["deploy_project_names"] = args.projects
        if args.install_policy:
            extra["deploy_install_policy"] = args.install_policy
    elif kind == "nginx":
        pb = assets_root / "playbooks/nginx/apply.yml"
        if args.sites:
            extra["nginx_site_names"] = args.sites
        extra["nginx_hosts"] = f"nginx_servers_{args.env}"
    elif kind == "pm2":
        pb = assets_root / "playbooks/pm2/apply.yml"
        if args.app:
            extra["pm2_app_names"] = args.app
    elif kind == "services":
        pb = assets_root / "playbooks/services/apply.yml"
        if args.service:
            extra["service_names"] = args.service
    elif kind == "bootstrap":
        pb = assets_root / "playbooks/bootstrap.yml"
    elif kind == "site":
        pb = assets_root / "playbooks/site.yml"
    else:
        print(f"ERROR: unsupported deploy kind: {kind}", file=sys.stderr)
        return 2

    return _run_ansible_playbook(
        pb,
        workspace=ws,
        environment=args.env,
        role=args.role,
        limit=args.limit,
        tags=tags,
        check=not args.apply,
        extra_vars=extra,
        skip_env_limit=(kind == "fastapi"),
    )


def _cmd_service(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    ws.require_environment(args.env)
    assets_root = assets()
    action = args.action
    readonly = action in ("status", "logs")
    extra: dict = {}
    if args.serial:
        extra["play_serial"] = args.serial

    if args.pm2_app is not None:
        pb = assets_root / ("playbooks/pm2/logs.yml" if action == "logs" else "playbooks/pm2/control.yml")
        extra["pm2_app_names"] = args.pm2_app
        if action == "logs":
            extra["pm2_log_lines"] = args.lines
        else:
            extra["pm2_action"] = action
    elif args.service is not None:
        pb = assets_root / ("playbooks/services/logs.yml" if action == "logs" else "playbooks/services/control.yml")
        extra["service_names"] = args.service
        if action == "logs":
            extra["service_log_lines"] = args.lines
        else:
            extra["service_action"] = action
    else:
        pb = assets_root / ("playbooks/fastapi/logs.yml" if action == "logs" else "playbooks/fastapi/control.yml")
        if args.app:
            extra["fastapi_app_names"] = args.app
        if action == "logs":
            extra["fastapi_log_lines"] = args.lines
        else:
            extra["fastapi_action"] = action

    return _run_ansible_playbook(
        pb,
        workspace=ws,
        environment=args.env,
        role=args.role,
        limit=args.limit,
        check=False if readonly else (not args.apply),
        extra_vars=extra,
    )


def _cmd_run(args: argparse.Namespace) -> int:
    ws = _require_workspace(args.workspace)
    if args.env:
        ws.require_environment(args.env)
    pb = Path(args.playbook)
    if not pb.is_absolute():
        if ws.playbooks_dir is not None and (ws.playbooks_dir / pb).is_file():
            pb = ws.playbooks_dir / pb
        elif (ws.root / pb).is_file():
            pb = ws.root / pb
        elif (assets() / "playbooks" / pb).is_file():
            pb = assets() / "playbooks" / pb
    if not pb.is_file():
        print(f"ERROR: playbook not found: {args.playbook}", file=sys.stderr)
        return 2
    extra = {}
    for item in args.extra or []:
        if "=" not in item:
            print(f"ERROR: --extra must be KEY=VALUE, got {item!r}", file=sys.stderr)
            return 2
        k, v = item.split("=", 1)
        extra[k] = v
    return _run_ansible_playbook(
        pb,
        workspace=ws,
        environment=args.env,
        role=args.role,
        limit=args.limit,
        tags=args.tags,
        check=not args.apply,
        extra_vars=extra,
    )


def _delegate_flow(flow_argv: list[str], workspace_arg: str | None) -> int:
    assets_root = assets()
    ws = discover_workspace(workspace_arg)
    argv = list(flow_argv)
    if ws is not None and argv:
        subcmd = argv[0]
        if subcmd in ("plan", "execute", "recover") and "--inventory" not in argv:
            argv.extend(["--inventory", str(ws.resolve_inventory())])
        if subcmd in ("execute", "recover") and "--result-dir" not in argv and ws.artifacts_dir is not None:
            ws.artifacts_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
            argv.extend(["--result-dir", str(ws.artifacts_dir)])
    sys.path[:0] = [str(assets_root), str(assets_root / "scripts")]
    from deployment_flow_cli import main as deployment_main

    previous = dict(os.environ)
    try:
        os.environ.update(build_ansible_env(ws, assets_root))
        return deployment_main(argv)
    finally:
        os.environ.clear()
        os.environ.update(previous)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="golurk",
        description="Multi-environment deployment workspaces, frozen plans, finite execution, and verifiable recovery.",
    )
    parser.add_argument(
        "-w",
        "--workspace",
        default=None,
        help="Path to workspace directory or golurk.yml (defaults to GOLURK_WORKSPACE or CWD discovery).",
    )
    sub = parser.add_subparsers(dest="command")

    p_init = sub.add_parser("init", help="Create a new multi-environment Golurk workspace")
    p_init.add_argument("directory", help="Target directory (must not exist)")
    p_init.add_argument("--name", help="Workspace name (defaults to directory name)")
    p_init.set_defaults(func=_cmd_init)

    p_assets = sub.add_parser("assets", help="Print installed Golurk Ansible assets root")
    p_assets.set_defaults(func=lambda _args: (print(assets()), 0)[1])

    p_env = sub.add_parser("env", help="Inspect registered workspace environments")
    p_env_sub = p_env.add_subparsers(dest="env_command", required=True)
    p_env_list = p_env_sub.add_parser("list", help="List environments in the active workspace")
    p_env_list.set_defaults(func=_cmd_env)

    p_hosts = sub.add_parser("hosts", help="List hosts or render inventory graph for an environment/role")
    p_hosts.add_argument("-e", "--env", help="Environment name")
    p_hosts.add_argument("--role", help="Host role group name")
    p_hosts.add_argument("--graph", action="store_true", help="Show ansible-inventory --graph output")
    p_hosts.set_defaults(func=_cmd_hosts)

    p_validate = sub.add_parser("validate", help="Validate topology, roles, profiles, addresses and redundant fields")
    p_validate.add_argument("--credentials", action="store_true", help="Require explicit password credentials or SSH key for every host")
    p_validate.set_defaults(func=_cmd_validate)

    p_check = sub.add_parser("check", help="Run read-only operational checks")
    p_check.add_argument("kind", choices=("ssh", "proxy", "sources", "node-ip", "hostname"))
    p_check.add_argument("-e", "--env", required=True, help="Target environment")
    p_check.add_argument("--role", help="Target host role")
    p_check.add_argument("--limit", help="Explicit Ansible --limit pattern")
    p_check.add_argument("--serial", type=int, help="Batch size (play_serial)")
    p_check.set_defaults(func=_cmd_check)

    p_deploy = sub.add_parser("deploy", help="Preview (default) or apply deployments (--apply)")
    p_deploy.add_argument(
        "kind", choices=("projects", "fastapi", "nginx", "pm2", "services", "bootstrap", "site")
    )
    p_deploy.add_argument("-e", "--env", required=True, help="Target environment")
    p_deploy.add_argument("--app", help="FastAPI or PM2 application name")
    p_deploy.add_argument("--projects", help="Comma-separated project names")
    p_deploy.add_argument("--sites", help="Comma-separated Nginx site names")
    p_deploy.add_argument("--service", help="Comma-separated systemd service names")
    p_deploy.add_argument("--install-policy", choices=("always", "first_deploy", "never"))
    p_deploy.add_argument("--role", help="Target host role")
    p_deploy.add_argument("--limit", help="Explicit Ansible --limit pattern")
    p_deploy.add_argument("--only", help="Comma-separated Ansible tags (e.g. deploy,service)")
    p_deploy.add_argument("--serial", type=int, help="Batch size (play_serial)")
    p_deploy.add_argument("--apply", action="store_true", help="Execute real changes (omit for plan/check preview)")
    p_deploy.set_defaults(func=_cmd_deploy)

    p_svc = sub.add_parser("service", help="Inspect or control managed services")
    p_svc.add_argument(
        "action", choices=("status", "start", "stop", "restart", "reload", "enable", "disable", "logs")
    )
    p_svc.add_argument("-e", "--env", required=True, help="Target environment")
    p_svc.add_argument("--app", help="FastAPI application name")
    p_svc.add_argument("--service", help="Generic systemd service name")
    p_svc.add_argument("--pm2-app", help="PM2 application name")
    p_svc.add_argument("--role", help="Target host role")
    p_svc.add_argument("--limit", help="Explicit Ansible --limit pattern")
    p_svc.add_argument("-n", "--lines", type=int, default=100, help="Log lines for logs action")
    p_svc.add_argument("--serial", type=int, help="Batch size (play_serial)")
    p_svc.add_argument("--apply", action="store_true", help="Execute mutating service control")
    p_svc.set_defaults(func=_cmd_service)

    p_run = sub.add_parser("run", help="Run a workspace extension or built-in Ansible playbook")
    p_run.add_argument("playbook", help="Playbook path (relative to workspace playbooks_dir or built-in)")
    p_run.add_argument("-e", "--env", help="Target environment")
    p_run.add_argument("--role", help="Target host role")
    p_run.add_argument("--limit", help="Explicit Ansible --limit pattern")
    p_run.add_argument("--tags", help="Ansible tags")
    p_run.add_argument("--extra", action="append", help="Extra variable KEY=VALUE (repeatable)")
    p_run.add_argument("--apply", action="store_true", help="Execute real changes (omit for --check preview)")
    p_run.set_defaults(func=_cmd_run)

    return parser


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Extract optional leading -w/--workspace before checking delegated flow/lock-wheels subcommands
    ws_arg: str | None = None
    filtered: list[str] = []
    idx = 0
    while idx < len(raw_argv):
        token = raw_argv[idx]
        if token in ("-w", "--workspace") and idx + 1 < len(raw_argv):
            ws_arg = raw_argv[idx + 1]
            idx += 2
            continue
        if token.startswith("--workspace="):
            ws_arg = token.split("=", 1)[1]
            idx += 1
            continue
        filtered.append(token)
        idx += 1

    if not filtered:
        build_parser().print_help()
        print("\nProtected frozen deployment commands:")
        print("  golurk flow {plan,execute,query,recover,export-handoff} ...")
        print("  golurk lock-wheels --source ... --wheelhouse ... --output ...")
        return 0

    if filtered[0] == "lock-wheels":
        from .lock_wheels import main as lock_main

        return lock_main(filtered[1:])

    if filtered[0] == "flow":
        return _delegate_flow(filtered[1:], ws_arg)

    if filtered[0] in FLOW_SUBCOMMANDS:
        return _delegate_flow(filtered, ws_arg)

    parser = build_parser()
    args = parser.parse_args(filtered)
    args.workspace = ws_arg
    if not hasattr(args, "func"):
        parser.print_help()
        return 0
    try:
        return args.func(args)
    except WorkspaceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
