# CLI reference

[English](cli-reference.md) · [简体中文](../cli-reference.md) · [README](../../README.md)

Use `golurk --help` and subcommand help for the installed version. Global `-w PATH` / `--workspace PATH` can appear before or after the command. Discovery follows the [workspace guide](workspace.md).

## Local configuration

| Command | Purpose |
| --- | --- |
| `golurk init DIR [--name NAME]` | Create a new workspace; refuse an existing destination |
| `golurk assets` | Print the installed Ansible asset directory |
| `golurk env list` | List environments and their configuration locations |
| `golurk validate [--credentials]` | Validate configuration without logging in |
| `golurk hosts [-e ENV] [--role ROLE] [--graph]` | Show hosts, roles or the inventory graph |

Validation exits with `0` on success, `1` for redundant-field warnings, and `2` for rejected input. Strict credential checking requires explicit authentication configuration; ordinary validation permits SSH agents.

## Operational checks

```bash
golurk check <ssh|proxy|sources|node-ip|hostname> -e ENV \
  [--role ROLE] [--limit PATTERN] [--serial N]
```

`ssh` checks connectivity; `proxy` probes the configured proxy; `sources` inspects package-source settings; `node-ip` reports private-address candidates; `hostname` reviews desired and current names. These checks contact selected hosts. Hostname changes are a separate explicitly confirmed playbook operation.

## Deployment

```bash
golurk deploy <projects|fastapi|nginx|pm2|services|bootstrap|site> -e ENV [OPTIONS] [--apply]
```

| Option | Meaning |
| --- | --- |
| `--projects NAMES` | Comma-separated projects, or `all` |
| `--app NAME` | FastAPI or PM2 application |
| `--sites NAMES` | Comma-separated Nginx sites |
| `--service NAMES` | Generic systemd services |
| `--install-policy always\|first_deploy\|never` | Regular project dependency-install policy |
| `--role ROLE`, `--limit PATTERN` | Narrow environment targets |
| `--only TAGS` | Comma-separated Ansible tags |
| `--serial N` | Batch size |
| `--apply` | Perform changes rather than preview |

FastAPI defaults to target-plan preview. Other deployments request Ansible check mode. Custom `--only` tags must preserve required admission tasks. `site` combines bootstrap and project deployment.

```bash
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --install-policy never --apply
golurk deploy fastapi -e prod --app demo-api
golurk deploy fastapi -e prod --app demo-api --only deploy,service --apply
```

Applications and projects must already be configured; `init` does not create a working demo service.

## Services

```bash
golurk service <status|logs|start|stop|restart|reload|enable|disable> -e ENV \
  [--app NAME | --service NAME | --pm2-app NAME] [-n LINES] [--apply]
```

`--app` selects FastAPI, `--service` selects systemd, and `--pm2-app` selects PM2. Logs default to 100 lines. Role, limit and serial options are also available. Mutation commands default to check mode; status/log commands execute their inspection path without `--apply`.

The optional standalone FastAPI backend may create or refresh runtime helper files during control/inspection. Do not assume it is a zero-write audit interface. The systemd backend is the normal host-service path. Generic service operations cannot take over resources reserved by protected flows.

## Custom playbooks

```bash
golurk run PLAYBOOK [-e ENV] [--role ROLE] [--limit PATTERN] \
  [--tags TAGS] [--extra KEY=VALUE ...] [--apply]
```

Resolution order: absolute path; workspace `playbooks_dir`; workspace root; built-in playbooks. Explicit extra values are strings. Workspace scope identities cannot be replaced with `--extra`. Ansible check mode is not a sandbox: custom tasks must implement safe preview behavior themselves.

## Frozen flows

```bash
golurk flow plan --deployment FILE [--environment ENV] [--inventory FILE] [--output FILE]
golurk flow execute --deployment FILE --plan FILE --operation-id ID \
  [--flow-run-id ID] [--inventory FILE] [--result-dir DIR] \
  [--incident-id ID] [--expected-generations FILE] [--timeout-seconds N] [--output FILE]
golurk flow query --run-dir DIR [--output FILE]
golurk flow recover --phase <inspect|execute|collect> --run-dir DIR \
  --operation-id ID --flow-run-id ID [--inventory FILE] [--result-dir DIR] \
  [--timeout-seconds N] [--output FILE]
golurk flow export-handoff --run-dir DIR [--bindings FILE] [--output FILE]
```

Within a workspace, inventory is filled automatically for plan/execute/recover, and the result directory defaults to `defaults.artifacts_dir`. Outside a workspace, provide required inventory/result arguments. Native CLI file arguments such as `--deployment`, `--plan` and `--output` are relative to the shell's current directory. Resolver declaration references are relative to the selected workspace.

Top-level aliases `plan`, `execute`, `query`, `recover` and `export-handoff` delegate to the same flow interface. `query` reads saved controller evidence, not live host state. `export-handoff` requires appropriate closed evidence. Recovery has a deliberately limited admission scope; see [recovery](frozen-deployment-and-recovery.md).

## Offline wheel locks

```bash
golurk lock-wheels --source requirements.in --wheelhouse ./wheels --output ./locked
```

This reads local files and writes a `golurk/wheelhouse-lock/v1` lock; it does not download wheels or install packages. Prepare wheels for the intended target platform and interpreter first.
