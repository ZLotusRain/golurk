# Workspace guide

[English](workspace.md) · [简体中文](../workspace.md) · [README](../../README.md)

## Manifest and discovery

The current manifest API is `golurk/workspace/v2`. The CLI uses explicit `-w`, then `GOLURK_WORKSPACE`, then walks the current directory and its parents for `golurk.yml` or `deploy/golurk.yml`. Manifest-relative configuration paths must remain within the workspace: absolute paths, `..` and escaping symlinks are rejected. The old role-first topology is not guessed or converted during loading.

```yaml
apiVersion: golurk/workspace/v2
name: example-service
roles: [app_servers, nginx_servers]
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
  credentials_file: .local/credentials.yml
  local_overrides_dir: .local
  artifacts_dir: .local/runs
  ssh_config: .local/ssh_config
catalogs:
  projects: projects.yml
  fastapi: apps/fastapi
  nginx: apps/nginx
  pm2: apps/pm2
  services: apps/services
  flows: flows
extensions:
  playbooks_dir: playbooks
```

Environment entries can also be inventory paths without a variables file. For a mapping entry, `inventory` is required; `vars` is optional and must exist when declared. `local_vars` defaults to the private overrides directory's `secrets/<env>.yml` and is optional when absent. Unknown manifest fields are rejected.

`profiles_local_file` optionally overrides connection profiles and defaults to `.local/profiles.local.yml`; set it to `null` to disable loading. Use `credentials_file` for private password batches. Catalogs register locations, not application definitions. A `flows` directory does not change how native CLI file arguments are resolved: see the [CLI reference](cli-reference.md).

## Hosts and roles

Non-secret connection profiles:

```yaml
# inventory/profiles.yml
default:
  ansible_user: root
  ansible_port: 22
  ansible_connection: ssh
  ansible_python_interpreter: /usr/bin/python3
```

Host topology:

```yaml
# inventory/servers/prod.yml
defaults:
  profile: default
roles:
  app_servers:
    app_workers: 4
hosts:
  prod-app-01:
    ansible_host: 192.0.2.20
    private_ip: 192.0.2.20
    roles: [app_servers, nginx_servers]
```

The address above is a documentation example. Define a host once and list its roles. `defaults.vars` can provide environment-wide connection defaults; individual hosts may select another `profile`. Ordinary environment differences such as mirrors and base directories belong in `environments/<env>.yml`.

The inventory generates `env_prod`, `target_servers_prod`, `app_servers_prod`, aggregate role groups and `target_servers`. Registered empty roles need no placeholder hosts. `deployment_node_id` defaults to the alias; `deployment_roles` is generated. Roles must be registered, and special aggregate names cannot be registered as roles.

## Credentials

```yaml
# .local/credentials.yml — never commit this file
profiles:
  batch_a:
    ansible_password: REPLACE_LOCALLY
    ansible_become_password: REPLACE_LOCALLY
hosts:
  prod-app-01: batch_a
```

The credential file requires mode `0600` and its parent requires `0700`. Supported credential fields are `ansible_password`, `ansible_become_password` and `ansible_ssh_private_key_file`. Missing referenced profiles fail validation. Keep private application variables in `.local/secrets/<env>.yml`, or use existing environment-variable references in application configuration.

## Variable precedence and catalogs

From lowest to highest:

1. Framework technical defaults.
2. Workspace common variables.
3. Environment variables, then optional local environment overrides.
4. Role variables.
5. Connection profile, topology connection defaults and individual host variables.
6. Host credential fields.
7. Explicit operation parameters.

Same-level merges replace keys. Move conflicting values shared by several roles into the environment or host definition instead of relying on group ordering. Ansible application `vars_files` and `include_vars` retain their normal precedence; ordinary workspace values are not promoted to extra-vars.

FastAPI and Nginx load catalog `environments/<env>.yml` overrides. Register environments only in `golurk.yml`; application registries remain `fastapi.yml` and `nginx.yml`.

PM2 selects `apps/pm2/NAME.yml` using `--app NAME` or `--pm2-app NAME`, one catalog per invocation. Generic services select `apps/services/NAME.yml` using `--service NAME`. Those files contain a `services` list; multiple selections merge lists and reject conflicting shared settings.

## Validation and target isolation

```bash
golurk validate
golurk validate --credentials
golurk hosts -e prod --role app_servers
```

Validation rejects unknown roles, missing profile references, duplicate aliases or endpoints, duplicate private IPs within an environment, duplicate YAML keys and unsafe credential permissions. Redundant host identity/default fields produce warnings and a nonzero exit. This does not establish connectivity or application health.

`--limit` intersects the selected environment and role. Empty intersections fail. FastAPI includes its controller planning step while applying the same remote target boundary.

## Release isolation

In the application repository, ignore `deploy/.local/`, local secret files, SSH configuration and receipts. Add:

```gitattributes
deploy export-ignore
deploy/** export-ignore
```

The framework's synchronization exclusions include `deploy`, `golurk.yml` and `.golurk`. Also review application-specific archive builders; Git attributes do not constrain arbitrary packaging tools.

## Application catalog examples

The following files assume a real `demo-api` project, a `demo:app` ASGI module and an interpreter with the application dependencies already installed. Set `private_ip` on backend hosts for generated gateway upstreams. Create override files for each environment used by the application; these examples show `prod`.

```yaml
# apps/fastapi/fastapi.yml
fastapi_app_vars_dir: apps
fastapi_apps: ["{{ fastapi_app_demo }}"]
```

```yaml
# apps/fastapi/apps/demo-api.yml
fastapi_app_demo:
  name: demo-api
  project: demo-api
  hosts: app_servers
  chdir: /srv/example/demo-api
  python: /srv/example/venv/bin/python
  module: demo:app
  port: 8100
  load_profile: false
```

```yaml
# apps/fastapi/environments/prod.yml
fastapi_app_overrides: {}
```

```yaml
# apps/nginx/nginx.yml
nginx_site_vars_dir: sites
nginx_sites: ["{{ nginx_site_demo }}"]
```

```yaml
# apps/nginx/sites/demo-gateway.yml
nginx_site_demo:
  name: demo-gateway
  server_name: example.invalid
  enabled_upstreams: [demo_backend]
  upstreams:
    - name: demo_backend
      group: app_servers
      port: 8100
  locations:
    - path: /
      upstream: demo_backend
```

```yaml
# apps/nginx/environments/prod.yml
nginx_enabled_sites: [demo-gateway]
nginx_site_overrides: {}
```

Preview the combined deployment with `golurk deploy fastapi -e prod --app demo-api`. Register a host with `nginx_servers` if deploying the gateway. A target plan does not install missing dependencies or prove that a gateway can reach a backend.

PM2 requires the project and ecosystem file to exist first:

```yaml
# apps/pm2/demo-node.yml
pm2_user: root
pm2_home: /root
pm2_cwd: /srv/example/demo-node
pm2_ecosystem: /srv/example/demo-node/ecosystem.config.cjs
```

```yaml
# apps/services/demo-worker.yml
services:
  - name: demo-worker
    chdir: /srv/example/demo-api
    command: /srv/example/venv/bin/python -m demo.worker
    load_profile: false
```

Use `golurk deploy pm2 -e prod --app demo-node` or `golurk deploy services -e prod --service demo-worker` to request preview; add `--apply` after reviewing it. Direct shell commands in generic service definitions are trusted application configuration. For pinned code and stronger execution/recovery guarantees use [protected deployment](frozen-deployment-and-recovery.md).
