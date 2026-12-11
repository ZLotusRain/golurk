# 多环境工作区

[English](en/workspace.md) · [简体中文](workspace.md) · [README](../README.zh-CN.md)

`golurk.yml` 是环境、角色和配置路径的唯一注册入口，当前接口为 `golurk/workspace/v2`。每台主机定义一次，并在主机下声明角色；不自动读取旧的角色顶层格式。

## 工作区与环境

从显式 `-w`、`GOLURK_WORKSPACE`、当前目录的 `deploy/golurk.yml` 或父目录的 `golurk.yml` 发现工作区。清单内所有配置路径必须位于工作区内。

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
extensions:
  playbooks_dir: playbooks
```

## 主机与角色

`inventory/profiles.yml` 只描述可复用连接方式，不按采购密码批次拆分：

```yaml
default:
  ansible_user: root
  ansible_port: 22
  ansible_connection: ssh
  ansible_python_interpreter: /usr/bin/python3
```

`inventory/servers/prod.yml`：

```yaml
defaults:
  profile: default
roles:
  app_servers:
    app_workers: 4
hosts:
  prod-app-01:
    ansible_host: 192.0.2.20
    private_ip: 10.1.0.11
    roles: [app_servers, nginx_servers]
```

环境的 `defaults.profile` 承接大多数主机，单机只有连接方式不同时才声明 `profile`。`defaults.vars` 可补充环境连接默认值。角色变量直接放在 `roles.<role>` 下；镜像、目录等全环境差异应放入 `environments/<env>.yml`，不放入某个角色。

框架自动生成 `env_prod`、`target_servers_prod`、`app_servers_prod` 及跨环境角色组。注册但没有成员的角色仍有组合组，无需写 `hosts: {}`。默认 `deployment_node_id` 等于主机别名。`golurk hosts -e prod` 同时显示地址和全部角色。

## 凭据

`.local/credentials.yml` 将密码批次及其成员全部留在本地：

```yaml
profiles:
  purchased_batch_a:
    ansible_password: REPLACE_LOCALLY
    ansible_become_password: REPLACE_LOCALLY
hosts:
  prod-app-01: purchased_batch_a
```

文件须为 `0600`，父目录须为 `0700`。凭据只覆盖认证字段。显式 SSH 私钥也可通过连接 profile 的 `ansible_ssh_private_key_file` 指定。默认校验允许依赖 SSH agent；`validate --credentials` 要求每台主机有显式密码映射或私钥配置，不发起登录。

环境业务秘密继续保存在 `.local/secrets/<env>.yml`；`local_vars` 可显式配置路径。可选 `defaults.profiles_local_file` 用于本地覆盖连接 profile，默认 `.local/profiles.local.yml`，不存在时跳过。

## 变量与应用目录

从低到高：框架默认值 → `environments/common.yml` → 环境非密变量 → 环境本地变量 → 角色变量 → 主机连接 profile、环境连接默认值、单机变量 → 主机认证字段 → CLI 显式参数。同层合并为键覆盖；多角色拥有同名变量时应迁到环境或单机，避免依赖组排序。

FastAPI 和 Nginx 分别从 catalog 的 `environments/<env>.yml` 加载应用覆写，环境名只在清单注册，不再维护第二份环境映射表。应用定义仍由 `fastapi.yml`、`nginx.yml` 注册。

PM2 通过 `--app NAME` / `--pm2-app NAME` 选择 `apps/pm2/NAME.yml`，每次一个 catalog。services 通过 `--service NAME` 选择 `apps/services/NAME.yml`，文件包含 `services` 列表；多文件列表合并，共享设置冲突则拒绝。

## 静态校验与范围保护

```bash
golurk validate
golurk validate --credentials
golurk hosts -e prod --role app_servers
```

校验拒绝未知角色、缺失连接或凭据 profile、重复主机、重复端点、同环境重复 private_ip、重复 YAML 键和不安全凭据权限。冗余主机身份或与连接默认值相同的字段会报告警告并返回非零状态。该检查只验证配置，不证明远端可登录或服务可用。

`--limit` 只缩小 `-e` 和 `--role` 的范围，不能替换它们。空目标拒绝执行；FastAPI 保留控制机规划步骤，远端阶段仍受相同范围约束。默认部署与业务剧本执行使用 check，变更须显式 `--apply`。

## 发布隔离

业务仓库忽略 `deploy/.local/`，在 `.gitattributes` 声明 `deploy export-ignore` 和 `deploy/** export-ignore`，并在项目同步排除中保留 `deploy`。框架默认排除 `deploy`、`golurk.yml` 和 `.golurk`。凭据、运行日志、冻结收据和临时制品不进入 Git。

## CLI 与 Resolver 的路径基准

清单里的配置路径相对于工作区。原生 CLI 的 `--deployment`、`--plan`、`--output` 等文件参数相对于当前 shell 目录；`catalogs.flows` 不会重写这些参数。Resolver 的声明引用相对于所选工作区。冻结包存在 `workspace/golurk.yml` 时只使用该副本，拒绝指定其他活动工作区。

Ansible 应用 `vars_files`、`include_vars` 保持各自原生优先级；普通工作区配置不会被提升为 extra-vars。外部 Inventory 的主机与连接数据保持权威，工作区只补充组级配置。

## 应用目录示例

以下文件假设已配置实际 `demo-api` 项目、`demo:app` ASGI 模块及安装好应用依赖的解释器。自动网关 upstream 需要后端主机配置 `private_ip`。每个使用的环境均须提供应用覆写文件，以下只展示 `prod`。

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

使用 `golurk deploy fastapi -e prod --app demo-api` 预览组合部署；部署网关还需注册 `nginx_servers` 主机。目标计划不安装缺失依赖，也不证明网关与后端连通。

PM2 项目和 ecosystem 文件须先存在：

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

用 `golurk deploy pm2 -e prod --app demo-node` 或 `golurk deploy services -e prod --service demo-worker` 请求预览，检查后再加 `--apply`。通用服务定义中的 shell 命令属于受信任应用配置；固定代码和更强的执行、恢复保证使用[受保护部署](frozen-deployment-and-recovery.md)。
