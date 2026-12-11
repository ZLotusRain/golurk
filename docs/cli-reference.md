# CLI 命令参考

[English](en/cli-reference.md) · [简体中文](cli-reference.md) · [README](../README.zh-CN.md)

以安装版本的 `golurk --help` 和各子命令帮助为准。`-w PATH` / `--workspace PATH` 可放在命令前后；自动发现规则见[工作区指南](workspace.md)。

## 本地配置

| 命令 | 用途 |
| --- | --- |
| `golurk init DIR [--name NAME]` | 创建工作区，拒绝覆盖已有目录 |
| `golurk assets` | 打印内置 Ansible 资产根目录 |
| `golurk env list` | 查看环境及配置位置 |
| `golurk validate [--credentials]` | 本地配置校验，不登录主机 |
| `golurk hosts [-e ENV] [--role ROLE] [--graph]` | 查看主机、全部角色或分组图 |

校验退出码：`0` 通过、`1` 冗余字段警告、`2` 配置拒绝。严格凭据校验要求显式认证配置，普通模式允许 SSH agent。

## 操作检查

```bash
golurk check <ssh|proxy|sources|node-ip|hostname> -e ENV \
  [--role ROLE] [--limit PATTERN] [--serial N]
```

`ssh` 检查连通性；`proxy` 检查代理；`sources` 查看包源；`node-ip` 查看私网地址候选；`hostname` 审查当前与期望主机名。检查会连接选定主机。主机名变更须走单独显式确认的剧本操作。

## 常规部署

```bash
golurk deploy <projects|fastapi|nginx|pm2|services|bootstrap|site> -e ENV [选项] [--apply]
```

| 参数 | 含义 |
| --- | --- |
| `--projects NAMES` | 逗号分隔项目，或 `all` |
| `--app NAME` | FastAPI 或 PM2 应用 |
| `--sites NAMES` | Nginx 站点列表 |
| `--service NAMES` | 通用 systemd 服务列表 |
| `--install-policy always\|first_deploy\|never` | 常规项目依赖安装策略 |
| `--role ROLE`、`--limit PATTERN` | 缩小环境目标范围 |
| `--only TAGS` | 逗号分隔 Ansible tags |
| `--serial N` | 每批主机数 |
| `--apply` | 显式执行变更 |

FastAPI 默认预览目标计划，其他部署请求 Ansible check。自定义 `--only` 必须保留必要准入任务；`site` 组合 bootstrap 和项目部署。

```bash
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --install-policy never --apply
golurk deploy fastapi -e prod --app demo-api
golurk deploy fastapi -e prod --app demo-api --only deploy,service --apply
```

项目与应用须预先配置；`init` 不会创建可运行的演示服务。

## 服务与日志

```bash
golurk service <status|logs|start|stop|restart|reload|enable|disable> -e ENV \
  [--app NAME | --service NAME | --pm2-app NAME] [-n LINES] [--apply]
```

目标分别为 FastAPI、systemd、PM2。日志默认 100 行；也支持 role、limit、serial。变更命令默认 check；status/logs 无需 `--apply`，直接执行检查路径。

可选的 standalone FastAPI 后端在控制或检查时可能创建、刷新运行辅助文件，不能视作零写入审计接口。通常使用 systemd 后端。通用服务操作不能接管受保护 Flow 占用的资源。

## 自定义剧本

```bash
golurk run PLAYBOOK [-e ENV] [--role ROLE] [--limit PATTERN] \
  [--tags TAGS] [--extra KEY=VALUE ...] [--apply]
```

路径顺序：绝对路径、工作区 `playbooks_dir`、工作区根目录、内置剧本。extra 值为字符串，不能替换工作区范围身份。Ansible check 不是沙箱，自定义任务须自行保证预览安全。

## 冻结部署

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

工作区中自动补全 plan/execute/recover 的 Inventory，结果目录默认 `defaults.artifacts_dir`；独立模式必须显式提供必需路径。原生 CLI 文件参数相对于当前 shell 目录，Resolver 声明相对于所选工作区。

顶层 `plan`、`execute`、`query`、`recover`、`export-handoff` 是同一 Flow 入口的别名。query 只读取已保存的控制端证据，不查询实时主机。export-handoff 需要符合要求的关闭证据。恢复准入范围见[冻结部署与恢复](frozen-deployment-and-recovery.md)。

## 离线 wheel 锁

```bash
golurk lock-wheels --source requirements.in --wheelhouse ./wheels --output ./locked
```

仅扫描本地文件并生成 `golurk/wheelhouse-lock/v1`，不下载或安装包；请先按目标平台和解释器准备 wheel。
