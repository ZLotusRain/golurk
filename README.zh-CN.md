<p align="center"><img src="assets/logo.png" width="160" alt="Golurk logo"></p>

# Golurk

[English](README.md) · [简体中文](README.zh-CN.md)

Golurk 是基于 Python 与 Ansible 的部署框架，提供**多环境工作区、冻结计划、有限执行和显式恢复**。

主机拓扑、应用配置和专属剧本留在应用仓库；Golurk 提供统一配置加载、目标隔离、制品校验、主机资源准入与持久执行收据。

## 核心能力

- **单一工作区清单**：`golurk.yml` 注册环境、角色、应用目录与配置路径。
- **每台主机定义一次**：一机可关联多个已注册角色，连接默认值与本地密码批次分开维护。
- **明确目标范围**：`--limit` 只能缩小已选环境、角色的范围，空目标直接拒绝。
- **默认预览**：部署、服务变更与自定义剧本默认请求 check/plan，显式 `--apply` 后执行。
- **冻结部署**：执行前固定制品、配置摘要、连接身份和实现字节；无法确认的结果保留为 `unknown`。
- **显式恢复**：按支持的范围执行 inspect、execute、collect，不重放原操作、不改写原收据。
- **可选控制面接入**：JSON Resolver 与 CLI 共用配置语义，保留调用方 Inventory 的主机权威。

## 安装

控制机需要 Python **3.11+**、SSH 工具，依赖中包含 `ansible-core >=2.15,<2.22`。受保护的主机执行面向 Linux 与 systemd；基础控制机命令可在 Ansible 支持的其他控制机系统运行。密码认证可能还需要 `sshpass`。

```bash
git clone https://github.com/ZLotusRain/golurk.git
cd golurk
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
golurk --help
```

## 本地开始

```bash
golurk init ./my-deploy --name example-service
cd my-deploy
golurk env list
golurk validate
golurk hosts -e dev
golurk hosts -e dev --graph
```

以上命令只检查本地配置。生成的地址是**示例占位**；执行远端检查前，请替换主机并配置认证。

```bash
# 完成主机与项目清单配置后：
golurk check ssh -e dev --role app_servers
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --apply
```

`--check` 遵循 Ansible 预览语义，不是隔离沙箱；自定义任务也必须遵守检查模式。目标范围与服务后端细节见 [CLI 参考](docs/cli-reference.md)。

## 源码分层

```text
golurk/ansible/
├── controller/   # 工作区、计划调用、冻结引用、证据与传输
├── resolvers/    # fastapi.py 与 deployment.py JSON 入口
├── plugins/      # Inventory、Callback 与 Filter 适配
├── playbooks/    # 通用部署与服务操作
├── tasks/        # 共享任务与资源准入
├── templates/    # 通用服务与网关模板
└── scripts/      # 主机执行与恢复运行时
```

应用仓库拥有其 `deploy/` 工作区。凭据与本地收据放在忽略的 `.local/`，应用归档和同步均排除 `deploy/`。

## 文档导航

| 主题 | 简体中文 | English |
| --- | --- | --- |
| 安装与首个工作区 | [快速入门](docs/getting-started.md) | [Getting started](docs/en/getting-started.md) |
| 主机、角色、凭据和优先级 | [工作区指南](docs/workspace.md) | [Workspace guide](docs/en/workspace.md) |
| 命令与安全默认值 | [CLI 参考](docs/cli-reference.md) | [CLI reference](docs/en/cli-reference.md) |
| 制品、冻结计划和恢复 | [冻结部署与恢复](docs/frozen-deployment-and-recovery.md) | [Deployment and recovery](docs/en/frozen-deployment-and-recovery.md) |
| 职责与接入合同 | [架构边界](docs/architecture.md) | [Architecture](docs/en/architecture.md) |
| 开发与验证 | [开发指南](CONTRIBUTING.zh-CN.md) | [Contributing](CONTRIBUTING.md) |
| 凭据与收据处理 | [安全说明](SECURITY.zh-CN.md) | [Security](SECURITY.md) |

## 验证

```bash
python -m unittest discover -s tests -v
python -m pip install build
python -m build
```

计划或语法检查不代表部署成功、应用健康；须分别核对主机收据与应用行为。
