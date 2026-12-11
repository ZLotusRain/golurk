# AGENTS.md

## 定位与边界

- Golurk 是业务无关的多环境部署工作区、冻结计划、有限执行与可验证恢复框架。
- 核心包与内置 Ansible 资产**不得引入任何具体业务名称、业务环境枚举、私有路径、真实主机地址或凭据**。
- 业务拓扑、非密环境配置、项目清单、应用参数与业务专属剧本保留在各业务仓库的 `deploy/` 目录，通过 `golurk.yml` 接入；所有凭据与本地覆写放在 `.gitignore` 的 `.local/`（目录 `0700`、文件 `0600`）或环境变量中。
- 与外部控制面协作时，Golurk 保持主机执行权威；控制面负责目录、权限与 Job 调度，不在框架之间复制平行状态机。

## 修改要求

- 保持单一真相源：`golurk.yml` 统一驱动环境注册、Inventory 解析、变量分层与目录路径，不新增平行配置来源或相对路径硬编码。
- 写操作默认以预览/检查（`--check` / `plan`）先行，显式确认（`--apply` / 冻结 `execute`）才触发远端变更；禁止自动重放 `unknown` 或强删主机 `reservation`。
- 主机状态权威路径（`/var/lib/golurk/flow`）与不可变收据协议（`golurk/*`）保持向后兼容，不改写历史收据字节。
- 提交使用 `type(scope): 中文说明`，独立职责分开提交，不夹带 `.local/`、运行日志、归档产物或凭据。

## 验证

- 改动后至少运行 `python3 -m unittest discover -s tests -v`，覆盖工作区加载、Inventory 多环境隔离、CLI 参数装配与关键拒绝路径。
- 涉及 Playbook/模板变更时，使用 `ansible-playbook --syntax-check` 与示例工作区进行只读验证。
