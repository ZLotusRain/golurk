# 冻结部署与显式恢复

[English](en/frozen-deployment-and-recovery.md) · [简体中文](frozen-deployment-and-recovery.md) · [README](../README.zh-CN.md)

## 保证与范围

受保护计划固定目标、连接身份、制品、配置摘要、依赖策略与实现字节。执行前重新编译并核对同一 revision。主机使用进程锁和跨任务持久 reservation；不自动过期、不抢锁、不静默删除。

每次运行具有唯一身份与持久收据。断连、缺失回包不代表成功，结果保留为 `unknown`。query、inspect、collect 均不授权重放原操作。主机执行需要 Linux/systemd，控制端须能证明受管进程关闭；进程观测不可用时拒绝继续。

## 准备固定制品

冻结项目清单与常规目录同步格式不同。先在工作区中准备应用归档并计算 SHA-256，不能把部署工作区和凭据打入归档。

```yaml
# flows/projects.yml
projects:
  - name: demo-api
    archive_path: ../.local/artifacts/demo-api.tar
    archive_sha256: SHA256_OF_THE_ARCHIVE
    release_root: /srv/example/releases
    dependency:
      action: none
```

摘要占位必须替换成实际 64 位十六进制摘要。`action: none` 不声明依赖安装或隐含共享环境。

```yaml
# flows/release.yml
apiVersion: golurk/deployment/v1alpha1
kind: DeploymentFlow
metadata:
  name: example-release
scope:
  deploy_env: prod
  role: app_servers
targets: [prod-app-01]
projects_config_file: projects.yml
projects:
  - name: demo-api
    sync: true
    install: false
```

项目清单引用相对于声明，归档相对于项目清单。目标必须是所选环境、角色内的明确别名。本例仅同步发布目录，不启动服务。

## 计划、执行与查询

准备好实际主机和文件后，在工作区目录执行：

```bash
golurk flow plan --deployment flows/release.yml --environment prod --output .local/runs/plan.json
golurk flow execute --deployment flows/release.yml --plan .local/runs/plan.json \
  --operation-id release-001 --flow-run-id run-001
golurk flow query --run-dir .local/runs/run-001
```

执行前检查完整计划，使用同一声明、Inventory、制品与配置。输入漂移或重复运行身份将被拒绝。须分别核对成功、失败、跳过和不确定阶段；跨主机操作不是原子事务。

## Python 依赖与受管服务

`python.venv` 创建发布目录内独立环境；`python.existing` 绑定显式共享环境与版本范围，strict 模式检查兼容性而不隐式改动。离线锁固定 wheel 闭包和需求摘要，须按目标平台准备：

```bash
golurk lock-wheels --source requirements.in --wheelhouse ./wheels --output ./locked
```

受管 Python 服务使用 `kind: python`，明确 node、node ID、project、module、任务身份与可选 arguments。需固定配置文件、files 策略、显式服务账号与兼容 Python 环境，模块必须存在于归档中。换版绑定旧服务身份，确认停止、禁用且 cgroup 为空后再激活。完整严格字段以声明校验器为准；常规项目同步条目不是服务声明。

## 恢复源码准备的不确定尝试

CLI recover 只准入已证明控制端关闭、单主机、源码准备范围内的尝试，不是通用重启或续跑命令。含 Instance 或受管服务动作的操作须走对应的绑定恢复合同。

三个阶段复用相同恢复身份：

```bash
golurk flow recover --phase inspect --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
golurk flow recover --phase execute --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
golurk flow recover --phase collect --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
```

inspect 冻结控制端关闭证明与主机观察；execute 提交获准的恢复决定，不重新部署。提交回包丢失后只 collect 已有结果。原始 `unknown` 收据保持不变；关闭失败尝试和释放占用不代表应用或部分准备环境健康。

## 状态目录与外部接入

默认主机权威目录为 `/var/lib/golurk/flow`。显式 `golurk_state_root` 必须位于 `/var/lib/golurk/` 下，所有入口一致使用；其他命名空间保留状态时拒绝切换。改路径不等于迁移，也不能绕过旧收据。

`actions.json` 唯一声明 Resolver 与快照目录。`resolvers/fastapi.py`、`resolvers/deployment.py` 接收 JSON 请求并输出 JSON 合同；共享 controller 负责加载、优先级、引用范围和冻结字节校验。调用方负责权限、目录身份和作业调度，Golurk 负责主机执行与恢复证据。

外部 Inventory 保持主机与连接权威，`golurk_context` 只补充组级配置，不引入业务主机。冻结包存在兄弟 `workspace/golurk.yml` 时只使用该副本，拒绝活动工作区替换。私有快照与收据不进入 Git；历史收据字节和 `golurk/*` 协议身份不改写。
