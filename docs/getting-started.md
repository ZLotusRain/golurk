# 安装与快速入门

[English](en/getting-started.md) · [简体中文](getting-started.md) · [README](../README.zh-CN.md)

## 安装控制机

使用 Python 3.11+ 与独立虚拟环境。Ansible 随包依赖安装；系统须提供 SSH 工具。受保护主机执行面向 Linux/systemd。密码认证需要时，通过系统包管理器安装 `sshpass`。

```bash
git clone https://github.com/ZLotusRain/golurk.git
cd golurk
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
golurk --help
golurk assets
```

切换应用仓库时保持虚拟环境激活，或使用已安装 `golurk` 可执行文件的绝对路径。

## 创建并检查工作区

在应用仓库根目录执行：

```bash
golurk init deploy --name example-service
golurk env list
golurk validate
golurk hosts -e dev --graph
```

初始化生成 `deploy/golurk.yml`、两个示例环境、连接 profile、空项目清单、应用目录和忽略的 `.local/`。已有目标目录不会被覆盖。生成的主机地址仅为占位，执行远端操作前必须替换。

主机在 `inventory/servers/<env>.yml` 中定义一次，通过 `roles` 关联多个已注册角色；`defaults.profile` 引用 `inventory/profiles.yml` 的连接方式。完整结构见[工作区指南](workspace.md)。

## 配置认证

可使用已有 SSH 密钥或 agent。密码批次配置仅在本地创建，不纳入版本控制：

```yaml
# deploy/.local/credentials.yml
profiles:
  batch_a:
    ansible_password: REPLACE_LOCALLY
    ansible_become_password: REPLACE_LOCALLY
hosts:
  dev-app-01: batch_a
```

```bash
chmod 700 deploy/.local
chmod 600 deploy/.local/credentials.yml
golurk validate --credentials
```

严格校验要求每台主机具有显式密码或私钥配置；普通校验允许依赖 SSH agent。两者均不尝试登录。

跳板机 OpenSSH 配置放在 `deploy/.local/ssh_config`，权限 `0600`，清单声明 `defaults.ssh_config: .local/ssh_config`。控制机自动加入 `-F` 参数。默认保持主机密钥检查；请分别验证两跳连接，密码不要进入跟踪文件或命令历史。

## 配置项目

初始化项目清单为空。常规目录同步示例：

```yaml
# deploy/projects.yml
projects:
  - name: demo-api
    local_path: "{{ golurk_workspace_root }}/../src"
    remote_path: /srv/example/demo-api
    excludes: [deploy, .local]
```

控制机上的源码目录必须存在。固定归档采用不同的[冻结部署目录格式](frozen-deployment-and-recovery.md)。

## 检查与执行

替换主机、配置项目后执行：

```bash
golurk check ssh -e dev --role app_servers
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --apply
```

第一条会连接目标机检查连通性；第二条请求 Ansible check 模式，可能查询远端现状。确认主机与变更内容后再加 `--apply`。

应用仓库须忽略 `deploy/.local/`，并从发布包排除 `deploy/`，具体见[发布隔离](workspace.md#发布隔离)。
