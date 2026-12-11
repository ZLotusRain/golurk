# 开发与验证

[English](CONTRIBUTING.md) · [简体中文](CONTRIBUTING.zh-CN.md)

先读 [AGENTS.md](AGENTS.md) 与[架构](docs/architecture.md)。框架只承载通用机制，应用配置留在应用仓库，不引入其他框架实现或私有部署数据。

## 开发环境

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
python -m unittest discover -s tests -v
```

使用 Python 3.11+。测试使用临时工作区和合成主机，不依赖相邻项目、生产凭据或实际部署目标。

## 验证改动

每次改动运行完整单测；修改剧本或模板时，还须通过示例工作区进行 Ansible 原生语法检查。下例只检查语法，不访问主机：

```bash
python - <<'PYCODE'
import subprocess, tempfile
from golurk.ansible.controller.workspace import load_workspace, build_ansible_env
from golurk.cli import assets
ws = load_workspace('examples/workspace')
env = build_ansible_env(ws, assets())
with tempfile.TemporaryDirectory() as tmp:
    env['ANSIBLE_LOCAL_TEMP'] = tmp
    subprocess.run(['ansible-playbook', str(assets() / 'playbooks/checks/ssh_check.yml'),
                    '-i', str(ws.resolve_inventory()), '--syntax-check'], env=env, check=True)
PYCODE
```

```bash
python -m pip install build
python -m build
```

核对 wheel 包含 controller、resolvers、plugins 与主机运行时，并验证复制、安装后的入口，不能只依赖源码目录导入。真实传输、Linux 服务副作用和应用产出分别验收。

## 改动与提交

模块按状态归属命名：CLI/Resolver 负责输入输出适配，controller 持有配置和计划，主机运行时持有执行和收据。移动模块须同步调用方、动作声明和实现快照清单。

不改写旧收据、不自动重试 `unknown`。不提交凭据、`.local/`、日志与生成归档。提交使用 `type(scope): 简明中文说明`，独立职责分别提交，发布前检查暂存差异。
