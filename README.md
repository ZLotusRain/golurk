<p align="center"><img src="assets/logo.png" width="160" alt="Golurk logo"></p>

# Golurk

[English](README.md) · [简体中文](README.zh-CN.md)

Golurk is a Python and Ansible deployment framework for **multi-environment workspaces, frozen plans, bounded execution, and explicit recovery**.

Keep host topology, application configuration and custom playbooks in your application repository. Golurk provides configuration loading, target isolation, artifact verification, host resource admission and durable execution receipts.

## What it does

- **One workspace manifest:** `golurk.yml` registers environments, roles, catalogs and paths.
- **Hosts defined once:** assign several registered roles to one host; keep connection defaults separate from private credential batches.
- **Explicit scope:** `--limit` narrows the selected environment and role. Empty selections are rejected.
- **Preview first:** deployment, service mutations and custom playbooks request check/plan mode until `--apply` is supplied.
- **Frozen deployment:** pin artifacts, configuration digests, connection identities and implementation bytes before execution. Uncertain outcomes remain `unknown`.
- **Explicit recovery:** inspect, commit and collect supported recovery operations without replaying the original action or rewriting its receipt.
- **Optional control-plane integration:** JSON resolvers share the CLI's workspace semantics and preserve the caller's inventory host authority.

## Install

The controller requires Python **3.11+**, SSH tools and `ansible-core >=2.15,<2.22` (installed as a dependency). Protected host execution targets Linux with systemd; basic controller commands can run on other supported Ansible controller systems. Password authentication may also require `sshpass`.

```bash
git clone https://github.com/ZLotusRain/golurk.git
cd golurk
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
golurk --help
```

## Start locally

```bash
golurk init ./my-deploy --name example-service
cd my-deploy
golurk env list
golurk validate
golurk hosts -e dev
golurk hosts -e dev --graph
```

These commands inspect local configuration. Generated host addresses are **examples**, not deployment targets. Replace them and configure authentication before running remote checks.

```bash
# After configuring your workspace and a real project catalog:
golurk check ssh -e dev --role app_servers
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --apply
```

`--check` is Ansible preview semantics, not a sandbox: custom tasks must respect check mode. See the [CLI reference](docs/en/cli-reference.md) for scope and service-backend details.

## Layout

```text
golurk/ansible/
├── controller/   # workspace loading, planning, references, evidence and transport
├── resolvers/    # fastapi.py and deployment.py JSON entry points
├── plugins/      # inventory, callback and filter adapters
├── playbooks/    # reusable deployment and service operations
├── tasks/        # shared tasks and ownership admission
├── templates/    # generic service and gateway templates
└── scripts/      # host execution and recovery runtime
```

The application repository owns its `deploy/` workspace. Store secrets and local receipts in ignored `.local/` files. Exclude `deploy/` from application archives and synchronization.

## Documentation

| Topic | English | 简体中文 |
| --- | --- | --- |
| Installation and first workspace | [Getting started](docs/en/getting-started.md) | [快速入门](docs/getting-started.md) |
| Hosts, roles, credentials and precedence | [Workspace guide](docs/en/workspace.md) | [工作区指南](docs/workspace.md) |
| Commands and safety defaults | [CLI reference](docs/en/cli-reference.md) | [CLI 参考](docs/cli-reference.md) |
| Artifacts, frozen plans and recovery | [Deployment and recovery](docs/en/frozen-deployment-and-recovery.md) | [冻结部署与恢复](docs/frozen-deployment-and-recovery.md) |
| Ownership and integration contracts | [Architecture](docs/en/architecture.md) | [架构边界](docs/architecture.md) |
| Development and validation | [Contributing](CONTRIBUTING.md) | [开发指南](CONTRIBUTING.zh-CN.md) |
| Secrets and receipts | [Security](SECURITY.md) | [安全说明](SECURITY.zh-CN.md) |

## Validation

```bash
python -m unittest discover -s tests -v
python -m pip install build
python -m build
```

A plan or syntax check is not proof of a successful deployment or healthy application. Verify host receipts and application behavior separately.
