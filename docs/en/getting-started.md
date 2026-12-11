# Getting started

[English](getting-started.md) · [简体中文](../getting-started.md) · [README](../../README.md)

## Install the controller

Use Python 3.11+ in a virtual environment. Ansible is installed through the package dependencies; SSH tools must be available. Protected host execution requires Linux/systemd. For password authentication, install `sshpass` with your operating system's package manager.

```bash
git clone https://github.com/ZLotusRain/golurk.git
cd golurk
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e .
golurk --help
golurk assets
```

Keep the environment active when changing to an application repository, or call the installed `golurk` executable by its absolute path.

## Create and inspect a workspace

From your application repository:

```bash
golurk init deploy --name example-service
golurk env list
golurk validate
golurk hosts -e dev --graph
```

`init` creates `deploy/golurk.yml`, two example environments, connection profiles, a project catalog, application directories and an ignored private `.local/` directory. It refuses to overwrite an existing destination. Example addresses must be replaced before any remote operation.

Inspect `inventory/servers/dev.yml`. Each host has one definition and a list of registered roles. The environment's `defaults.profile` selects a connection profile from `inventory/profiles.yml`. See the [workspace guide](workspace.md) for the complete format.

## Configure authentication

Prefer existing SSH keys or an SSH agent when suitable. For password batches, create the following **locally**, outside version control:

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

Strict credential validation requires an explicit password or private-key configuration for each host; ordinary validation permits SSH-agent authentication. Neither command tries to log in.

For a jump host, put OpenSSH configuration in `deploy/.local/ssh_config`, set its mode to `0600`, and declare `defaults.ssh_config: .local/ssh_config`. The controller adds `-F` to its SSH arguments. Host keys remain checked by default. Verify both hops independently; never put jump passwords in a tracked file or command history.

## Define a project

The initialized project catalog is empty. A regular directory synchronization entry can look like:

```yaml
# deploy/projects.yml
projects:
  - name: demo-api
    local_path: "{{ golurk_workspace_root }}/../src"
    remote_path: /srv/example/demo-api
    excludes: [deploy, .local]
```

The source must exist on the controller. Use the [frozen deployment format](frozen-deployment-and-recovery.md) for pinned archives; it is a different catalog shape.

## Check and apply

After replacing the sample hosts and configuring a project:

```bash
golurk check ssh -e dev --role app_servers
golurk deploy projects -e dev --projects demo-api
golurk deploy projects -e dev --projects demo-api --apply
```

The first command performs remote connectivity checks. The second requests Ansible check mode and may inspect remote state. Add `--apply` only after reviewing the selected hosts and proposed changes.

Keep `deploy/.local/` ignored by the application repository and exclude `deploy/` from release archives. See [workspace isolation](workspace.md#release-isolation).
