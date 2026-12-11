# Frozen deployment and explicit recovery

[English](frozen-deployment-and-recovery.md) · [简体中文](../frozen-deployment-and-recovery.md) · [README](../../README.md)

## Guarantees and scope

A protected plan pins targets, connection identities, artifacts, configuration digests, dependency policy and executor implementation. Execution recompiles and verifies the same revision before host mutation. Host admission uses a process lock plus a persistent reservation covering gaps between tasks. Reservations are not expired, stolen or silently deleted.

Each run has a unique identity and durable receipts. A missing reply or interrupted operation is not success: keep it `unknown`. Query, inspect and collection do not authorize replay. Protected host execution requires Linux/systemd and the controller must be able to prove owned-process closure; unavailable process introspection fails closed.

## Prepare a pinned release

Use a dedicated frozen project catalog rather than reusing a regular directory-sync entry. From the workspace directory, prepare an archive of application files and calculate its SHA-256. Do not archive the deployment workspace or credentials.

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

Replace the digest placeholder with the actual 64-character digest. `action: none` declares no dependency installation or implicit shared environment.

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

Catalog references are relative to the declaration; archive references are relative to the catalog. Targets must be explicit aliases in the selected environment/role. This example synchronizes a release only; it does not start a service.

## Plan, execute and query

Run these from the workspace directory after preparing real hosts and files:

```bash
golurk flow plan --deployment flows/release.yml --environment prod --output .local/runs/plan.json
golurk flow execute --deployment flows/release.yml --plan .local/runs/plan.json \
  --operation-id release-001 --flow-run-id run-001
golurk flow query --run-dir .local/runs/run-001
```

Review the full plan before executing. Use the same declaration, inventory, artifacts and configuration. A changed input or reused run identity is rejected. Inspect receipts for completed, failed, skipped and uncertain stages; deployment is not a cross-host atomic transaction.

## Python dependencies and services

`python.venv` creates a release-local environment. `python.existing` binds an explicitly declared shared environment and version range; strict mode checks compatibility rather than silently changing it. Offline wheel locks pin the wheel closure and requirement digests. Build them on a compatible target platform:

```bash
golurk lock-wheels --source requirements.in --wheelhouse ./wheels --output ./locked
```

A managed Python service uses `kind: python`, an explicit node/node ID, project, module, task identity and optional arguments. It requires pinned configuration files, the files configuration policy, an explicit service account and a compatible Python environment. The module must exist in the archive. A replacement binds the previous service identity and must establish its stopped/disabled state and empty cgroup before activation. See the declaration validators for the complete strict schema; a normal project-sync entry is not a service declaration.

## Recover an uncertain source-only attempt

The CLI recovery interface supports a closed, single-host, source-only attempt within its admitted stage boundary. It is not a universal restart/resume command. An attempt containing instances or managed-service actions requires the corresponding bound producer recovery contract.

Reuse the same recovery identity across all phases:

```bash
golurk flow recover --phase inspect --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
golurk flow recover --phase execute --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
golurk flow recover --phase collect --run-dir .local/runs/run-001 \
  --operation-id recover-001 --flow-run-id recovery-001
```

Inspect freezes verified controller closure and host observations. Execute commits the admitted recovery decision; it does not rerun the original deployment. If its reply is lost, collect the existing result rather than repeating the commit. Original `unknown` evidence remains unchanged. Supported termination and reservation release do not claim that the application or partially prepared environment is healthy.

## State roots and control-plane integration

The default host authority is `/var/lib/golurk/flow`. An explicit `golurk_state_root` must remain under `/var/lib/golurk/`; all entry points must use it consistently. Another retained namespace blocks switching. Changing a configuration path is not state migration or permission to bypass old receipts.

`actions.json` owns resolver and snapshot declarations. `resolvers/fastapi.py` and `resolvers/deployment.py` accept JSON requests and emit JSON contracts. Shared controller modules validate workspace input, preserve native inventory precedence, confine declaration references and verify frozen bytes. The caller owns authorization, catalog identity and job scheduling; Golurk owns host execution and recovery evidence.

The external inventory retains its host/connection authority. The `golurk_context` source adds group configuration without importing business hosts. A frozen sibling `workspace/golurk.yml` is the sole workspace input when present; explicit live-workspace substitution is rejected. Keep frozen private bundles and receipts out of Git. Historical receipt bytes and `golurk/*` protocol identities are not rewritten.
