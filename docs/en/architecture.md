# Architecture and ownership

[English](architecture.md) · [简体中文](../architecture.md) · [README](../../README.md)

## Responsibility boundaries

| Owner | Responsibility |
| --- | --- |
| Framework | Workspace validation, target isolation, artifact/dependency checks, host admission, finite execution and evidence |
| Application workspace | Environment topology, projects, service/gateway definitions, application parameters and custom playbooks |
| Private local files | Credentials, local overrides, SSH configuration, frozen bundles and receipts |
| Optional control plane | User authorization, directory identity, approvals and job scheduling |

The framework contains no application topology, private host addresses or other deployment frameworks' implementations. Integrations consume generic contracts rather than copying another system's state machine.

## Controller and host layers

- `controller/workspace.py`: the single manifest loader and configuration-path authority, imported by the installed CLI and copied frozen bundle.
- `controller/ansible.py`: native inventory context and plan invocation. Group defaults remain below host overrides; explicit operation parameters use extra-vars.
- `controller/inputs.py`: shared declaration and frozen input confinement.
- `controller/planning.py`: verified deployment-plan compilation.
- `controller/evidence.py`, `transport.py`: controlled paths, write-once publication, runtime snapshots and transport boundaries.
- `resolvers/fastapi.py`, `deployment.py`: thin JSON stdin/stdout entry points. `actions.json` is the single resolver/snapshot catalog.
- `plugins/`: inventory, callback and filter adapters to native Ansible evaluation.
- `scripts/golurk_flow/`: independent host validation, resource admission, finite stages and explicit recovery.

Host runtime archives contain only the verified host entry points and modules. They do not require the external control plane to be installed on a host. `project_policy.py` validates actual supported project policies; byte/path/digest handling belongs to `release_configuration.py`. Empty adapter hooks are not validation.

## Invariants

1. Environment and role registration come from one workspace manifest.
2. A host alias and endpoint cannot belong to different environments. A limit only narrows scope.
3. Mutable operations preview by default and require explicit execution.
4. A frozen revision binds targets, materials and implementation; drift is rejected.
5. A durable reservation is not stolen or expired. Uncertain stages remain uncertain until explicit reconciliation.
6. Execution, transport cleanup, service health and application output are separate facts.
7. Historical receipts retain their original bytes and protocol identity.
8. Application deployment workspaces and credentials are excluded from application releases.

## Frozen inputs and recovery

Use one selected workspace rather than searching historical configuration directories. A frozen bundle cannot substitute a live workspace. Source references and operation bindings use the same confinement rule; file digests are rechecked before effects.

The default host root is `/var/lib/golurk/flow`. Explicit alternative roots under the same authority directory cannot bypass another namespace's retained state. The shared host authority lock covers admission across namespaces. Recovery records link to the original operation instead of changing its conclusion.

## Validation boundaries

Unit/integration fixtures establish configuration, rejection and evidence behavior. Native Ansible syntax checks establish parsing. Package checks establish shipped entry-point availability. None alone proves a real Linux service transition or application output; report those with separate receipts and observations.
