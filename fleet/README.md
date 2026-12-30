# Fleet

Fleet is one deployment of the WaFi gateway: a service that serves
open-source LLMs from Azure Spot GPU VMs across several regions and
Microsoft Entra tenants. It is not part of the gateway product; everything
of it that is not a Rust crate lives here. Its crates stay in `crates/`
with the rest of the workspace: `wafi-controller` (keeps each model at its
replica count), `wafi-node-agent` (runs on each GPU node) and
`wafi-mock-llm` (an OpenAI-compatible simulator the nodes run for now).

| Directory | What is in it |
| --- | --- |
| [`actuator/`](actuator/) | The per-tenant Azure Function (Python) that starts and deallocates the tenant's VMs with its managed identity |
| [`infra/`](infra/) | Bicep templates: the gateway VM, the actuators, the Spot node groups |
| [`deploy/`](deploy/) | The GPU node's cloud-init and the environment files `scripts/deploy.py` reads (`deploy/environments/example.json`) |
| [`scripts/`](scripts/) | `deploy.py` (deploys an environment end to end), `local-e2e.py` (gateway, controller and fake actuators on one machine), `azure-e2e.py` (checks a deployed environment), `request-quota.py` (raises Azure compute quotas) |

The gateway's own systemd units, log rotation and default security policy,
which Fleet installs on its gateway VM, are the product's: they are in
[`deploy/gateway/`](../deploy/gateway/).

Design: [docs/fleet/architecture.md](../docs/fleet/architecture.md).
Deploying and running it: [docs/fleet/operations.md](../docs/fleet/operations.md).
