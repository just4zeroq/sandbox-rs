# sandbox-rs

Rust implementation of the Universal Sandbox Interface. A Cargo workspace with
two crates:

- **`bespokelabs-sandbox`** — the SDK. `Sandbox` / `AsyncSandbox` face with a
  common backend trait; `local`, `docker`, and a unified HTTP `cloud` backend
  (Daytona, E2B, Modal, Novita, RunPod, Tensorlake, Maritime, Kubernetes,
  GCP Batch, …). Also ships `RemoteSandboxClient` / `RemoteJobClient` for
  talking to a hosted control plane.
- **`bespokelabs-sandbox-server`** — the optional control plane and hosted-job
  service. Multi-tenant organizations/API keys/scopes, idempotency, metering,
  policies, watchdog/reaper, audit + CSV export, dashboard, and `/v1/jobs`
  dispatch to Kubernetes or GCP Batch.

The control plane is **optional**: it is a governance layer built on top of the
same SDK, not a separate sandbox implementation.

## Two integration modes

**A. Embed the SDK (no service, no database).** Add only
`bespokelabs-sandbox`, create a `Sandbox` with a backend and run code directly.
Credentials come from this process's environment. Nothing is persisted across
processes — you own lifecycle cleanup and resume.

**B. SDK + control plane.** Clients use `RemoteSandboxClient` / `RemoteJobClient`
with an API key; provider credentials and state live on the server. Use this
when you need multiple tenants, idempotency, metering, policies, or a shared
dashboard. SQLite is the default store (single file); set a PostgreSQL URL only
for multi-instance deployments.

## Build and test

```bash
cargo build --workspace
cargo test --workspace                 # offline unit + in-process API tests

# PostgreSQL store tests (need a throwaway database; they DROP/recreate public schema)
SANDBOX_TEST_DATABASE_URL=postgres://postgres:postgres@127.0.0.1:55432/postgres \
  cargo test -p bespokelabs-sandbox-server postgres_tests -- --ignored
```

## Running the control plane

Required environment:

| Variable | Meaning |
|---|---|
| `BESPOKE_API_KEY_PEPPER` | Secret used to hash API keys. Required. |
| `BESPOKE_CONTROL_PLANE_ADMIN_TOKEN` | Admin token for bootstrap endpoints (`x-control-plane-admin`). Required. |
| `BESPOKE_ALLOWED_BACKENDS` | Comma-separated allow-list (e.g. `local,docker,daytona`). Required; fails closed if unset. |

Common options:

| Variable | Default | Meaning |
|---|---|---|
| `BESPOKE_CONTROL_PLANE_DB` | `./bespoke-control-plane.db` | SQLite file path. |
| `BESPOKE_CONTROL_PLANE_DATABASE_URL` | unset | PostgreSQL URL; switches the store to PG. |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | Bind address. |
| `BESPOKE_CUSTOMER_MARKUP` | `0` | Decimal markup applied to provider costs. |

```bash
BESPOKE_API_KEY_PEPPER=<random> BESPOKE_CONTROL_PLANE_ADMIN_TOKEN=<token> \
BESPOKE_ALLOWED_BACKENDS=local,docker ./sandbox-server
curl localhost:8000/healthz   # {"status":"ok"}
curl localhost:8000/readyz    # {"status":"ready"}
```

Bootstrap the first organization and key (admin token only, no prior key needed):

```bash
curl -X POST localhost:8000/v1/organizations \
  -H 'content-type: application/json' -H "x-control-plane-admin: $BESPOKE_CONTROL_PLANE_ADMIN_TOKEN" \
  -d '{"name":"acme"}'
```

The response contains the organization and an initial `api_key` with all
scopes; pass it as `Authorization: Bearer <api_key>` on later requests.

## Hosted jobs (`/v1/jobs`)

The jobs API is mounted **only when both** `SANDBOX_JOB_HMAC_SECRET` (≥32 bytes)
and `BESPOKE_JOB_BINDINGS` (a non-empty JSON array) are set. Without them the
routes are not registered — there is no "always rejects" stub. Supported
backends are `kubernetes` and `gcp_batch`; any other value fails startup.

`BESPOKE_JOB_BINDINGS` entry fields:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Binding id submitted by clients. |
| `version` | yes | Monotonic version; stale versions are rejected. |
| `backend` | yes | `kubernetes` or `gcp_batch`. |
| `account` | yes | Account label carried into the job. |
| `organizations` | no | Tenant ids allowed to use this binding. |
| `project`, `region`, `cluster`, `namespace`, `target` | no | Backend placement hints; `region` is the single GCP region. |
| `context` | no | Kubernetes context (K8s only). |
| `regions` | no | GCP region candidates: `{region, network, subnetwork}`. |
| `region_quota` | no | GCP per-region quota floor, e.g. `{"CPUS": 16}`. |

Kubernetes binding example:

```json
[{"id":"k8s-a","version":1,"backend":"kubernetes","account":"team",
  "namespace":"sandboxes","organizations":["org_1"]}]
```

Kubernetes auth (resolved in this order): `KUBERNETES_API_URL` /
`KUBERNETES_TOKEN` / `KUBERNETES_NAMESPACE`, then the pod's own service account
(`KUBERNETES_SERVICE_HOST`, `/var/run/secrets/...`). kubeconfig YAML contexts
are **not** parsed.

GCP Batch binding example:

```json
[{"id":"batch-a","version":1,"backend":"gcp_batch","account":"team",
  "project":"my-project","region":"us-central1","organizations":["org_1"],
  "regions":[{"region":"us-central1"}],"region_quota":{"CPUS":16}}]
```

GCP auth: `GOOGLE_OAUTH_ACCESS_TOKEN` or `GOOGLE_OAUTH_TOKEN_FILE`; otherwise a
GCE metadata-server service-account token is fetched and cached. Local
service-account JSON (RS256 self-signing) is not supported — pass an access
token explicitly outside GCE/GKE. Endpoint overrides for testing:
`BESPOKE_GCP_BATCH_API_URL`, `BESPOKE_GCP_LOGGING_API_URL`,
`BESPOKE_GCP_COMPUTE_API_URL`, `GOOGLE_GCE_METADATA_HOST`.

Start with jobs enabled:

```bash
SANDBOX_JOB_HMAC_SECRET=<32+ bytes> BESPOKE_JOB_BINDINGS='[...]' \
BESPOKE_API_KEY_PEPPER=... BESPOKE_CONTROL_PLANE_ADMIN_TOKEN=... \
BESPOKE_ALLOWED_BACKENDS=local ./sandbox-server
```

## Known limitations

- The optional provider capabilities are implemented over the same HTTP
  gateway contract as sessions, not the vendors' native SDKs. Availability by
  provider: `control()` / app / image APIs are Modal-only; snapshot create/get
  is Daytona-only; snapshot list/delete is Daytona + Tensorlake;
  `list_sandboxes` is Daytona/Kubernetes/Maritime/Modal/Tensorlake. Every other
  combination returns `FeatureNotSupportedError`. The gateway endpoint paths
  are a Rust-side convention — they have not been exercised against a real
  Modal/Daytona deployment, only in-process HTTP stubs.
- Python's Modal `control()` opens a fresh gRPC client per call and enforces a
  hard per-operation deadline. Rust applies the deadline with `tokio::time::timeout`
  over the gateway request but keeps credentials in request headers.
- Kubernetes/GCP Batch interactive sandbox creation is not implemented; the
  job dispatch path is. The Batch client has no local ADC signing.
- The Kubernetes, GCP Batch, and provider-capability clients are covered by
  in-process HTTP stub tests only; they have not been smoke-tested against a
  live cluster/project.
- This is a port of the Python `sandbox-router`; its pytest suite is the
  behavioral reference when in doubt.
