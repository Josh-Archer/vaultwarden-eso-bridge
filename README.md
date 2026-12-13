# Vaultwarden ESO Bridge

Reusable Helm chart and tests for a Vaultwarden/Bitwarden-backed
External Secrets Operator (ESO) webhook bridge.

The default chart image is a purpose-built container that already includes
Python, Node.js, npm, and the pinned `bw` CLI version so the bridge does not
perform package installs at pod startup.

## Compatibility and 1.0

Supported External Secrets Operator releases and `bw` CLI versions are listed
in [docs/compatibility.md](docs/compatibility.md). That page is generated from
`compat/matrix.json` and checked in CI.

What must be true before tagging 1.0 is listed in
[docs/v1-release-criteria.md](docs/v1-release-criteria.md).

## Security Defaults

- Internal-only by default: chart `service.type` defaults to `ClusterIP`.
- Guardrail: setting `service.type` to `NodePort`/`LoadBalancer` fails unless
  `exposure.allowExternalService=true` is explicitly set.
- Optional ingress lock-down: enable `networkPolicy.enabled=true` and restrict
  callers with `networkPolicy.allowedPeers`.
- No internet exposure: run this bridge only inside trusted cluster networks.
- Bearer token limits: `BRIDGE_TOKEN` is a shared secret; rotate it regularly
  and scope network access so only ESO callers can reach the service.
- Token matching is strict by default (exact `Authorization: Bearer` value
  equals `BRIDGE_TOKEN`). Optional legacy quote/base64 expansion can mask
  misconfigured secrets—keep `auth.legacyTokenVariants=false` unless migrating.
- TLS recommendation: terminate TLS at your internal ingress/mesh/proxy if
  traffic crosses untrusted segments.

## Bearer Token Matching

| Mode | Env / chart | Accepted forms | Why |
| --- | --- | --- | --- |
| **Strict (default)** | `BRIDGE_TOKEN_LEGACY_VARIANTS=false` / `auth.legacyTokenVariants: false` | Exact equality of the bearer token string to `BRIDGE_TOKEN` (after normal header parse/trim of the `Bearer ` prefix) | Surfaces double-quoted, base64-encoded, or otherwise mis-set secrets immediately as `401` instead of appearing to work |
| **Legacy expand** | `BRIDGE_TOKEN_LEGACY_VARIANTS=true` / `auth.legacyTokenVariants: true` | Exact match, **or** (1) one layer of surrounding `"`/`'` stripped from the presented token, **or** (2) one strict base64 decode of the raw/unquoted form decoded as UTF-8 | Temporary bridge for callers or secret stores that historically wrapped or encoded the shared token; emits a **warning** log when a non-exact variant matches |

Prefer fixing the stored `BRIDGE_TOKEN` and client `Authorization` header so values match exactly, then leave legacy mode off.

## TokenReview access migration

TokenReview authorization is namespace-scoped. A bare entry in
`auth.allowedServiceAccounts` (or `ALLOWED_SERVICE_ACCOUNTS`) now grants access
only to the ServiceAccount's own namespace. Update overridden chart values that
need cross-namespace access with explicit grants, for example
`system:serviceaccount:external-secrets:external-secrets=media;prod`. Use
`system:serviceaccount:external-secrets:external-secrets=*` for an unrestricted
ServiceAccount; TokenReview calls to `/v1/admin/ensure` and `/v1/admin/rotate`
also require this `=*` grant. The static bridge token can still access admin
endpoints.

Separate namespace grants with semicolons (`=media;prod`). The chart joins
ServiceAccount entries with commas when building `ALLOWED_SERVICE_ACCOUNTS`,
so commas cannot be used inside a grant: `=media,prod` is split as separate
entries and will not grant both namespaces.

## Required Secrets and Values

Required at minimum:
- `auth.existingSecret` with key `auth.tokenKey` containing `BRIDGE_TOKEN`
- `backend.itemNameTemplate` (default `{namespace}/{secret}`)
- `backend.mode` (`mock`, `bw-cli`, or `bws`)

For `backend.mode=bw-cli` (Vaultwarden Password Manager), set:
- `backend.vaultwarden.server` (or secret key `BW_SERVER`)
- `backend.bwCli.existingSecret` with:
  - `BW_EMAIL`
  - `BW_PASSWORD`
  - optional `BW_SESSION`

For `backend.mode=bws` (Bitwarden Secrets Manager native machine account), set:
- `backend.bws.existingSecret` with:
  - `BWS_ACCESS_TOKEN` (machine access token; no user email, master password, or 2FA required)
- optional `backend.bws.serverUrl` (defaults to `https://vault.bitwarden.com/api` or `https://vault.bitwarden.eu/api`)
- optional `backend.bws.projectId` (to filter secret lookups to a specific project)
Primary override points:
- `service.*` for port/type/annotations
- `exposure.allowExternalService` for explicit external exposure opt-in
- `networkPolicy.*` for ingress restrictions
- `probes.*` for liveness/readiness timing
- `resources` for CPU/memory constraints
- `backend.bwCli.itemCacheTtlSeconds` for optional hot-key caching (see below)

## Duplicate Item Names

In `bw-cli` mode the bridge reads the item whose name exactly matches
`remoteRef.key` (after the organization and folder filters). If more than one
visible item has that exact name, the bridge answers `409` with code
`duplicate_item` and lists the item ids (never values), so the ExternalSecret
fails with a clear error instead of syncing whichever copy `bw` lists first.
Keep one item with that name (trash or rename the others).

| Setting | Env | Default | Notes |
| --- | --- | --- | --- |
| `backend.bwCli.duplicateItemPolicy` | `DUPLICATE_ITEM_POLICY` | `error` | `first` restores the old first-match read and logs a warning |

## Optional Hot-Key Cache (TTL)

In `bw-cli` mode the bridge can keep a short in-process cache of resolved
Vaultwarden items to cut repeated `bw` CLI latency when ESO reconciles the same
secrets in a burst.

| Setting | Env | Default | Notes |
| --- | --- | --- | --- |
| `backend.bwCli.itemCacheTtlSeconds` | `BW_ITEM_CACHE_TTL_SECONDS` | `0` (off) | Seconds to retain an item after a successful lookup |

**Staleness tradeoffs:** while an entry is cached, callers receive the last
resolved item fields even if the secret was rotated in Vaultwarden. Prefer
`0` (live lookups) unless you are mitigating ESO storms; if you enable it, keep
TTL short (for example `15`–`60` seconds) and accept delayed visibility of
rotations until the entry expires.

**Tenant safety:** cache entries are keyed by Kubernetes `namespace` + `secret`
name, so concurrent tenants never share a cache slot.

## Declarative auto-generation

When `provisioning.autoGenerate.enabled` is true, a GET for a missing item can
create it in Vaultwarden instead of returning 404. The bridge lists
`ExternalSecret` objects and only generates when the object that references
that remote key is annotated `vaultwarden.bridge/auto-generate: "true"`.

| Setting | Env | Default |
| --- | --- | --- |
| `provisioning.autoGenerate.enabled` | `AUTO_GENERATE_ENABLED` | `false` |
| `provisioning.autoGenerate.annotation` | `AUTO_GENERATE_ANNOTATION` | `vaultwarden.bridge/auto-generate` |
| `provisioning.autoGenerate.passwordLengthAnnotation` | `AUTO_GENERATE_PASSWORD_LENGTH_ANNOTATION` | `vaultwarden.bridge/password-length` |
| `provisioning.autoGenerate.generateKeysAnnotation` | `AUTO_GENERATE_KEYS_ANNOTATION` | `vaultwarden.bridge/generate-keys` |
| `provisioning.autoGenerate.defaultPasswordLength` | `AUTO_GENERATE_DEFAULT_PASSWORD_LENGTH` | `32` (clamped 8–128) |

Idempotency: `ensure_item` fills **missing** fields only. A second reconcile
returns the existing value. Generation is fail-closed if the Kubernetes API
cannot list ExternalSecrets. Sample: [`examples/11-externalsecret-autogenerate.yaml`](examples/11-externalsecret-autogenerate.yaml).

## Health probes and metrics

The bridge exposes three unauthenticated operational endpoints:

| Path | Purpose |
|------|---------|
| `/healthz` | Liveness. Always returns 200 while the HTTP server is up. |
| `/readyz` | Readiness. Returns 200 when the backend can serve lookups; **503** when the bw-cli session is invalid. |
| `/metrics` | Prometheus text metrics, including session-refresh counters. |

### Why readiness is separate from liveness

In `backend.mode=bw-cli`, the Bitwarden CLI session can die at runtime (logout,
expired unlock, vault lock). When that happens the bridge records a failed
auth refresh and marks itself not ready:

- **Readiness** (`/readyz`) fails so Kubernetes removes the pod from Service
  endpoints. External Secrets Operator (ESO) then stops hammering a bridge that
  cannot authenticate.
- **Liveness** (`/healthz`) stays healthy so the pod is not restart-looped
  while credentials or Vaultwarden recover.

Mock mode always reports ready.

### Chart probe configuration

```yaml
probes:
  readiness:
    # null keeps mode-aware defaults (45s for bw-cli, 5s for mock)
    initialDelaySeconds: null
    periodSeconds: 10
    failureThreshold: 3
  liveness:
    # null keeps mode-aware defaults (90s for bw-cli, 10s for mock)
    initialDelaySeconds: null
    periodSeconds: 20
    failureThreshold: 3

backend:
  bwCli:
    # Startup uses /readyz so the pod is not marked Ready until login succeeds.
    startupProbe:
      enabled: true
      periodSeconds: 10
      failureThreshold: 60
```

### Session refresh metrics

`GET /metrics` exposes (Prometheus exposition format):

- `bridge_auth_refresh_success_total` — successful runtime session refresh/login/unlock
- `bridge_auth_refresh_failure_total` — failed runtime session refresh attempts
- `bridge_bw_session_ready` — gauge `1`/`0` for current readiness (bw-cli only)

Initial startup auth does not increment the refresh counters; only runtime
re-auth after a lost session does.

## Tests

### Unit tests (default CI)

Mock-backed contract tests for path parsing, auth helpers, and bw-cli backend
behavior. These are the default gate and do not require Docker or Vaultwarden:

```bash
./scripts/test-eso-bridge-unit.sh
```

### Chart lint and render (default CI)

`scripts/lint-chart.sh` runs `helm lint`, then `helm template` for every `examples/values-*.yaml` (glob, so a new example is rendered automatically) and for flag combinations: tokenReview, dual, tls, networkPolicy, serviceMonitor, PrometheusRule, autoGenerate, and the tokenReview plus autoGenerate pair. Output goes through pinned `kubeconform` `v0.8.0` with `-strict`, pinned External Secrets and Prometheus Operator CRD schemas, and no `-ignore-missing-schemas`.

`helm template` must exit non-zero for `service.type` of `NodePort` or `LoadBalancer` unless `exposure.allowExternalService=true`. The script asserts that failure.

```bash
./scripts/lint-chart.sh
```

The GitHub Actions check name is `chart` (job `chart` in `.github/workflows/test.yml`). It is not a required status check. `publish-chart.yml` and `scripts/publish-secrets-platform-bridge-chart.sh` call the same script.

### Integration tests (optional, real Vaultwarden)

Optional docker-compose stack that stands up a real Vaultwarden with TLS, seeds
an account/item, runs the bridge in `bw-cli` mode, and asserts:

1. Missing/wrong bearer token → HTTP 401
2. Valid bearer token + secret path → HTTP 200 with the seeded value

```bash
# Prerequisites: Docker Compose, Python 3 with cryptography (for local cert gen)
./scripts/test-eso-bridge-integration.sh

# Leave the stack up for debugging
./scripts/test-eso-bridge-integration.sh --keep
```

Compose file: `tests/integration/docker-compose.yml`.

In GitHub Actions, unit tests run on every push/PR. The integration job is
opt-in via **Actions → tests → Run workflow → run_integration**.

Kind is not required for the compose path above; the same bridge image and
values can be exercised in a kind cluster if you already have a Vaultwarden
endpoint, but compose is the supported automated path.

## Repository Contents

- `chart/vaultwarden-eso-bridge`: reusable Helm chart
- `examples`: end-to-end ESO webhook and ExternalSecret samples
- `tests`: bridge unit/contract tests
- `tests/integration`: optional Vaultwarden docker-compose integration harness
- `scripts/lint-chart.sh`: helm lint, template, and kubeconform gate (CI check `chart`)
- `scripts/test-eso-bridge-unit.sh`: unit test entrypoint
- `scripts/test-eso-bridge-integration.sh`: optional real-Vaultwarden integration test
- `scripts/check-compat-matrix.sh`: ESO and `bw` CLI compatibility check
- `scripts/compat_recheck.py`: monthly drift and CVE recheck of the matrix (`.github/workflows/compat-recheck.yml`)
- `scripts/publish-secrets-platform-bridge-chart.sh`: OCI publish helper
- `docs/eso-integration.md`: ESO integration walkthrough
- `docs/compatibility.md`: supported ESO and `bw` CLI versions
- `docs/v1-release-criteria.md`: gates for the 1.0 tag
- `docs/secrets-platform-extraction.md`: standalone extraction guidance
- `compat/matrix.json`: source of truth for the compatibility matrix
- `CHECKLIST.md`: first external-repo bootstrap and release checklist

## Container image platforms

Published bridge images are multi-arch (`linux/amd64` and `linux/arm64`) as of chart `0.1.8`.

The image build is hardened for supply-chain integrity: the base image is pinned by digest, the Bitwarden CLI installs from a lockfile with `npm ci --ignore-scripts`, and published images carry SLSA provenance and an SBOM attestation. To pin a deployment to an exact image, set `image.digest` (for example `sha256:...`); it takes precedence over `image.tag`.
