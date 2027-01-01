# ies-client

Shared Intuit Enterprise Suite (QuickBooks Online) OAuth token client for Envision's GCP services. Handles the one thing every QBO/IES-touching job needs and kept reimplementing slightly differently: safely refreshing a shared `qbo-refresh-token` Secret Manager secret without racing other consumers.

## Why this exists

`qbo-refresh-token` (and its Enspire equivalent, `qbo-enspire-refresh-token`, plus per-entity secrets for `loxsle`, `oversight`, and `pv`) is a single Intuit-issued credential shared across every service that talks to IES. Intuit invalidates the old refresh token whenever a new one is issued, so any consumer using a stale cached copy gets `invalid_grant`. As of 2026-08-18, `qbo-envision-bq-sync` rotates it **hourly** as part of its normal operation — any consumer without a fallback will eventually break.

This logic was originally written once (in `gcpay-sync`), then re-derived from scratch twice more by other jobs as they were built (`qbo-envision-bq-sync`, and a third, incomplete version in `qbo-token-refresher` that was missing the fallback entirely and had been failing silently). None of those services have anything to do with each other's actual business logic — the only thing they share is needing a QBO access token safely. That's what this repo is for.

## Two transports, one shared core (`get_access`, `query`, `query_all`, `post`, `graphql`)

Both transports share `ies_client._core` and expose the same public API (`get_access`, `query`, `query_all`, `post`, `graphql`, `from_env`, `clear_token_cache`):

- **`ies_client.qbo_client`** — for local/full Python environments with the Cloud SDK (`gcloud`) available. Maintains both a thread-safe in-process cache and an atomic `0o600` local file cache (`$IES_TOKEN_CACHE_DIR`, `$XDG_CACHE_HOME/ies-client`, or `~/.cache/ies-client`) to avoid unnecessary refresh calls across local sessions.
- **`ies_client.qbo_client_rest`** — for bare-container Cloud Run jobs/services (`python:3.12-slim`, no `gcloud`, no extra pip deps). Built on the GCE metadata server (honoring `GCE_METADATA_HOST` when set) + raw Secret Manager REST calls with a thread-safe in-process access-token cache (TTL `expires_in - 120s`, keyed by canonical company). Also runnable directly as a daily health-check/refresh script (`python -m ies_client.qbo_client_rest`).
- **`ies_client`** (top-level lazy auto-transport) — honors `IES_TRANSPORT=rest|cli` when set, selects `qbo_client_rest` directly when Cloud Run / GCE environment indicators (`K_SERVICE`, `CLOUD_RUN_JOB`, `GOOGLE_CLOUD_RUN_JOB`, `GCE_METADATA_HOST`) are present, and otherwise lazily probes the GCE metadata server on first call (never at import time) to route to `qbo_client_rest` on GCP or `qbo_client` locally without permanently pinning CLI transport after transient metadata hiccups or in CLI-free containers.

Both transports enforce the same safety invariants:
1. Never cache a refresh token in memory or on disk — only short-lived access tokens are cached, and refresh tokens are always read fresh from Secret Manager.
2. On `invalid_grant` (HTTP 400), fall back through the last few enabled secret versions in numeric descending order (Intuit's grace-validity window) before giving up — a concurrent consumer's rotation may have superseded `latest`.
3. Persist a newly-rotated refresh token back to Secret Manager **immediately**, before caching or returning the access token to the caller.

## IAM required (on `qbo-refresh-token` / `qbo-<company>-refresh-token`)

| Role | Why |
|---|---|
| `roles/secretmanager.secretAccessor` | reading a specific/latest secret version |
| `roles/secretmanager.viewer` | listing versions for the fallback — **not** covered by `secretAccessor` alone. Missing this on `qbo-enspire-refresh-token` broke `qbo-token-refresher` on its first deploy against this client (2026-08-18) despite `qbo-refresh-token` already having it. |
| `roles/secretmanager.secretVersionAdder` (or `secretmanager.admin`) | writing the rotated token back |

## Known consumers

- `ap-approvals` (AP bill approvals; at import it registers an extra `envision-ap` company in each transport's `COMPANIES`, which works only while `COMPANIES` stays the one dict that company resolution reads)
- `ap-response-bot`
- `asset-tracker`
- `gcpay-sync` (GCPay↔QBO bill/PO sync)
- `opex-tracker`
- `qbo-envision-bq-sync` (hourly QBO→BigQuery sync)
- `qbo-token-refresher` (daily health-check/refresh job — uses `qbo_client_rest.py`'s `__main__` as its Cloud Run job script)

New QBO/IES-touching services should depend on this repo directly rather than writing their own refresh logic.

## Using it

```bash
pip install git+https://github.com/Envision-Construction/ies-client.git
```

```python
import ies_client
# or choose a transport explicitly:
from ies_client.qbo_client import get_access, query, query_all, post, graphql
from ies_client.qbo_client_rest import get_access, query, query_all, post, graphql

access_token, realm = ies_client.get_access(company="envision")  # or "enspire", "loxsle", "oversight", "pv"
vendors = ies_client.query_all("Vendor", where="Active = true", company="envision")
```

## Explicit entity selection (1.0.0 breaking change)

Every `get_access`, `query`, `query_all`, `post`, and `graphql` call must supply a company:
`envision`, `enspire`, `loxsle`, `oversight`, or `pv` (case-insensitive).
Omitting it, passing `None` or an empty name raises `ValueError` before any
credential, cache, or network access. Setting `QBO_COMPANY` alone no longer
changes request routing. Existing explicit positional/keyword calls still work.

Scripts that intentionally use environment configuration can opt in:

```python
from ies_client.qbo_client_rest import from_env, query

company = from_env()  # requires QBO_COMPANY; returns its validated name
invoices = query("SELECT * FROM Invoice", company=company)
```

Both transports (and top-level `ies_client`) provide `from_env()`. It reads the
environment at call time, raises for unset/empty/unknown values, and emits an
INFO log containing the selected company name only. Configure Python logging at
INFO to display it. There is no client object or implicit global selection. The
REST module's health check continues to pass each named company explicitly.

Run the full offline test suite with:

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
