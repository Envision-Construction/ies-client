"""Zero-dependency QBO/IES client for bare-container Cloud Run jobs (no gcloud CLI).

Built on the GCE metadata server + Secret Manager REST API with the same
shared-token-safety guarantees as qbo_client.py: rotated Intuit refresh tokens
are persisted to Secret Manager BEFORE use, invalid_grant falls back through
numerically sorted recent enabled secret versions (Intuit's grace-validity
window), and short-lived access tokens are cached in-process per company.

Multi-entity: envision, enspire, loxsle, oversight, and pv each connect through
their own dedicated Intuit Developer app and isolated Secret Manager secrets —
IAM on the per-company secrets is the access-control boundary. Every call
requires an explicit company (or opt-in via `company=from_env()`).

Also runnable directly as the daily health-check/refresh job via
`python -m ies_client.qbo_client_rest`.
"""

import base64
import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request

from . import _core

PROJECT = _core.PROJECT
METADATA_TOKEN_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/"
    "service-accounts/default/token"
)
SM_BASE = f"https://secretmanager.googleapis.com/v1/projects/{PROJECT}/secrets"
INTUIT_TOKEN_URL = _core.INTUIT_TOKEN_URL
COMPANIES = _core.COMPANIES

_TOKEN_CACHE = _core.TokenCache()


def _company(company):
    return _core._resolve_company(company)


def from_env():
    """Explicitly select and return QBO_COMPANY; never supplies a default."""
    return _core.from_env(logger_name=__name__)


def _gce_token():
    req = urllib.request.Request(
        METADATA_TOKEN_URL, headers={"Metadata-Flavor": "Google"}
    )
    resp = urllib.request.urlopen(req, timeout=_core.METADATA_TIMEOUT)
    return json.loads(_core._read_response(resp))["access_token"]


def _sm_get(gtok, secret, version="latest"):
    req = urllib.request.Request(
        f"{SM_BASE}/{secret}/versions/{version}:access",
        headers={"Authorization": f"Bearer {gtok}"},
    )
    resp = urllib.request.urlopen(req, timeout=_core.DEFAULT_TIMEOUT)
    payload = json.loads(_core._read_response(resp))["payload"]["data"]
    return base64.b64decode(payload).decode().strip()


def _sm_add(gtok, secret, value):
    body = json.dumps(
        {"payload": {"data": base64.b64encode(value.encode()).decode()}}
    ).encode()
    req = urllib.request.Request(
        f"{SM_BASE}/{secret}:addVersion",
        data=body,
        headers={
            "Authorization": f"Bearer {gtok}",
            "Content-Type": "application/json",
        },
    )
    resp = urllib.request.urlopen(req, timeout=_core.DEFAULT_TIMEOUT)
    _core._read_response(resp)


def _sm_versions(gtok, secret, limit=4):
    """Most recent `limit` ENABLED versions, sorted numerically descending."""
    req = urllib.request.Request(
        f"{SM_BASE}/{secret}/versions?filter=state:ENABLED&pageSize={limit * 3}",
        headers={"Authorization": f"Bearer {gtok}"},
    )
    resp = urllib.request.urlopen(req, timeout=_core.DEFAULT_TIMEOUT)
    versions = json.loads(_core._read_response(resp)).get("versions", [])
    # name is ".../versions/<N>" -- sort numerically descending, don't trust API order
    names = [v["name"].rsplit("/", 1)[1] for v in versions]
    return _core._sort_versions_desc(names)[:limit]


class _RestSecretStore:
    def __init__(self, gtok):
        self._gtok = gtok

    def read(self, secret, version="latest"):
        if version == "latest":
            return _sm_get(self._gtok, secret)
        return _sm_get(self._gtok, secret, version)

    def write(self, secret, value):
        _sm_add(self._gtok, secret, value)

    def list_versions(self, secret, limit=4):
        return _sm_versions(self._gtok, secret)


def _grant(basic, refresh_token):
    return _core._grant(basic, refresh_token)


def clear_token_cache(company=None):
    """Clear the in-process access-token cache (all companies or one company)."""
    _TOKEN_CACHE.clear(company=company)


def get_access(company=None):
    """Return (access_token, realm) for the selected company.

    Uses the in-process access-token cache when valid. On invalid_grant, falls
    back through the last 4 enabled secret versions (Intuit grace validity)
    before giving up — a concurrent consumer's rotation may have superseded
    'latest' between read and use.
    """
    return _core.get_access(
        company,
        store_factory=lambda: _RestSecretStore(_gce_token()),
        token_cache=_TOKEN_CACHE,
        resolve_company=_company,
        grant_fn=_grant,
    )


def query(sql, company=None):
    return _core.query(
        sql, company=company, get_access_fn=get_access, token_cache=_TOKEN_CACHE
    )


def query_all(entity, where=None, order_by=None, page_size=1000, company=None):
    return _core.query_all(
        entity,
        where=where,
        order_by=order_by,
        page_size=page_size,
        company=company,
        query_fn=query,
        resolve_company=_company,
    )


def post(entity, payload, company=None):
    return _core.post(
        entity,
        payload,
        company=company,
        get_access_fn=get_access,
        token_cache=_TOKEN_CACHE,
    )


def graphql(query_str, variables=None, company=None):
    return _core.graphql(
        query_str,
        variables=variables,
        company=company,
        get_access_fn=get_access,
        token_cache=_TOKEN_CACHE,
    )


if __name__ == "__main__":
    import sys

    failures = 0
    for name in COMPANIES:
        try:
            acc, realm = get_access(name)
        except Exception as e:
            print(f"{name}: QBO REFRESH FAILED: {e}", file=sys.stderr)
            failures += 1
            continue
        req = urllib.request.Request(
            f"{_core.QBO_API_BASE}/{realm}/companyinfo/{realm}?minorversion={_core.QBO_MINOR_VERSION}",
            headers={"Authorization": f"Bearer {acc}", "Accept": "application/json"},
        )
        try:
            resp = urllib.request.urlopen(req, timeout=_core.DEFAULT_TIMEOUT)
            cname = json.loads(_core._read_response(resp))["CompanyInfo"]["CompanyName"]
            print(f"{name}: refresh OK; company: {cname}")
        except Exception as e:
            print(f"{name}: WARN smoke test failed (refresh itself succeeded): {e}")
    sys.exit(1 if failures else 0)
