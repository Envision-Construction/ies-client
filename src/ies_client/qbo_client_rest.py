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

Also works standalone as a single file embedded via Cloud Run ``SCRIPT_B64``
with no installed ``ies_client`` package, or runnable directly as the daily
health-check/refresh job (``python -m ies_client.qbo_client_rest`` or
``python qbo_client_rest.py``).
"""

import base64
import json
import logging
import os
import threading
import time
import types
import urllib.error
import urllib.parse
import urllib.request


def _build_standalone_core():
    """Minimal self-contained fallback when qbo_client_rest.py runs outside ies_client."""
    project = "claude-mcp-457317"
    intuit_token_url = "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer"
    qbo_api_base = "https://quickbooks.api.intuit.com/v3/company"
    qbo_minor_version = 75
    graphql_url = "https://qb.api.intuit.com/graphql"
    default_timeout = 30
    metadata_timeout = 5
    default_metadata_host = "metadata.google.internal"
    token_ttl_buffer_seconds = 120

    companies = {
        "envision": {
            "realm": "qbo-realm-id",
            "refresh": "qbo-refresh-token",
            "client_id": "qbo-client-id",
            "client_secret": "qbo-client-secret",
            "cache": ".qbo_token_cache.json",
        },
        "enspire": {
            "realm": "qbo-enspire-realm-id",
            "refresh": "qbo-enspire-refresh-token",
            "client_id": "qbo-enspire-client-id",
            "client_secret": "qbo-enspire-client-secret",
            "cache": ".qbo_token_cache_enspire.json",
        },
        "loxsle": {
            "realm": "qbo-loxsle-realm-id",
            "refresh": "qbo-loxsle-refresh-token",
            "client_id": "qbo-loxsle-client-id",
            "client_secret": "qbo-loxsle-client-secret",
            "cache": ".qbo_token_cache_loxsle.json",
        },
        "oversight": {
            "realm": "qbo-oversight-realm-id",
            "refresh": "qbo-oversight-refresh-token",
            "client_id": "qbo-oversight-client-id",
            "client_secret": "qbo-oversight-client-secret",
            "cache": ".qbo_token_cache_oversight.json",
        },
        "pv": {
            "realm": "qbo-pv-realm-id",
            "refresh": "qbo-pv-refresh-token",
            "client_id": "qbo-pv-client-id",
            "client_secret": "qbo-pv-client-secret",
            "cache": ".qbo_token_cache_pv.json",
        },
    }

    def _metadata_base_url(host=None):
        raw = os.environ.get("GCE_METADATA_HOST", "") if host is None else host
        value = raw.strip() if isinstance(raw, str) else ""
        if not value:
            return f"http://{default_metadata_host}"
        if "\\" in value or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
            raise ValueError(f"invalid GCE_METADATA_HOST {raw!r}")
        candidate = value if "://" in value else f"http://{value}"
        try:
            parsed = urllib.parse.urlsplit(candidate)
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"invalid GCE_METADATA_HOST {raw!r}") from exc
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or not parsed.netloc
            or parsed.netloc.endswith(":")
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(f"invalid GCE_METADATA_HOST {raw!r}")
        hostname = (
            f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
        )
        authority = f"{hostname}:{port}" if port is not None else hostname
        return f"{parsed.scheme}://{authority}"

    def _metadata_url(path, host=None):
        suffix = path if path.startswith("/") else f"/{path}"
        return f"{_metadata_base_url(host=host)}{suffix}"

    def _resolve_company(company):
        if not isinstance(company, str) or not company.strip():
            raise ValueError(
                "QBO company is required; pass company explicitly or use from_env()"
            )
        name = company.lower()
        if name not in companies:
            raise ValueError(
                f"unknown QBO company {name!r} — one of {sorted(companies)}"
            )
        return name, companies[name]

    def _from_env(logger_name=None):
        company = os.environ.get("QBO_COMPANY")
        if not company:
            raise ValueError("QBO_COMPANY must be set to use from_env()")
        name, _ = _resolve_company(company)
        logging.getLogger(logger_name or "qbo_client_rest").info(
            "QBO company selected from environment: %s", name
        )
        return name

    class _TokenCache:
        def __init__(self):
            self._lock = threading.Lock()
            self._entries = {}
            self._company_locks = {}

        def refresh_lock(self, company):
            with self._lock:
                lock = self._company_locks.get(company)
                if lock is None:
                    lock = threading.Lock()
                    self._company_locks[company] = lock
                return lock

        def get(self, company):
            with self._lock:
                entry = self._entries.get(company)
                if entry is None:
                    return None
                access_token, realm_id, expires_at = entry
                if time.monotonic() < expires_at:
                    return access_token, realm_id
                self._entries.pop(company, None)
                return None

        def set(self, company, access_token, realm_id, expires_in=3600):
            ttl = max(0.0, float(expires_in) - token_ttl_buffer_seconds)
            if ttl <= 0:
                return
            expires_at = time.monotonic() + ttl
            with self._lock:
                self._entries[company] = (access_token, realm_id, expires_at)

        def clear(self, company=None, on_evict=None):
            if company is not None:
                name, _ = _resolve_company(company)
                with self.refresh_lock(name):
                    with self._lock:
                        self._entries.pop(name, None)
                    if on_evict is not None:
                        on_evict(name)
                return
            with self._lock:
                names = sorted(set(companies) | set(self._entries))
            for name in names:
                with self.refresh_lock(name):
                    with self._lock:
                        self._entries.pop(name, None)
                    if on_evict is not None and name in companies:
                        on_evict(name)

        def evict_if_present(self, company, expected_token=None, on_evict=None):
            if not isinstance(company, str) or not company.strip():
                return False
            name = company.lower()
            if name not in companies:
                return False
            with self.refresh_lock(name):
                with self._lock:
                    entry = self._entries.get(name)
                    if expected_token is not None and entry is not None:
                        if entry[0] != expected_token:
                            return False
                    self._entries.pop(name, None)
                if on_evict is not None:
                    if expected_token is not None:
                        on_evict(name, expected_token=expected_token)
                    else:
                        on_evict(name)
                return True

    def _sort_versions_desc(versions):
        def _key(ver):
            tail = str(ver).rsplit("/", 1)[-1]
            return (1, int(tail)) if tail.isdigit() else (0, tail)

        return sorted(versions, key=_key, reverse=True)

    def _read_response(resp):
        try:
            return resp.read()
        finally:
            close = getattr(resp, "close", None)
            if callable(close):
                close()

    def _read_error_body(err):
        try:
            raw = err.read()
        except Exception:
            return ""
        if isinstance(raw, bytes):
            return raw.decode(errors="replace")
        return str(raw) if raw is not None else ""

    def _request_json(
        req,
        timeout=default_timeout,
        token_cache=None,
        company=None,
        access_token=None,
        on_evict=None,
    ):
        try:
            resp = urllib.request.urlopen(req, timeout=timeout)
            return json.loads(_read_response(resp))
        except urllib.error.HTTPError as e:
            if e.code == 401:
                if token_cache is not None:
                    token_cache.evict_if_present(
                        company, expected_token=access_token, on_evict=on_evict
                    )
                elif on_evict is not None and isinstance(company, str) and company.strip():
                    name = company.lower()
                    if name in companies:
                        if access_token is not None:
                            on_evict(name, expected_token=access_token)
                        else:
                            on_evict(name)
            body = _read_error_body(e)
            raise urllib.error.HTTPError(
                e.url, e.code, f"{e.reason} -- body: {body}", e.headers, None
            ) from None

    def _core_grant(basic, refresh_token):
        body = urllib.parse.urlencode(
            {"grant_type": "refresh_token", "refresh_token": refresh_token}
        ).encode()
        req = urllib.request.Request(
            intuit_token_url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Basic {basic}",
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            },
        )
        resp = urllib.request.urlopen(req, timeout=default_timeout)
        return json.loads(_read_response(resp))

    def _refresh_access_token(name, cfg, store, grant_fn=_core_grant):
        cid = store.read(cfg["client_id"])
        csec = store.read(cfg["client_secret"])
        basic = base64.b64encode(f"{cid}:{csec}".encode()).decode()
        last_err = None
        for ver in _sort_versions_desc(store.list_versions(cfg["refresh"])):
            rt = store.read(cfg["refresh"], ver)
            try:
                tok = grant_fn(basic, rt)
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code == 400:
                    continue
                raise
            new_rt = tok.get("refresh_token", "")
            if new_rt and new_rt != store.read(cfg["refresh"]):
                store.write(cfg["refresh"], new_rt)
            return tok["access_token"], int(tok.get("expires_in", 3600))
        raise RuntimeError(
            f"all {name} refresh-token versions rejected -- Intuit re-consent needed; "
            f"contact the QBO connection owner (Dario, dtomic@envsn.com): {last_err}"
        )

    def _core_get_access(
        company,
        *,
        store_factory,
        token_cache,
        resolve_company=_resolve_company,
        grant_fn=None,
        read_file_cache=None,
        write_file_cache=None,
    ):
        name, cfg = resolve_company(company)
        cached = token_cache.get(name)
        if cached is not None:
            return cached
        with token_cache.refresh_lock(name):
            cached = token_cache.get(name)
            if cached is not None:
                return cached
            store = store_factory()
            realm = store.read(cfg["realm"])
            if read_file_cache is not None:
                file_hit = read_file_cache(cfg, realm)
                if file_hit is not None:
                    acc, remaining_ttl = file_hit
                    token_cache.set(name, acc, realm, expires_in=remaining_ttl)
                    return acc, realm
            acc, expires_in = _refresh_access_token(
                name, cfg, store, grant_fn=grant_fn or _core_grant
            )
            if write_file_cache is not None:
                write_file_cache(cfg, acc, realm, expires_in)
            token_cache.set(name, acc, realm, expires_in=expires_in)
            return acc, realm

    def _core_query(sql, company=None, *, get_access_fn, token_cache=None, on_evict=None):
        acc, realm = get_access_fn(company)
        url = (
            f"{qbo_api_base}/{realm}/query"
            f"?query={urllib.parse.quote(sql)}&minorversion={qbo_minor_version}"
        )
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {acc}", "Accept": "application/json"},
        )
        return _request_json(
            req,
            timeout=default_timeout,
            token_cache=token_cache,
            company=company,
            access_token=acc,
            on_evict=on_evict,
        )["QueryResponse"]

    def _core_query_all(
        entity,
        where=None,
        order_by=None,
        page_size=1000,
        company=None,
        *,
        query_fn,
        resolve_company=_resolve_company,
    ):
        name, _ = resolve_company(company)
        if not isinstance(entity, str) or not entity.strip():
            raise ValueError("QBO entity name is required")
        if not isinstance(page_size, int) or page_size <= 0:
            raise ValueError("page_size must be a positive integer")
        entity_name = entity.strip()
        clauses = [f"SELECT * FROM {entity_name}"]
        if where and where.strip():
            w = where.strip()
            clauses.append(w if w.upper().startswith("WHERE ") else f"WHERE {w}")
        if order_by and order_by.strip():
            o = order_by.strip()
            clauses.append(o if o.upper().startswith("ORDER BY ") else f"ORDER BY {o}")
        base_sql = " ".join(clauses)
        rows = []
        start = 1
        while True:
            sql = f"{base_sql} STARTPOSITION {start} MAXRESULTS {page_size}"
            resp = query_fn(sql, company=name)
            page = resp.get(entity_name) or []
            rows.extend(page)
            if len(page) < page_size:
                return rows
            start += page_size

    def _core_post(
        entity, payload, company=None, *, get_access_fn, token_cache=None, on_evict=None
    ):
        acc, realm = get_access_fn(company)
        url = f"{qbo_api_base}/{realm}/{entity}?minorversion={qbo_minor_version}"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            method="POST",
            headers={
                "Authorization": f"Bearer {acc}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        return _request_json(
            req,
            timeout=default_timeout,
            token_cache=token_cache,
            company=company,
            access_token=acc,
            on_evict=on_evict,
        )

    def _core_graphql(
        query_str,
        variables=None,
        company=None,
        *,
        get_access_fn,
        token_cache=None,
        on_evict=None,
    ):
        acc, _realm = get_access_fn(company)
        body = json.dumps({"query": query_str, "variables": variables or {}}).encode()
        req = urllib.request.Request(
            graphql_url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {acc}",
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
        )
        data = _request_json(
            req,
            timeout=default_timeout,
            token_cache=token_cache,
            company=company,
            access_token=acc,
            on_evict=on_evict,
        )
        if data.get("errors"):
            raise RuntimeError(f"QBO GraphQL error: {data['errors']}")
        return data["data"] if "data" in data else data

    return types.SimpleNamespace(
        PROJECT=project,
        INTUIT_TOKEN_URL=intuit_token_url,
        QBO_API_BASE=qbo_api_base,
        QBO_MINOR_VERSION=qbo_minor_version,
        GRAPHQL_URL=graphql_url,
        DEFAULT_TIMEOUT=default_timeout,
        METADATA_TIMEOUT=metadata_timeout,
        DEFAULT_METADATA_HOST=default_metadata_host,
        TOKEN_TTL_BUFFER_SECONDS=token_ttl_buffer_seconds,
        COMPANIES=companies,
        TokenCache=_TokenCache,
        _metadata_base_url=_metadata_base_url,
        _metadata_url=_metadata_url,
        _resolve_company=_resolve_company,
        from_env=_from_env,
        _sort_versions_desc=_sort_versions_desc,
        _read_response=_read_response,
        _read_error_body=_read_error_body,
        _request_json=_request_json,
        _grant=_core_grant,
        _refresh_access_token=_refresh_access_token,
        get_access=_core_get_access,
        query=_core_query,
        query_all=_core_query_all,
        post=_core_post,
        graphql=_core_graphql,
    )


def _load_core():
    pkg = globals().get("__package__")
    if pkg:
        try:
            from . import _core as core_mod

            return core_mod
        except ImportError:
            if pkg == "ies_client":
                raise
    try:
        import ies_client._core as core_mod

        return core_mod
    except ModuleNotFoundError as exc:
        if exc.name not in ("ies_client", "ies_client._core"):
            raise
        return _build_standalone_core()


_core = _load_core()

PROJECT = _core.PROJECT
_METADATA_TOKEN_PATH = (
    "/computeMetadata/v1/instance/service-accounts/default/token"
)
_DEFAULT_METADATA_TOKEN_URL = (
    f"http://{_core.DEFAULT_METADATA_HOST}{_METADATA_TOKEN_PATH}"
)
METADATA_TOKEN_URL = _DEFAULT_METADATA_TOKEN_URL
SM_BASE = f"https://secretmanager.googleapis.com/v1/projects/{PROJECT}/secrets"
INTUIT_TOKEN_URL = _core.INTUIT_TOKEN_URL
COMPANIES = _core.COMPANIES

_TOKEN_CACHE = _core.TokenCache()


def _company(company):
    return _core._resolve_company(company)


def from_env():
    """Explicitly select and return QBO_COMPANY; never supplies a default."""
    return _core.from_env(logger_name=globals().get("__name__", "qbo_client_rest"))


def _metadata_token_url():
    if METADATA_TOKEN_URL != _DEFAULT_METADATA_TOKEN_URL:
        return METADATA_TOKEN_URL
    return _core._metadata_url(_METADATA_TOKEN_PATH)


def _gce_token():
    req = urllib.request.Request(
        _metadata_token_url(), headers={"Metadata-Flavor": "Google"}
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


if globals().get("__name__") == "__main__":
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
