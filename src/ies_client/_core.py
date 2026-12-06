"""Shared core for ies-client transports (gcloud CLI and Cloud Run REST).

Implements multi-entity selection, thread-safe in-process access-token caching,
Intuit OAuth refresh with numeric-sorted version fallback and immediate rotated
token persistence, and QBO REST / GraphQL helpers with consistent error bodies
and explicit HTTP timeouts.
"""

import base64
import json
import logging
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

PROJECT = "claude-mcp-457317"
INTUIT_TOKEN_URL = "https://oauth.platform.intuit.com/oauth2/v1/tokens/bearer"
QBO_API_BASE = "https://quickbooks.api.intuit.com/v3/company"
QBO_MINOR_VERSION = 75
GRAPHQL_URL = "https://qb.api.intuit.com/graphql"

DEFAULT_TIMEOUT = 30
METADATA_TIMEOUT = 5
DEFAULT_METADATA_HOST = "metadata.google.internal"
TOKEN_TTL_BUFFER_SECONDS = 120

# Each company connects through its own dedicated Intuit Developer app with
# isolated Secret Manager secrets — IAM on the per-company secrets is the
# access-control boundary.
COMPANIES = {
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

_REGISTERED_CACHES = []
_REGISTRY_LOCK = threading.Lock()


def _metadata_base_url(host=None):
    raw = os.environ.get("GCE_METADATA_HOST", "") if host is None else host
    value = raw.strip() if isinstance(raw, str) else ""
    if not value:
        return f"http://{DEFAULT_METADATA_HOST}"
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
    hostname = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    authority = f"{hostname}:{port}" if port is not None else hostname
    return f"{parsed.scheme}://{authority}"


def _metadata_url(path, host=None):
    suffix = path if path.startswith("/") else f"/{path}"
    return f"{_metadata_base_url(host=host)}{suffix}"


def _resolve_company(company):
    if not isinstance(company, str) or not company.strip():
        raise ValueError("QBO company is required; pass company explicitly or use from_env()")
    name = company.lower()
    if name not in COMPANIES:
        raise ValueError(f"unknown QBO company {name!r} — one of {sorted(COMPANIES)}")
    return name, COMPANIES[name]


def from_env(logger_name=None):
    """Explicitly select and return QBO_COMPANY; never supplies a default."""
    company = os.environ.get("QBO_COMPANY")
    if not company:
        raise ValueError("QBO_COMPANY must be set to use from_env()")
    name, _ = _resolve_company(company)
    logging.getLogger(logger_name or __name__).info(
        "QBO company selected from environment: %s", name
    )
    return name


class TokenCache:
    """Thread-safe in-process cache for short-lived (access_token, realm_id) pairs.

    NEVER stores refresh tokens — only short-lived access tokens keyed by
    canonical company name with TTL ``expires_in - TOKEN_TTL_BUFFER_SECONDS``.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._entries = {}
        self._company_locks = {}
        with _REGISTRY_LOCK:
            _REGISTERED_CACHES.append(self)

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
        ttl = max(0.0, float(expires_in) - TOKEN_TTL_BUFFER_SECONDS)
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
            names = sorted(set(COMPANIES) | set(self._entries))
        for name in names:
            with self.refresh_lock(name):
                with self._lock:
                    self._entries.pop(name, None)
                if on_evict is not None and name in COMPANIES:
                    on_evict(name)

    def evict_if_present(self, company, expected_token=None, on_evict=None):
        if not isinstance(company, str) or not company.strip():
            return False
        name = company.lower()
        if name not in COMPANIES:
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


def clear_token_cache(company=None, *, _exclude=None):
    """Clear in-process access tokens across all transports (for tests or 401 refresh)."""
    name = _resolve_company(company)[0] if company is not None else None
    with _REGISTRY_LOCK:
        caches = list(_REGISTERED_CACHES)
    for cache in caches:
        if _exclude is not None and cache in _exclude:
            continue
        cache.clear(company=name)


def _sort_versions_desc(versions):
    """Sort Secret Manager version IDs numerically descending (newest first).

    Do not trust API or lexicographical order ("9" > "10" lexicographically).
    """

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
    timeout=DEFAULT_TIMEOUT,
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
                if name in COMPANIES:
                    if access_token is not None:
                        on_evict(name, expected_token=access_token)
                    else:
                        on_evict(name)
        # Bare str(e) is just "HTTP Error 400: Bad Request" and discards
        # QBO's actual Fault detail needed to diagnose failed calls in logs.
        body = _read_error_body(e)
        raise urllib.error.HTTPError(
            e.url, e.code, f"{e.reason} -- body: {body}", e.headers, None
        ) from None


def _grant(basic, refresh_token):
    body = urllib.parse.urlencode(
        {"grant_type": "refresh_token", "refresh_token": refresh_token}
    ).encode()
    req = urllib.request.Request(
        INTUIT_TOKEN_URL,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Basic {basic}",
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
        },
    )
    resp = urllib.request.urlopen(req, timeout=DEFAULT_TIMEOUT)
    return json.loads(_read_response(resp))


def _refresh_access_token(name, cfg, store, grant_fn=_grant):
    """Exchange a refresh token for an access token via the 3-method secret store.

    Intuit invalidates older refresh tokens upon rotation, with a brief grace
    window where recent versions remain usable. On HTTP 400 (invalid_grant),
    fall back through numerically sorted enabled secret versions before giving
    up. Any newly rotated refresh token is persisted to Secret Manager
    IMMEDIATELY before returning.
    """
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
                continue  # superseded rotation -- try an earlier version (Intuit grace window)
            raise
        new_rt = tok.get("refresh_token", "")
        if new_rt and new_rt != store.read(cfg["refresh"]):
            # Persist rotation FIRST, before caching or returning the access token.
            store.write(cfg["refresh"], new_rt)
        return tok["access_token"], int(tok.get("expires_in", 3600))

    raise RuntimeError(
        f"all {name} refresh-token versions rejected -- Intuit re-consent needed; "
        f"contact the QBO connection owner (Dario, dtomic@envsn.com): {last_err}"
    )


def get_access(
    company,
    *,
    store_factory,
    token_cache,
    resolve_company=_resolve_company,
    grant_fn=None,
    read_file_cache=None,
    write_file_cache=None,
):
    """Return (access_token, realm) for the selected company.

    Checks the in-process token cache first (no Secret Manager or OAuth calls),
    then optional local file cache, and finally refreshes via Secret Manager
    with multi-version invalid_grant fallback and immediate rotation persistence.
    """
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
            name, cfg, store, grant_fn=grant_fn or _grant
        )
        if write_file_cache is not None:
            write_file_cache(cfg, acc, realm, expires_in)
        token_cache.set(name, acc, realm, expires_in=expires_in)
        return acc, realm


def query(sql, company=None, *, get_access_fn, token_cache=None, on_evict=None):
    acc, realm = get_access_fn(company)
    url = (
        f"{QBO_API_BASE}/{realm}/query"
        f"?query={urllib.parse.quote(sql)}&minorversion={QBO_MINOR_VERSION}"
    )
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {acc}", "Accept": "application/json"},
    )
    return _request_json(
        req,
        timeout=DEFAULT_TIMEOUT,
        token_cache=token_cache,
        company=company,
        access_token=acc,
        on_evict=on_evict,
    )["QueryResponse"]


def query_all(
    entity,
    where=None,
    order_by=None,
    page_size=1000,
    company=None,
    *,
    query_fn,
    resolve_company=_resolve_company,
):
    """Paginate through all records of a QBO entity using STARTPOSITION / MAXRESULTS."""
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


def post(
    entity, payload, company=None, *, get_access_fn, token_cache=None, on_evict=None
):
    acc, realm = get_access_fn(company)
    url = f"{QBO_API_BASE}/{realm}/{entity}?minorversion={QBO_MINOR_VERSION}"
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
        timeout=DEFAULT_TIMEOUT,
        token_cache=token_cache,
        company=company,
        access_token=acc,
        on_evict=on_evict,
    )


def graphql(
    query_str,
    variables=None,
    company=None,
    *,
    get_access_fn,
    token_cache=None,
    on_evict=None,
):
    """Execute a GraphQL query/mutation against Intuit's QBO GraphQL endpoint."""
    acc, _realm = get_access_fn(company)
    body = json.dumps({"query": query_str, "variables": variables or {}}).encode()
    req = urllib.request.Request(
        GRAPHQL_URL,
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
        timeout=DEFAULT_TIMEOUT,
        token_cache=token_cache,
        company=company,
        access_token=acc,
        on_evict=on_evict,
    )
    if data.get("errors"):
        raise RuntimeError(f"QBO GraphQL error: {data['errors']}")
    return data["data"] if "data" in data else data
