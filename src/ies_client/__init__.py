"""Shared Intuit Enterprise Suite (QBO) OAuth & API client.

Provides lazy auto-transport detection on first call: selects
``ies_client.qbo_client_rest`` when the GCE metadata server is reachable
(Cloud Run / GCE) and falls back to ``ies_client.qbo_client`` (gcloud CLI)
for local development. Detection never runs at import time.
"""

import logging
import threading
import urllib.error
import urllib.request

from . import _core

logger = logging.getLogger(__name__)

COMPANIES = _core.COMPANIES
_METADATA_PROBE_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/id"
)

_transport_lock = threading.Lock()
_cached_transport = None


def _get_transport():
    global _cached_transport
    if _cached_transport is not None:
        return _cached_transport
    with _transport_lock:
        if _cached_transport is not None:
            return _cached_transport
        try:
            req = urllib.request.Request(
                _METADATA_PROBE_URL, headers={"Metadata-Flavor": "Google"}
            )
            resp = urllib.request.urlopen(req, timeout=_core.METADATA_TIMEOUT)
            _core._read_response(resp)
            from . import qbo_client_rest as transport

            logger.debug("Selected ies_client.qbo_client_rest (GCE metadata reachable)")
        except (urllib.error.URLError, OSError, TimeoutError):
            from . import qbo_client as transport

            logger.debug("Selected ies_client.qbo_client (no GCE metadata server)")
        _cached_transport = transport
        return _cached_transport


def _reset_transport_cache():
    global _cached_transport
    with _transport_lock:
        _cached_transport = None


def from_env():
    """Explicitly select and return QBO_COMPANY; never supplies a default."""
    return _core.from_env(logger_name=__name__)


def clear_token_cache(company=None):
    """Clear in-process and local on-disk access-token caches without probing metadata."""
    from . import qbo_client

    qbo_client.clear_token_cache(company=company)
    _core.clear_token_cache(company=company, _exclude=(qbo_client._TOKEN_CACHE,))
    transport = _cached_transport
    if transport is not None and transport is not qbo_client:
        transport.clear_token_cache(company=company)


def get_access(company=None):
    _core._resolve_company(company)
    return _get_transport().get_access(company)


def query(sql, company=None):
    _core._resolve_company(company)
    return _get_transport().query(sql, company=company)


def query_all(entity, where=None, order_by=None, page_size=1000, company=None):
    _core._resolve_company(company)
    return _get_transport().query_all(
        entity,
        where=where,
        order_by=order_by,
        page_size=page_size,
        company=company,
    )


def post(entity, payload, company=None):
    _core._resolve_company(company)
    return _get_transport().post(entity, payload, company=company)


def graphql(query_str, variables=None, company=None):
    _core._resolve_company(company)
    return _get_transport().graphql(
        query_str, variables=variables, company=company
    )


__all__ = [
    "COMPANIES",
    "clear_token_cache",
    "from_env",
    "get_access",
    "graphql",
    "post",
    "query",
    "query_all",
]
