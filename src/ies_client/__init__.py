"""Shared Intuit Enterprise Suite (QBO) OAuth & API client.

Provides lazy auto-transport detection on first call: honors the optional
``IES_TRANSPORT`` environment override (``rest`` or ``cli``), prefers
``ies_client.qbo_client_rest`` directly when Cloud Run / GCE environment
indicators are present, otherwise probes the GCE metadata server once on
first call and falls back to ``ies_client.qbo_client`` (gcloud CLI) for
local development without permanently pinning CLI transport after transient
metadata failures or in CLI-free containers. Detection never runs at import
time.
"""

import errno
import logging
import os
import shutil
import socket
import threading
import time
import urllib.error
import urllib.request

from . import _core

logger = logging.getLogger(__name__)

COMPANIES = _core.COMPANIES
_METADATA_PROBE_URL = (
    "http://metadata.google.internal/computeMetadata/v1/instance/id"
)
_GCP_ENV_VARS = (
    "K_SERVICE",
    "CLOUD_RUN_JOB",
    "GOOGLE_CLOUD_RUN_JOB",
    "GCE_METADATA_HOST",
)
_CLI_FALLBACK_CACHE_TTL = 60.0
_TRANSIENT_ERRNOS = frozenset(
    code
    for name in (
        "ETIMEDOUT",
        "EAGAIN",
        "EWOULDBLOCK",
        "ECONNRESET",
        "ECONNABORTED",
        "EPIPE",
    )
    if (code := getattr(errno, name, None)) is not None
)
_EAI_AGAIN = getattr(socket, "EAI_AGAIN", None)

_transport_lock = threading.Lock()
_cached_transport = None
_cached_transport_expires_at = None


def _transport_from_env():
    raw = os.environ.get("IES_TRANSPORT")
    if not raw or not raw.strip():
        return None
    mode = raw.strip().lower()
    if mode == "rest":
        from . import qbo_client_rest as transport

        logger.debug("Selected ies_client.qbo_client_rest (IES_TRANSPORT=rest)")
        return transport
    if mode == "cli":
        from . import qbo_client as transport

        logger.debug("Selected ies_client.qbo_client (IES_TRANSPORT=cli)")
        return transport
    raise ValueError(
        f"invalid IES_TRANSPORT {raw!r} — expected 'rest' or 'cli'"
    )


def _detect_gcp_env():
    for var in _GCP_ENV_VARS:
        if os.environ.get(var, "").strip():
            return var
    return None


def _has_gcloud():
    from . import qbo_client

    return bool(qbo_client.GCLOUD or shutil.which("gcloud"))


def _is_transient_os_error(err):
    if isinstance(err, (TimeoutError, socket.timeout)):
        return True
    if isinstance(err, socket.gaierror):
        return _EAI_AGAIN is not None and err.errno == _EAI_AGAIN
    if isinstance(
        err, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)
    ):
        return True
    if isinstance(err, OSError):
        return err.errno in _TRANSIENT_ERRNOS
    return False


def _is_transient_probe_error(exc):
    if isinstance(exc, urllib.error.HTTPError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            return _is_transient_os_error(reason)
        if isinstance(reason, str):
            low = reason.lower()
            return "timed out" in low or "timeout" in low
        return False
    return _is_transient_os_error(exc)


def _get_cached_transport_locked():
    global _cached_transport, _cached_transport_expires_at
    if _cached_transport is None:
        return None
    if (
        _cached_transport_expires_at is not None
        and time.monotonic() >= _cached_transport_expires_at
    ):
        _cached_transport = None
        _cached_transport_expires_at = None
        return None
    return _cached_transport


def _get_transport():
    global _cached_transport, _cached_transport_expires_at
    override = _transport_from_env()
    if override is not None:
        return override

    gcp_env = _detect_gcp_env()
    if gcp_env is not None:
        from . import qbo_client_rest as transport

        logger.debug(
            "Selected ies_client.qbo_client_rest (GCP environment: %s)", gcp_env
        )
        return transport

    with _transport_lock:
        cached = _get_cached_transport_locked()
        if cached is not None:
            return cached
        try:
            req = urllib.request.Request(
                _METADATA_PROBE_URL, headers={"Metadata-Flavor": "Google"}
            )
            resp = urllib.request.urlopen(req, timeout=_core.METADATA_TIMEOUT)
            _core._read_response(resp)
            from . import qbo_client_rest as transport

            _cached_transport = transport
            _cached_transport_expires_at = None
            logger.debug(
                "Selected ies_client.qbo_client_rest (GCE metadata reachable)"
            )
            return transport
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            close = getattr(exc, "close", None)
            if callable(close):
                try:
                    close()
                except Exception:
                    pass
            from . import qbo_client as transport

            transient = _is_transient_probe_error(exc)
            has_cli = _has_gcloud()
            if has_cli and not transient:
                _cached_transport = transport
                _cached_transport_expires_at = (
                    time.monotonic() + _CLI_FALLBACK_CACHE_TTL
                )
                logger.debug(
                    "Selected ies_client.qbo_client (no GCE metadata server; "
                    "cached for %.0fs)",
                    _CLI_FALLBACK_CACHE_TTL,
                )
            else:
                _cached_transport = None
                _cached_transport_expires_at = None
                logger.debug(
                    "Selected ies_client.qbo_client without caching "
                    "(transient=%s, gcloud_available=%s): %s",
                    transient,
                    has_cli,
                    exc,
                )
            return transport


def _reset_transport_cache():
    global _cached_transport, _cached_transport_expires_at
    with _transport_lock:
        _cached_transport = None
        _cached_transport_expires_at = None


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
