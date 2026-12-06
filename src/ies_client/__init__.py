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
import subprocess
import threading
import time
import urllib.error
import urllib.request

from . import _core

logger = logging.getLogger(__name__)

COMPANIES = _core.COMPANIES
_METADATA_PROBE_PATH = "/computeMetadata/v1/instance/id"
_DEFAULT_METADATA_PROBE_URL = (
    f"http://{_core.DEFAULT_METADATA_HOST}{_METADATA_PROBE_PATH}"
)
_METADATA_PROBE_URL = _DEFAULT_METADATA_PROBE_URL
_GCP_ENV_VARS = (
    "K_SERVICE",
    "CLOUD_RUN_JOB",
    "GOOGLE_CLOUD_RUN_JOB",
    "GCE_METADATA_HOST",
)
_CLI_FALLBACK_CACHE_TTL = 60.0
_CLI_TRANSIENT_FALLBACK_CACHE_TTL = 15.0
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
_cached_transport_transient_gen = None
_transport_cache_generation = 0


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
        raw = os.environ.get(var, "")
        if raw.strip():
            if var == "GCE_METADATA_HOST":
                _core._metadata_base_url(raw)
            return var
    return None


def _metadata_probe_url():
    if _METADATA_PROBE_URL != _DEFAULT_METADATA_PROBE_URL:
        return _METADATA_PROBE_URL
    return _core._metadata_url(_METADATA_PROBE_PATH)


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
    global _cached_transport, _cached_transport_expires_at, _cached_transport_transient_gen
    if _cached_transport is None:
        return None
    if (
        _cached_transport_expires_at is not None
        and time.monotonic() >= _cached_transport_expires_at
    ):
        _cached_transport = None
        _cached_transport_expires_at = None
        _cached_transport_transient_gen = None
        return None
    return _cached_transport


def _get_transport_with_meta():
    global _cached_transport, _cached_transport_expires_at
    global _cached_transport_transient_gen, _transport_cache_generation
    override = _transport_from_env()
    if override is not None:
        return override, None

    gcp_env = _detect_gcp_env()
    if gcp_env is not None:
        from . import qbo_client_rest as transport

        logger.debug(
            "Selected ies_client.qbo_client_rest (GCP environment: %s)", gcp_env
        )
        return transport, None

    with _transport_lock:
        cached = _get_cached_transport_locked()
        if cached is not None:
            return cached, _cached_transport_transient_gen
        try:
            req = urllib.request.Request(
                _metadata_probe_url(), headers={"Metadata-Flavor": "Google"}
            )
            resp = urllib.request.urlopen(req, timeout=_core.METADATA_TIMEOUT)
            _core._read_response(resp)
            from . import qbo_client_rest as transport

            _transport_cache_generation += 1
            _cached_transport = transport
            _cached_transport_expires_at = None
            _cached_transport_transient_gen = None
            logger.debug(
                "Selected ies_client.qbo_client_rest (GCE metadata reachable)"
            )
            return transport, None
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
                _transport_cache_generation += 1
                _cached_transport = transport
                _cached_transport_expires_at = (
                    time.monotonic() + _CLI_FALLBACK_CACHE_TTL
                )
                _cached_transport_transient_gen = None
                logger.debug(
                    "Selected ies_client.qbo_client (no GCE metadata server; "
                    "cached for %.0fs)",
                    _CLI_FALLBACK_CACHE_TTL,
                )
                return transport, None
            if has_cli and transient:
                _transport_cache_generation += 1
                _cached_transport = transport
                _cached_transport_expires_at = (
                    time.monotonic() + _CLI_TRANSIENT_FALLBACK_CACHE_TTL
                )
                _cached_transport_transient_gen = _transport_cache_generation
                logger.debug(
                    "Selected ies_client.qbo_client after transient metadata "
                    "error (retry cooldown %.0fs): %s",
                    _CLI_TRANSIENT_FALLBACK_CACHE_TTL,
                    exc,
                )
                return transport, _cached_transport_transient_gen
            _cached_transport = None
            _cached_transport_expires_at = None
            _cached_transport_transient_gen = None
            logger.debug(
                "Selected ies_client.qbo_client without caching "
                "(transient=%s, gcloud_available=%s): %s",
                transient,
                has_cli,
                exc,
            )
            return transport, None


def _get_transport():
    transport, _ = _get_transport_with_meta()
    return transport


_DEFAULT_GET_TRANSPORT = _get_transport


def _invalidate_transient_cli_cache(gen):
    global _cached_transport, _cached_transport_expires_at, _cached_transport_transient_gen
    if gen is None:
        return
    with _transport_lock:
        if _cached_transport_transient_gen == gen:
            _cached_transport = None
            _cached_transport_expires_at = None
            _cached_transport_transient_gen = None


def _call_transport(method_name, *args, **kwargs):
    if _get_transport is _DEFAULT_GET_TRANSPORT:
        transport, transient_gen = _get_transport_with_meta()
    else:
        transport = _get_transport()
        transient_gen = None
    try:
        return getattr(transport, method_name)(*args, **kwargs)
    except (FileNotFoundError, PermissionError, subprocess.SubprocessError):
        _invalidate_transient_cli_cache(transient_gen)
        raise


def _reset_transport_cache():
    global _cached_transport, _cached_transport_expires_at, _cached_transport_transient_gen
    with _transport_lock:
        _cached_transport = None
        _cached_transport_expires_at = None
        _cached_transport_transient_gen = None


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
    return _call_transport("get_access", company)


def query(sql, company=None):
    _core._resolve_company(company)
    return _call_transport("query", sql, company=company)


def query_all(entity, where=None, order_by=None, page_size=1000, company=None):
    _core._resolve_company(company)
    return _call_transport(
        "query_all",
        entity,
        where=where,
        order_by=order_by,
        page_size=page_size,
        company=company,
    )


def post(entity, payload, company=None):
    _core._resolve_company(company)
    return _call_transport("post", entity, payload, company=company)


def graphql(query_str, variables=None, company=None):
    _core._resolve_company(company)
    return _call_transport(
        "graphql", query_str, variables=variables, company=company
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
