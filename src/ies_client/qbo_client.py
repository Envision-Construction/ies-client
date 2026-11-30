"""Shared QBO/IES client using the Cloud SDK (`gcloud`) for Secret Manager access.

Guarantees safe shared-token handling (rotated Intuit refresh tokens persisted
to Secret Manager BEFORE use, invalid_grant recovery across recent enabled
secret versions during Intuit's grace-validity window) plus both an in-process
cache and an atomic local file cache to prevent concurrent-session refresh races.

For bare-container Cloud Run jobs without `gcloud`, use `ies_client.qbo_client_rest`
(or top-level `ies_client` for lazy auto-transport detection).

Multi-entity: envision, enspire, loxsle, oversight, and pv each connect through
their own dedicated Intuit Developer app and isolated Secret Manager secrets —
IAM on the per-company secrets is the access-control boundary. Every call
requires an explicit company (or opt-in via `company=from_env()`).
"""

import base64
import json
import logging
import math
import os
import secrets
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

from . import _core

logger = logging.getLogger(__name__)

PROJECT = _core.PROJECT
GCLOUD = None
COMPANIES = _core.COMPANIES

_TOKEN_CACHE = _core.TokenCache()


def _company(company):
    return _core._resolve_company(company)


def from_env():
    """Explicitly select and return QBO_COMPANY; never supplies a default."""
    return _core.from_env(logger_name=__name__)


def _gcloud():
    if GCLOUD:
        return GCLOUD
    path = shutil.which("gcloud")
    if not path:
        raise FileNotFoundError(
            "gcloud CLI not found on PATH; use ies_client.qbo_client_rest in bare containers"
        )
    return path


def _cache_dir():
    override = os.environ.get("IES_TOKEN_CACHE_DIR")
    if override and override.strip():
        return os.path.expanduser(override.strip())
    xdg = os.environ.get("XDG_CACHE_HOME")
    if xdg and xdg.strip():
        return os.path.join(os.path.expanduser(xdg.strip()), "ies-client")
    return os.path.join(os.path.expanduser("~"), ".cache", "ies-client")


def _cache_path(cfg):
    # Machine-shared cache: local sessions reuse one access token instead of racing refresh grants.
    return os.path.join(_cache_dir(), cfg["cache"])


def _read_file_cache(cfg, realm):
    cache = _cache_path(cfg)
    if not os.path.exists(cache):
        return None
    try:
        with open(cache, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("token cache payload is not a JSON object")
        raw_exp = data.get("exp", 0)
        if isinstance(raw_exp, bool):
            raise TypeError("token cache exp must be numeric, not bool")
        exp = float(raw_exp)
        if not math.isfinite(exp):
            raise ValueError("token cache exp must be finite")
        access = data.get("access")
        remaining = exp - time.time()
        if (
            data.get("realm") == realm
            and isinstance(access, str)
            and access
            and remaining > _core.TOKEN_TTL_BUFFER_SECONDS
        ):
            return access, remaining
    except (OSError, json.JSONDecodeError, ValueError, TypeError, KeyError) as exc:
        logger.debug("Ignoring unreadable QBO token cache %s: %s", cache, exc)
    return None


def _open_0600(path, _flags):
    # Create exclusively with owner-only 0o600 permissions at creation time
    # (no umask-exposed window before chmod, no symlink/pre-existing-file race).
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    return os.open(path, flags, 0o600)


def _write_file_cache(cfg, access, realm, expires_in):
    cache = _cache_path(cfg)
    cache_dir = os.path.dirname(cache)
    tmp_path = os.path.join(
        cache_dir, f".{os.path.basename(cache)}.{secrets.token_hex(16)}.tmp"
    )
    payload = {
        "access": access,
        "exp": time.time() + int(expires_in),
        "realm": realm,
    }
    created = False
    try:
        os.makedirs(cache_dir, mode=0o700, exist_ok=True)
        with open(tmp_path, "w", encoding="utf-8", opener=_open_0600) as fh:
            created = True
            json.dump(payload, fh)
        os.replace(tmp_path, cache)
    except (OSError, ValueError) as exc:
        logger.debug("Failed to write QBO token cache %s: %s", cache, exc)
        if created:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _remove_file_cache(company=None, expected_token=None):
    targets = (
        [COMPANIES[company]] if company is not None else list(COMPANIES.values())
    )
    for cfg in targets:
        cache = _cache_path(cfg)
        if expected_token is not None:
            try:
                with open(cache, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except FileNotFoundError:
                continue
            except (OSError, json.JSONDecodeError, ValueError):
                data = None
            if isinstance(data, dict):
                cached_access = data.get("access")
                if (
                    isinstance(cached_access, str)
                    and cached_access
                    and cached_access != expected_token
                ):
                    continue
        try:
            os.unlink(cache)
        except FileNotFoundError:
            pass
        except OSError as exc:
            logger.debug("Failed to remove QBO token cache %s: %s", cache, exc)


def _rd(secret, version="latest"):
    return (
        subprocess.run(
            [
                _gcloud(),
                "secrets",
                "versions",
                "access",
                version,
                f"--secret={secret}",
                f"--project={PROJECT}",
            ],
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .strip()
    )


def _wr(secret, value):
    subprocess.run(
        [
            _gcloud(),
            "secrets",
            "versions",
            "add",
            secret,
            "--data-file=-",
            f"--project={PROJECT}",
        ],
        input=value.encode(),
        capture_output=True,
        check=True,
    )


def _versions(secret, limit=4):
    out = (
        subprocess.run(
            [
                _gcloud(),
                "secrets",
                "versions",
                "list",
                secret,
                f"--project={PROJECT}",
                "--filter=state=enabled",
                "--format=value(name)",
                f"--limit={limit * 3}",
            ],
            capture_output=True,
            check=True,
        )
        .stdout.decode()
        .split()
    )
    versions = [v.rsplit("/", 1)[-1] for v in out]
    return _core._sort_versions_desc(versions)[:limit]


class _GcloudSecretStore:
    def read(self, secret, version="latest"):
        if version == "latest":
            return _rd(secret)
        return _rd(secret, version)

    def write(self, secret, value):
        _wr(secret, value)

    def list_versions(self, secret, limit=4):
        return _versions(secret)


def _grant(basic, rt):
    return _core._grant(basic, rt)


def clear_token_cache(company=None):
    """Clear in-process and on-disk access-token caches (all companies or one company)."""
    _TOKEN_CACHE.clear(company=company, on_evict=_remove_file_cache)


def get_access(company=None):
    """Return (access_token, realm) for the selected company.

    Uses the in-process and local shared caches first; refreshes only when
    expired. On invalid_grant, falls back through recent enabled secret versions
    (Intuit grace validity) before giving up — a concurrent session's rotation
    may have superseded 'latest'.
    """
    return _core.get_access(
        company,
        store_factory=_GcloudSecretStore,
        token_cache=_TOKEN_CACHE,
        resolve_company=_company,
        grant_fn=_grant,
        read_file_cache=_read_file_cache,
        write_file_cache=_write_file_cache,
    )


def query(sql, company=None):
    return _core.query(
        sql,
        company=company,
        get_access_fn=get_access,
        token_cache=_TOKEN_CACHE,
        on_evict=_remove_file_cache,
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
        on_evict=_remove_file_cache,
    )


def graphql(query_str, variables=None, company=None):
    return _core.graphql(
        query_str,
        variables=variables,
        company=company,
        get_access_fn=get_access,
        token_cache=_TOKEN_CACHE,
        on_evict=_remove_file_cache,
    )
