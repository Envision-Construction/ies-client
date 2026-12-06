"""Comprehensive unit tests for shared _core, REST/gcloud transports, caching, and lazy auto-transport."""

import base64
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest.mock import Mock, patch

import ies_client
from ies_client import _core, qbo_client, qbo_client_rest


def _http_error(code, reason="Bad Request", body=b'{"error":"invalid_grant"}', url="https://example.invalid"):
    return urllib.error.HTTPError(url, code, reason, hdrs={}, fp=io.BytesIO(body))


def _json_response(payload):
    resp = Mock()
    resp.read.return_value = json.dumps(payload).encode()
    return resp


class RotationAndFallbackTests(unittest.TestCase):
    def setUp(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def tearDown(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def test_rotation_persisted_before_return_and_before_cache(self):
        events = []

        def fake_sm_get(gtok, secret, version="latest"):
            if secret == "qbo-refresh-token" and version == "latest":
                events.append(("read_latest", secret))
                return "old-refresh"
            if secret == "qbo-refresh-token":
                events.append(("read_version", version))
                return "old-refresh"
            return f"val-{secret}"

        def fake_sm_add(gtok, secret, value):
            # At the exact moment the rotated token is written, nothing may be cached yet.
            self.assertIsNone(qbo_client_rest._TOKEN_CACHE.get("envision"))
            events.append(("write_rotated", secret, value))

        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", side_effect=fake_sm_get), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["5"]), \
             patch.object(qbo_client_rest, "_sm_add", side_effect=fake_sm_add), \
             patch.object(
                 qbo_client_rest,
                 "_grant",
                 return_value={
                     "access_token": "acc-1",
                     "refresh_token": "rotated-rt",
                     "expires_in": 3600,
                 },
             ):
            acc, realm = qbo_client_rest.get_access("envision")
            events.append(("returned", acc, realm))

        self.assertEqual((acc, realm), ("acc-1", "val-qbo-realm-id"))
        write_idx = events.index(("write_rotated", "qbo-refresh-token", "rotated-rt"))
        return_idx = events.index(("returned", "acc-1", "val-qbo-realm-id"))
        self.assertLess(write_idx, return_idx)
        # Verify refresh token is never stored in the in-process token cache.
        entry = qbo_client_rest._TOKEN_CACHE._entries["envision"]
        self.assertNotIn("rotated-rt", str(entry))
        self.assertEqual(entry[:2], ("acc-1", "val-qbo-realm-id"))

    def test_rotation_write_failure_aborts_before_caching_or_returning(self):
        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", return_value="old-rt"), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["5"]), \
             patch.object(qbo_client_rest, "_sm_add", side_effect=OSError("SM write failed")), \
             patch.object(
                 qbo_client_rest,
                 "_grant",
                 return_value={"access_token": "acc-fail", "refresh_token": "new-rt", "expires_in": 3600},
             ):
            with self.assertRaises(OSError):
                qbo_client_rest.get_access("envision")
        self.assertIsNone(qbo_client_rest._TOKEN_CACHE.get("envision"))

    def test_unchanged_refresh_token_skips_write(self):
        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", return_value="same-rt"), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["5"]), \
             patch.object(qbo_client_rest, "_sm_add") as sm_add, \
             patch.object(
                 qbo_client_rest,
                 "_grant",
                 return_value={"access_token": "acc-ok", "refresh_token": "same-rt", "expires_in": 3600},
             ):
            acc, _ = qbo_client_rest.get_access("envision")
        self.assertEqual(acc, "acc-ok")
        sm_add.assert_not_called()

    def test_invalid_grant_fallback_uses_numeric_descending_version_order(self):
        # Supply versions in unsorted/lexicographical-trap order ("2", "10", "9")
        # and verify attempts occur strictly as 10 -> 9 -> 2.
        attempted = []

        def fake_sm_get(gtok, secret, version="latest"):
            if secret == "qbo-refresh-token" and version != "latest":
                return f"rt-v{version}"
            return f"latest-{secret}"

        def fake_grant(basic, rt):
            attempted.append(rt)
            if rt in ("rt-v10", "rt-v9"):
                raise _http_error(400, "Bad Request", b'{"error":"invalid_grant"}')
            return {"access_token": "acc-from-v2", "refresh_token": "rt-new", "expires_in": 3600}

        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", side_effect=fake_sm_get), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["2", "10", "9"]), \
             patch.object(qbo_client_rest, "_sm_add") as sm_add, \
             patch.object(qbo_client_rest, "_grant", side_effect=fake_grant):
            acc, realm = qbo_client_rest.get_access("envision")

        self.assertEqual(attempted, ["rt-v10", "rt-v9", "rt-v2"])
        self.assertEqual((acc, realm), ("acc-from-v2", "latest-qbo-realm-id"))
        sm_add.assert_called_once_with("gtok", "qbo-refresh-token", "rt-new")

    def test_sm_versions_sorts_api_response_numerically_descending(self):
        payload = {
            "versions": [
                {"name": "projects/p/secrets/s/versions/2"},
                {"name": "projects/p/secrets/s/versions/10"},
                {"name": "projects/p/secrets/s/versions/9"},
                {"name": "projects/p/secrets/s/versions/11"},
                {"name": "projects/p/secrets/s/versions/1"},
            ]
        }
        with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_json_response(payload)) as http:
            result = qbo_client_rest._sm_versions("gtok", "qbo-refresh-token", limit=4)
        self.assertEqual(result, ["11", "10", "9", "2"])
        self.assertEqual(http.call_args.kwargs["timeout"], 30)

    def test_non_400_grant_error_does_not_fallback(self):
        attempted = []

        def fake_grant(basic, rt):
            attempted.append(rt)
            raise _http_error(500, "Internal Server Error", b"boom")

        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", side_effect=lambda g, s, v="latest": f"{s}-{v}"), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["10", "9", "2"]), \
             patch.object(qbo_client_rest, "_grant", side_effect=fake_grant):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                qbo_client_rest.get_access("envision")
        self.assertEqual(ctx.exception.code, 500)
        self.assertEqual(len(attempted), 1)

    def test_all_versions_rejected_raises_runtime_error(self):
        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", return_value="rt"), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["10", "9"]), \
             patch.object(qbo_client_rest, "_grant", side_effect=_http_error(400)):
            with self.assertRaisesRegex(RuntimeError, "re-consent needed"):
                qbo_client_rest.get_access("envision")


class InProcessTokenCacheTests(unittest.TestCase):
    def setUp(self):
        _core.clear_token_cache()

    def tearDown(self):
        _core.clear_token_cache()

    def test_cache_hit_case_insensitive_and_expiry_refresh(self):
        now = [1000.0]
        grant_count = [0]

        def fake_grant(basic, rt):
            grant_count[0] += 1
            return {"access_token": f"tok-{grant_count[0]}", "expires_in": 300}

        with patch.object(_core.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(qbo_client_rest, "_gce_token", return_value="gtok") as gce, \
             patch.object(qbo_client_rest, "_sm_get", side_effect=lambda g, s, v="latest": f"r-{s}"), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["1"]), \
             patch.object(qbo_client_rest, "_grant", side_effect=fake_grant):
            # Initial cold fetch (TTL = 300 - 120 = 180s -> expires at 1180.0).
            self.assertEqual(qbo_client_rest.get_access("envision"), ("tok-1", "r-qbo-realm-id"))
            self.assertEqual(gce.call_count, 1)

            # Still valid just before expiry buffer; uppercase hits canonical key.
            now[0] = 1179.0
            self.assertEqual(qbo_client_rest.get_access("ENVISION"), ("tok-1", "r-qbo-realm-id"))
            self.assertEqual(gce.call_count, 1)
            self.assertEqual(grant_count[0], 1)

            # Past expires_in - 120s -> triggers fresh refresh.
            now[0] = 1180.0
            self.assertEqual(qbo_client_rest.get_access("envision"), ("tok-2", "r-qbo-realm-id"))
            self.assertEqual(gce.call_count, 2)
            self.assertEqual(grant_count[0], 2)

            # Clearing one company only evicts that company.
            self.assertEqual(qbo_client_rest.get_access("enspire"), ("tok-3", "r-qbo-enspire-realm-id"))
            qbo_client_rest.clear_token_cache("ENVISION")
            self.assertEqual(qbo_client_rest.get_access("enspire"), ("tok-3", "r-qbo-enspire-realm-id"))
            self.assertEqual(qbo_client_rest.get_access("envision"), ("tok-4", "r-qbo-realm-id"))

    def test_thread_safety_and_company_isolation(self):
        grant_calls = {"envision": 0, "enspire": 0}
        count_lock = threading.Lock()
        barrier = threading.Barrier(4)

        def fake_sm_get(gtok, secret, version="latest"):
            return secret

        def fake_grant(basic, rt):
            company = "envision" if rt == "qbo-refresh-token" else "enspire"
            with count_lock:
                grant_calls[company] += 1
                seq = grant_calls[company]
            # Brief sleep widens any race window if locking were broken.
            threading.Event().wait(0.02)
            return {"access_token": f"{company}-tok-{seq}", "expires_in": 3600}

        results = []
        errors = []

        def worker(company):
            try:
                barrier.wait(timeout=5)
                results.append((company, qbo_client_rest.get_access(company)))
            except Exception as exc:
                errors.append(exc)

        with patch.object(qbo_client_rest, "_gce_token", return_value="gtok"), \
             patch.object(qbo_client_rest, "_sm_get", side_effect=fake_sm_get), \
             patch.object(qbo_client_rest, "_sm_versions", return_value=["1"]), \
             patch.object(qbo_client_rest, "_grant", side_effect=fake_grant):
            threads = [
                threading.Thread(target=worker, args=("envision",)),
                threading.Thread(target=worker, args=("envision",)),
                threading.Thread(target=worker, args=("enspire",)),
                threading.Thread(target=worker, args=("enspire",)),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(grant_calls, {"envision": 1, "enspire": 1})
        by_company = {}
        for company, val in results:
            by_company.setdefault(company, []).append(val)
        self.assertEqual(
            by_company["envision"],
            [("envision-tok-1", "qbo-realm-id"), ("envision-tok-1", "qbo-realm-id")],
        )
        self.assertEqual(
            by_company["enspire"],
            [("enspire-tok-1", "qbo-enspire-realm-id"), ("enspire-tok-1", "qbo-enspire-realm-id")],
        )


class HttpErrorTimeoutAndHelpersTests(unittest.TestCase):
    def setUp(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def tearDown(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def test_query_and_post_preserve_intuit_fault_body_and_pass_timeout(self):
        fault_body = b'{"Fault":{"Error":[{"Message":"Duplicate DocNumber"}]}}'
        for mod in (qbo_client, qbo_client_rest):
            with self.subTest(module=mod.__name__):
                with patch.object(mod, "get_access", return_value=("acc", "realm1")):
                    # Success path passes explicit timeout=30.
                    with patch.object(mod.urllib.request, "urlopen", return_value=_json_response({"QueryResponse": {"Invoice": []}})) as http:
                        self.assertEqual(mod.query("SELECT * FROM Invoice", company="envision"), {"Invoice": []})
                        self.assertEqual(http.call_args.kwargs["timeout"], 30)

                    with patch.object(mod.urllib.request, "urlopen", return_value=_json_response({"Bill": {"Id": "1"}})) as http:
                        self.assertEqual(mod.post("bill", {"TotalAmt": 10}, company="envision"), {"Bill": {"Id": "1"}})
                        self.assertEqual(http.call_args.kwargs["timeout"], 30)

                    # HTTP error on query preserves Intuit Fault body.
                    with patch.object(mod.urllib.request, "urlopen", side_effect=_http_error(400, "Bad Request", fault_body)):
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            mod.query("SELECT * FROM Invoice", company="envision")
                        self.assertIn("Duplicate DocNumber", ctx.exception.reason)

                    # HTTP error on post preserves Intuit Fault body.
                    with patch.object(mod.urllib.request, "urlopen", side_effect=_http_error(400, "Bad Request", fault_body)):
                        with self.assertRaises(urllib.error.HTTPError) as ctx:
                            mod.post("bill", {}, company="envision")
                        self.assertIn("Duplicate DocNumber", ctx.exception.reason)

    def test_401_evicts_cached_token(self):
        qbo_client_rest._TOKEN_CACHE.set("envision", "stale-tok", "realm1", expires_in=3600)
        with patch.object(
            qbo_client_rest.urllib.request,
            "urlopen",
            side_effect=_http_error(401, "Unauthorized", b'{"Fault":"token expired"}'),
        ):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                qbo_client_rest.query("SELECT * FROM Vendor", company="envision")
        self.assertEqual(ctx.exception.code, 401)
        self.assertIn("token expired", ctx.exception.reason)
        self.assertIsNone(qbo_client_rest._TOKEN_CACHE.get("envision"))

    def test_late_401_with_old_token_preserves_fresh_cached_token_rest(self):
        qbo_client_rest._TOKEN_CACHE.set("envision", "old-tok", "realm1", expires_in=3600)

        def stale_401_after_refresh(req, timeout=None):
            self.assertEqual(req.get_header("Authorization"), "Bearer old-tok")
            # Another thread refreshes before this older in-flight request fails with 401.
            qbo_client_rest._TOKEN_CACHE.set("envision", "fresh-tok", "realm1", expires_in=3600)
            raise _http_error(401, "Unauthorized", b'{"Fault":"old token expired"}')

        with patch.object(
            qbo_client_rest.urllib.request,
            "urlopen",
            side_effect=stale_401_after_refresh,
        ):
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                qbo_client_rest.query("SELECT * FROM Vendor", company="envision")
        self.assertEqual(ctx.exception.code, 401)
        self.assertEqual(qbo_client_rest._TOKEN_CACHE.get("envision"), ("fresh-tok", "realm1"))

    def test_rest_and_oauth_helpers_pass_explicit_timeouts(self):
        with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_json_response({"access_token": "g"})) as http:
            self.assertEqual(qbo_client_rest._gce_token(), "g")
            self.assertEqual(http.call_args.kwargs["timeout"], 5)

        b64 = base64.b64encode(b"secret-val").decode()
        with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_json_response({"payload": {"data": b64}})) as http:
            self.assertEqual(qbo_client_rest._sm_get("gtok", "my-sec"), "secret-val")
            self.assertEqual(http.call_args.kwargs["timeout"], 30)

        with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_json_response({})) as http:
            qbo_client_rest._sm_add("gtok", "my-sec", "new-val")
            self.assertEqual(http.call_args.kwargs["timeout"], 30)

        with patch.object(_core.urllib.request, "urlopen", return_value=_json_response({"access_token": "a"})) as http:
            self.assertEqual(_core._grant("basic", "rt"), {"access_token": "a"})
            self.assertEqual(http.call_args.kwargs["timeout"], 30)

    def test_query_all_paginates_multiple_pages_and_builds_sql(self):
        seen_sqls = []
        pages = [
            {"Vendor": [{"Id": "1"}, {"Id": "2"}]},
            {"Vendor": [{"Id": "3"}, {"Id": "4"}]},
            {"Vendor": [{"Id": "5"}]},
        ]

        def fake_query(sql, company=None):
            seen_sqls.append((sql, company))
            return pages[len(seen_sqls) - 1]

        for mod in (qbo_client, qbo_client_rest):
            seen_sqls.clear()
            with self.subTest(module=mod.__name__):
                with patch.object(mod, "query", side_effect=fake_query):
                    rows = mod.query_all(
                        "Vendor",
                        where="Active = true",
                        order_by="Id ASC",
                        page_size=2,
                        company="ENVISION",
                    )
                self.assertEqual([r["Id"] for r in rows], ["1", "2", "3", "4", "5"])
                self.assertEqual(
                    seen_sqls,
                    [
                        ("SELECT * FROM Vendor WHERE Active = true ORDER BY Id ASC STARTPOSITION 1 MAXRESULTS 2", "envision"),
                        ("SELECT * FROM Vendor WHERE Active = true ORDER BY Id ASC STARTPOSITION 3 MAXRESULTS 2", "envision"),
                        ("SELECT * FROM Vendor WHERE Active = true ORDER BY Id ASC STARTPOSITION 5 MAXRESULTS 2", "envision"),
                    ],
                )

    def test_query_all_exact_page_multiple_terminates_on_empty_page(self):
        pages = [{"Bill": [{"Id": "1"}, {"Id": "2"}]}, {}]
        with patch.object(qbo_client_rest, "query", side_effect=pages) as q:
            rows = qbo_client_rest.query_all("Bill", page_size=2, company="loxsle")
        self.assertEqual(rows, [{"Id": "1"}, {"Id": "2"}])
        self.assertEqual(q.call_count, 2)

    def test_query_all_and_graphql_fail_closed_without_company(self):
        for mod in (qbo_client, qbo_client_rest, ies_client):
            with self.subTest(module=mod.__name__):
                with patch.object(urllib.request, "urlopen") as http:
                    with self.assertRaisesRegex(ValueError, "company is required"):
                        mod.query_all("Invoice")
                    with self.assertRaisesRegex(ValueError, "company is required"):
                        mod.graphql("query { test }")
                    http.assert_not_called()

    def test_graphql_sends_payload_returns_data_and_raises_on_errors(self):
        for mod in (qbo_client, qbo_client_rest):
            with self.subTest(module=mod.__name__):
                with patch.object(mod, "get_access", return_value=("gql-tok", "realm1")) as access:
                    resp = _json_response({"data": {"projectManagementProjects": {"edges": []}}})
                    with patch.object(mod.urllib.request, "urlopen", return_value=resp) as http:
                        out = mod.graphql(
                            "query($after: String) { projectManagementProjects(after: $after) { edges { node { id } } } }",
                            variables={"after": "c1"},
                            company="pv",
                        )
                    self.assertEqual(out, {"projectManagementProjects": {"edges": []}})
                    access.assert_called_once_with("pv")
                    req = http.call_args.args[0]
                    self.assertEqual(req.full_url, "https://qb.api.intuit.com/graphql")
                    self.assertEqual(http.call_args.kwargs["timeout"], 30)
                    self.assertEqual(req.get_header("Authorization"), "Bearer gql-tok")
                    self.assertEqual(
                        json.loads(req.data.decode()),
                        {
                            "query": "query($after: String) { projectManagementProjects(after: $after) { edges { node { id } } } }",
                            "variables": {"after": "c1"},
                        },
                    )

                    err_resp = _json_response({"errors": [{"message": "forbidden"}]})
                    with patch.object(mod.urllib.request, "urlopen", return_value=err_resp):
                        with self.assertRaisesRegex(RuntimeError, "forbidden"):
                            mod.graphql("query { test }", company="pv")


class LocalFileCacheHygieneTests(unittest.TestCase):
    def setUp(self):
        _core.clear_token_cache()

    def tearDown(self):
        _core.clear_token_cache()

    def test_cache_dir_precedence_and_no_claude_path(self):
        cfg = qbo_client.COMPANIES["envision"]
        with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": "/tmp/custom-ies", "XDG_CACHE_HOME": "/tmp/xdg"}, clear=True):
            self.assertEqual(qbo_client._cache_path(cfg), "/tmp/custom-ies/.qbo_token_cache.json")
        with patch.dict(os.environ, {"XDG_CACHE_HOME": "/tmp/xdg"}, clear=True):
            self.assertEqual(qbo_client._cache_path(cfg), "/tmp/xdg/ies-client/.qbo_token_cache.json")
        with patch.dict(os.environ, {}, clear=True):
            default_path = qbo_client._cache_path(cfg)
            self.assertTrue(default_path.endswith(os.path.join(".cache", "ies-client", ".qbo_token_cache.json")))
            self.assertNotIn(".claude", default_path)

    def test_atomic_write_chmod_600_and_cache_reuse(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cache_dir = os.path.join(tmpdir, "ies-cache")
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": cache_dir}, clear=False):
                with patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                     patch.object(qbo_client, "_versions", return_value=["1"]), \
                     patch.object(
                         qbo_client,
                         "_grant",
                         return_value={"access_token": "disk-tok", "refresh_token": "secret-rt", "expires_in": 3600},
                     ) as grant, \
                     patch.object(qbo_client, "_wr"):
                    acc, realm = qbo_client.get_access("envision")

                self.assertEqual((acc, realm), ("disk-tok", "qbo-realm-id"))
                cache_file = qbo_client._cache_path(qbo_client.COMPANIES["envision"])
                self.assertTrue(os.path.exists(cache_file))
                # No leftover temp files.
                self.assertEqual(os.listdir(cache_dir), [os.path.basename(cache_file)])
                mode = stat.S_IMODE(os.stat(cache_file).st_mode)
                self.assertEqual(mode, 0o600)
                with open(cache_file, "r", encoding="utf-8") as fh:
                    saved = json.load(fh)
                self.assertEqual(saved["access"], "disk-tok")
                self.assertEqual(saved["realm"], "qbo-realm-id")
                self.assertNotIn("refresh_token", saved)

                # Simulate a fresh process (empty in-memory cache) reusing the disk cache.
                qbo_client._TOKEN_CACHE.clear()
                with patch.object(qbo_client, "_rd", return_value="qbo-realm-id"), \
                     patch.object(qbo_client, "_grant") as grant2:
                    self.assertEqual(qbo_client.get_access("envision"), ("disk-tok", "qbo-realm-id"))
                    grant2.assert_not_called()
                self.assertEqual(grant.call_count, 1)

    def test_atomic_temp_file_created_with_0600_and_randomized_name(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            open_calls = []
            real_open = os.open

            def spy_open(path, flags, mode=0o777, *args, **kwargs):
                open_calls.append((path, flags, mode))
                return real_open(path, flags, mode, *args, **kwargs)

            old_umask = os.umask(0o000)
            try:
                with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False), \
                     patch.object(qbo_client.os, "open", side_effect=spy_open), \
                     patch.object(qbo_client.os, "chmod", side_effect=AssertionError("must set 0o600 at open time, not post-create chmod")):
                    cfg = qbo_client.COMPANIES["envision"]
                    cache_file = qbo_client._cache_path(cfg)
                    qbo_client._write_file_cache(cfg, "tok-1", "realm-1", 3600)
                    qbo_client._write_file_cache(cfg, "tok-2", "realm-1", 3600)

                self.assertEqual(len(open_calls), 2)
                paths = []
                for path, flags, mode in open_calls:
                    self.assertEqual(os.path.dirname(path), tmpdir)
                    self.assertTrue(flags & os.O_CREAT)
                    self.assertTrue(flags & os.O_EXCL)
                    self.assertEqual(mode, 0o600)
                    paths.append(path)
                # Temp filenames must be randomized, not predictable/identical.
                self.assertNotEqual(paths[0], paths[1])

                self.assertEqual(stat.S_IMODE(os.stat(cache_file).st_mode), 0o600)
                self.assertEqual(os.listdir(tmpdir), [os.path.basename(cache_file)])
            finally:
                os.umask(old_umask)

    def test_clear_token_cache_unlinks_disk_cache_single_and_all(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                env_cfg = qbo_client.COMPANIES["envision"]
                ens_cfg = qbo_client.COMPANIES["enspire"]
                qbo_client._write_file_cache(env_cfg, "env-tok", "env-realm", 3600)
                qbo_client._write_file_cache(ens_cfg, "ens-tok", "ens-realm", 3600)
                qbo_client._TOKEN_CACHE.set("envision", "env-tok", "env-realm", 3600)
                qbo_client._TOKEN_CACHE.set("enspire", "ens-tok", "ens-realm", 3600)

                env_file = qbo_client._cache_path(env_cfg)
                ens_file = qbo_client._cache_path(ens_cfg)
                self.assertTrue(os.path.exists(env_file))
                self.assertTrue(os.path.exists(ens_file))

                # Clearing a single company removes only its in-memory and disk cache.
                qbo_client.clear_token_cache("ENVISION")
                self.assertIsNone(qbo_client._TOKEN_CACHE.get("envision"))
                self.assertFalse(os.path.exists(env_file))
                self.assertEqual(qbo_client._TOKEN_CACHE.get("enspire"), ("ens-tok", "ens-realm"))
                self.assertTrue(os.path.exists(ens_file))

                # Clearing all removes remaining disk caches and ignores already-missing files.
                qbo_client.clear_token_cache()
                self.assertIsNone(qbo_client._TOKEN_CACHE.get("enspire"))
                self.assertFalse(os.path.exists(ens_file))
                # Calling again when files are already gone must not raise.
                qbo_client.clear_token_cache()

    def test_401_evicts_both_memory_and_disk_cache_so_retry_refreshes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                cfg = qbo_client.COMPANIES["envision"]
                cache_file = qbo_client._cache_path(cfg)
                qbo_client._write_file_cache(cfg, "revoked-tok", "qbo-realm-id", 3600)
                qbo_client._TOKEN_CACHE.set("envision", "revoked-tok", "qbo-realm-id", 3600)
                self.assertTrue(os.path.exists(cache_file))

                # 1) HTTP 401 on query() evicts BOTH memory and disk cache.
                with patch.object(
                    qbo_client.urllib.request,
                    "urlopen",
                    side_effect=_http_error(401, "Unauthorized", b'{"Fault":"token revoked"}'),
                ):
                    with self.assertRaises(urllib.error.HTTPError) as ctx:
                        qbo_client.query("SELECT * FROM Vendor", company="envision")
                self.assertEqual(ctx.exception.code, 401)
                self.assertIsNone(qbo_client._TOKEN_CACHE.get("envision"))
                self.assertFalse(os.path.exists(cache_file))

                # 2) Subsequent retry must NOT read revoked-tok from disk; it refreshes via _grant.
                with patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                     patch.object(qbo_client, "_versions", return_value=["1"]), \
                     patch.object(
                         qbo_client,
                         "_grant",
                         return_value={"access_token": "fresh-tok", "expires_in": 3600},
                     ) as grant, \
                     patch.object(
                         qbo_client.urllib.request,
                         "urlopen",
                         return_value=_json_response({"QueryResponse": {"Vendor": [{"Id": "1"}]}}),
                     ) as http:
                    res = qbo_client.query("SELECT * FROM Vendor", company="envision")

                self.assertEqual(res, {"Vendor": [{"Id": "1"}]})
                grant.assert_called_once()
                self.assertEqual(http.call_args.args[0].get_header("Authorization"), "Bearer fresh-tok")
                with open(cache_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh)["access"], "fresh-tok")

                # 3) HTTP 401 on post() and graphql() also evicts disk cache.
                for op in (
                    lambda: qbo_client.post("bill", {}, company="envision"),
                    lambda: qbo_client.graphql("query { ok }", company="envision"),
                ):
                    qbo_client._write_file_cache(cfg, "revoked-2", "qbo-realm-id", 3600)
                    qbo_client._TOKEN_CACHE.set("envision", "revoked-2", "qbo-realm-id", 3600)
                    self.assertTrue(os.path.exists(cache_file))
                    with patch.object(
                        qbo_client.urllib.request,
                        "urlopen",
                        side_effect=_http_error(401, "Unauthorized", b"expired"),
                    ):
                        with self.assertRaises(urllib.error.HTTPError):
                            op()
                    self.assertIsNone(qbo_client._TOKEN_CACHE.get("envision"))
                    self.assertFalse(os.path.exists(cache_file))

    def test_late_401_with_old_token_leaves_fresh_memory_and_disk_token_intact(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                cfg = qbo_client.COMPANIES["envision"]
                cache_file = qbo_client._cache_path(cfg)

                for op_name, op in (
                    ("query", lambda: qbo_client.query("SELECT * FROM Vendor", company="envision")),
                    ("post", lambda: qbo_client.post("bill", {}, company="envision")),
                    ("graphql", lambda: qbo_client.graphql("query { ok }", company="envision")),
                ):
                    with self.subTest(op=op_name):
                        qbo_client._write_file_cache(cfg, "old-tok", "qbo-realm-id", 3600)
                        qbo_client._TOKEN_CACHE.set("envision", "old-tok", "qbo-realm-id", 3600)

                        def stale_401_after_concurrent_refresh(req, timeout=None):
                            self.assertEqual(req.get_header("Authorization"), "Bearer old-tok")
                            # Concurrent refresh updates both memory and disk before this 401 arrives.
                            qbo_client._write_file_cache(cfg, "fresh-tok", "qbo-realm-id", 3600)
                            qbo_client._TOKEN_CACHE.set("envision", "fresh-tok", "qbo-realm-id", 3600)
                            raise _http_error(401, "Unauthorized", b'{"Fault":"old token"}')

                        with patch.object(
                            qbo_client.urllib.request,
                            "urlopen",
                            side_effect=stale_401_after_concurrent_refresh,
                        ):
                            with self.assertRaises(urllib.error.HTTPError) as ctx:
                                op()
                        self.assertEqual(ctx.exception.code, 401)
                        self.assertEqual(
                            qbo_client._TOKEN_CACHE.get("envision"),
                            ("fresh-tok", "qbo-realm-id"),
                        )
                        self.assertTrue(os.path.exists(cache_file))
                        with open(cache_file, "r", encoding="utf-8") as fh:
                            self.assertEqual(json.load(fh)["access"], "fresh-tok")

                # Also verify disk protection if memory was cleared while disk already holds fresh-tok.
                qbo_client._write_file_cache(cfg, "fresh-disk-tok", "qbo-realm-id", 3600)
                qbo_client._TOKEN_CACHE.clear("envision")
                with patch.object(qbo_client, "get_access", return_value=("old-tok", "qbo-realm-id")), \
                     patch.object(
                         qbo_client.urllib.request,
                         "urlopen",
                         side_effect=_http_error(401, "Unauthorized", b"stale"),
                     ):
                    with self.assertRaises(urllib.error.HTTPError):
                        qbo_client.query("SELECT * FROM Vendor", company="envision")
                self.assertTrue(os.path.exists(cache_file))
                with open(cache_file, "r", encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh)["access"], "fresh-disk-tok")

    def test_clear_and_401_hold_refresh_lock_across_memory_and_disk_eviction(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                cfg = qbo_client.COMPANIES["envision"]
                cache_file = qbo_client._cache_path(cfg)
                real_remove = qbo_client._remove_file_cache

                for mode in ("clear", "401"):
                    with self.subTest(mode=mode):
                        qbo_client._write_file_cache(cfg, "revoked-tok", "qbo-realm-id", 3600)
                        qbo_client._TOKEN_CACHE.set("envision", "revoked-tok", "qbo-realm-id", 3600)

                        in_unlink = threading.Event()
                        allow_unlink = threading.Event()
                        reader_done = threading.Event()
                        reader_result = []
                        reader_errors = []

                        def synchronized_remove(company=None, expected_token=None):
                            # Memory is already evicted, disk still exists, and refresh_lock MUST be held.
                            self.assertIsNone(qbo_client._TOKEN_CACHE.get("envision"))
                            self.assertTrue(os.path.exists(cache_file))
                            self.assertTrue(qbo_client._TOKEN_CACHE.refresh_lock("envision").locked())
                            in_unlink.set()
                            self.assertTrue(allow_unlink.wait(timeout=5))
                            return real_remove(company=company, expected_token=expected_token)

                        def concurrent_reader():
                            try:
                                self.assertTrue(in_unlink.wait(timeout=5))
                                reader_result.append(qbo_client.get_access("envision"))
                            except Exception as exc:
                                reader_errors.append(exc)
                            finally:
                                reader_done.set()

                        with patch.object(qbo_client, "_remove_file_cache", side_effect=synchronized_remove), \
                             patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                             patch.object(qbo_client, "_versions", return_value=["1"]), \
                             patch.object(
                                 qbo_client,
                                 "_grant",
                                 return_value={"access_token": "fresh-after-lock", "expires_in": 3600},
                             ) as grant:
                            reader = threading.Thread(target=concurrent_reader)
                            reader.start()

                            def release_after_confirming_block():
                                self.assertTrue(in_unlink.wait(timeout=5))
                                # Reader must remain blocked on refresh_lock while disk file still exists.
                                self.assertFalse(reader_done.wait(timeout=0.05))
                                allow_unlink.set()

                            releaser = threading.Thread(target=release_after_confirming_block)
                            releaser.start()

                            if mode == "clear":
                                qbo_client.clear_token_cache("envision")
                            else:
                                with patch.object(
                                    qbo_client.urllib.request,
                                    "urlopen",
                                    side_effect=_http_error(401, "Unauthorized", b"revoked"),
                                ):
                                    with self.assertRaises(urllib.error.HTTPError):
                                        qbo_client.query("SELECT * FROM Vendor", company="envision")

                            releaser.join(timeout=5)
                            reader.join(timeout=5)

                        self.assertEqual(reader_errors, [])
                        self.assertEqual(reader_result, [("fresh-after-lock", "qbo-realm-id")])
                        grant.assert_called_once()

    def test_malformed_cache_fields_fall_back_to_refresh(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                cache_file = qbo_client._cache_path(qbo_client.COMPANIES["envision"])
                malformed_payloads = [
                    {"exp": None},
                    {"exp": None, "access": "tok", "realm": "qbo-realm-id"},
                    {"exp": 9999999999, "access": 12345, "realm": "qbo-realm-id"},
                    {"exp": 9999999999, "access": "", "realm": "qbo-realm-id"},
                    {"exp": "inf", "access": "tok", "realm": "qbo-realm-id"},
                    {"exp": True, "access": "tok", "realm": "qbo-realm-id"},
                    {"exp": {"bad": 1}, "access": "tok", "realm": "qbo-realm-id"},
                ]
                for idx, payload in enumerate(malformed_payloads):
                    with self.subTest(payload=payload):
                        qbo_client._TOKEN_CACHE.clear("envision")
                        with open(cache_file, "w", encoding="utf-8") as fh:
                            json.dump(payload, fh)

                        with patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                             patch.object(qbo_client, "_versions", return_value=["1"]), \
                             patch.object(
                                 qbo_client,
                                 "_grant",
                                 return_value={"access_token": f"fresh-{idx}", "expires_in": 3600},
                             ) as grant:
                            if payload == {"exp": None}:
                                with self.assertLogs(qbo_client.__name__, level="DEBUG") as logs:
                                    acc, realm = qbo_client.get_access("envision")
                                self.assertTrue(
                                    any("Ignoring unreadable QBO token cache" in m for m in logs.output)
                                )
                            else:
                                acc, realm = qbo_client.get_access("envision")
                        self.assertEqual((acc, realm), (f"fresh-{idx}", "qbo-realm-id"))
                        grant.assert_called_once()

    def test_corrupt_cache_logged_at_debug_and_unexpected_error_not_swallowed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                cache_file = qbo_client._cache_path(qbo_client.COMPANIES["envision"])
                with open(cache_file, "w", encoding="utf-8") as fh:
                    fh.write("{corrupt json")

                with self.assertLogs(qbo_client.__name__, level="DEBUG") as logs:
                    with patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                         patch.object(qbo_client, "_versions", return_value=["1"]), \
                         patch.object(qbo_client, "_grant", return_value={"access_token": "fresh", "expires_in": 3600}):
                        self.assertEqual(qbo_client.get_access("envision"), ("fresh", "qbo-realm-id"))
                self.assertTrue(any("Ignoring unreadable QBO token cache" in m for m in logs.output))

                # Narrow exception handler must NOT swallow unrelated RuntimeErrors.
                qbo_client._TOKEN_CACHE.clear()
                with patch.object(qbo_client, "_rd", return_value="qbo-realm-id"), \
                     patch.object(qbo_client.json, "load", side_effect=RuntimeError("unexpected bug")):
                    with self.assertRaisesRegex(RuntimeError, "unexpected bug"):
                        qbo_client.get_access("envision")

    def test_atomic_write_oserror_cleans_up_temp_file_and_returns_token(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                with self.assertLogs(qbo_client.__name__, level="DEBUG") as logs:
                    with patch.object(qbo_client, "_rd", side_effect=lambda secret, *args: secret), \
                         patch.object(qbo_client, "_versions", return_value=["1"]), \
                         patch.object(qbo_client, "_grant", return_value={"access_token": "ok-tok", "expires_in": 3600}), \
                         patch.object(qbo_client.os, "replace", side_effect=OSError("disk full")):
                        acc, realm = qbo_client.get_access("envision")
                self.assertEqual((acc, realm), ("ok-tok", "qbo-realm-id"))
                self.assertEqual(os.listdir(tmpdir), [])
                self.assertTrue(any("Failed to write QBO token cache" in m for m in logs.output))


class ImportHygieneAndAutoTransportTests(unittest.TestCase):
    def setUp(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def tearDown(self):
        _core.clear_token_cache()
        ies_client._reset_transport_cache()

    def test_zero_import_time_network_or_gcloud_calls(self):
        script = (
            "import shutil, subprocess, urllib.request\n"
            "def _forbid(*a, **k): raise AssertionError('forbidden at import time')\n"
            "shutil.which = _forbid\n"
            "subprocess.run = _forbid\n"
            "urllib.request.urlopen = _forbid\n"
            "import ies_client\n"
            "from ies_client import _core, qbo_client, qbo_client_rest\n"
            "assert ies_client._cached_transport is None\n"
            "assert qbo_client.GCLOUD is None\n"
        )
        src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
        env = dict(os.environ, PYTHONPATH=src_dir)
        proc = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr:\n{proc.stderr}")

    def _clean_transport_env(self, extra=None):
        env = {
            k: v
            for k, v in os.environ.items()
            if k != "IES_TRANSPORT" and k not in ies_client._GCP_ENV_VARS
        }
        if extra:
            env.update(extra)
        return patch.dict(os.environ, env, clear=True)

    def test_lazy_auto_transport_selects_rest_when_metadata_reachable_and_caches(self):
        probe_resp = Mock()
        probe_resp.read.return_value = b"123456"
        with self._clean_transport_env(), \
             patch.object(ies_client.urllib.request, "urlopen", return_value=probe_resp) as probe, \
             patch.object(qbo_client_rest, "get_access", return_value=("rest-tok", "r1")) as rest_access, \
             patch.object(qbo_client_rest, "query", return_value={"Invoice": []}) as rest_query, \
             patch.object(qbo_client, "get_access", side_effect=AssertionError("should not call gcloud")):
            self.assertEqual(ies_client.get_access("envision"), ("rest-tok", "r1"))
            self.assertEqual(ies_client.query("SELECT * FROM Invoice", company="envision"), {"Invoice": []})
        # Metadata probed exactly once with explicit timeout=5 and permanently cached.
        probe.assert_called_once()
        self.assertEqual(probe.call_args.kwargs["timeout"], 5)
        self.assertIs(ies_client._cached_transport, qbo_client_rest)
        self.assertIsNone(ies_client._cached_transport_expires_at)
        rest_access.assert_called_once_with("envision")
        rest_query.assert_called_once_with("SELECT * FROM Invoice", company="envision")

    def test_lazy_auto_transport_falls_back_to_gcloud_when_metadata_unreachable(self):
        dns_err = urllib.error.URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        )
        with self._clean_transport_env(), \
             patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
             patch.object(
                 ies_client.urllib.request,
                 "urlopen",
                 side_effect=dns_err,
             ) as probe, \
             patch.object(qbo_client, "query_all", return_value=[{"Id": "1"}]) as local_query_all, \
             patch.object(qbo_client, "graphql", return_value={"ok": True}) as local_gql, \
             patch.object(qbo_client_rest, "query_all", side_effect=AssertionError("should not call rest")):
            self.assertEqual(ies_client.query_all("Vendor", company="oversight"), [{"Id": "1"}])
            self.assertEqual(ies_client.graphql("query { ok }", company="oversight"), {"ok": True})
        probe.assert_called_once()
        self.assertIs(ies_client._cached_transport, qbo_client)
        self.assertIsNotNone(ies_client._cached_transport_expires_at)
        local_query_all.assert_called_once_with(
            "Vendor", where=None, order_by=None, page_size=1000, company="oversight"
        )
        local_gql.assert_called_once_with("query { ok }", variables=None, company="oversight")

    def test_cloud_run_and_gce_env_indicators_select_rest_directly_and_survive_metadata_hiccup(self):
        for var in ies_client._GCP_ENV_VARS:
            with self.subTest(env_var=var):
                ies_client._reset_transport_cache()
                _core.clear_token_cache()
                with self._clean_transport_env({var: "active-value"}), \
                     patch.object(qbo_client, "GCLOUD", None), \
                     patch.object(ies_client.shutil, "which", return_value=None), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("GCP env indicator should select REST without probing"),
                     ), \
                     patch.object(
                         qbo_client,
                         "get_access",
                         side_effect=AssertionError("must never fall back to CLI in Cloud Run / GCE"),
                     ), \
                     patch.object(
                         qbo_client_rest,
                         "_gce_token",
                         side_effect=[TimeoutError("transient metadata hiccup"), "gtok"],
                     ) as gce_tok, \
                     patch.object(
                         qbo_client_rest,
                         "_sm_get",
                         side_effect=lambda g, s, v="latest": s,
                     ), \
                     patch.object(qbo_client_rest, "_sm_versions", return_value=["1"]), \
                     patch.object(
                         qbo_client_rest,
                         "_grant",
                         return_value={"access_token": "rest-recovered", "expires_in": 3600},
                     ):
                    with self.assertRaises(TimeoutError):
                        ies_client.get_access("envision")
                    self.assertEqual(
                        ies_client.get_access("envision"),
                        ("rest-recovered", "qbo-realm-id"),
                    )
                self.assertEqual(gce_tok.call_count, 2)

        # Whitespace-only GCP env var must not be treated as active.
        ies_client._reset_transport_cache()
        dns_err = urllib.error.URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        )
        with self._clean_transport_env({"K_SERVICE": "   "}), \
             patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
             patch.object(ies_client.urllib.request, "urlopen", side_effect=dns_err) as probe:
            self.assertIs(ies_client._get_transport(), qbo_client)
        probe.assert_called_once()

    def test_transient_metadata_failure_in_cli_free_container_does_not_pin_cli_and_recovers(self):
        probe_ok = Mock()
        probe_ok.read.return_value = b"123456"
        failures = [
            ("timeout_error", TimeoutError("timed out")),
            ("urlerror_timeout", urllib.error.URLError(TimeoutError("timed out"))),
            (
                "dns_eai_again",
                urllib.error.URLError(
                    socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
                ),
            ),
            (
                "http_503",
                urllib.error.HTTPError(
                    ies_client._METADATA_PROBE_URL,
                    503,
                    "Service Unavailable",
                    {},
                    io.BytesIO(b"busy"),
                ),
            ),
            (
                "dns_noname_without_gcloud",
                urllib.error.URLError(
                    socket.gaierror(socket.EAI_NONAME, "Name or service not known")
                ),
            ),
        ]
        for label, failure in failures:
            with self.subTest(failure=label):
                ies_client._reset_transport_cache()
                _core.clear_token_cache()
                with self._clean_transport_env(), \
                     patch.object(qbo_client, "GCLOUD", None), \
                     patch.object(ies_client.shutil, "which", return_value=None), \
                     patch.object(qbo_client.shutil, "which", return_value=None), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=[failure, probe_ok],
                     ) as probe, \
                     patch.object(
                         qbo_client_rest,
                         "get_access",
                         return_value=("rest-tok", "r1"),
                     ) as rest_access, \
                     patch.object(
                         qbo_client_rest,
                         "query",
                         return_value={"Invoice": []},
                     ) as rest_query:
                    # First call hits transient probe failure in CLI-free container -> fails without pinning CLI.
                    with self.assertRaises(FileNotFoundError):
                        ies_client.get_access("envision")
                    self.assertIsNone(ies_client._cached_transport)

                    # Once metadata responds, next call re-probes and recovers to qbo_client_rest.
                    self.assertEqual(ies_client.get_access("envision"), ("rest-tok", "r1"))
                    self.assertIs(ies_client._cached_transport, qbo_client_rest)
                    self.assertIsNone(ies_client._cached_transport_expires_at)

                    # Subsequent calls reuse positively cached qbo_client_rest without re-probing.
                    self.assertEqual(
                        ies_client.query("SELECT * FROM Invoice", company="envision"),
                        {"Invoice": []},
                    )
                self.assertEqual(probe.call_count, 2)
                rest_access.assert_called_once_with("envision")
                rest_query.assert_called_once_with("SELECT * FROM Invoice", company="envision")

    def test_custom_gce_metadata_host_used_by_rest_and_auto_transport(self):
        valid_cases = [
            (
                "169.254.169.254",
                "http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/token",
            ),
            (
                "127.0.0.1:8080",
                "http://127.0.0.1:8080/computeMetadata/v1/instance/service-accounts/default/token",
            ),
            (
                " http://127.0.0.1:8080/ ",
                "http://127.0.0.1:8080/computeMetadata/v1/instance/service-accounts/default/token",
            ),
            (
                "https://metadata.example.internal:8443",
                "https://metadata.example.internal:8443/computeMetadata/v1/instance/service-accounts/default/token",
            ),
            (
                "[::1]:8080",
                "http://[::1]:8080/computeMetadata/v1/instance/service-accounts/default/token",
            ),
        ]
        for raw_host, expected_url in valid_cases:
            with self.subTest(gce_metadata_host=raw_host):
                ies_client._reset_transport_cache()
                _core.clear_token_cache()
                with self._clean_transport_env({"GCE_METADATA_HOST": raw_host}), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("GCE_METADATA_HOST should select REST without probing"),
                     ), \
                     patch.object(
                         qbo_client,
                         "get_access",
                         side_effect=AssertionError("must not fall back to CLI when GCE_METADATA_HOST is set"),
                     ), \
                     patch.object(
                         qbo_client_rest.urllib.request,
                         "urlopen",
                         return_value=_json_response({"access_token": "custom-gtok"}),
                     ) as meta_http, \
                     patch.object(
                         qbo_client_rest,
                         "_sm_get",
                         side_effect=lambda g, s, v="latest": f"{g}:{s}",
                     ), \
                     patch.object(qbo_client_rest, "_sm_versions", return_value=["1"]), \
                     patch.object(
                         qbo_client_rest,
                         "_grant",
                         return_value={"access_token": "rest-tok", "expires_in": 3600},
                     ):
                    self.assertEqual(
                        ies_client.get_access("envision"),
                        ("rest-tok", "custom-gtok:qbo-realm-id"),
                    )
                    self.assertEqual(
                        ies_client._metadata_probe_url(),
                        expected_url.replace(
                            "/service-accounts/default/token", "/id"
                        ),
                    )
                meta_http.assert_called_once()
                req = meta_http.call_args.args[0]
                self.assertEqual(req.full_url, expected_url)
                self.assertEqual(req.get_header("Metadata-flavor"), "Google")
                self.assertEqual(meta_http.call_args.kwargs["timeout"], 5)

        # Unset or whitespace GCE_METADATA_HOST uses default metadata.google.internal.
        for empty in (None, "", "   "):
            with self.subTest(empty_host=empty):
                extra = {} if empty is None else {"GCE_METADATA_HOST": empty}
                with self._clean_transport_env(extra), \
                     patch.object(
                         qbo_client_rest.urllib.request,
                         "urlopen",
                         return_value=_json_response({"access_token": "default-gtok"}),
                     ) as meta_http:
                    self.assertEqual(qbo_client_rest._gce_token(), "default-gtok")
                self.assertEqual(
                    meta_http.call_args.args[0].full_url,
                    qbo_client_rest.METADATA_TOKEN_URL,
                )

        # Explicit monkeypatch of qbo_client_rest.METADATA_TOKEN_URL still takes precedence.
        with self._clean_transport_env({"GCE_METADATA_HOST": "127.0.0.1:8080"}), \
             patch.object(qbo_client_rest, "METADATA_TOKEN_URL", "http://override.local/token"), \
             patch.object(
                 qbo_client_rest.urllib.request,
                 "urlopen",
                 return_value=_json_response({"access_token": "override-gtok"}),
             ) as meta_http:
            self.assertEqual(qbo_client_rest._gce_token(), "override-gtok")
        self.assertEqual(
            meta_http.call_args.args[0].full_url, "http://override.local/token"
        )

        # Malformed or unsafe GCE_METADATA_HOST values fail closed before HTTP I/O.
        invalid_hosts = [
            "ftp://127.0.0.1",
            "file:///etc/passwd",
            "http://",
            "http://:8080",
            "127.0.0.1:",
            "127.0.0.1:notaport",
            "127.0.0.1:99999",
            "[::1",
            "127.0.0.1/extra",
            "127.0.0.1?q=1",
            "127.0.0.1#frag",
            "http://user@127.0.0.1",
            "127.0.0.1\r\nX-Injected: 1",
        ]
        for bad in invalid_hosts:
            with self.subTest(invalid_host=bad):
                ies_client._reset_transport_cache()
                _core.clear_token_cache()
                with self._clean_transport_env({"GCE_METADATA_HOST": bad}), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("invalid GCE_METADATA_HOST must not probe"),
                     ), \
                     patch.object(
                         qbo_client_rest.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("invalid GCE_METADATA_HOST must not request token"),
                     ):
                    with self.assertRaisesRegex(ValueError, "invalid GCE_METADATA_HOST"):
                        ies_client.get_access("envision")
                    with self.assertRaisesRegex(ValueError, "invalid GCE_METADATA_HOST"):
                        qbo_client_rest._gce_token()

    def test_transient_metadata_timeout_with_gcloud_present_uses_short_cooldown_and_recovers(self):
        self.assertGreater(ies_client._CLI_TRANSIENT_FALLBACK_CACHE_TTL, 0)
        self.assertLess(
            ies_client._CLI_TRANSIENT_FALLBACK_CACHE_TTL,
            ies_client._CLI_FALLBACK_CACHE_TTL,
        )
        probe_ok = Mock()
        probe_ok.read.return_value = b"123456"
        transient_failures = [
            ("timeout_error", TimeoutError("timed out")),
            ("urlerror_timeout", urllib.error.URLError(TimeoutError("timed out"))),
            ("connection_reset", urllib.error.URLError(ConnectionResetError(104, "reset"))),
            (
                "http_503",
                urllib.error.HTTPError(
                    ies_client._METADATA_PROBE_URL,
                    503,
                    "Service Unavailable",
                    {},
                    io.BytesIO(b"busy"),
                ),
            ),
        ]
        for label, failure in transient_failures:
            with self.subTest(failure=label):
                now = [200.0]
                ies_client._reset_transport_cache()
                with self._clean_transport_env(), \
                     patch.object(ies_client.time, "monotonic", side_effect=lambda: now[0]), \
                     patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=[failure, probe_ok],
                     ) as probe, \
                     patch.object(qbo_client, "get_access", return_value=("cli-tok", "r1")) as cli_access, \
                     patch.object(qbo_client, "query", return_value={"Invoice": []}) as cli_query, \
                     patch.object(qbo_client_rest, "get_access", return_value=("rest-tok", "r1")) as rest_access, \
                     patch.object(qbo_client_rest, "post", return_value={"Bill": {"Id": "1"}}) as rest_post:
                    # First call falls back to CLI with a short retry cooldown.
                    self.assertEqual(ies_client.get_access("envision"), ("cli-tok", "r1"))
                    self.assertIs(ies_client._cached_transport, qbo_client)
                    self.assertEqual(probe.call_count, 1)

                    # Calls during the cooldown reuse CLI immediately without re-probing metadata.
                    now[0] = 200.0 + ies_client._CLI_TRANSIENT_FALLBACK_CACHE_TTL - 0.5
                    self.assertEqual(
                        ies_client.query("SELECT * FROM Invoice", company="envision"),
                        {"Invoice": []},
                    )
                    self.assertEqual(probe.call_count, 1)

                    # Once the short cooldown expires, re-probes metadata and upgrades permanently to REST.
                    now[0] = 200.0 + ies_client._CLI_TRANSIENT_FALLBACK_CACHE_TTL
                    self.assertEqual(ies_client.get_access("envision"), ("rest-tok", "r1"))
                    self.assertIs(ies_client._cached_transport, qbo_client_rest)
                    self.assertIsNone(ies_client._cached_transport_expires_at)

                    self.assertEqual(
                        ies_client.post("bill", {"TotalAmt": 1}, company="envision"),
                        {"Bill": {"Id": "1"}},
                    )
                self.assertEqual(probe.call_count, 2)
                cli_access.assert_called_once_with("envision")
                cli_query.assert_called_once_with("SELECT * FROM Invoice", company="envision")
                rest_access.assert_called_once_with("envision")
                rest_post.assert_called_once_with("bill", {"TotalAmt": 1}, company="envision")

    def test_transient_metadata_timeout_concurrent_local_callers_probe_once(self):
        probe_calls = [0]
        barrier = threading.Barrier(4)
        results = []
        errors = []

        def slow_timeout(req, timeout=None):
            probe_calls[0] += 1
            threading.Event().wait(0.03)
            raise TimeoutError("metadata timed out")

        def worker():
            try:
                barrier.wait(timeout=5)
                results.append(ies_client.get_access("envision"))
            except Exception as exc:
                errors.append(exc)

        with self._clean_transport_env(), \
             patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
             patch.object(ies_client.urllib.request, "urlopen", side_effect=slow_timeout), \
             patch.object(qbo_client, "get_access", return_value=("cli-tok", "r1")):
            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)

        self.assertEqual(errors, [])
        self.assertEqual(probe_calls[0], 1)
        self.assertEqual(results, [("cli-tok", "r1")] * 4)

    def test_transient_cli_cooldown_invalidated_on_cli_failure_but_kept_on_qbo_http_error(self):
        probe_ok = Mock()
        probe_ok.read.return_value = b"123456"

        # 1) When gcloud itself fails after a transient metadata error, clear cooldown immediately.
        for cli_err in (
            subprocess.CalledProcessError(1, ["gcloud"]),
            FileNotFoundError("gcloud missing"),
        ):
            with self.subTest(cli_error=type(cli_err).__name__):
                ies_client._reset_transport_cache()
                with self._clean_transport_env(), \
                     patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=[TimeoutError("timed out"), probe_ok],
                     ) as probe, \
                     patch.object(qbo_client, "get_access", side_effect=cli_err), \
                     patch.object(qbo_client_rest, "get_access", return_value=("rest-tok", "r1")):
                    with self.assertRaises(type(cli_err)):
                        ies_client.get_access("envision")
                    self.assertIsNone(ies_client._cached_transport)

                    # Next call immediately re-probes (no cooldown wait) and upgrades to REST.
                    self.assertEqual(ies_client.get_access("envision"), ("rest-tok", "r1"))
                    self.assertIs(ies_client._cached_transport, qbo_client_rest)
                self.assertEqual(probe.call_count, 2)

        # 2) A QBO API HTTPError means CLI worked; cooldown must remain intact.
        ies_client._reset_transport_cache()
        now = [500.0]
        with self._clean_transport_env(), \
             patch.object(ies_client.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
             patch.object(
                 ies_client.urllib.request,
                 "urlopen",
                 side_effect=[TimeoutError("timed out")],
             ) as probe, \
             patch.object(
                 qbo_client,
                 "query",
                 side_effect=[_http_error(400, "Bad Request", b"bad sql"), {"Invoice": []}],
             ):
            with self.assertRaises(urllib.error.HTTPError):
                ies_client.query("SELECT * FROM Bad", company="envision")
            self.assertIs(ies_client._cached_transport, qbo_client)
            now[0] = 501.0
            self.assertEqual(
                ies_client.query("SELECT * FROM Invoice", company="envision"),
                {"Invoice": []},
            )
        probe.assert_called_once()

    def test_cli_fallback_cache_ttl_expires_and_allows_recovery(self):
        now = [100.0]
        dns_err = urllib.error.URLError(
            socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        )
        probe_ok = Mock()
        probe_ok.read.return_value = b"123456"

        with self._clean_transport_env(), \
             patch.object(ies_client.time, "monotonic", side_effect=lambda: now[0]), \
             patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
             patch.object(
                 ies_client.urllib.request,
                 "urlopen",
                 side_effect=[dns_err, probe_ok],
             ) as probe:
            # First call falls back to CLI and caches for TTL.
            self.assertIs(ies_client._get_transport(), qbo_client)
            self.assertEqual(probe.call_count, 1)

            # Just before TTL expiry, cached CLI transport is reused with zero probes.
            now[0] = 100.0 + ies_client._CLI_FALLBACK_CACHE_TTL - 0.5
            self.assertIs(ies_client._get_transport(), qbo_client)
            self.assertEqual(probe.call_count, 1)

            # At TTL expiry, re-probes metadata and upgrades permanently to REST.
            now[0] = 100.0 + ies_client._CLI_FALLBACK_CACHE_TTL
            self.assertIs(ies_client._get_transport(), qbo_client_rest)
            self.assertEqual(probe.call_count, 2)
            self.assertIs(ies_client._cached_transport, qbo_client_rest)
            self.assertIsNone(ies_client._cached_transport_expires_at)

            # Positive REST cache never expires.
            now[0] = 999999.0
            self.assertIs(ies_client._get_transport(), qbo_client_rest)
            self.assertEqual(probe.call_count, 2)

    def test_explicit_ies_transport_env_override_and_validation(self):
        # Explicit IES_TRANSPORT=rest selects REST without probing or gcloud lookup.
        for raw in ("rest", "REST", " rest "):
            with self.subTest(ies_transport=raw):
                ies_client._reset_transport_cache()
                with self._clean_transport_env({"IES_TRANSPORT": raw}), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("IES_TRANSPORT=rest must not probe metadata"),
                     ), \
                     patch.object(
                         ies_client.shutil,
                         "which",
                         side_effect=AssertionError("IES_TRANSPORT=rest must not lookup gcloud"),
                     ), \
                     patch.object(qbo_client_rest, "get_access", return_value=("rest-tok", "r1")) as rest_access:
                    self.assertEqual(ies_client.get_access("envision"), ("rest-tok", "r1"))
                rest_access.assert_called_once_with("envision")

        # Explicit IES_TRANSPORT=cli selects CLI even when K_SERVICE is set or REST was cached.
        for raw in ("cli", "CLI", " cli "):
            with self.subTest(ies_transport=raw):
                ies_client._cached_transport = qbo_client_rest
                with self._clean_transport_env({"IES_TRANSPORT": raw, "K_SERVICE": "svc"}), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("IES_TRANSPORT=cli must not probe metadata"),
                     ), \
                     patch.object(qbo_client, "get_access", return_value=("cli-tok", "r1")) as cli_access:
                    self.assertEqual(ies_client.get_access("envision"), ("cli-tok", "r1"))
                cli_access.assert_called_once_with("envision")

        # Invalid IES_TRANSPORT raises ValueError before any probe or transport I/O.
        for bad in ("invalid", "http", "gcloud", "auto"):
            with self.subTest(invalid_ies_transport=bad):
                ies_client._reset_transport_cache()
                with self._clean_transport_env({"IES_TRANSPORT": bad}), \
                     patch.object(
                         ies_client.urllib.request,
                         "urlopen",
                         side_effect=AssertionError("invalid IES_TRANSPORT must fail before probing"),
                     ):
                    with self.assertRaisesRegex(ValueError, "invalid IES_TRANSPORT"):
                        ies_client.get_access("envision")

        # Empty or whitespace IES_TRANSPORT falls through to auto-detection.
        for empty in ("", "   "):
            with self.subTest(empty_ies_transport=empty):
                ies_client._reset_transport_cache()
                dns_err = urllib.error.URLError(
                    socket.gaierror(socket.EAI_NONAME, "Name or service not known")
                )
                with self._clean_transport_env({"IES_TRANSPORT": empty}), \
                     patch.object(ies_client.shutil, "which", return_value="/usr/bin/gcloud"), \
                     patch.object(ies_client.urllib.request, "urlopen", side_effect=dns_err) as probe:
                    self.assertIs(ies_client._get_transport(), qbo_client)
                probe.assert_called_once()

    def test_gcloud_lazy_lookup_raises_clear_error_when_missing(self):
        with patch.object(qbo_client, "GCLOUD", None), \
             patch.object(qbo_client.shutil, "which", return_value=None):
            with self.assertRaisesRegex(FileNotFoundError, "gcloud CLI not found"):
                qbo_client._gcloud()

    def test_top_level_clear_token_cache_before_first_call_clears_disk_without_metadata_probe(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            with patch.dict(os.environ, {"IES_TOKEN_CACHE_DIR": tmpdir}, clear=False):
                env_cfg = qbo_client.COMPANIES["envision"]
                ens_cfg = qbo_client.COMPANIES["enspire"]
                qbo_client._write_file_cache(env_cfg, "env-tok", "env-realm", 3600)
                qbo_client._write_file_cache(ens_cfg, "ens-tok", "ens-realm", 3600)
                env_file = qbo_client._cache_path(env_cfg)
                ens_file = qbo_client._cache_path(ens_cfg)
                self.assertTrue(os.path.exists(env_file))
                self.assertTrue(os.path.exists(ens_file))

                ies_client._reset_transport_cache()
                self.assertIsNone(ies_client._cached_transport)

                with patch.object(
                    ies_client.urllib.request,
                    "urlopen",
                    side_effect=AssertionError("clear_token_cache must not probe GCP metadata"),
                ):
                    ies_client.clear_token_cache("envision")
                    self.assertIsNone(ies_client._cached_transport)
                    self.assertFalse(os.path.exists(env_file))
                    self.assertTrue(os.path.exists(ens_file))

                    ies_client.clear_token_cache()
                    self.assertIsNone(ies_client._cached_transport)
                    self.assertFalse(os.path.exists(ens_file))

    def test_qbo_client_rest_standalone_single_file_without_ies_client_package(self):
        # When imported inside ies_client, qbo_client_rest shares the real _core module.
        self.assertIs(qbo_client_rest._core, _core)

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        src_dir = os.path.join(repo_root, "src")
        rest_src = os.path.join(src_dir, "ies_client", "qbo_client_rest.py")

        with tempfile.TemporaryDirectory() as tmpdir:
            standalone_path = os.path.join(tmpdir, "qbo_client_rest.py")
            shutil.copy2(rest_src, standalone_path)

            verify_script = f"""
import io
import json
import os
import sys
import urllib.error
from unittest.mock import Mock, patch

src_dir = os.path.realpath({src_dir!r})
repo_root = os.path.realpath({repo_root!r})
tmpdir = os.path.realpath({tmpdir!r})
sys.path = [
    p for p in sys.path
    if os.path.realpath(p or ".") not in (src_dir, repo_root)
    and not os.path.realpath(p or ".").startswith(src_dir + os.sep)
]
sys.path.insert(0, tmpdir)

# Confirm ies_client package is completely unavailable in this clean environment.
try:
    import ies_client  # noqa: F401
    raise AssertionError("ies_client should not be importable in standalone test")
except ModuleNotFoundError:
    pass

import qbo_client_rest
assert qbo_client_rest.__package__ == ""
assert "ies_client" not in sys.modules
assert set(qbo_client_rest.COMPANIES) == {{"envision", "enspire", "loxsle", "oversight", "pv"}}

# Verify from_env standalone.
with patch.dict(os.environ, {{"QBO_COMPANY": "ENVISION"}}, clear=True):
    assert qbo_client_rest.from_env() == "envision"

# Verify get_access with numeric version fallback, rotation persistence, and caching.
attempted = []
written = []

def fake_sm_get(gtok, secret, version="latest"):
    if secret == "qbo-refresh-token" and version != "latest":
        return f"rt-v{{version}}"
    return f"val-{{secret}}"

def fake_grant(basic, rt):
    attempted.append(rt)
    if rt == "rt-v10":
        raise urllib.error.HTTPError("https://intuit.invalid", 400, "Bad Request", {{}}, io.BytesIO(b"invalid_grant"))
    return {{"access_token": "standalone-acc-1", "refresh_token": "rotated-rt", "expires_in": 3600}}

with patch.object(qbo_client_rest, "_gce_token", return_value="gtok") as gce, \\
     patch.object(qbo_client_rest, "_sm_get", side_effect=fake_sm_get), \\
     patch.object(qbo_client_rest, "_sm_versions", return_value=["2", "10", "9"]), \\
     patch.object(qbo_client_rest, "_sm_add", side_effect=lambda g, s, v: written.append((s, v))), \\
     patch.object(qbo_client_rest, "_grant", side_effect=fake_grant):
    assert qbo_client_rest.get_access("envision") == ("standalone-acc-1", "val-qbo-realm-id")
    # Second call hits in-process cache.
    assert qbo_client_rest.get_access("ENVISION") == ("standalone-acc-1", "val-qbo-realm-id")
    assert gce.call_count == 1

assert attempted == ["rt-v10", "rt-v9"]
assert written == [("qbo-refresh-token", "rotated-rt")]

def _resp(payload):
    r = Mock()
    r.read.return_value = json.dumps(payload).encode()
    return r

# Verify query, query_all, post, graphql standalone.
with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_resp({{"QueryResponse": {{"Vendor": [{{"Id": "1"}}]}}}})):
    assert qbo_client_rest.query("SELECT * FROM Vendor", company="envision") == {{"Vendor": [{{"Id": "1"}}]}}

with patch.object(qbo_client_rest.urllib.request, "urlopen", side_effect=[
    _resp({{"QueryResponse": {{"Vendor": [{{"Id": "1"}}, {{"Id": "2"}}]}}}}),
    _resp({{"QueryResponse": {{"Vendor": [{{"Id": "3"}}]}}}}),
]):
    assert qbo_client_rest.query_all("Vendor", page_size=2, company="envision") == [{{"Id": "1"}}, {{"Id": "2"}}, {{"Id": "3"}}]

with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_resp({{"Bill": {{"Id": "9"}}}})):
    assert qbo_client_rest.post("bill", {{"TotalAmt": 5}}, company="envision") == {{"Bill": {{"Id": "9"}}}}

with patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_resp({{"data": {{"ok": True}}}})):
    assert qbo_client_rest.graphql("query {{ ok }}", company="envision") == {{"ok": True}}

# Verify late 401 does not evict a newer cached token, and matching 401 does.
def stale_401(req, timeout=None):
    qbo_client_rest._TOKEN_CACHE.set("envision", "fresh-acc-2", "val-qbo-realm-id", 3600)
    raise urllib.error.HTTPError("https://qbo.invalid", 401, "Unauthorized", {{}}, io.BytesIO(b"stale"))

with patch.object(qbo_client_rest.urllib.request, "urlopen", side_effect=stale_401):
    try:
        qbo_client_rest.query("SELECT * FROM Vendor", company="envision")
        raise AssertionError("expected 401")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
assert qbo_client_rest._TOKEN_CACHE.get("envision") == ("fresh-acc-2", "val-qbo-realm-id")

with patch.object(
    qbo_client_rest.urllib.request,
    "urlopen",
    side_effect=urllib.error.HTTPError("https://qbo.invalid", 401, "Unauthorized", {{}}, io.BytesIO(b"revoked")),
):
    try:
        qbo_client_rest.query("SELECT * FROM Vendor", company="envision")
        raise AssertionError("expected 401")
    except urllib.error.HTTPError as exc:
        assert exc.code == 401
assert qbo_client_rest._TOKEN_CACHE.get("envision") is None

# Verify clear_token_cache standalone.
qbo_client_rest._TOKEN_CACHE.set("envision", "tok-to-clear", "val-qbo-realm-id", 3600)
qbo_client_rest.clear_token_cache("envision")
assert qbo_client_rest._TOKEN_CACHE.get("envision") is None

# Verify standalone _gce_token honors GCE_METADATA_HOST and rejects invalid hosts.
with patch.dict(os.environ, {{"GCE_METADATA_HOST": "127.0.0.1:9090"}}, clear=True), \\
     patch.object(qbo_client_rest.urllib.request, "urlopen", return_value=_resp({{"access_token": "custom-standalone"}})) as http:
    assert qbo_client_rest._gce_token() == "custom-standalone"
    assert http.call_args.args[0].full_url == "http://127.0.0.1:9090/computeMetadata/v1/instance/service-accounts/default/token"
with patch.dict(os.environ, {{"GCE_METADATA_HOST": "ftp://bad"}}, clear=True):
    try:
        qbo_client_rest._gce_token()
        raise AssertionError("expected ValueError for invalid GCE_METADATA_HOST")
    except ValueError:
        pass

# Also verify SCRIPT_B64 exec() pattern with empty globals dict (no __package__ or __name__).
with open({standalone_path!r}, "r", encoding="utf-8") as fh:
    source = fh.read()
ns = {{}}
exec(compile(source, {standalone_path!r}, "exec"), ns)
for sym in ("COMPANIES", "get_access", "query", "query_all", "post", "graphql", "clear_token_cache", "from_env"):
    assert sym in ns, f"missing symbol {{sym}}"
"""
            env = dict(os.environ, PYTHONPATH="")
            proc = subprocess.run(
                [sys.executable, "-I", "-S", "-c", verify_script],
                cwd=tmpdir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"standalone test failed\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
