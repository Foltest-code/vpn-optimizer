import base64
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

LIB = Path(__file__).resolve().parents[1] / "lib/vpn-optimizer"
sys.path.insert(0, str(LIB))
import multi
import providers

catalog_spec = importlib.util.spec_from_file_location("catalog_multi", LIB / "catalog-update.py")
catalog = importlib.util.module_from_spec(catalog_spec)
catalog_spec.loader.exec_module(catalog)

UUID = "12345678-1234-1234-9234-123456789abc"
PUBLIC = "K" * 43
REALITY = f"vless://{UUID}@example.com:443?security=reality&pbk={PUBLIC}&sid=cafe&sni=server.test"
SPEC = {"id": "expanded", "provider": "PremierVPN", "prefix": "PREMIER-V", "format": "vless-uri",
        "url": "https://script.google.com/macros/s/test/exec?key=fake"}


class MultiTests(unittest.TestCase):
    def test_trace_requires_http_trace_structure(self):
        self.assertTrue(multi.parse_trace(b"fl=123\nh=chatgpt.com\nip=2001:db8::1\nloc=US\n"))
        for body in [b"h=chatgpt.com\nip=1.2.3.4\nloc=US\nip=2.2.2.2\n",
                     b"h=chatgpt.com\nip=garbage\nloc=GB\n",
                     b"h=example.com\nip=1.2.3.4\nloc=GB\n",
                     b"h=chatgpt.com\nip=1.2.3.4\n",
                     b"<html>\nh=chatgpt.com\nip=1.2.3.4\nloc=GB\n"]:
            with self.subTest(body=body):
                self.assertFalse(multi.parse_trace(body))

    def test_vless_matches_yaml_despite_name_and_defaults(self):
        node = {"name": "Original", "server": "EXAMPLE.COM.", "port": 443, "type": "vless",
                "uuid": UUID, "udp": True, "tls": True, "client-fingerprint": "chrome",
                "servername": "server.test", "reality-opts": {"public-key": PUBLIC, "short-id": "CAFE"}}
        self.assertEqual(providers.node_identity(node), providers.vless_identity(REALITY + "#Other"))
        identity, anchor = providers.node_identity(node)
        node["client-fingerprint"] = "firefox"
        self.assertEqual(providers.node_identity(node)[1], anchor)
        self.assertNotEqual(providers.node_identity(node)[0], identity)
        self.assertNotEqual(providers.vless_identity(REALITY + "&type=xhttp&path=%2Fa")[0], identity)

    def test_uri_filter_retains_raw_input_and_native_framing(self):
        uri = REALITY + "&type=xhttp&path=%2Ftest&mode=auto#Original"
        raw = base64.b64encode(f"{uri}\n{uri}2\n{REALITY}&ech=xyz#ECH".encode())
        cache = providers.parse_feed(SPEC, raw)
        self.assertEqual((cache["total"], cache["incompatible"]), (3, 1))
        self.assertEqual(len(providers.unique(cache["records"])), 1)
        self.assertEqual(base64.b64decode(cache["raw"]), raw)
        self.assertEqual(cache["records"][0]["uri"], uri)
        rendered = providers.render(SPEC, providers.unique(cache["records"])).decode().strip()
        self.assertEqual(rendered.split("#")[0], uri.split("#")[0])

    def test_mixed_feed_keeps_native_parameters_and_names_independent_of_labels(self):
        spec = {**SPEC, "format": "base64-uri", "url": "https://home.example/feed/key",
                "xeovo_reality": True}
        vmess = {"ps": "same", "add": "example.com", "port": "443", "id": UUID, "tls": "tls"}
        uri = "vmess://" + base64.b64encode(json.dumps(vmess).encode()).decode()
        duplicate = "vmess://" + base64.b64encode(json.dumps({**vmess, "ps": "other"}).encode()).decode()
        lines = [REALITY + "#same", uri, duplicate, "trojan://pass@example.com:443?sni=t.test#same",
                 "ss://YWVzLTEyOC1nY206cGFzcw@example.com:443#same",
                 "hy2://pass@example.com:443?sni=h.test#same", "https://example.com"]
        cache = providers.parse_feed(spec, base64.urlsafe_b64encode("\n".join(lines).encode()).rstrip(b"="))
        records = providers.unique(cache["records"])
        self.assertEqual((cache["total"], cache["incompatible"], len(records)), (7, 1, 5))
        self.assertEqual([row["protocol"] for row in records],
                         ["vless", "vmess", "trojan", "ss", "hysteria2"])
        self.assertTrue(records[0]["mlkem"])
        original = providers.vless_identity(REALITY + "&support-x25519mlkem768=true")
        self.assertEqual((records[0]["id"], records[0]["anchor"]), original)
        payload = providers.render(spec, records)
        self.assertEqual(multi.rendered_names(spec, payload),
                         [providers.local_name(spec, row["id"]) for row in records])
        self.assertIn(REALITY.encode() + b"#", payload)
        explicit = providers.uri_record(spec, REALITY + "&support-x25519mlkem768=false")
        self.assertFalse(explicit["mlkem"])

    def test_https_sources_keep_google_relay_redirect_restrictions(self):
        direct = "https://home.example:8443/feed/key"
        self.assertEqual(providers.source_url(direct), direct)
        for invalid in ("http://home.example/feed/key", "https://user@home.example/feed/key",
                        "https://script.google.com/other", "https://script.googleusercontent.com/key"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                providers.source_url(invalid)
        with patch.object(providers, "run", return_value=b"302\nhttps://elsewhere.example/feed") as run:
            with self.assertRaises(ValueError):
                providers.download(SPEC)
            self.assertEqual(run.call_count, 1)
            self.assertIn("--noproxy", run.call_args.args[0])
            self.assertNotIn("--insecure", run.call_args.args[0])

    def test_provider_totals_do_not_double_count_or_misstate_unchecked(self):
        specs = [SPEC, {**SPEC, "id": "native"}]
        caches = {"expanded": {"records": [{"id": "a"}, {"id": "b"}, {"id": "b"}],
                               "total": 4, "incompatible": 1},
                  "native": {"records": [{"id": "a"}, {"id": "c"}],
                             "total": 2, "incompatible": 0}}
        rows = list(multi.stats_rows("ts", specs, caches, {"expanded": ("ok", "fresh")},
                                     {"a": {"ok": True, "speed": None}, "b": {"ok": False}}))
        total = dict(zip(multi.STATS_HEADER, rows[-1]))
        self.assertEqual([total[k] for k in ("received", "duplicates", "incompatible", "unique_compatible",
                                            "checked", "working", "failed", "unchecked", "UNMEASURED")],
                         [6, 2, 1, 3, 2, 1, 1, 1, 1])

    def test_reserves_include_other_provider_and_keep_working_candidates(self):
        ranked = list("abcd")
        owners = {"a": ["PremierVPN"], "b": ["PremierVPN"], "c": ["PremierVPN"], "d": ["Xeovo"]}
        self.assertEqual(multi.reserve_pool(ranked, "a", owners), ["d", "b", "c"])
        self.assertEqual(Counter(multi.category(x) for x in (None, 7.99, 8, 19.99, 20)),
                         {"UNMEASURED": 1, "SLOW": 1, "RESERVE": 2, "GOOD": 1})

    def test_probe_does_not_accept_a_different_test_selector(self):
        optimizer = object.__new__(multi.Optimizer)
        optimizer.api = Mock()
        optimizer.api.current.side_effect = ["ntarget", "nwrong"]
        action = Mock(return_value=(True, 100))
        with self.assertRaises(RuntimeError):
            optimizer.via_test("target", ("TEST", "http://127.0.0.1:17891"), action)
        optimizer.api.select.assert_called_once_with("ntarget", selector="TEST")

    def test_compact_state_keeps_current_profiles_and_the_pinned_reserve(self):
        record = providers.uri_record(SPEC, REALITY)
        name = providers.local_name(SPEC, record["id"])
        reserve = "[PREMIER-V] retained"
        with patch.object(multi, "load_json", return_value={}), patch.object(multi, "save_json"):
            config = {"PROVIDER": "legacy", "TEST_PROXY_URL": "http://127.0.0.1:17891",
                      "TEST_SELECTOR": "TEST", "HISTORICAL_STATS": "0"}
            optimizer = multi.Optimizer(config, [SPEC])
            optimizer.caches[SPEC["id"]] = {"records": [record]}
            optimizer.api = Mock()
            optimizer.api.current.return_value = multi.server_id(name)
            optimizer.api.provider.return_value = {name: "Vless", reserve: "Vless"}
            optimizer.members[reserve] = {"id": "pinned"}
            optimizer.reserves.append(reserve)
            outcome = {"ok": True, "at": 123, "delay": 10, "speed": None}
            optimizer.history.update({record["id"]: {**outcome, "label": "old"},
                                      "pinned": outcome.copy(), "obsolete": outcome.copy()})
            optimizer.load_pool()
            self.assertEqual(optimizer.history, {record["id"]: outcome, "pinned": outcome})
            self.assertIn(record["id"], optimizer.pool)

    def test_identical_private_write_preserves_the_file(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            providers.save_json(path, {"active": "a"})
            before = path.stat()
            providers.save_json(path, {"active": "a"})
            self.assertEqual(path.stat().st_ino, before.st_ino)
            self.assertEqual(path.stat().st_mtime_ns, before.st_mtime_ns)

    def test_refresh_pins_active_profile_and_retains_independent_failed_cache(self):
        other = {**SPEC, "id": "other", "prefix": "OTHER"}
        old_uri = REALITY + "#Former"
        new_uri = REALITY + "&fp=firefox#Current"
        old = providers.parse_feed(SPEC, base64.b64encode(old_uri.encode()))
        new = providers.parse_feed(SPEC, base64.b64encode(new_uri.encode()))
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(providers, "SOURCE_DIR", root), patch.object(providers, "RUNTIME", root), \
                    patch.object(multi, "SOURCE_DIR", root), patch.object(multi, "MEMBERS", root / "members"), \
                    patch.object(multi, "HISTORY", root / "history"), patch.object(multi, "log"):
                self.check_refresh_keeps_active(other, old, new)

    def check_refresh_keeps_active(self, other, old, new):
        config = {"PROVIDER": "legacy", "TEST_PROXY_URL": "http://127.0.0.1:17891", "TEST_SELECTOR": "TEST"}
        optimizer = multi.Optimizer(config, [SPEC, other])
        optimizer.caches = {"expanded": old, "other": old}
        prior = providers.local_name(SPEC, old["records"][0]["id"])
        newer = providers.local_name(SPEC, new["records"][0]["id"])
        optimizer.api = Mock()
        optimizer.api.current.return_value = multi.server_id(prior)
        optimizer.api.provider.return_value = {prior: "Vless", newer: "Vless"}
        optimizer.save = Mock()
        optimizer.load_pool = Mock(side_effect=lambda: optimizer.pool.update(
            {new["records"][0]["id"]: None}))
        def fetch(spec):
            if spec["id"] == other["id"]:
                raise ValueError("invalid")
            return new
        with patch.object(multi, "fetch_feed", side_effect=fetch):
            optimizer.refresh()
        data = providers.runtime_path(SPEC).read_bytes()
        self.assertEqual(set(multi.rendered_names(SPEC, data)), {prior, newer})
        self.assertEqual(optimizer.caches["other"], old)
        self.assertEqual(optimizer.refresh_report["other"], ("error", "cached"))
        optimizer.api.select.assert_not_called()

    def test_catalog_keeps_original_xhttp_and_can_export_trojan(self):
        uri = REALITY + "&type=xhttp&path=%2Fa&mode=packet-up#name"
        trojan = {"name": "t", "type": "trojan", "server": "server.test", "port": 443,
                  "password": "complex @key", "sni": "tls.test", "tls": True, "network": "ws",
                  "ws-opts": {"path": "/ws", "headers": {"Host": "cdn.test"}}}
        with TemporaryDirectory() as directory, patch.object(catalog, "CATALOG", Path(directory) / "catalog.json"):
            shared = {"provider": "Provider", "class": "UNMEASURED", "sources": ["native"]}
            payload = {"date": "2026-12-05", "nodes": [
                {**shared, "node": None, "export_uri": uri},
                {**shared, "node": trojan, "export_uri": None},
                {**shared, "node": None, "export_uri": uri.replace("path=", "ech=")},
            ]}
            catalog.write_multi(payload)
            contents = json.loads(catalog.CATALOG.read_bytes())
            self.assertEqual(len(contents["nodes"]), 2)
            self.assertEqual(contents["nodes"][0]["uri"], uri)
            parsed = urlsplit(contents["nodes"][1]["uri"])
            self.assertEqual(parsed.username, "complex%20%40key")
            self.assertEqual(parse_qs(parsed.query)["host"], ["cdn.test"])
            catalog.write_multi({**payload, "nodes": []})
            self.assertEqual(json.loads(catalog.CATALOG.read_bytes()), contents)

    def test_watchdog_can_use_another_provider_and_protects_healthy_active(self):
        optimizer = object.__new__(multi.Optimizer)
        optimizer.state = {"pending": {"new": 0}}
        optimizer.pool = {"new": {"name": "[PREMIER-V] New"}}
        optimizer.members = {"[PREMIER-M] Work": {"id": "work"},
                             "[XEOVO] Reserve": {"id": "backup"}}
        optimizer.reserves = ["[XEOVO] Reserve"]
        optimizer.history = {}
        optimizer.reserve_outcome = Mock(return_value={"ok": True})
        optimizer.switch = Mock(return_value=True)
        with patch.object(multi, "notify"):
            self.assertTrue(optimizer.refill("[PREMIER-M] Work", False, emergency=True))
        optimizer.switch.assert_called_once_with("[XEOVO] Reserve", "[PREMIER-M] Work")
        self.assertEqual(optimizer.reserves, ["[PREMIER-V] New"])

        optimizer.switch.reset_mock()
        optimizer.state["pending"]["new"] = 0
        optimizer.reserves = ["r1", "r2", "r3"]
        self.assertTrue(optimizer.refill("[PREMIER-M] Work", True))
        optimizer.reserve_outcome.assert_called_with("[PREMIER-V] New")
        optimizer.switch.assert_not_called()
        self.assertEqual(optimizer.reserves, ["r1", "r2", "r3"])


if __name__ == "__main__":
    unittest.main()
