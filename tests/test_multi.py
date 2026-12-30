import base64
from collections import Counter
from contextlib import nullcontext
import csv
import importlib.util
import json
import subprocess
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

LIB = Path(__file__).resolve().parents[1] / "lib/vpn-optimizer"
sys.path.insert(0, str(LIB))
import multi
import providers
import versions

catalog_spec = importlib.util.spec_from_file_location("catalog_multi", LIB / "catalog-update.py")
catalog = importlib.util.module_from_spec(catalog_spec)
catalog_spec.loader.exec_module(catalog)

UUID = "12345678-1234-1234-9234-123456789abc"
PUBLIC = "K" * 43
REALITY = f"vless://{UUID}@example.com:443?security=reality&pbk={PUBLIC}&sid=cafe&sni=server.test"
SPEC = {"id": "expanded", "provider": "PremierVPN", "prefix": "PREMIER-V", "format": "vless-uri",
        "url": "https://script.google.com/macros/s/test/exec?key=fake"}

CDN = (f"vless://{UUID}@entry.example:8443?security=tls&type=ws&host=edge.example"
       "&sni=edge.example&path=%2Fa%3Fid%3D1&encryption=none")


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

    def test_ech_fallback_is_opt_in_and_deduplicates_before_rendering(self):
        raw = base64.b64encode(f"{CDN}&ech=config%2B%3D#First%20CDN\n{CDN}#Duplicate".encode())
        for options in ({}, {"allow_ech_fallback": False}):
            cache = providers.parse_feed(SPEC, raw, **options)
            self.assertEqual(cache["incompatible"], 1)
            self.assertEqual(cache["records"][0]["label"], "Duplicate")
        cache = providers.parse_feed(SPEC, raw, allow_ech_fallback=True)
        self.assertEqual((cache["total"], cache["incompatible"]), (2, 0))
        records = providers.unique(cache["records"])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["uri"], CDN + "#First%20CDN")
        self.assertEqual(records[0]["id"], providers.vless_identity(CDN)[0])
        self.assertTrue(providers.render(SPEC, records).startswith((CDN + "#").encode()))
        self.assertEqual(base64.b64decode(cache["raw"]), raw)

    def test_ech_fallback_leaves_unsupported_profiles_excluded(self):
        unsupported = [
            REALITY + "&ech=config",
            CDN.replace("type=ws", "type=xhttp") + "&ech=config",
            CDN.replace("sni=edge.example", "sni=other.example") + "&ech=config",
            CDN + "&ech=config&ech=again",
            CDN + "&ech=config&echForce=true",
            CDN + "&ech=config&unknown=value",
        ]
        lines = [CDN, *unsupported]
        raw = base64.b64encode("\n".join(lines).encode())
        cache = providers.parse_feed(SPEC, raw, allow_ech_fallback=True)
        self.assertEqual(cache["incompatible"], len(unsupported))
        self.assertEqual(cache["records"][0]["uri"], CDN)
        mixed = providers.parse_feed({**SPEC, "format": "base64-uri"},
                                     base64.b64encode(f"{CDN}\n{CDN}&ech=config".encode()),
                                     allow_ech_fallback=True)
        self.assertEqual(mixed["incompatible"], 1)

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
        response = subprocess.CompletedProcess([], 0, stdout=b"302\nhttps://elsewhere.example/feed")
        with patch.object(providers.subprocess, "run", return_value=response) as run:
            with self.assertRaisesRegex(providers.RefreshError, "редирект.*HTTP 302"):
                providers.download(SPEC)
            self.assertEqual(run.call_count, 1)
            self.assertIn("--noproxy", run.call_args.args[0])
            self.assertNotIn("--insecure", run.call_args.args[0])

    def test_speed_priority_plans(self):
        xeovo = {**SPEC, "id": "xeovo", "provider": "Xeovo"}
        pool = {profile: {"provider": provider, "providers": [provider]}
                for prefix, provider in (("x", "Xeovo"), ("p", "PremierVPN"))
                for profile in (f"{prefix}{i}" for i in range(1, 15))}
        # A shared identity belongs to the provider of the profile actually probed.
        pool["x1"]["providers"].append("PremierVPN")
        latency = list(pool)
        cases = [
            ('"premier:5,xeovo:3"', latency, list(pool)[14:19] + latency[:7]),
            ("xeovo:3,premier:5", latency, latency[:3] + latency[14:19] + latency[3:7]),
            ("premier:2,xeovo:4", latency, latency[14:16] + latency[:10]),
            ("premier:6,xeovo:4", [*latency[:14], "p1"], ["p1", *latency[:11]]),
            ("premier:5,xeovo:3", latency[:14], latency[:12]),
            ("premier:12", latency, latency[14:26]),
            (None, latency, latency[:12]),
        ]
        for raw, working, expected in cases:
            with self.subTest(raw=raw, working=len(working)):
                specs = [SPEC, xeovo] if "p1" in working else [xeovo]
                priority = multi.speed_provider_priority(raw, specs)
                plan = multi.speed_candidates(working, pool, priority)
                self.assertEqual(plan, expected)
                self.assertLessEqual(len(plan), 12)
                self.assertEqual(len(plan), len(set(plan)))

    def test_speed_priority_validation(self):
        for raw in ("", "premier", "premier:0", "premier:-1", "premier:13",
                    "premier:5,xeovo:8", "premier:3,PremierVPN:2", "unknown:2", "premier:5,"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                multi.speed_provider_priority(raw, [SPEC])
        self.assertEqual(multi.speed_provider_priority("PremierVPN:3", [SPEC]), {"PremierVPN": 3})

    def test_speed_uses_one_slot_in_order_and_trace_keeps_independent_slots(self):
        optimizer = object.__new__(multi.Optimizer)
        optimizer.slots = list(range(multi.WORKERS))
        optimizer.pool = {identity: {"name": identity} for identity in optimizer.slots}
        results = {identity: {"speed": None} for identity in optimizer.pool}
        samples, order = {}, []

        def via_test(name, slot, action):
            self.assertEqual(slot, 0)
            order.append(name)
            return action(name)

        optimizer.via_test = Mock(side_effect=via_test)
        with patch.object(multi, "speed_sample", side_effect=lambda proxy: {"mbps": proxy + 1}):
            optimizer.measure_speed(list(optimizer.pool), results, samples)
        self.assertEqual(order, list(optimizer.pool))
        self.assertTrue(all(result["speed"] for result in results.values()))
        barrier = Barrier(len(optimizer.slots), timeout=3)

        def check(name, slot, capture):
            self.assertEqual(name, slot)
            barrier.wait()
            return {"ok": True}

        optimizer.check = check
        optimizer.diagnostic_logging = False
        optimizer.historical_stats = True
        optimizer.check_all(results)
        self.assertTrue(all(result["ok"] for result in results.values()))

    def test_dynamic_limit_and_quota_fallback(self):
        names = [str(index) for index in range(25)]
        pool = {name: {"provider": "PremierVPN", "providers": ["PremierVPN"]} for name in names}
        with patch.object(multi, "log") as log:
            for raw, limit in [(None, 12), ("", 12), ("-1", 12), ("no", 12),
                               ("0", 0), ("12", 12), ("18", 18)]:
                self.assertEqual(multi.speed_test_limit(raw), limit)
                self.assertEqual(multi.speed_candidates(names, pool, {}, limit), names[:limit or None])
            self.assertEqual(log.call_count, 3)
        for limit in (0, 18):
            self.assertEqual(multi.speed_provider_priority("premier:16", [SPEC], limit), {"PremierVPN": 16})
        with self.assertRaisesRegex(ValueError, "лимит 12"):
            multi.speed_provider_priority("premier:16", [SPEC], 12)

    def test_speed_sample_keeps_partial_bytes_and_curl_diagnostics(self):
        for rc, body, mbps, transfer, error in [
            (0, b"200 5242880 2500000 2.1 0.01 0.2 0.3", 20.0, "full", None),
            (28, b"200 1000000 100000 10.0 0.01 0.2 0.3", 0.8, "partial", "partial_timeout"),
            (7, b"000 0 0 4.0 0 0 0", None, "failed", "curl_7"),
            (0, b"502 234 1000 0.4 0.01 0.2 0.3", None, "failed", "http_error"),
            (28, b"000 0 0 10.0 0 0 0", None, "failed", "timeout"),
        ]:
            with self.subTest(rc=rc, body=body), patch.object(multi, "curl",
                    return_value=subprocess.CompletedProcess([], rc, stdout=body)) as curl:
                sample = multi.speed_sample("http://127.0.0.1:9876")
                self.assertEqual((sample["mbps"], sample["transfer"], sample.get("speed_error")),
                                 (mbps, transfer, error))
                self.assertEqual(sample["bytes_received"], int(body.split()[1]))
                self.assertEqual(sample["curl_exit"], rc)
                self.assertEqual(curl.call_args.args[1], multi.SPEED)
                self.assertEqual(curl.call_args.args[-1], 10)

    def test_night_speed_priority_preserves_trace_and_ranking_and_reports_actual_samples(self):
        xeovo = {**SPEC, "id": "xeovo", "provider": "Xeovo"}
        names = {identity: {"provider": provider, "providers": [provider], "name": identity}
                 for identity, provider in (("a", "Xeovo"), ("b", "PremierVPN"), ("c", "Xeovo"))}
        for raw, expected, policy in [
            ("premier:2,xeovo:1", ["b", "a", "c"], "PremierVPN:2, Xeovo:1"),
            ("premier:bad", ["a", "b", "c"], "прежний отбор (ошибка SPEED_PROVIDER_PRIORITY)"),
            (None, ["a", "b", "c"], "прежний отбор"),
        ]:
            with self.subTest(raw=raw), TemporaryDirectory() as root:
                optimizer = object.__new__(multi.Optimizer)
                optimizer.config = {"SPEED_PROVIDER_PRIORITY": raw}
                optimizer.specs = [SPEC, xeovo]
                optimizer.caches = {}
                optimizer.pool = names
                optimizer.api = Mock()
                optimizer.api.current.return_value = "nold"
                optimizer.history = {}
                optimizer.reserves = []
                optimizer.state = {}
                optimizer.refresh_report = {}
                optimizer.historical_stats = False
                optimizer.diagnostic_logging = False
                optimizer.refresh = Mock()
                optimizer.restore_test = nullcontext
                optimizer.switch = Mock(return_value=True)
                optimizer.remember = Mock()
                optimizer.save = Mock()
                results = {identity: {"ok": True, "delay": delay, "speed": None, "at": 1}
                           for delay, identity in enumerate(names, 1)}
                optimizer.check_all = Mock(side_effect=lambda output, checkpoint: output.update(results))
                def measure(plan, output, samples, checkpoint):
                    self.assertEqual(plan, expected)
                    output["a"]["speed"] = 25
                    output["c"]["speed"] = 12

                optimizer.measure_speed = Mock(side_effect=measure)
                with patch.object(multi, "STATE", Path(root)), patch.object(multi, "log") as log, \
                        patch.object(multi, "STATS", Path(root) / "stats.csv"):
                    self.assertEqual(optimizer.optimize("normal", 1, "2026-12-21"), (True, False))
                    self.assertFalse(multi.STATS.exists())
                optimizer.check_all.assert_called_once()
                self.assertEqual(optimizer.switch.call_args.args[0], "a")
                self.assertEqual(optimizer.reserves, ["b", "c"])
                self.assertEqual(any("SPEED_PROVIDER_PRIORITY:" in call.args[0] for call in log.call_args_list),
                                 raw == "premier:bad")
                meta = (Path(root) / "speed-cache.meta").read_text()
                self.assertIn(f"speed_policy={policy}\n", meta)
                self.assertIn("speed_by_provider=PremierVPN: 1, Xeovo: 2\n", meta)
                self.assertIn("PremierVPN: GOOD 0, RESERVE 0, SLOW 0, UNMEASURED 1", meta)
                self.assertIn("Xeovo: GOOD 1, RESERVE 1, SLOW 0, UNMEASURED 0", meta)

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

    def test_nightly_stats_preserve_legacy_and_extended_schema(self):
        with TemporaryDirectory() as root, patch.object(multi, "STATS", Path(root) / "stats.csv"):
            multi.write_stats("old", [SPEC], {}, {}, {})
            with multi.STATS.open(newline="") as stream:
                header, *old_rows = list(csv.reader(stream))
            self.assertEqual(header, list(multi.STATS_HEADER))
            extended = [*header, "record_type", "cycle_id"]
            experimental = [""] * len(header) + ["EXPERIMENT", "cycle"]
            with multi.STATS.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(extended)
                writer.writerows([*row, "NIGHTLY", ""] for row in old_rows)
                writer.writerow(experimental)
            multi.write_stats("new", [SPEC], {}, {}, {})
            with multi.STATS.open(newline="") as stream:
                self.assertEqual(
                    list(csv.reader(stream)),
                    [extended, *[[*row, "NIGHTLY", ""] for row in old_rows], experimental,
                     *[["new", *row[1:], "NIGHTLY", ""] for row in old_rows]],
                )

    def test_nightly_details_switches_and_existing_experiment_share_schema(self):
        with TemporaryDirectory() as root, patch.object(multi, "STATS", Path(root) / "stats.csv"):
            first = providers.uri_record(SPEC, REALITY + "#Sweden")
            second = providers.uri_record(SPEC, CDN + "#CDN%20Iran")
            third = providers.uri_record(SPEC, REALITY.replace("example.com", "fail.example") + "#Failed")
            fourth = providers.uri_record(SPEC, REALITY.replace("example.com", "skip.example") + "#Unchecked")
            rows = [first, second, third, fourth]
            ids = [row["id"] for row in rows]
            optimizer = object.__new__(multi.Optimizer)
            optimizer.specs = [SPEC]
            optimizer.caches = {SPEC["id"]: {"records": rows, "total": len(rows)}}
            optimizer.refresh_report = {SPEC["id"]: ("ok", "fresh")}
            optimizer.cycle_id = "night-test"
            optimizer.excluded_profiles = {ids[1]}
            inventory = providers.inventory([SPEC], optimizer.caches)
            optimizer.pool = {identity: items[0] for identity, items in inventory.items() if identity != ids[1]}
            optimizer.reserves = []
            optimizer.members = {}
            optimizer.config = {"PROXY_URL": "loopback"}
            optimizer.historical_stats = True
            results = {ids[0]: {"ok": True, "delay": 25, "speed": 6},
                       ids[2]: {"ok": False, "delay": 0, "speed": None, "trace_error": "trace_curl_28"},
                       ids[3]: None}
            samples = {ids[0]: {"resource": "CLOUDFLARE", "transfer": "partial", "bytes_received": 1000,
                                "curl_exit": 28, "speed_error": "partial_timeout"}}
            old_header = multi.STATS_HEADER + multi.EXPERIMENT_FIELDS
            with multi.STATS.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(old_header)
                for kind in ("NIGHTLY", "EXPERIMENT", "EXPERIMENT_DIRECT"):
                    writer.writerow([kind if field == "record_type" else "previous" if field == "timestamp"
                                     else "" for field in old_header])
            with patch.object(multi, "excluded_names", return_value=[]):
                optimizer.write_night_stats(1, results, samples, [ids[0]], 0, [ids[0]], ids[0], 10)
                optimizer.write_night_stats(1, results, samples, [ids[0]], 0, [ids[0]], None, 11)
            optimizer.api = Mock()
            active, candidate = optimizer.pool[ids[0]]["name"], optimizer.pool[ids[2]]["name"]
            optimizer.api.current.side_effect = [multi.server_id(candidate), multi.server_id(candidate),
                                                 multi.server_id(active)]
            with patch.object(multi, "trace", side_effect=[(True, 15), (False, 0)]):
                self.assertTrue(optimizer.switch(candidate, active, "WATCHDOG", "active_trace_failed"))
                self.assertFalse(optimizer.switch(candidate, active, "TELEGRAM", "manual_cached_switch"))
                self.assertTrue(optimizer.switch(active, active, "NIGHTLY", "nightly"))
            with multi.STATS.open(newline="") as stream:
                reader = csv.DictReader(stream)
                self.assertEqual(tuple(reader.fieldnames), multi.HISTORY_HEADER)
                records = list(reader)
            self.assertEqual([row["record_type"] for row in records[:3]],
                             ["NIGHTLY", "EXPERIMENT", "EXPERIMENT_DIRECT"])
            details = {row["profile_id"]: row for row in records
                       if row["record_type"] == "NIGHTLY_DETAIL" and row["event"] == "SUCCESS"}
            self.assertEqual(len(details), 4)
            self.assertEqual([details[key]["profile_status"] for key in ids],
                             ["checked", "excluded", "checked", "unchecked"])
            self.assertEqual((details[ids[0]]["role"], details[ids[0]]["speed_queue"],
                              details[ids[0]]["bytes_received"]), ("ACTIVE", "1", "1000"))
            self.assertEqual(details[ids[2]]["error"], "trace_curl_28")
            self.assertEqual(details[ids[3]]["mbps"], "")
            self.assertTrue(all(not row["role"] for row in records if row["event"] == "FAILED"))
            self.assertEqual([(row["switch_initiator"], row["switch_result"], row["error"])
                              for row in records if row["record_type"] == "SWITCH"],
                             [("WATCHDOG", "SUCCESS", ""), ("TELEGRAM", "FAILED", "trace_failed")])
            for aggregates in (row for row in records if row["source"] == "TOTAL"):
                self.assertEqual((aggregates["speed_selected"], aggregates["speed_limit"],
                                  aggregates["payload_bytes"]), ("1", "0", "1000"))
            self.assertNotIn(UUID, multi.STATS.read_text())
            self.assertNotIn(PUBLIC, multi.STATS.read_text())
            before = multi.STATS.read_bytes()
            optimizer.historical_stats = False
            optimizer.record_switch(active, candidate, "NIGHTLY", "nightly", "")
            self.assertEqual(multi.STATS.read_bytes(), before)

    def test_long_night_yields_to_watchdog_only_after_two_failed_checks(self):
        optimizer = object.__new__(multi.Optimizer)
        optimizer.config = {"PROXY_URL": "loopback"}
        with patch.object(multi.time, "monotonic", side_effect=[0, 10, 70]), \
                patch.object(multi.time, "sleep"), patch.object(multi, "log"), \
                patch.object(multi, "trace", return_value=(False, 0)) as trace:
            checkpoint = optimizer.work_checkpoint()
            checkpoint()
            trace.assert_not_called()
            with self.assertRaisesRegex(RuntimeError, "work VPN failed"):
                checkpoint()
            self.assertEqual(trace.call_count, 2)

    def test_unlimited_is_only_used_in_full_optimization(self):
        names = [str(index) for index in range(20)]
        for mode in ("normal", "--recheck"):
            with self.subTest(mode=mode):
                optimizer = object.__new__(multi.Optimizer)
                optimizer.config = {"SPEED_TEST_LIMIT": "0"}
                optimizer.specs = [SPEC]
                optimizer.caches = {}
                optimizer.pool = {name: {"name": name, "provider": "PremierVPN", "providers": ["PremierVPN"]}
                                  for name in names}
                optimizer.api = Mock()
                optimizer.api.current.return_value = "norigin"
                optimizer.history = {name: {"ok": True} for name in names}
                optimizer.reserves = []
                optimizer.state = {}
                optimizer.refresh_report = {}
                optimizer.historical_stats = True
                optimizer.diagnostic_logging = False
                optimizer.refresh = Mock()
                optimizer.load_pool = Mock()
                optimizer.restore_test = nullcontext
                optimizer.switch = Mock(return_value=True)
                optimizer.remember = Mock()
                optimizer.save = Mock()
                optimizer.write_report = Mock()
                optimizer.write_night_stats = Mock()
                optimizer.check = Mock(side_effect=lambda name, slot, capture=False: {
                    "ok": name != "19", "delay": int(name) + 1, "speed": None})
                optimizer.slots = [0, 1, 2, 3]
                optimizer.measure_speed = Mock()
                with patch.object(multi, "log"):
                    self.assertEqual(optimizer.optimize(mode, 1, "2026-12-30"), (True, False))
                full = mode == "normal"
                self.assertEqual(optimizer.check.call_count, 20 if full else 12)
                self.assertEqual(len(optimizer.measure_speed.call_args.args[0]), 19 if full else 12)
                self.assertEqual(optimizer.write_night_stats.call_count, int(full))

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

    def test_retired_source_keeps_referenced_members_outside_candidate_pool(self):
        retired = {**SPEC, "id": "retired", "prefix": "OLD"}
        other = {**SPEC, "id": "other", "prefix": "OTHER"}
        config = {"PROVIDER": "legacy", "TEST_PROXY_URL": "http://127.0.0.1:17891", "TEST_SELECTOR": "TEST"}
        row = providers.parse_feed(SPEC, base64.b64encode(CDN.encode()))["records"][0]
        active, reserve, unused = (providers.local_name(retired, key) for key in ("active", "reserve", "unused"))
        record = {"label": "Former", "provider": "PremierVPN", "id": "old", "protocol": "vless"}
        current = providers.local_name(SPEC, row["id"])
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(providers, "SOURCE_DIR", root), patch.object(multi, "HISTORY", root / "state"), \
                    patch.object(multi, "MEMBERS", root / "members"), patch.object(multi, "excluded_names", return_value=[]):
                optimizer = multi.Optimizer(config, [SPEC, other])
                optimizer.caches[SPEC["id"]] = {"records": [row]}
                optimizer.api = Mock()
                optimizer.api.provider.side_effect = lambda tag=None: (
                    {current: "Vless"} if tag == providers.provider_tag(SPEC) else {})
                optimizer.api.current.return_value = multi.server_id(active)
                optimizer.api.selector.return_value = {"all": [active, reserve, unused, current]}
                optimizer.members = dict.fromkeys((active, reserve, unused), record)
                optimizer.reserves.append(reserve)
                optimizer.history["old"] = {"ok": True}
                optimizer.load_pool()
        self.assertEqual(set(optimizer.members), {active, reserve, current})
        self.assertEqual(set(optimizer.pool), {row["id"]})
        self.assertEqual(optimizer.reserves, [reserve])
        self.assertEqual(optimizer.history, {"old": {"ok": True}})
        optimizer.api.select.assert_not_called()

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
        optimizer.load_pool = Mock()
        optimizer.state.update(last_refresh=600, nightly_attempt=700, last_search=800,
                               source_refresh={"other": {"last_success": 400}})
        optimizer.reserves.append(providers.local_name(other, old["records"][0]["id"]))
        saved_reserves = list(optimizer.reserves)
        def fetch(spec, *, allow_ech_fallback):
            self.assertFalse(allow_ech_fallback)
            if spec["id"] == other["id"]:
                raise providers.RefreshError("загрузка", "ошибка DNS", curl=6)
            return new
        with patch.object(multi, "fetch_feed", side_effect=fetch), patch.object(multi.time, "time", return_value=1000):
            optimizer.refresh(manual=True)
        data = providers.runtime_path(SPEC).read_bytes()
        self.assertEqual(set(multi.rendered_names(SPEC, data)), {prior, newer})
        self.assertEqual(optimizer.caches["other"], old)
        self.assertEqual(optimizer.refresh_report["other"], ("error", "cached"))
        optimizer.api.select.assert_not_called()
        optimizer.load_pool.assert_not_called()
        self.assertEqual(optimizer.reserves, saved_reserves)
        self.assertEqual([optimizer.state[field] for field in ("last_refresh", "nightly_attempt", "last_search")],
                         [600, 700, 800])
        self.assertEqual(optimizer.state["pending"], {new["records"][0]["id"]: 1})
        self.assertEqual(optimizer.state["source_refresh"]["other"], {"last_attempt": 1000, "last_success": 400})
        self.assertIn("curl 6", optimizer.refresh_details["other"])
        self.assertIn("10 мин", optimizer.refresh_details["other"])

    def test_refresh_single_source_without_history_keeps_identical_cache(self):
        spec = {**SPEC, "format": "base64-uri", "url": "https://home.example/feed/private"}
        fresh = providers.parse_feed(spec, base64.b64encode((REALITY + "#Current").encode()))
        config = {"PROVIDER": "legacy", "TEST_PROXY_URL": "http://127.0.0.1:17891", "TEST_SELECTOR": "TEST",
                  "HISTORICAL_STATS": "0", "DIAGNOSTIC_LOGGING": "0"}
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(providers, "SOURCE_DIR", root), patch.object(providers, "RUNTIME", root), \
                    patch.object(multi, "SOURCE_DIR", root), patch.object(multi, "MEMBERS", root / "members"), \
                    patch.object(multi, "HISTORY", root / "history"), patch.object(multi, "log") as log, \
                    patch.object(multi, "fetch_feed", side_effect=lambda spec, **kwargs: dict(fresh)) as fetch:
                optimizer = multi.Optimizer(config, [spec])
                active = providers.local_name(spec, fresh["records"][0]["id"])
                optimizer.api = Mock()
                optimizer.api.current.return_value = multi.server_id(active)
                optimizer.api.provider.return_value = {active: "Vless"}
                optimizer.refresh(manual=True)
                cached = providers.cache_path(spec)
                original = cached.stat()
                optimizer.refresh(manual=True)
                self.assertEqual(cached.stat().st_ino, original.st_ino)
                self.assertEqual(cached.stat().st_mtime_ns, original.st_mtime_ns)
                self.assertNotIn("raw", providers.load_json(cached, {}))
                self.assertIn("получено профилей: 1", optimizer.refresh_details[spec["id"]])
                fetch.side_effect = ValueError(spec["url"])
                optimizer.refresh(manual=True)
                self.assertIn("ValueError", optimizer.refresh_details[spec["id"]])
                self.assertNotIn("private", optimizer.refresh_details[spec["id"]])
                self.assertNotIn("private", str(log.call_args))
                self.assertEqual(optimizer.api.reload_provider.call_count, 1)
                self.assertFalse((root / "provider-stats.csv").exists())

    def test_curl_and_content_diagnostics_use_fixed_reasons(self):
        for curl_code, metadata, marker in ((6, b"000", "DNS"), (7, b"000", "соединение"),
                                            (22, b"503", "HTTP 503"), (28, b"000", "ожидания"),
                                            (35, b"000", "TLS"), (60, b"000", "сертификата")):
            response = subprocess.CompletedProcess([], curl_code, stdout=metadata + b"\n", stderr=SPEC["url"])
            with patch.object(providers.subprocess, "run", return_value=response):
                with self.assertRaises(providers.RefreshError) as failed:
                    multi.fetch_feed(SPEC)
                self.assertIn(marker, str(failed.exception))
                self.assertIn(f"curl {curl_code}", str(failed.exception))
                self.assertNotIn(SPEC["url"], str(failed.exception))
        for response, marker in ((b"Subscription unavailable", "Relay"),
                                 (b"secret!", "разбор"), (b"d29yZA==", "нет допустимых профилей")):
            with patch.object(multi, "download", return_value=response):
                with self.assertRaisesRegex(providers.RefreshError, marker + ".*HTTP 200") as failed:
                    multi.fetch_feed(SPEC)
                self.assertNotIn("secret!", str(failed.exception))

    def test_versions_check_installed_binaries_and_only_stable_versions(self):
        self.assertGreater(versions.version_tuple("2.10"), versions.version_tuple("2.9"))
        self.assertEqual(versions.version_tuple("2.1"), versions.version_tuple("2.1.0"))
        with patch.object(versions, "run", side_effect=[
            b"\x1b[93mXKeen 2.1 Stable\x1b[0m",
            b'{"draft":false,"prerelease":false,"tag_name":"2.10"}',
            b"Mihomo Meta v1.19.34 linux arm64",
            b'{"draft":false,"prerelease":true,"tag_name":"v1.20.0"}',
        ]) as run:
            self.assertEqual(versions.check_versions().splitlines(),
                             ["XKeen 2.1 → 2.10", "Mihomo 1.19.34 — не удалось проверить стабильный релиз"])
        self.assertEqual(run.call_count, 4)
        self.assertTrue(all(call.args[0][-1].endswith("/releases/latest")
                            for call in run.call_args_list[1::2]))

    def test_nightly_notifications_distinguish_cached_success_from_optimization_error(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(multi, "LOCKS", (root / "opt.lock", root / "watchdog.lock")), \
                    patch.object(multi, "STATE", root), patch.object(multi, "sources", return_value=[SPEC]), \
                    patch.object(multi, "load_config", return_value={"NIGHT_HOUR": "03"}), \
                    patch.object(multi, "date_context", return_value=("2026-12-12", "03", "MSK-3")), \
                    patch.object(multi, "Optimizer") as factory, patch.object(multi, "notify") as notify, \
                    patch.object(multi, "check_versions", return_value="XKeen — проверка недоступна") as check:
                optimizer = factory.return_value
                optimizer.state = {}
                optimizer.speed_summary = {}
                optimizer.refresh_report = {"expanded": ("error", "cached")}
                optimizer.refresh_details = {"expanded": "expanded — curl 6"}
                optimizer.optimize.side_effect = [(False, False), (True, False)]
                with patch.object(multi.time, "time", return_value=4000):
                    self.assertEqual(multi.main(["optimize"]), 1)
                self.assertEqual(notify.call_args.args[0], "--notify-nightly-error")
                self.assertIn("XKeen — проверка недоступна", notify.call_args.kwargs["details"])
                with patch.object(multi.time, "time", return_value=5000):
                    self.assertEqual(multi.main(["optimize"]), 0)
                self.assertEqual(notify.call_args.args[0], "--notify-nightly")
                self.assertIn("Использован кеш", notify.call_args.kwargs["details"])
                check.assert_called_once()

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
                {**shared, "node": None, "export_uri": providers.disable_cdn_ech(CDN + "&ech=config#CDN")},
            ]}
            catalog.write_multi(payload)
            contents = json.loads(catalog.CATALOG.read_bytes())
            self.assertEqual(len(contents["nodes"]), 3)
            self.assertEqual(contents["nodes"][2]["uri"], CDN + "#CDN")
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
        optimizer.switch.assert_called_once_with("[XEOVO] Reserve", "[PREMIER-M] Work",
                                                 "WATCHDOG", "active_trace_failed")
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
