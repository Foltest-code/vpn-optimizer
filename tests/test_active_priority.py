"""Selector policy tests. No network or persistent state."""
from contextlib import nullcontext
import csv
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib/vpn-optimizer"))
import multi


class ActivePriorityTests(unittest.TestCase):
    def setUp(self):
        opt = self.opt = object.__new__(multi.Optimizer)
        opt.specs = [{"provider": "PremierVPN"}, {"provider": "Xeovo"}]
        opt.active_priority = multi.active_provider_priority('"premier,xeovo"', opt.specs)
        opt.historical_stats = opt.diagnostic_logging = False
        opt.config = {"PROXY_URL": "work", "SPEED_TEST_LIMIT": "0"}
        opt.slots = [("a", "1"), ("b", "2")]
        opt.pool, opt.members, opt.history = {}, {}, {}
        opt.reserves, opt.state = ["x2", "p2", "p1"], {"last_search": 0}
        for name, speed in (("x1", 65), ("x2", 53), ("p1", 23), ("p2", 8),
                            ("p3", 7.99), ("p4", None), ("p5", 21)):
            provider = "Xeovo" if name.startswith("x") else "PremierVPN"
            opt.pool[name] = dict(name=name, id=name, provider=provider, providers=[provider])
            opt.members[name] = opt.pool[name]
            opt.history[name] = dict(ok=True, speed=speed, delay=1, at=1)
        opt.refresh = opt.load_pool = opt.save = Mock()
        opt.write_report = Mock()
        opt.night_metrics = Mock()
        opt.restore_test = nullcontext
        opt.check = Mock(side_effect=lambda name, slot: dict(ok=True, speed=None, at=2, delay=1))
        opt.api = Mock()
        opt.api.current.return_value = "nx1"
        opt.switch = Mock(return_value=True)
        self.nightly_reader = multi.last_nightly_speeds
        patcher = patch.object(multi, "last_nightly_speeds", return_value={
            name: dict(outcome) for name, outcome in opt.history.items()
            if multi.category(outcome["speed"]) in ("GOOD", "RESERVE")
        })
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = patch.object(multi, "excluded_names", return_value=[])
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_parser(self):
        self.assertEqual(self.opt.active_priority, ("PremierVPN", "Xeovo"))
        with patch.object(multi, "log"):
            for raw in (None, '', '""', "bad", "premier,PremierVPN", "xeovo,"):
                self.assertEqual(multi.active_provider_priority(raw, self.opt.specs), ())

    def test_activation_checks_test_and_restores_work_on_failure(self):
        opt = self.opt
        opt.switch = multi.Optimizer.switch.__get__(opt)
        opt.api.select.side_effect = lambda value: setattr(opt.api.current, "return_value", value)
        opt.record_switch = Mock()
        with patch.object(multi, "trace", return_value=(True, 1)), \
                patch.object(multi, "deep_check", side_effect=[False, True]):
            self.assertEqual(opt.preferred_now("x1"), 0)
        self.assertEqual([c.args[0] for c in opt.api.select.call_args_list], ["np1", "nx1", "np5"])
        self.assertEqual(opt.record_switch.call_count, 2)

    def test_interruption_restores_previous_work_selection(self):
        opt = self.opt
        opt.switch = multi.Optimizer.switch.__get__(opt)
        opt.api.select.side_effect = lambda value: setattr(opt.api.current, "return_value", value)
        opt.record_switch = Mock()
        with patch.object(multi, "trace", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                opt.switch("p1", "x1", "OPTIMIZER", "activate_priority", verify_data=True)
        self.assertEqual(opt.api.current(), "nx1")

    def test_activation_uses_nightly_order_even_when_daytime_history_changes(self):
        self.opt.history["p1"].update(ok=False, speed=None)
        self.opt.history["p2"]["speed"] = 100
        self.assertEqual(self.opt.preferred_now("x1"), 0)
        self.assertEqual(self.opt.switch.call_args.args[0], "p1")

    def test_latest_successful_night_is_used_even_after_failed_cycle(self):
        fields = ("record_type", "event", "cycle_id", "trace_result", "speed_category",
                  "profile_id", "mbps", "trace_ms")
        with TemporaryDirectory() as directory:
            stats = Path(directory) / "provider-stats.csv"
            with stats.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(fields)
                writer.writerows([
                    ("NIGHTLY_DETAIL", "SUCCESS", "night-1", "pass", "GOOD", "p1", 99, 5),
                    ("NIGHTLY_DETAIL", "SUCCESS", "night-2", "pass", "RESERVE", "p2", 16.3, 10),
                    ("NIGHTLY_DETAIL", "FAILED", "night-3", "pass", "GOOD", "p3", 45, 6),
                    ("EXPERIMENT", "", "exp", "pass", "GOOD", "p5", 70, 8),
                ])
            with patch.object(multi, "STATS", stats):
                self.assertEqual(self.nightly_reader(), {"p2": {"speed": 16.3, "delay": 10}})

    def test_no_live_candidate_keeps_work_without_slow(self):
        opt = self.opt
        opt.check.side_effect = lambda *a: {"ok": False}
        self.assertEqual(opt.preferred_now("x1"), 3)
        self.assertEqual([c.args[0] for c in opt.check.call_args_list], ["p1", "p5", "p2"])
        opt.switch.assert_not_called()

    def test_first_activation_keeps_three_reserves(self):
        self.assertEqual(self.opt.preferred_now("x1"), 0)
        self.assertEqual(self.opt.reserves, ["x2", "p2", "x1"])

    def test_current_preferred_stays_when_slow(self):
        self.opt.api.current.return_value = "np3"
        with patch.object(multi, "trace", return_value=(True, 1)):
            self.assertEqual(self.opt.preferred_now("p3"), 0)
        self.opt.switch.assert_not_called()

    def nightly(self, current, expected):
        opt = self.opt
        opt.api.current.return_value = multi.server_id(current)
        opt.check_all = lambda output, checkpoint: output.update({k: dict(v) for k, v in opt.history.items()})
        opt.measure_speed = Mock()
        with patch.object(multi, "log"), patch.object(multi, "trace", return_value=(True, 91)):
            self.assertTrue(opt.optimize("normal", 1, "2026-12-31")[0])
        self.assertEqual(opt.switch.call_args.args[0], expected)
        self.assertEqual(opt.write_report.call_args.args[0][0], "x1")
        self.assertEqual(len(opt.reserves), 3)

    def test_night_selects_premier_without_changing_ranks(self):
        self.nightly("x1", "p1")

    def test_night_retains_slow_premier(self):
        self.nightly("p3", "p3")

    def test_night_rechecks_failed_test_on_live_session(self):
        self.opt.history["p4"]["ok"] = False
        with patch.object(multi, "trace", return_value=(True, 91)):
            self.nightly("p4", "p4")

    def test_night_does_not_keep_preferred_when_actual_work_trace_fails(self):
        opt = self.opt
        opt.api.current.return_value = "np1"
        opt.check_all = lambda output, checkpoint: output.update({k: dict(v) for k, v in opt.history.items()})
        opt.measure_speed = Mock()
        with patch.object(multi, "log"), patch.object(multi, "trace", return_value=(False, 0)):
            self.assertTrue(opt.optimize("normal", 1, "2026-12-31")[0])
        self.assertEqual(opt.switch.call_args.args[0], "p5")

    def test_xeovo_before_slow_premier(self):
        for name in ("p1", "p2", "p5"):
            self.opt.history[name]["speed"] = None
        self.nightly("x2", "x1")

    @patch.object(multi, "notify")
    def test_failure_checks_beyond_reserves_and_avoids_bounce(self, notify):
        opt = self.opt
        with patch.object(multi, "log"):
            self.assertTrue(opt.refill("p1", False, emergency=True))
            self.assertEqual(opt.switch.call_args.args[0], "p5")
            self.assertTrue(opt.refill("p5", False, emergency=True))
            self.assertEqual(opt.switch.call_args.args[0], "p2")
            self.assertTrue(opt.refill("p2", False, emergency=True))
            self.assertEqual(opt.switch.call_args.args[0], "x1")
            opt.switch.reset_mock()
            self.assertTrue(opt.refill("x1", True))
            opt.switch.assert_not_called()

    @patch.object(multi, "notify")
    def test_failed_tests_leave_only_xeovo(self, notify):
        opt = self.opt
        opt.check.side_effect = lambda name, slot: dict(ok=name.startswith("x"), at=2, delay=1)
        self.assertTrue(opt.refill("p1", False, emergency=True))
        self.assertEqual(opt.switch.call_args.args[0], "x1")

    @patch.object(multi, "notify")
    def test_failed_profiles_are_not_selected_again_on_emergency(self, notify):
        opt = self.opt
        opt.state["priority_failed"] = ["p1", "p2", "p5", "x1", "x2"]
        opt.reserves = ["p1", "p5", "x1"]
        self.assertTrue(opt.refill("x2", False, emergency=True))
        self.assertEqual(opt.switch.call_args.args[0], "p3")
        self.assertTrue({"p1", "p2", "p5", "x1", "x2"}.isdisjoint(
            call.args[0] for call in opt.check.call_args_list))
