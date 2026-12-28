"""Local checks for the gated browser workflow and its timing report."""

import json
import os
from subprocess import CompletedProcess
from threading import Barrier
import unittest
from unittest.mock import Mock, patch

import desktop_bench
import desktop_e2e


class DesktopBenchTests(unittest.TestCase):
    @patch.dict(os.environ, HUSKER_DESKTOP_E2E_URL="http://127.0.0.1:7777")
    def test_trial_separates_open_from_readiness_and_verified_input(self):
        # Each CLI call advances the clock. Upload and click bracket the two
        # intervals, and input is only complete after reading the title back.
        now = 0
        calls = iter([
            (1, {}), (2, {"running": True, "active_window": "Husker ready"}),
            (3, {}), (4, {}), (5, {"active_window": '<<{"left":0,"top":0}>>'}),
            (6, {}), (7, {}), (8, {"active_window": '<<{"text":"vm"}>>'}),
        ])

        def run(args, **kwargs):
            nonlocal now
            seconds, response = next(calls)
            now += seconds
            return CompletedProcess(args, 0, json.dumps(response), "")

        with patch("subprocess.run", side_effect=run), patch("time.monotonic", lambda: now):
            sample = desktop_bench.trial("pool", "vm", "page.html", Barrier(1))
        self.assertEqual(sample, {"checkout": 1000, "open": 4000, "open_to_ready": 9000,
                                  "through_input": 36000})

    def test_p95_uses_nearest_rank_and_preserves_input_order(self):
        samples = list(range(20, 0, -1))
        report = desktop_bench.summarize(samples)
        self.assertEqual(report["count"], 20)
        self.assertEqual(report["median_ms"], 10.5)
        self.assertEqual(report["p95_ms"], 19)
        self.assertEqual(report["samples_ms"][0], 20)

    @patch.dict(os.environ, HUSKER_RUN_DESKTOP_E2E="1", HUSKER_DESKTOP_E2E_IMAGE="test")
    def test_retained_vm_is_removed_if_desktop_start_fails(self):
        client = Mock(side_effect=RuntimeError("VM retained"))
        client.raw.return_value = CompletedProcess([], 0)
        with patch.object(desktop_e2e, "Husker", return_value=client):
            with self.assertRaisesRegex(RuntimeError, "VM retained"):
                desktop_e2e.main()
        vm = client.call_args.args[2]
        client.raw.assert_called_once_with("destroy", vm, "--yes")

    def test_worker_failure_cleans_both_names_even_if_one_vm_has_expired(self):
        client = Mock()
        missing = CompletedProcess([], 1, stderr='{"error":{"kind":"not_found"}}')
        client.raw.side_effect = [missing, CompletedProcess([], 0)]
        with patch.object(desktop_bench, "trial", side_effect=RuntimeError("trial failed")):
            with self.assertRaisesRegex(RuntimeError, "trial failed"):
                desktop_bench.batch(client, "pool", None, 4, 2)
        self.assertEqual({call.args[1] for call in client.raw.call_args_list},
                         {"pool-4-0", "pool-4-1"})
