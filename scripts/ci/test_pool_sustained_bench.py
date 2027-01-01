import unittest
from unittest.mock import Mock, call, patch
from urllib.error import HTTPError

from pool_sustained_bench import COUNTERS, batch, counters, execute, trial_pool


class SustainedTrials(unittest.TestCase):
    def test_lost_create_reply_cleans_up_but_conflict_does_not(self):
        spec = {"name": "new"}
        api = Mock(side_effect=[TimeoutError(), None])
        with self.assertRaises(TimeoutError), trial_pool(api, spec):
            self.fail("unexpected pool")
        self.assertEqual(
            api.call_args_list,
            [call("POST", "pools", spec), call("DELETE", "pools/new")],
        )
        conflict = HTTPError("pools", 409, "conflict", {}, None)
        self.addCleanup(conflict.close)
        api = Mock(side_effect=conflict)
        with self.assertRaises(HTTPError), trial_pool(api, spec):
            self.fail("unexpected pool")
        api.assert_called_once_with("POST", "pools", spec)

    def test_require_exact_complete_per_vm_scrape(self):
        lines = ["husker_vm_memory_scrape_success 1"]
        for key in COUNTERS:
            value = 512 << 20 if key == "memory_configured" else 0
            lines.extend(
                [f'husker_vm_{key}_bytes{{vm_id="{vm}"}} {value}' for vm in ("a", "b")]
            )
        self.assertEqual(counters("\n".join(lines), "a")["vmm_pss_bytes"], 0)
        for bad in (
            lines[:-2],
            lines + lines[-2:],
            lines[:-2] + [lines[-2][:-1] + "NaN"],
        ):
            with self.assertRaises(ValueError):
                counters("\n".join(bad), "a")
        with self.assertRaises(RuntimeError):
            counters("\n".join(lines[1:]), "a")

    def test_missing_guest_counter_is_not_zero(self):
        def api(*args):
            return {"exit_code": 0, "stdout": "MemAvailable: 0 kB\n"}

        with self.assertRaises(KeyError):
            execute(api, {"name": "vm"}, "true")

    @patch("pool_sustained_bench.host_sample", return_value={})
    def test_failed_reply_cleans_up_every_successful_checkout_by_id(self, _sample):
        created, deleted = [], []

        def api(method, path, body=None):
            if path.endswith("/checkout-restricted"):
                name = body["vm_name"]
                self.assertEqual(body["expected_template_vm_id"], "template")
                created.append(f"vms/{name}/generation/{name}-id")
                return {"id": name + "-id", "name": name}
            if method == "DELETE":
                deleted.append(path)
                return
            self.assertTrue(path.endswith("/exec"))
            return {"exit_code": 1}

        with self.assertRaisesRegex(RuntimeError, "workload failed"):
            batch(api, {"name": "pool", "template_vm_id": "template"}, 2)
        self.assertEqual(len(created), 2)
        self.assertCountEqual(deleted, created)
