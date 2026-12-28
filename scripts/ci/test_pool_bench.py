"""Controls for the isolated Linux snapshot benchmark."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

from pool_bench import (
    PAGE,
    check_hints,
    compare_memory,
    condition,
    fields,
    paired,
    ranges,
    resident,
)


class PoolBenchTests(unittest.TestCase):
    def test_hints_merge_only_adjacent_pages_and_respect_budget(self):
        self.assertEqual(
            ranges(bytes([0, 1, 3, 0, 1, 1]), 3 * PAGE),
            [[PAGE, 2 * PAGE], [4 * PAGE, PAGE]],
        )
        with self.assertRaises(RuntimeError):
            ranges(bytes([0, 0, 0]))

    def test_comparison_reports_motion_and_rejects_unrelated_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = Path(directory) / "memory"
            first = memory.parent / "reference/memory"
            second = memory.parent / "control/memory"
            for path in (memory, first, second):
                path.parent.mkdir(exist_ok=True)
                path.write_bytes(bytes(PAGE * 2))
            with contextlib.redirect_stdout(io.StringIO()) as out:
                compare_memory(memory)
                first.write_bytes(b"a" + bytes(PAGE * 2 - 1))
                compare_memory(memory)
                memory.write_bytes(bytes(PAGE) + b"x" + bytes(PAGE - 1))
                with self.assertRaises(RuntimeError):
                    compare_memory(memory)
            rows = [json.loads(line) for line in out.getvalue().splitlines()]
            self.assertTrue(rows[0]["byte_identical"])
            self.assertFalse(rows[1]["byte_identical"])
            self.assertEqual(rows[1]["full_vs_full"], [0])

    def test_trial_order_is_balanced(self):
        pairs = [paired(("Full", "Diff"), index) for index in range(4)]
        self.assertEqual([p[0] for p in pairs], ["Full", "Diff", "Full", "Diff"])

    def test_metrics_require_one_exact_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "daemon.log"
            log.write_text('snapshot phases id=a1 kind="Diff" capture_us=7\n')
            with self.assertRaises(RuntimeError):
                fields(log, "snapshot phases", "id", "a")
            self.assertEqual(fields(log, "snapshot phases", "id", "a1")["kind"], "Diff")
            log.write_text(log.read_text() * 2)
            with self.assertRaises(RuntimeError):
                fields(log, "snapshot phases", "id", "a1")

    @unittest.skipUnless(sys.platform == "linux", "requires file-backed Linux cache")
    def test_cache_control_is_local_and_preserves_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot"
            content = bytes([23]) * (128 * PAGE)
            path.write_bytes(content)
            with path.open("rb") as file:
                condition(file, True)
                hints = ranges(resident(file))
                self.assertEqual(sum(length for _, length in hints), len(content))
                self.assertLessEqual(max(length for _, length in hints), 128 << 10)
                check_hints(file, hints)
                condition(file, False)
                self.assertFalse(any(resident(file)))
            self.assertEqual(path.read_bytes(), content)
