"""Controls for the isolated Linux snapshot benchmark."""

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_only_the_expected_descriptor_can_advance_the_event_ring(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = Path(directory) / "memory"
            paths = [
                memory,
                memory.parent / "reference/memory",
                memory.parent / "control/memory",
            ]
            buf = bytearray(PAGE)
            struct.pack_into("<HHH", buf, 130, 2, 1, 0)
            for i in range(2):
                struct.pack_into("<QIHH", buf, i * 16, 512 + 4 * i, 4, 2, 0)
            states = []
            for n, path in enumerate(paths):
                path.parent.mkdir(exist_ok=True)
                if n:
                    struct.pack_into("<H", buf, 258, n)
                    struct.pack_into("<II", buf, 260 + (n - 1) * 8, 2 - n, 4)
                path.write_bytes(buf)
                queue = f"""QueueState {{
                    size: 2, ready: true, desc_table: 0, avail_ring: 128,
                    used_ring: 256, next_avail: {n}, next_used: {n},
                }},"""
                states.append(
                    "vsock_device: Some( device_type: Vsock, queues: ["
                    + queue * 3
                    + "]"
                )
            with patch("pool_bench.subprocess.check_output", side_effect=states * 5):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    compare_memory(memory)
                row = json.loads(out.getvalue())
                self.assertFalse(row["byte_identical"])
                self.assertEqual(row["diff_vs_full"], [258, 260, 264])
                with memory.open("r+b") as file:
                    file.seek(300)
                    file.write(b"x")
                    file.flush()
                    with self.assertRaisesRegex(RuntimeError, "unexplained"):
                        compare_memory(memory)
                    file.seek(300)
                    file.write(bytes(1))
                # Corruption in the Diff must not disappear under a predicted
                # write to the unused slot or its zero-initialized payload.
                for location in (260, 516):
                    with memory.open("r+b") as file:
                        file.seek(location)
                        file.write(b"x")
                        file.flush()
                        with self.assertRaisesRegex(RuntimeError, "nonzero"):
                            compare_memory(memory)
                        file.seek(location)
                        file.write(bytes(1))
                with paths[1].open("r+b") as file:
                    file.seek(260)
                    file.write(b"\x02")
                with self.assertRaises(RuntimeError):
                    compare_memory(memory)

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
