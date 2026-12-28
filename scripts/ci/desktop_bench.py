"""Measure serial and paired desktop checkouts on a disposable test daemon."""

from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
from statistics import median
import sys
import tempfile
import threading
import time
from uuid import uuid4

from desktop_e2e import Husker, PAGE, cleanup, require, wait_state


def summarize(samples):
    ordered = sorted(samples)
    return {"count": len(ordered), "median_ms": median(ordered),
            "p95_ms": ordered[math.ceil(0.95 * len(ordered)) - 1], "samples_ms": samples}


def trial(pool, vm, page, barrier):
    husker = Husker()
    barrier.wait(timeout=30)
    start = time.monotonic()
    husker.desktop("new", vm, "--pool", pool, "--ttl", "5m")
    checkout = time.monotonic()
    status = husker.desktop("status", vm)
    require(status["running"] and (status["active_window"] or "").startswith("Husker ready"),
            f"{vm} was not ready at checkout")
    husker("cp", str(page), f"{vm}:/srv/bench.html", "--mode", "0644")
    opening = time.monotonic()
    husker.desktop("open", vm, "file:///srv/bench.html")
    opened = time.monotonic()
    state = wait_state(husker, vm, lambda s: True, "page did not open")
    ready = time.monotonic()
    husker.desktop("click", vm, state["left"] + 100, state["top"] + 60)
    husker.desktop("type", vm, vm)
    wait_state(husker, vm, lambda s: s["text"] == vm, "browser input differs")
    verified = time.monotonic()
    return {
        "checkout": round(1000 * (checkout - start)),
        "open": round(1000 * (opened - opening)),
        "open_to_ready": round(1000 * (ready - opening)),
        "through_input": round(1000 * (verified - start)),
    }


def batch(husker, pool, page, index, width):
    names = [f"{pool}-{index}-{i}" for i in range(width)]
    barrier = threading.Barrier(width)
    try:
        with ThreadPoolExecutor(max_workers=width) as workers:
            jobs = [workers.submit(trial, pool, vm, page, barrier) for vm in names]
            return [job.result() for job in jobs]
    finally:
        failures = cleanup(husker, names)
        require(not failures, f"cleanup failed: {failures}")


def main():
    if os.environ.get("HUSKER_RUN_DESKTOP_E2E") != "1":
        print("SKIPPED: set HUSKER_RUN_DESKTOP_E2E=1, HUSKER_DESKTOP_E2E_URL and HUSKER_DESKTOP_E2E_IMAGE")
        return
    husker = Husker()
    pool = "bench-" + uuid4().hex
    results = {1: [], 2: []}
    husker.desktop("warm", pool, "--image", os.environ["HUSKER_DESKTOP_E2E_IMAGE"],
                   "--memory", 1536, "--size", "1024x768")
    try:
        with tempfile.TemporaryDirectory() as folder:
            page = Path(folder) / "page.html"
            page.write_text(PAGE, encoding="utf-8")
            # Interleave two serial checkouts and one pair for equal sample sizes.
            for index in range(10):
                for slot, width in enumerate((1, 2, 1)):
                    samples = batch(husker, pool, page, index * 3 + slot, width)
                    results[width].extend(samples)
                print(f"completed round {index + 1}/10", file=sys.stderr, flush=True)
    finally:
        husker("pool", "delete", pool, "--yes")
    report = {"warm_ms": husker.timings["desktop warm"][0]}
    for width, rows in results.items():
        report[f"concurrency_{width}"] = {
            metric: summarize([row[metric] for row in rows])
            for metric in ("checkout", "open", "open_to_ready", "through_input")
        }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
