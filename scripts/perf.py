"""Small, bounded load test: the same synthetic upload at concurrency 1 and 5.

    backend/.venv/bin/python scripts/perf.py --base-url http://localhost:8000
    backend/.venv/bin/python scripts/perf.py --base-url "$ALB_URL" --requests 50   # AWS: only in an approved window

Reports sample size, throughput, p50/p95/max latency, errors and history_saved failures. With
--container it also samples `docker stats` CPU/memory for a local container while load runs.
Load is deliberately small (default 50 requests per run). This is a measurement, not a stress test.
"""

from __future__ import annotations

import argparse
import shutil
import statistics
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx

SAMPLE = Path(__file__).resolve().parents[1] / "samples" / "high-risk.txt"


def one_request(client: httpx.Client, base: str, payload: bytes) -> tuple[float, int, bool]:
    start = time.perf_counter()
    try:
        r = client.post(f"{base}/api/scans", files={"file": ("high-risk.txt", payload, "text/plain")})
        elapsed = time.perf_counter() - start
        saved = r.status_code == 200 and r.json().get("history_saved") is True
        return elapsed, r.status_code, saved
    except httpx.HTTPError:
        return time.perf_counter() - start, 0, False


def pct(values: list[float], q: float) -> float:
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(q * (len(ordered) - 1))))
    return ordered[index]


def sample_docker(container: str, stop: threading.Event, out: list[str]) -> None:
    while not stop.is_set():
        try:
            line = subprocess.run(  # noqa: S603
                ["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}} {{.MemUsage}}", container],  # noqa: S607
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout.strip()
            if line:
                out.append(line)
        except (OSError, subprocess.TimeoutExpired):
            return


def run(base: str, concurrency: int, total: int, container: str | None) -> dict:
    payload = SAMPLE.read_bytes()
    stats: list[str] = []
    stop = threading.Event()
    sampler = None
    if container and shutil.which("docker"):
        sampler = threading.Thread(target=sample_docker, args=(container, stop, stats), daemon=True)
        sampler.start()
    limits = httpx.Limits(max_connections=concurrency, max_keepalive_connections=concurrency)
    with httpx.Client(timeout=30, limits=limits) as client, ThreadPoolExecutor(concurrency) as pool:
        started = time.perf_counter()
        results = list(pool.map(lambda _: one_request(client, base, payload), range(total)))
        wall = time.perf_counter() - started
    stop.set()
    if sampler:
        sampler.join(timeout=12)
    latencies = [r[0] * 1000 for r in results]
    errors = sum(1 for r in results if r[1] != 200)
    unsaved = sum(1 for r in results if r[1] == 200 and not r[2])
    return {
        "concurrency": concurrency,
        "requests": total,
        "wall_s": round(wall, 2),
        "throughput_rps": round(total / wall, 1),
        "p50_ms": round(statistics.median(latencies), 1),
        "p95_ms": round(pct(latencies, 0.95), 1),
        "max_ms": round(max(latencies), 1),
        "errors": errors,
        "unsaved": unsaved,
        "docker_stats": stats[-3:],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base-url", default="http://localhost:8000")
    parser.add_argument("--requests", type=int, default=50, help="requests per run (max 200)")
    parser.add_argument("--concurrency", type=int, nargs="+", default=[1, 5])
    parser.add_argument("--container", default="phishing-detector-app-1", help="local container to sample, or ''")
    args = parser.parse_args()
    total = max(1, min(args.requests, 200))
    base = args.base_url.rstrip("/")
    print(f"target={base} sample={SAMPLE.name} requests_per_run={total} reputation=off (server setting)")
    with httpx.Client(timeout=10) as warm:  # one warm-up request so the first run is not penalized
        warm.get(f"{base}/health")
    for concurrency in args.concurrency:
        print(run(base, max(1, min(concurrency, 20)), total, args.container or None))


if __name__ == "__main__":
    main()
