"""Shape of ML-DSA verification cost, as input for CAP-0087 calibration.

CAP-0087 models verification (cost types VerifyMlDsa{44,65,87}Sig) as linear
in the length of message plus context, with constant key and signature
decoding. This script times verification on the Rust backend over message
lengths from 0 to 64 KiB, fits time = fixed + per_byte * n by least squares
and reports the fit per parameter set.

The absolute numbers depend on the machine; the shape (fixed part, slope,
R^2 of the linear fit, ratios between levels) is what carries over.

Usage: python -m cap87.costs [--reps N] [--out results/costs.json]
"""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import time
from pathlib import Path

from .backends import BACKENDS, keygen_and_sign
from .spec import PARAMS

LENGTHS = [0, 256, 1024, 4096, 8192, 16384, 32768, 65536]


def _fit(xs: list[float], ys: list[float]) -> tuple[float, float, float]:
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    b = sxy / sxx
    a = my - b * mx
    ss_res = sum((y - (a + b * x)) ** 2 for x, y in zip(xs, ys, strict=True))
    ss_tot = sum((y - my) ** 2 for y in ys)
    return a, b, 1 - ss_res / ss_tot if ss_tot else 1.0


def measure(reps: int = 200, backend: str = "pqcrypto") -> dict:
    verify = BACKENDS[backend]
    out = {"backend": backend, "machine": platform.machine(), "reps": reps, "levels": {}}
    for level in PARAMS:
        xs, ys, points = [], [], []
        for n in LENGTHS:
            msg = bytes(n)
            pk, sig = keygen_and_sign(level, msg, b"", "dilithium_py", seed=bytes(48))
            for _ in range(10):
                verify(level, pk, msg, sig, b"")
            samples = []
            for _ in range(reps):
                t = time.perf_counter_ns()
                verify(level, pk, msg, sig, b"")
                samples.append(time.perf_counter_ns() - t)
            med = statistics.median(samples) / 1000.0
            xs.append(n)
            ys.append(med)
            points.append({"bytes": n, "median_us": round(med, 2)})
        a, b, r2 = _fit(xs, ys)
        out["levels"][f"ML-DSA-{level}"] = {
            "fixed_us": round(a, 2),
            "per_kib_us": round(b * 1024, 3),
            "r2": round(r2, 4),
            "points": points,
        }
    base = out["levels"]["ML-DSA-44"]["fixed_us"]
    for v in out["levels"].values():
        v["fixed_vs_44"] = round(v["fixed_us"] / base, 2) if base else None
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=200)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    rep = measure(a.reps)
    text = json.dumps(rep, indent=2)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(text + "\n")
    for k, v in rep["levels"].items():
        print(f"{k}: fixed {v['fixed_us']} us, {v['per_kib_us']} us/KiB, R^2 {v['r2']}, "
              f"x{v['fixed_vs_44']} of ML-DSA-44")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
