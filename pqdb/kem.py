"""Part 3: envelope-encryption key wrapping (C micro-benchmark on the system OpenSSL 3.5, see src/kembench.c).

Writes results/raw/kem_micro.csv (per-op ns), kem_sizes.csv and kem_rotate.csv (rewrap N DEKs, single core and
all cores in parallel)."""
from __future__ import annotations

import argparse
import csv
import os
import subprocess
import time

from .common import BIN, RAW

SCHEMES = ["aeskw", "rsa3072", "x25519", "mlkem768", "hybrid"]
CORE = os.environ.get("PQ_CORE", "2")


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def main(quick: bool) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    kb = str(BIN / "kembench")
    (RAW / "kem_sizes.csv").write_text(run([kb, "sizes"]))
    reps, kreps = (300, 30) if quick else (5000, 500)
    (RAW / "kem_micro.csv").write_text(run(["taskset", "-c", CORE, kb, "micro", str(reps), str(kreps)]))
    print("micro done", flush=True)
    ncpu = os.cpu_count() or 1
    rows = []
    for rep in range(1 if quick else 3):
        for s in SCHEMES:
            n = 2000 if s == "rsa3072" else 20000
            if quick:
                n //= 10
            sch, nn, ns = run(["taskset", "-c", CORE, kb, "rotate", s, str(n)]).strip().split(",")
            rows.append(dict(rep=rep, scheme=s, mode="1 core", processes=1, n=int(nn), wall_ns=int(ns)))
            # all cores: ncpu independent processes, each rewrapping n DEKs; wall time of the whole batch
            t0 = time.perf_counter_ns()
            ps = [subprocess.Popen([kb, "rotate", s, str(n)], stdout=subprocess.PIPE, text=True) for _ in range(ncpu)]
            inner = [int(p.communicate()[0].strip().split(",")[2]) for p in ps]
            rows.append(dict(rep=rep, scheme=s, mode=f"{ncpu} processes", processes=ncpu, n=n * ncpu,
                             wall_ns=max(inner)))
            print(f"rotate rep={rep} {s}: 1 core {int(ns)/int(nn)/1e3:.1f} us/DEK, "
                  f"{ncpu} procs {max(inner)/(n*ncpu)/1e3:.2f} us/DEK (batch wall {(time.perf_counter_ns()-t0)/1e9:.1f}s)",
                  flush=True)
    with open(RAW / "kem_rotate.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true")
    main(ap.parse_args().quick)
