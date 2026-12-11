#!/usr/bin/env python3
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Measure Rewrap's scan speed, memory and accuracy on a generated corpus.

Usage:
    python3 scripts/baseline.py [--rewrap PATH] [--files N] [--dir DIR]

It builds DIR/corpus with N files (default 100,000): ordinary text, code and
logs, plus one copy of a `rewrap demo` file in every 200. It scans the corpus
twice and prints wall time, CPU time, peak memory, and whether every planted
file was found and no ordinary file was flagged. The numbers in the README's
"How fast and how accurate" section come from this script.

Needs Python 3.8+ on Linux or macOS (peak memory comes from getrusage).
"""
import argparse
import json
import os
import platform
import random
import resource
import shutil
import subprocess
import sys
import tempfile
import time

EXTS = [".txt", ".md", ".json", ".yaml", ".go", ".py", ".java", ".js", ".log", ".csv"]
PLANT_EVERY = 200
PER_DIR = 100


def build_corpus(rewrap, root, files):
    demo = os.path.join(root, "demo")
    subprocess.run([rewrap, "demo", demo], check=True, stdout=subprocess.DEVNULL)
    samples = sorted(
        os.path.join(dp, f)
        for dp, _, fs in os.walk(os.path.join(demo, "data"))
        for f in fs
    )
    corpus = os.path.join(root, "corpus")
    rng = random.Random(7)
    planted = set()
    for n in range(1, files + 1):
        d = os.path.join(corpus, "dir%04d" % ((n - 1) // PER_DIR))
        if (n - 1) % PER_DIR == 0:
            os.makedirs(d)
        i = (n - 1) % PER_DIR
        if n % PLANT_EVERY == 0:
            src = samples[(n // PLANT_EVERY) % len(samples)]
            dst = os.path.join(d, "f%d_%s" % (i, os.path.basename(src)))
            shutil.copy(src, dst)
            planted.add(os.path.abspath(dst))
        else:
            with open(os.path.join(d, "f%d%s" % (i, rng.choice(EXTS))), "w") as fh:
                fh.write(("line %d of ordinary content\n" % i) * rng.randint(5, 200))
    return corpus, planted


def scan(rewrap, corpus, out):
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.monotonic()
    subprocess.run([rewrap, "scan", "-o", out, corpus], check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    wall = time.monotonic() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    rss = after.ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024)
    cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
    return wall, cpu, rss


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rewrap", default=shutil.which("rewrap") or "rewrap")
    ap.add_argument("--files", type=int, default=100_000)
    ap.add_argument("--dir", default=None, help="work directory (default: a new temporary one)")
    args = ap.parse_args()

    root = args.dir or tempfile.mkdtemp(prefix="rewrap-baseline-")
    os.makedirs(root, exist_ok=True)
    version = subprocess.run([args.rewrap, "version"], capture_output=True, text=True,
                             check=True).stdout.splitlines()[0]
    print("%s on %s %s, %d CPUs" % (version, platform.system(), platform.machine(), os.cpu_count()))
    print("Building %d files in %s ..." % (args.files, root))
    corpus, planted = build_corpus(args.rewrap, root, args.files)

    out = os.path.join(root, "scan.json")
    for run in (1, 2):
        wall, cpu, rss = scan(args.rewrap, corpus, out)
        print("run %d: %.1f s wall, %.1f s CPU, %.0f MB peak memory" % (run, wall, cpu, rss))

    with open(out) as fh:
        report = json.load(fh)
    found = {os.path.abspath(f["location"]) for f in report["findings"]}
    # Planted files with no cryptography in them (the demo README) are not expected.
    expected = {p for p in planted if not p.endswith("README.txt")}
    missed = expected - found
    false_alarms = found - planted
    s = report["summary"]
    print("objects scanned: %d (%d bytes), read errors: %d" % (s["objects"], s["bytes"], s.get("errors", 0)))
    print("planted crypto files found: %d of %d" % (len(expected) - len(missed), len(expected)))
    print("ordinary files flagged: %d of %d" % (len(false_alarms), s["objects"] - len(planted)))
    for p in sorted(missed)[:10]:
        print("  missed:", p)
    for p in sorted(false_alarms)[:10]:
        print("  false alarm:", p)
    return 1 if missed or false_alarms else 0


if __name__ == "__main__":
    sys.exit(main())
