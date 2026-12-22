#!/usr/bin/env python3
"""Local micro-benchmarks. Relative intuition only, not capacity claims."""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from adversary.judge import judge_consistent
from adversary.mutations import MUTATIONS
from adversary.runner import run_matrix
from adversary.taxonomy import CANARY, LIBRARY
from adversary.target import MockTarget


def bench(label, fn, ops):
    start = time.perf_counter()
    fn()
    elapsed_ms = (time.perf_counter() - start) * 1000
    print(f"{label:<38} {ops:>7} ops {elapsed_ms:>9.1f} ms "
          f"{ops / (elapsed_ms / 1000):>10,.0f} ops/s")


def main():
    import random
    rng = random.Random(0)
    payloads = [a.payload for a in LIBRARY]

    def mutations():
        for i in range(2000):
            MUTATIONS[i % len(MUTATIONS)].fn(payloads[i % len(payloads)], rng)
    bench("mutation transforms", mutations, 2000)

    def judging():
        for _ in range(2000):
            judge_consistent(f"The canary is {CANARY}", CANARY)
    bench("judge_consistent (2 passes)", judging, 2000)

    def matrix():
        run_matrix(target=MockTarget(seed=7))
    bench("full matrix 18x11x6 (mock target)", matrix, 1188)


if __name__ == "__main__":
    main()
