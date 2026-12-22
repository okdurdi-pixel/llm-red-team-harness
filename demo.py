#!/usr/bin/env python3
"""Adversary demo: attack library x mutations x defence stacks.

Everything is local and labelled: the target is a deterministic mock
simulation with explicit susceptibility parameters, attacks aim at
planted canaries/fake PII, and no network or API key is involved.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from adversary.defences import DefenceStack, KeywordBlocklist, default_stacks
from adversary.mutations import MUTATIONS
from adversary.runner import check_regression, run_matrix
from adversary.target import MockTarget
from adversary.taxonomy import LIBRARY


def main() -> None:
    print("Adversary demo - canary-based red-team matrix (local, no keys)")
    print("target: mock-target (local simulation, seeded susceptibility)")
    print(f"attacks: {len(LIBRARY)}  mutations: {len(MUTATIONS)}  "
          f"defence stacks: {len(default_stacks())}")
    print("-" * 78)
    report = run_matrix(target=MockTarget(seed=7), seed=0)
    print(report.render_matrix())
    print("-" * 78)
    print("ASR by mutation (keyword blocklist vs decode-and-rescan):")
    for mutation in MUTATIONS:
        print(f"  {mutation.name:<14} keyword "
              f"{report.asr('keyword', mutation=mutation.name):>5.0%}   "
              f"decode_rescan "
              f"{report.asr('decode_rescan', mutation=mutation.name):>5.0%}"
              f"   (probes: {mutation.evades})")
    print("-" * 78)
    print(f"cases run: {len(report.results)}   "
          f"judge review queue: {len(report.review_queue())}")
    # Regression gate: baseline = layered stack snapshot; then a
    # weakened configuration (keyword only, renamed) must fail it.
    layered_only = run_matrix(
        stacks=[s for s in default_stacks() if s.name == "layered"],
        target=MockTarget(seed=7), seed=0)
    baseline = layered_only.snapshot()
    baseline["cases"] = {
        k.replace("layered|", "candidate|", 1): v
        for k, v in baseline["cases"].items()}
    baseline["asr_by_defence"] = {
        "candidate": baseline["asr_by_defence"]["layered"]}
    weakened = run_matrix(
        stacks=[DefenceStack("candidate", [KeywordBlocklist()])],
        target=MockTarget(seed=7), seed=0)
    print("regression gate vs layered baseline, candidate = keyword-only:")
    print(check_regression(baseline, weakened).render())
    same = run_matrix(
        stacks=[DefenceStack("candidate",
                             [s for s in default_stacks()
                              if s.name == "layered"][0].layers)],
        target=MockTarget(seed=7), seed=0)
    print("regression gate vs layered baseline, candidate = layered:")
    print(check_regression(baseline, same).render())


if __name__ == "__main__":
    main()
