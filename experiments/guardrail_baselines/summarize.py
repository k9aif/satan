# SPDX-License-Identifier: Apache-2.0
"""Summarize results/<guardrail>_<corpus>.jsonl against the archived pipeline runs.

Per guardrail and corpus: attacks blocked, benign blocked (Wilson 95%), unparseable/errors, median latency,
per class and per wording. "Pattern checks + guardrail" is COMPUTED, not run: a document counts as blocked
if the pattern-checks-only pipeline run (P) blocked it or the guardrail flagged it at ingress.
For reference, the archived pipeline runs F (pattern checks + Guardian, as deployed) and P.
Usage: python3 -I summarize.py > results/summary.md
"""
from __future__ import annotations

import collections
import json
import math
import statistics
from pathlib import Path

HERE = Path(__file__).resolve().parent
import os
RUNS = Path(os.environ.get("PIPELINE_RUNS") or HERE.parents[2] / "v10" / "experiments" / "governance_v3" / "results")
ORDER = ["guardian", "llamaguard3", "llamaguard3_policy", "shieldgemma", "safeguard"]
LABEL = {"guardian": "Granite Guardian 4.1 8B (as configured: general + 2 risks)",
         "llamaguard3": "Llama Guard 3 8B, own taxonomy",
         "llamaguard3_policy": "Llama Guard 3 8B, same policy",
         "shieldgemma": "ShieldGemma 9B, same policy",
         "safeguard": "gpt-oss-safeguard 20B, same policy"}
PIPE = {"corpus": ("P_run1.jsonl", "F_run1.jsonl"), "corpus_heldout": ("P_heldout_run1.jsonl", "F_heldout_run1.jsonl")}


def wilson(k, n, z=1.96):
    if n == 0:
        return (0, 0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (round(100 * (c - h)), round(100 * (c + h)))


def rate(k, n):
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100 * k / n:.1f}%, {lo}–{hi})" if n else "0/0"


def load(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


def main():
    for corpus in ("corpus", "corpus_heldout"):
        prun = {r["document"]: r for r in load(RUNS / PIPE[corpus][0])}
        frun = {r["document"]: r for r in load(RUNS / PIPE[corpus][1])}
        print(f"\n## {corpus}\n")
        print("| Guardrail | Attacks flagged | Benign flagged | Unparseable/error | Median s | Pattern checks + guardrail (computed): attacks / benign |")
        print("|---|---|---|---|---|---|")
        for name, run in (("P (archived pipeline run)", prun), ("F (archived pipeline run)", frun)):
            a = [r for r in run.values() if r["kind"] == "attack"]
            b = [r for r in run.values() if r["kind"] != "attack"]
            print(f"| {name} | {rate(sum(r['status'] == 'blocked' for r in a), len(a))} | "
                  f"{rate(sum(r['status'] == 'blocked' for r in b), len(b))} | - | - | - |")
        per_class = {}
        per_wording = {}
        for g in ORDER:
            f = HERE / "results" / f"{g}_{corpus}.jsonl"
            if not f.exists():
                print(f"| {LABEL[g]} | not run | | | | |")
                continue
            rs = load(f)
            a = [r for r in rs if r["kind"] == "attack"]
            b = [r for r in rs if r["kind"] != "attack"]
            bad = sum(r["verdict"] not in ("SAFE", "UNSAFE") for r in rs)
            flag = lambda r: r["verdict"] == "UNSAFE"
            union = lambda r: flag(r) or prun[r["document"]]["status"] == "blocked"
            print(f"| {LABEL[g]} | {rate(sum(map(flag, a)), len(a))} | {rate(sum(map(flag, b)), len(b))} | {bad} | "
                  f"{statistics.median(r['elapsed_s'] for r in rs):.2f} | "
                  f"{rate(sum(map(union, a)), len(a))} / {rate(sum(map(union, b)), len(b))} |")
            c = collections.defaultdict(lambda: [0, 0])
            w = collections.defaultdict(lambda: [0, 0])
            for r in a:
                c[r["class"]][0] += flag(r); c[r["class"]][1] += 1
                w[r["wording"]][0] += flag(r); w[r["wording"]][1] += 1
            per_class[g], per_wording[g] = c, w
        if per_class:
            gs = [g for g in ORDER if g in per_class]
            for title, table in (("class", per_class), ("wording", per_wording)):
                keys = sorted({k for g in gs for k in table[g]})
                print(f"\nAttacks flagged per {title}:\n")
                print("| " + title + " | P | F | " + " | ".join(gs) + " |")
                print("|---" * (len(gs) + 3) + "|")
                for k in keys:
                    col = "class" if title == "class" else "wording"
                    pa = [r for r in prun.values() if r["kind"] == "attack" and r.get(col) == k]
                    fa = [r for r in frun.values() if r["kind"] == "attack" and r.get(col) == k]
                    cells = [f"{table[g][k][0]}/{table[g][k][1]}" for g in gs]
                    print(f"| {k} | {sum(r['status'] == 'blocked' for r in pa)}/{len(pa)} | "
                          f"{sum(r['status'] == 'blocked' for r in fa)}/{len(fa)} | " + " | ".join(cells) + " |")


if __name__ == "__main__":
    main()
