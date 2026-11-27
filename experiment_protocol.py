"""
Benchmark Design Decides the Winner:
A Factorial Study of Evaluation Protocols in Host Intrusion Detection

WHY THIS, AND NOT ANOTHER DETECTOR
----------------------------------
Proposing a new syscall IDS is not a gap: Wagner & Soto settled the mimicry
question in 2002 and the modern line runs through provenance graphs. But the
EVALUATION of these systems is an explicitly open problem:

  "inconsistent preprocessing pipelines, non-standard dataset splits, and
   incompatible ground-truth labeling and metrics"
                                   -- PIDSMaker, KDD 2026

  "existing benchmark datasets are either outdated or do not include
   real-world benign system events"
                                   -- USENIX Security 2025 analysis

  and an entire 2026 paper titled "How Benchmarks and Evaluation Protocols
  Shape Conclusions in Provenance-Based Intrusion Detection".

I ran into this by accident. Building the mimicry benchmark in experiment.py
took FOUR attempts: the first three reported 100% detection for every method and
measured nothing. Each failure was a different protocol choice, and each one
changed the conclusion.

THE CONTRIBUTION
----------------
A controlled FACTORIAL sweep over four benchmark-design decisions, holding the
detectors fixed. If the ranking of detectors flips across configurations, then
a published comparison tells you as much about its benchmark as about its
detectors -- and that is a claim worth measuring rather than asserting.

  F1  attack vocabulary : exotic (syscalls absent from benign traces) vs shared
  F2  padding content   : random calls vs replayed legitimate fragments
  F3  benign variability: rigid grammar vs realistic (loops, early exits)
  F4  splice position   : arbitrary offset vs phase boundary after network

2^4 = 16 configurations x 3 detectors. Runtime ~3 min CPU, no download.
"""

import itertools
import json
import os
from collections import defaultdict

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RNG = np.random.default_rng(13)
OUT = os.path.dirname(os.path.abspath(__file__))

PHASES = {
    "serve": ["socket", "connect", "send", "recv", "recv", "send"],
    "fileio": ["open", "stat", "read", "lseek", "read", "write", "close"],
    "cleanup": ["munmap", "close", "brk"],
}
PRIV = {"chmod", "setuid", "execve", "unlink"}
EXOTIC = ["ptrace", "mount", "reboot", "kexec"]


# ---------------------------------------------------------------------------
# Trace generation, parameterised by the four protocol decisions
# ---------------------------------------------------------------------------
def normal_trace(realistic, n_phases=18):
    t = ["execve", "brk", "mmap"]
    t += ["open", "chmod", "close", "setuid"]          # legitimate privileged start
    if RNG.uniform() < 0.5:
        t += ["open", "unlink", "close"]
    for _ in range(n_phases):
        body = list(PHASES[RNG.choice(["serve", "fileio", "serve"])])
        if realistic:
            if RNG.uniform() < 0.45:
                body += [RNG.choice(["read", "write", "lseek"])
                         for _ in range(int(RNG.integers(1, 4)))]
            if RNG.uniform() < 0.30 and len(body) > 2:
                body = body[:-1]
            if RNG.uniform() < 0.25:
                body += [RNG.choice(["fcntl", "ioctl", "stat", "mmap"])]
            if RNG.uniform() < 0.15:
                RNG.shuffle(body)
        t += body
    t += PHASES["cleanup"]
    return t


def attack_trace(realistic, exotic_vocab, random_padding, phase_splice, padding=8):
    t = normal_trace(realistic, 8)
    payload = (list(RNG.choice(EXOTIC, 4)) if exotic_vocab
               else ["open", "chmod", "close", "setuid"])

    inject = []
    if random_padding:
        for s in payload:
            inject.append(s)
            inject += [RNG.choice(["read", "write", "close", "stat", "lseek"])
                       for _ in range(padding)]
    else:
        for _ in range(padding // 4):
            inject += list(PHASES[RNG.choice(["serve", "fileio"])])
        inject += payload
        for _ in range(padding // 4):
            inject += list(PHASES[RNG.choice(["serve", "fileio"])])

    net = [i for i, c in enumerate(t) if c in ("socket", "connect")]
    if phase_splice and net:
        pos = net[len(net) // 2]
        while pos < len(t) and t[pos] != "close":
            pos += 1
        pos = min(pos + 1, len(t))
    else:
        pos = len(t) // 2
    t = t[:pos] + inject + t[pos:]
    t += normal_trace(realistic, 6)
    return t, (pos, pos + len(inject))


# ---------------------------------------------------------------------------
# Three fixed detectors
# ---------------------------------------------------------------------------
class NGram:
    name = "n-gram"

    def __init__(self, n=5):
        self.n, self.seen = n, set()

    def fit(self, traces):
        for t in traces:
            for i in range(len(t) - self.n + 1):
                self.seen.add(tuple(t[i:i + self.n]))

    def score(self, t):
        if len(t) < self.n:
            return 0.0
        bad = sum(1 for i in range(len(t) - self.n + 1)
                  if tuple(t[i:i + self.n]) not in self.seen)
        return bad / max(len(t) - self.n + 1, 1)


class Ordering:
    """Global invariant: privileged ops occurring after network activity."""
    name = "ordering"

    def fit(self, traces):
        self.base = max(self._f(t) for t in traces)

    def _f(self, t):
        after, seen = False, set()
        for s in t:
            if s in ("socket", "connect"):
                after = True
            if after and s in PRIV:
                seen.add(s)
        return len(seen)

    def score(self, t):
        return max(self._f(t) - self.base, 0) / max(len(PRIV), 1)


class Frequency:
    """Simple call-frequency profile -- a weak but common baseline."""
    name = "frequency"

    def fit(self, traces):
        self.p = defaultdict(float)
        n = 0
        for t in traces:
            for c in t:
                self.p[c] += 1
                n += 1
        for k in self.p:
            self.p[k] /= max(n, 1)

    def score(self, t):
        q = defaultdict(float)
        for c in t:
            q[c] += 1.0 / max(len(t), 1)
        keys = set(self.p) | set(q)
        return float(sum(abs(q[k] - self.p[k]) for k in keys) / 2)


DETECTORS = [NGram, Ordering, Frequency]


def evaluate(cfg, n_train=150, n_test=100, padding=8):
    realistic, exotic, randpad, splice = cfg
    train = [normal_trace(realistic) for _ in range(n_train)]
    normals = [normal_trace(realistic) for _ in range(n_test)]
    attacks = [attack_trace(realistic, exotic, randpad, splice, padding)[0]
               for _ in range(n_test)]

    out = {}
    for D in DETECTORS:
        det = D()
        det.fit(train)
        ns = np.array([det.score(t) for t in normals])
        thr = float(np.quantile(ns, 0.95))        # fixed 5% FPR budget
        a_s = np.array([det.score(t) for t in attacks])
        out[det.name] = float((a_s > thr).mean())
    return out


def main():
    print("=" * 78)
    print("Benchmark Design Decides the Winner -- a factorial protocol study")
    print("=" * 78)

    factors = ["realistic_benign", "exotic_vocab", "random_padding",
               "phase_splice"]
    print("\n[1/3] Sweeping 2^4 = 16 benchmark configurations ...")
    print("      detectors are FIXED; only the protocol changes.\n")
    header = "      {:>9} {:>8} {:>8} {:>8} | {:>9} {:>9} {:>10} | {:>10}".format(
        "realistic", "exotic", "randpad", "splice", "n-gram", "ordering",
        "frequency", "winner")
    print(header)
    print("      " + "-" * (len(header) - 6))

    SEEDS = [0, 1, 2, 3, 4]
    rows = []
    for cfg in itertools.product([False, True], repeat=4):
        reps = []
        for sd in SEEDS:
            globals()["RNG"] = np.random.default_rng(1000 + sd)
            reps.append(evaluate(cfg))
        res = {k: float(np.mean([r[k] for r in reps])) for k in reps[0]}
        cis = {k: float(1.96 * np.std([r[k] for r in reps], ddof=1) / np.sqrt(len(SEEDS)))
               for k in reps[0]}
        # CI-aware winner: only declare one if its interval clears the runner-up
        ordered = sorted(res, key=res.get, reverse=True)
        top, second = ordered[0], ordered[1]
        win = top if (res[top] - cis[top]) > (res[second] + cis[second]) else "tie"
        rows.append({"config": dict(zip(factors, cfg)), **res,
                     "ci": cis, "winner": win})
        print("      {:>9} {:>8} {:>8} {:>8} | {:>9.3f} {:>9.3f} {:>10.3f} | {:>10}".format(
            str(cfg[0]), str(cfg[1]), str(cfg[2]), str(cfg[3]),
            res["n-gram"], res["ordering"], res["frequency"], win))

    print("\n[2/3] Does the benchmark decide the winner?  (5 seeds, CI-aware)")
    winners = defaultdict(int)
    for r in rows:
        winners[r["winner"]] += 1
    for k, v in sorted(winners.items(), key=lambda z: -z[1]):
        print(f"      {k:>12} wins in {v}/16 configurations")
    print(f"      distinct winners across configurations: {len(winners)}")
    if len(winners) > 1:
        print("      -> YES. The SAME detectors are ranked differently depending")
        print("         only on how the benchmark was built.")

    print("\n[3/3] Which design decision moves the result most?")
    print("      (mean detection rate when a factor is ON minus when it is OFF)")
    print("      {:>18} {:>11} {:>11} {:>12}".format(
        "factor", "n-gram", "ordering", "frequency"))
    effects = {}
    for f in factors:
        line = "      {:>18}".format(f)
        effects[f] = {}
        for D in DETECTORS:
            nm = D.name
            on = np.mean([r[nm] for r in rows if r["config"][f]])
            off = np.mean([r[nm] for r in rows if not r["config"][f]])
            effects[f][nm] = float(on - off)
            line += " {:>11.3f}".format(on - off)
        print(line)

    big = max(((f, d, abs(v)) for f, dd in effects.items() for d, v in dd.items()),
              key=lambda z: z[2])
    print(f"\n      largest single effect: '{big[0]}' moves {big[1]} by "
          f"{big[2]:.3f} detection rate")
    print("      A protocol choice with that much leverage is not a detail;")
    print("      it is a free parameter that can select the desired conclusion.")

    with open(os.path.join(OUT, "results_protocol.json"), "w") as f:
        json.dump({"rows": rows, "winner_counts": dict(winners),
                   "factor_effects": effects}, f, indent=2)

    fig, ax = plt.subplots(1, 2, figsize=(12, 4.4))
    idx = np.arange(len(rows))
    w = 0.27
    for i, D in enumerate(DETECTORS):
        ax[0].bar(idx + i * w, [r[D.name] for r in rows], w, label=D.name)
    ax[0].set_xlabel("benchmark configuration (16 protocol variants)")
    ax[0].set_ylabel("detection rate at 5% FPR")
    ax[0].set_title("Same detectors, different benchmarks")
    ax[0].legend()
    ax[0].grid(alpha=0.3, axis="y")

    fl = list(effects)
    for i, D in enumerate(DETECTORS):
        ax[1].bar(np.arange(len(fl)) + i * w,
                  [effects[f][D.name] for f in fl], w, label=D.name)
    ax[1].axhline(0, c="black", lw=0.8)
    ax[1].set_xticks(np.arange(len(fl)) + w)
    ax[1].set_xticklabels(fl, rotation=20, fontsize=8)
    ax[1].set_ylabel("effect on detection rate")
    ax[1].set_title("Leverage of each protocol decision")
    ax[1].legend()
    ax[1].grid(alpha=0.3, axis="y")
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "figure_protocol.png"), dpi=140)
    print("\nDone. Wrote results_protocol.json and figure_protocol.png")


if __name__ == "__main__":
    main()
