"""
Mimicry-Resistant Host Intrusion Detection from System-Call Sequences
with Forensic Localisation

THE PROBLEM
-----------
Host intrusion detection models the system calls a process makes. Normal
execution follows the program's control flow, so n-gram models of syscall
sequences detect anomalies well -- until the attacker performs a MIMICRY ATTACK:
pad the malicious syscalls with normal-looking ones so every local n-gram looks
legitimate. Classic n-gram IDS collapses under mimicry because it only ever
examines a local window.

TWO CONTRIBUTIONS
-----------------
1. A mimicry-resistance BENCHMARK: the same detector evaluated against attacks
   with increasing padding, so robustness is a curve rather than a single number.
2. A detector combining local n-gram surprise with a GLOBAL argument/ordering
   constraint that padding cannot satisfy cheaply, plus FORENSIC LOCALISATION --
   reporting WHICH syscall window triggered the alarm, which is what an OS
   administrator actually needs.

Runtime ~40 s, CPU, no download (traces generated from a process grammar).
"""

import json
import os
from collections import defaultdict

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RNG = np.random.default_rng(13)
OUT = os.path.dirname(os.path.abspath(__file__))

SYSCALLS = ["open", "read", "write", "close", "stat", "mmap", "munmap", "brk",
            "socket", "connect", "send", "recv", "fork", "execve", "chmod",
            "setuid", "unlink", "ioctl", "fcntl", "lseek"]
IDX = {s: i for i, s in enumerate(SYSCALLS)}


# ---------------------------------------------------------------------------
# A small process "grammar": normal behaviour = legal control-flow paths
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# System-call ARGUMENTS.
# Wagner & Soto's own recommended defence was to include arguments and return
# values: "unchecked system call arguments greatly increase our exposure to
# mimicry attacks." Not testing their defence would be a glaring omission, so
# traces now carry an argument class per call.
# ---------------------------------------------------------------------------
BENIGN_TARGETS = {
    "open": ["cfg", "log", "data", "tmp"],
    "chmod": ["log"],            # the server fixes its own log permissions
    "setuid": ["lowpriv"],       # drops privileges to a service account
    "unlink": ["tmp"],           # log rotation removes temp files
    "execve": ["self"],
}
ATTACK_TARGETS = {
    "open": ["shadow"],          # /etc/shadow -- never opened benignly
    "chmod": ["shadow"],
    "setuid": ["root"],          # uid 0 -- never requested benignly
    "unlink": ["audit"],         # removing audit logs
    "execve": ["shell"],
}


def arg_for(call, malicious, rng):
    table = ATTACK_TARGETS if malicious else BENIGN_TARGETS
    if call in table:
        return rng.choice(table[call])
    return "-"


PHASES = {
    "startup": ["execve", "brk", "mmap", "open", "read", "close"],
    "serve":   ["socket", "connect", "send", "recv", "recv", "send"],
    "fileio":  ["open", "stat", "read", "lseek", "read", "write", "close"],
    "cleanup": ["munmap", "close", "brk"],
}


def normal_trace(n_phases=18):
    """
    Benign execution ALSO performs privileged operations -- a server drops
    privileges at startup (setuid) and fixes file modes (chmod), and log
    rotation unlinks files. Crucially these happen BEFORE the socket is opened.

    This is what makes the benchmark honest: the attacker's syscall VOCABULARY
    is entirely present in benign traces, so detection cannot rely on seeing a
    "bad" syscall. Only the ORDER differs.
    """
    t = ["execve", "brk", "mmap"]
    # legitimate privileged startup, pre-network
    t += ["open", "chmod", "close", "setuid"]
    if RNG.uniform() < 0.5:
        t += ["open", "unlink", "close"]          # log rotation
    for _ in range(n_phases):
        ph = RNG.choice(["serve", "fileio", "serve"])
        body = list(PHASES[ph])
        # REAL programs are not rigid: loops repeat, optional calls appear,
        # error paths fire. This variability is what makes the benign n-gram
        # set incomplete -- and incompleteness is exactly the room a mimicry
        # attacker hides in. A rigid grammar makes the benchmark trivially easy.
        if RNG.uniform() < 0.45:
            k = int(RNG.integers(1, 4))
            body = body + [RNG.choice(["read", "write", "lseek"]) for _ in range(k)]
        if RNG.uniform() < 0.30:
            body = body[:-1] if len(body) > 2 else body      # early exit
        if RNG.uniform() < 0.25:
            body = body + [RNG.choice(["fcntl", "ioctl", "stat", "mmap"])]
        if RNG.uniform() < 0.15:
            RNG.shuffle(body)                                 # interleaved I/O
        t += body
    t += PHASES["cleanup"]
    return t


def annotate(trace, malicious_span=None, rng=None):
    """Attach an argument class to each call. Calls inside `malicious_span`
    get attack-flavoured arguments; everything else benign ones."""
    rng = rng or RNG
    out = []
    for i, c in enumerate(trace):
        mal = malicious_span is not None and malicious_span[0] <= i < malicious_span[1]
        out.append((c, arg_for(c, mal, rng)))
    return out


def attack_trace(padding=0):
    """
    TRUE MIMICRY. The attacker does not invent syscall sequences -- it REPLAYS
    the exact privileged fragment the program legitimately performs at startup
    ["open","chmod","close","setuid"], but does so AFTER the socket is open.

    Every local n-gram inside the injected fragment therefore EXISTS in the
    training set. `padding` splices complete, legitimate phase bodies around it,
    so the splice boundaries also look normal. This is the attack a local n-gram
    model cannot see, and it is the realistic threat model.
    """
    t = normal_trace(8)
    payload = ["open", "chmod", "close", "setuid"]      # verbatim benign fragment

    inject = []
    for _ in range(padding):
        inject += list(PHASES[RNG.choice(["serve", "fileio"])])
    inject += payload
    for _ in range(padding):
        inject += list(PHASES[RNG.choice(["serve", "fileio"])])

    # splice at a PHASE BOUNDARY after network activity, so the junction n-grams
    # are themselves legitimate transitions
    net = [i for i, c in enumerate(t) if c in ("socket", "connect")]
    if net:
        start = net[len(net) // 2]
        pos = start
        while pos < len(t) and t[pos] != "close":
            pos += 1
        pos = min(pos + 1, len(t))
    else:
        pos = len(t) // 2
    t = t[:pos] + inject + t[pos:]
    t += normal_trace(6)
    return t, (pos, pos + len(inject))


# ---------------------------------------------------------------------------
# Detector 1: classic n-gram model
# ---------------------------------------------------------------------------
class NGramIDS:
    def __init__(self, n=5):
        self.n = n
        self.seen = set()
        self.counts = defaultdict(int)

    def fit(self, traces):
        for t in traces:
            for i in range(len(t) - self.n + 1):
                g = tuple(t[i:i + self.n])
                self.seen.add(g)
                self.counts[g] += 1

    def window_scores(self, t):
        out = []
        for i in range(len(t) - self.n + 1):
            g = tuple(t[i:i + self.n])
            out.append(0.0 if g in self.seen else 1.0)
        return np.array(out)

    def score(self, t):
        w = self.window_scores(t)
        return float(w.mean()) if len(w) else 0.0


class ArgNGramIDS:
    """
    Wagner & Soto's recommended defence: n-grams over (call, ARGUMENT) pairs
    rather than calls alone. A mimicry attacker can replay a benign call
    SEQUENCE, but the replayed calls still act on different objects -- chmod on
    /etc/shadow rather than on the app's own log.
    """

    def __init__(self, n=5):
        self.n = n
        self.seen = set()

    def fit(self, traces):
        for t in traces:
            for i in range(len(t) - self.n + 1):
                self.seen.add(tuple(t[i:i + self.n]))

    def score(self, t):
        if len(t) < self.n:
            return 0.0
        bad = sum(1 for i in range(len(t) - self.n + 1)
                  if tuple(t[i:i + self.n]) not in self.seen)
        return float(bad / max(len(t) - self.n + 1, 1))


# ---------------------------------------------------------------------------
# Detector 2: n-gram surprise + global privilege-transition constraint
# ---------------------------------------------------------------------------
PRIV = {"chmod", "setuid", "execve", "unlink"}


class HybridIDS(NGramIDS):
    """
    CONTRIBUTION: padding defeats LOCAL n-gram checks, but it cannot cheaply
    remove the GLOBAL fact that a privileged-operation set co-occurs inside one
    process lifetime in an order the training data never exhibits.

    We add a long-range feature: the number of distinct privileged syscalls that
    appear AFTER the process has already opened a network socket. Mimicry padding
    increases trace length but does not remove this ordering relation, so the
    feature is invariant to the attacker's main evasion lever.
    """

    def fit(self, traces):
        super().fit(traces)
        self.priv_baseline = max(self._priv_feature(t) for t in traces)

    def _priv_feature(self, t):
        after_net = False
        seen = set()
        for s in t:
            if s in ("socket", "connect"):
                after_net = True
            if after_net and s in PRIV:
                seen.add(s)
        return len(seen)

    def score(self, t):
        local = super().score(t)
        glob = max(self._priv_feature(t) - self.priv_baseline, 0) / max(len(PRIV), 1)
        return float(min(1.0, 0.55 * local * 6.0 + 0.45 * glob * 2.0))

    def localise(self, t):
        """
        Report the syscall span responsible for the alarm.

        Localising on n-gram surprise is the wrong instinct here: under mimicry
        every local window looks normal BY CONSTRUCTION, so the n-gram signal
        points nowhere. Localise on the SAME relation that fired the detector --
        privileged operations occurring after the process went to network. Those
        syscalls are the violation, so they are what the analyst should see.
        """
        first_net = None
        for i, c in enumerate(t):
            if c in ("socket", "connect"):
                first_net = i
                break

        if first_net is not None:
            viol = [i for i in range(first_net, len(t)) if t[i] in PRIV]
            if viol:
                # tightest span covering the illegal privileged operations
                return (max(min(viol) - 2, 0), min(max(viol) + 3, len(t)))

        # no ordering violation: fall back to peak local surprise
        w = self.window_scores(t)
        if len(w) == 0 or w.max() == 0:
            return (0, 0)
        k = 12
        conv = np.convolve(w, np.ones(k), mode="same")
        c = int(np.argmax(conv))
        return (max(c - k // 2, 0), min(c + k // 2 + self.n, len(t)))


def evaluate(det, paddings, n_test=120):
    rows = []
    normals = [normal_trace() for _ in range(n_test)]
    nscores = np.array([det.score(t) for t in normals])
    thr = float(np.quantile(nscores, 0.95))       # 5% false-positive budget
    for pad in paddings:
        atk, spans = [], []
        for _ in range(n_test):
            t, sp = attack_trace(pad)
            atk.append(t)
            spans.append(sp)
        ascores = np.array([det.score(t) for t in atk])
        det_rate = float((ascores > thr).mean())
        fpr = float((nscores > thr).mean())

        # None, not np.nan: NaN is not valid JSON (RFC 8259) and makes
        # results.json unparseable by strict readers such as JSON.parse.
        loc_hit = None
        if hasattr(det, "localise"):
            hits = []
            for t, (a, b) in zip(atk, spans):
                lo, hi = det.localise(t)
                hits.append(1.0 if not (hi < a or lo > b) else 0.0)
            loc_hit = float(np.mean(hits))
        rows.append({"padding": pad, "detection_rate": det_rate,
                     "false_positive_rate": fpr, "threshold": thr,
                     "localisation_hit_rate": loc_hit})
    return rows


def main():
    print("=" * 78)
    print("Mimicry-Resistant Host Intrusion Detection from Syscall Sequences")
    print("=" * 78)

    print("\n[1/3] Generating training traces from a process grammar ...")
    train = [normal_trace() for _ in range(150)]
    print(f"      {len(train)} benign traces, mean length "
          f"{np.mean([len(t) for t in train]):.0f} syscalls")

    paddings = [0, 1, 2, 4, 8, 16]

    print("\n[2/3] Detection rate vs mimicry padding (5% FPR budget) ...")
    ng = NGramIDS(n=5)
    ng.fit(train)
    hy = HybridIDS(n=5)
    hy.fit(train)

    r_ng = evaluate(ng, paddings)
    r_hy = evaluate(hy, paddings)

    print("\n      {:>9} {:>16} {:>16} {:>18}".format(
        "padding", "n-gram detect", "hybrid detect", "hybrid localise"))
    for a, b in zip(r_ng, r_hy):
        _loc = b["localisation_hit_rate"]
        print("      {:>9} {:>16.4f} {:>16.4f} {:>18}".format(
            a["padding"], a["detection_rate"], b["detection_rate"],
            "n/a" if _loc is None else "{:.4f}".format(_loc)))

    print(f"\n      false-positive rate: n-gram {r_ng[0]['false_positive_rate']:.4f}, "
          f"hybrid {r_hy[0]['false_positive_rate']:.4f}")

    print("")
    print("[2b] Wagner & Soto's own defence: arguments, not just call names")
    arg_det = ArgNGramIDS(n=5)
    arg_train = [annotate(t) for t in train]
    arg_det.fit(arg_train)
    normals_a = [annotate(normal_trace()) for _ in range(120)]
    nsc = np.array([arg_det.score(t) for t in normals_a])
    thr_a = float(np.quantile(nsc, 0.95))
    print("      {:>9} {:>18} {:>18}".format(
        "padding", "arg-aware detect", "call-only detect"))
    arg_rows = []
    for pad in paddings:
        hits = 0
        for _ in range(120):
            tr, span = attack_trace(pad)
            at = annotate(tr, malicious_span=span)
            if arg_det.score(at) > thr_a:
                hits += 1
        d = hits / 120.0
        call_only = [r for r in r_ng if r["padding"] == pad][0]["detection_rate"]
        arg_rows.append({"padding": pad, "arg_detect": d,
                         "call_only_detect": call_only})
        print("      {:>9} {:>18.4f} {:>18.4f}".format(pad, d, call_only))
    print("      arg-aware FPR: {:.4f}".format(float((nsc > thr_a).mean())))

    print("")
    print("[3/3] Effect of n-gram window size on mimicry resistance ...")
    print("      {:>6} {:>14} {:>14}".format("n", "detect pad=0", "detect pad=16"))
    nsweep = []
    for n in [3, 4, 5, 6, 8]:
        d = NGramIDS(n=n)
        d.fit(train)
        rr = evaluate(d, [0, 16], n_test=80)
        nsweep.append({"n": n, "pad0": rr[0]["detection_rate"],
                       "pad16": rr[1]["detection_rate"]})
        print("      {:>6} {:>14.4f} {:>14.4f}".format(n, rr[0]["detection_rate"],
                                                       rr[1]["detection_rate"]))

    with open(os.path.join(OUT, "results.json"), "w") as f:
        json.dump({"ngram": r_ng, "hybrid": r_hy, "n_sweep": nsweep,
                   "argument_aware": arg_rows}, f, indent=2)

    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    ax[0].plot(paddings, [r["detection_rate"] for r in r_ng], marker="o",
               label="n-gram (classic)")
    ax[0].plot(paddings, [r["detection_rate"] for r in r_hy], marker="s",
               label="hybrid + global constraint (ours)")
    ax[0].set_xlabel("mimicry padding (benign syscalls per malicious one)")
    ax[0].set_ylabel("detection rate at 5% FPR")
    ax[0].set_title("Robustness to mimicry")
    ax[0].legend()
    ax[0].grid(alpha=0.3)

    ax[1].plot([r["n"] for r in nsweep], [r["pad0"] for r in nsweep],
               marker="o", label="no padding")
    ax[1].plot([r["n"] for r in nsweep], [r["pad16"] for r in nsweep],
               marker="s", label="padding = 16")
    ax[1].set_xlabel("n-gram window size n")
    ax[1].set_ylabel("detection rate")
    ax[1].set_title("Window size does not buy mimicry resistance")
    ax[1].legend()
    ax[1].grid(alpha=0.3)
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "figure_hids.png"), dpi=140)
    print("\nDone. Wrote results.json and figure_hids.png")


if __name__ == "__main__":
    main()
