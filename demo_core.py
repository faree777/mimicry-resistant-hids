"""Mimicry attacks against syscall-sequence intrusion detection.

Declares the controls and runs the real detectors from experiment.py. The
browser page and the Gradio app are both generated from what is below, so the
experiment is described once.
"""

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

import experiment as ex

TITLE = "Mimicry-resistant host intrusion detection"

INTRO = """A mimicry attacker does not invent syscall sequences. It **replays a
fragment the program legitimately performs** — here `open → chmod →
close → setuid` — but after opening a network socket, so every local
n-gram inside the attack already exists in the training data. Padding the
replay with real phase bodies hides the splice too.

**Turn the padding up and watch the classic detector go blind.** The hybrid
adds one long-range feature, privileged syscalls occurring *after* the process
went to network, which padding cannot remove."""

NOTE = """Both detectors are held to the same 5% false-positive budget, with
the threshold set from benign traffic alone."""

EXPLAIN = r"""**What the experiment does.** It trains two intrusion
detectors on the same benign syscall traces, then attacks them with true
mimicry: the attacker replays a privileged fragment the program itself
legitimately performs, so every short window inside the attack already exists
in the training data.

**The table** is each detector's score against the threshold that gives it a 5%
false-positive rate on benign traffic. Above it is a catch, below it is a miss.
The percentages underneath are over many independent attacks, so you are not
reading one lucky trace.

**The trace** below that shows the syscalls around the attack; the ones in
square brackets are injected. Look at them — ordinary calls in an ordinary
order. That is what makes the attack invisible to a window-based detector.

**The sweep plot** is detection rate against padding for both detectors. The
classic n-gram line falls to the floor. The hybrid's holds, because its extra
feature — privileged syscalls occurring *after* the process opened a socket —
is a property of the whole trace that padding cannot erase.

**What to try.** Set padding to 0, then to 16. The classic detector goes from
catching some attacks to catching none, while the hybrid barely moves."""

CONTROLS = [
    {"id": "n", "label": "n-gram window size", "type": "slider",
     "min": 3, "max": 8, "step": 1, "value": 5},
    {"id": "padding", "label": "Mimicry padding", "type": "slider",
     "min": 0, "max": 16, "step": 1, "value": 4},
    {"id": "trials", "label": "Attacks to average over", "type": "slider",
     "min": 20, "max": 150, "step": 10, "value": 60},
]

ACTIONS = [
    {"id": "run", "label": "Launch a mimicry attack", "primary": True},
    {"id": "sweep", "label": "Sweep the whole padding range"},
]

_CACHE = {}


def detectors(n):
    """Train both detectors on one benign corpus, cached per window size so
    moving the padding slider does not retrain."""
    if n not in _CACHE:
        train = _CACHE.setdefault("train", [ex.normal_trace() for _ in range(150)])
        ng = ex.NGramIDS(n=n)
        ng.fit(train)
        hy = ex.HybridIDS(n=n)
        hy.fit(train)
        norm = [ex.normal_trace() for _ in range(90)]
        thr_ng = float(np.quantile([ng.score(t) for t in norm], 0.95))
        thr_hy = float(np.quantile([hy.score(t) for t in norm], 0.95))
        _CACHE[n] = (ng, hy, thr_ng, thr_hy)
    return _CACHE[n]


def _render(trace, span, window=44):
    a, b = span
    lo, hi = max(a - window // 2, 0), min(b + window // 2, len(trace))
    body = " ".join(f"[{trace[i]}]" if a <= i < b else trace[i]
                    for i in range(lo, hi))
    return ("... " if lo else "") + body + (" ..." if hi < len(trace) else "")


def run(n, padding, trials):
    plt.close("all")
    ng, hy, thr_ng, thr_hy = detectors(int(n))
    trace, span = ex.attack_trace(int(padding))
    s_ng, s_hy = ng.score(trace), hy.score(trace)
    lo, hi = hy.localise(trace)
    hit = not (hi < span[0] or lo > span[1])

    atk = [ex.attack_trace(int(padding)) for _ in range(int(trials))]
    d_ng = float(np.mean([ng.score(t) > thr_ng for t, _ in atk]))
    d_hy = float(np.mean([hy.score(t) > thr_hy for t, _ in atk]))

    mark = lambda c: "**CAUGHT**" if c else "**MISSED**"
    md = (
        f"The attacker replayed the program's own privileged fragment, padded "
        f"with {int(padding)} legitimate phase bodies on each side. Trace "
        f"length {len(trace)} syscalls, {span[1]-span[0]} of them injected.\n\n"
        f"| detector | score | threshold | verdict |\n|---|---|---|---|\n"
        f"| classic {int(n)}-gram | {s_ng:.4f} | {thr_ng:.4f} | "
        f"{mark(s_ng > thr_ng)} |\n"
        f"| hybrid + ordering constraint | {s_hy:.4f} | {thr_hy:.4f} | "
        f"{mark(s_hy > thr_hy)} |\n\n"
        f"Over {int(trials)} independent attacks at this padding the classic "
        f"n-gram catches **{d_ng:.0%}** and the hybrid catches **{d_hy:.0%}**.\n\n"
        f"The hybrid flagged syscalls {lo}–{hi}; the injection really sits "
        f"at {span[0]}–{span[1]}, so the analyst is pointed at the "
        f"{'**right**' if hit else '**wrong**'} place.\n\n"
        f"`{_render(trace, span)}`"
    )
    return md, None


def sweep(n, trials):
    plt.close("all")
    ng, hy, thr_ng, thr_hy = detectors(int(n))
    pads = [0, 1, 2, 4, 8, 16]
    rows_ng, rows_hy = [], []
    for p in pads:
        atk = [ex.attack_trace(p) for _ in range(int(trials))]
        rows_ng.append(float(np.mean([ng.score(t) > thr_ng for t, _ in atk])))
        rows_hy.append(float(np.mean([hy.score(t) > thr_hy for t, _ in atk])))

    fig, ax = plt.subplots(figsize=(7.4, 4.0))
    ax.plot(pads, rows_ng, marker="o", lw=2, label=f"classic {int(n)}-gram")
    ax.plot(pads, rows_hy, marker="s", lw=2,
            label="hybrid + ordering constraint")
    ax.set_xlabel("mimicry padding (legitimate phase bodies per side)")
    ax.set_ylabel("detection rate at 5% FPR")
    ax.set_ylim(-0.05, 1.18)
    ax.set_title("What padding buys the attacker")
    ax.legend(fontsize=8, loc="upper right", framealpha=.95)
    ax.grid(alpha=.3)
    fig.tight_layout()

    md = ["| padding | classic n-gram | hybrid |", "|---|---|---|"]
    for p, a, b in zip(pads, rows_ng, rows_hy):
        md.append(f"| {p} | {a:.0%} | {b:.0%} |")
    md.append("\nThe classic detector's miss rate is bought entirely with "
              "padding; the hybrid's long-range feature is invariant to it.")
    return "\n".join(md), fig


def call(action, v):
    if action == "sweep":
        return sweep(v["n"], v["trials"])
    return run(v["n"], v["padding"], v["trials"])
