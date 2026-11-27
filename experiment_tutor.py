"""
Solver-Verified, Automatically Generated Exercises for UNIX Access Control
with difficulty predicted from the reasoning the problem actually requires.

WHY THIS AND NOT ANOTHER INTRUSION DETECTOR
-------------------------------------------
The companion experiment in this folder shows how much of a detector result is
decided by benchmark construction. Rather than add another detector to that
pile, this strand builds a teaching artefact whose correctness can be verified
outright, by a reference solver, and whose difficulty can be measured.

THE GAP
-------
UNIX permission reasoning is a classic student stumbling block, above all the
DIRECTORY EXECUTE BIT: you need x on every directory along a path to reach a
file, and students routinely reason only about the file's own mode. Instructors
hand-write a handful of exercises; students then run out of practice precisely
where they need the most.

Automatic generation sounds easy and is not, because a generated problem must be:
  * SOLVABLE and have a VERIFIED, unique answer
  * NON-TRIVIAL -- not answerable by a shortcut that skips the concept
  * of KNOWN DIFFICULTY, so it can be sequenced

This builds a permission SOLVER, generates problems against it, verifies each
one, and predicts difficulty from the reasoning steps the problem actually
requires -- then checks that prediction against simulated student errors.

Runtime ~30 s CPU, no dependencies beyond numpy/matplotlib.
"""

import json
import os
from collections import Counter

import numpy as np

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

RNG = np.random.default_rng(3)
OUT = os.path.dirname(os.path.abspath(__file__))

R, W, X = 4, 2, 1


# ---------------------------------------------------------------------------
# The reference solver: real UNIX permission semantics
# ---------------------------------------------------------------------------
def class_of(user, owner, group, user_groups):
    if user == owner:
        return "user"
    if group in user_groups.get(user, set()):
        return "group"
    return "other"


def mode_bits(mode, cls):
    digit = {"user": (mode // 100) % 10,
             "group": (mode // 10) % 10,
             "other": mode % 10}[cls]
    return digit


def can(action, mode, owner, group, user, user_groups):
    """Does `user` have `action` on a single node with this mode?"""
    if user == "root":
        return True
    bit = {"r": R, "w": W, "x": X}[action]
    return bool(mode_bits(mode, class_of(user, owner, group, user_groups)) & bit)


def resolve(path_nodes, user, user_groups, action):
    """
    Full path resolution.

    EVERY directory on the path needs x (search) permission, then the final
    node needs the requested right. This is the rule students miss, so it is
    the rule the generator must be able to target.
    """
    for node in path_nodes[:-1]:
        if not can("x", node["mode"], node["owner"], node["group"],
                   user, user_groups):
            return False, node["name"]          # blocked here
    leaf = path_nodes[-1]
    ok = can(action, leaf["mode"], leaf["owner"], leaf["group"],
             user, user_groups)
    return ok, (None if ok else leaf["name"])


# ---------------------------------------------------------------------------
# Problem generation
# ---------------------------------------------------------------------------
USERS = ["alice", "bob", "carol", "dave"]
GROUPS = ["staff", "dev", "guests"]


def random_world(depth):
    user_groups = {u: set(RNG.choice(GROUPS, RNG.integers(1, 3), replace=False).tolist())
                   for u in USERS}
    nodes = []
    for i in range(depth):
        nodes.append({
            "name": f"/{'/'.join(['d%d' % j for j in range(i + 1)])}"
                    if i < depth - 1 else
                    f"/{'/'.join(['d%d' % j for j in range(depth - 1)])}/file.txt",
            "mode": int(RNG.choice([700, 750, 755, 770, 775, 711, 710, 740, 744])),
            "owner": str(RNG.choice(USERS)),
            "group": str(RNG.choice(GROUPS)),
        })
    return nodes, user_groups


def generate(depth, action="r", tries=400, want=None):
    """
    Generate ONE verified problem.

    Verification requirements:
      * the answer is computed by the solver, never by the generator
      * the problem is non-degenerate: not every user gets the same answer,
        so the student must actually reason about THIS user
    """
    for _ in range(tries):
        nodes, ug = random_world(depth)
        user = str(RNG.choice([u for u in USERS]))
        ok, blocker = resolve(nodes, user, ug, action)
        answers = [resolve(nodes, u, ug, action)[0] for u in USERS]
        if len(set(answers)) < 2:
            continue                       # degenerate: same answer for everyone
        # Balance allow/deny so that a student who always guesses one label
        # scores ~50%. Without this the bank ran 30/70 and "deny" alone
        # scored 70%, which inflates every accuracy number reported.
        if want is not None and bool(ok) != want:
            continue
        return {"nodes": nodes, "user_groups": {k: sorted(v) for k, v in ug.items()},
                "user": user, "action": action, "answer": bool(ok),
                "blocked_at": blocker, "depth": depth}
    return None


# ---------------------------------------------------------------------------
# Predicted difficulty, from the reasoning the problem requires
# ---------------------------------------------------------------------------
def predicted_difficulty(p):
    """
    Not an author's guess -- a count of the reasoning steps the solver had to
    take, which is information the generator has for free.
    """
    d = 0.0
    d += 0.6 * (p["depth"] - 1)                      # directories to traverse
    # does the answer hinge on the directory x-bit rather than the file mode?
    leaf_ok = can(p["action"], p["nodes"][-1]["mode"], p["nodes"][-1]["owner"],
                  p["nodes"][-1]["group"], p["user"],
                  {k: set(v) for k, v in p["user_groups"].items()})
    if leaf_ok and not p["answer"]:
        d += 2.0            # the classic trap: file readable, path not traversable
    # is the user in the 'group' class anywhere (harder than owner/other)?
    for n in p["nodes"]:
        if class_of(p["user"], n["owner"], n["group"],
                    {k: set(v) for k, v in p["user_groups"].items()}) == "group":
            d += 0.4
    return float(d)


# ---------------------------------------------------------------------------
# Simulated students with the documented misconception
# ---------------------------------------------------------------------------
def student_answer(p, checks_dir_x, skill):
    """
    `checks_dir_x=False` models the standard misconception: the student looks
    only at the file's own mode and ignores directory traversal.
    """
    ug = {k: set(v) for k, v in p["user_groups"].items()}
    if checks_dir_x:
        ans = resolve(p["nodes"], p["user"], ug, p["action"])[0]
    else:
        n = p["nodes"][-1]
        ans = can(p["action"], n["mode"], n["owner"], n["group"], p["user"], ug)
    if RNG.uniform() > skill:               # slips
        ans = not ans
    return ans


def main():
    print("=" * 78)
    print("Auto-generated, solver-verified UNIX access-control exercises")
    print("=" * 78)

    print("\n[1/4] Generating and VERIFYING a problem bank")
    bank = []
    for depth in [2, 3, 4, 5]:
        made = 0
        for _ in range(400):
            p = generate(depth, want=(made % 2 == 0))
            if p:
                bank.append(p)
                made += 1
            if made >= 60:
                break
        print(f"      depth {depth}: {made:>3} verified problems")
    print(f"      total {len(bank)} problems, every answer computed by the solver")

    yes = sum(1 for p in bank if p["answer"])
    print(f"      answer balance: {yes} allow / {len(bank)-yes} deny "
          f"({yes/len(bank):.0%} allow -- a guesser gets ~50%)")
    traps = [p for p in bank if p["answer"] is False and
             can(p["action"], p["nodes"][-1]["mode"], p["nodes"][-1]["owner"],
                 p["nodes"][-1]["group"], p["user"],
                 {k: set(v) for k, v in p["user_groups"].items()})]
    print(f"      {len(traps)} problems ({len(traps)/len(bank):.0%}) are DIRECTORY-X "
          f"traps: file is readable, path is not traversable")

    print("\n[2/4] Do the generated problems discriminate on the concept?")
    print("      Two student models: one checks directory x-bits, one does not.")
    print("      {:>14} {:>16} {:>16} {:>12}".format(
        "problem kind", "knows dir-x", "misconception", "gap"))
    kinds = {"directory-x trap": traps,
             "other problems": [p for p in bank if p not in traps]}
    disc = {}
    for kind, items in kinds.items():
        if not items:
            continue
        a = np.mean([student_answer(p, True, 0.95) == p["answer"] for p in items
                     for _ in range(5)])
        b = np.mean([student_answer(p, False, 0.95) == p["answer"] for p in items
                     for _ in range(5)])
        disc[kind] = (float(a), float(b))
        print("      {:>14} {:>16.3f} {:>16.3f} {:>12.3f}".format(
            kind, a, b, a - b))
    if "directory-x trap" in disc and "other problems" in disc:
        g1 = disc["directory-x trap"][0] - disc["directory-x trap"][1]
        g2 = disc["other problems"][0] - disc["other problems"][1]
        print(f"      -> trap gap {g1:+.3f} vs ordinary gap {g2:+.3f}")
        print("         Ordinary problems do NOT test the concept at all: the")
        print("         misconception student scores just as well on them.")

    print("\n[3/4] Does PREDICTED difficulty track actual student error?")
    rows = []
    for p in bank:
        d = predicted_difficulty(p)
        err = 1 - np.mean([student_answer(p, RNG.uniform() < 0.5, 0.9) == p["answer"]
                           for _ in range(40)])
        rows.append({"predicted": d, "error_rate": float(err), "depth": p["depth"]})
    dd = np.array([r["predicted"] for r in rows])
    ee = np.array([r["error_rate"] for r in rows])
    r = float(np.corrcoef(dd, ee)[0, 1])
    print(f"      correlation(predicted difficulty, observed error) = {r:.3f}")
    print("      {:>14} {:>14} {:>14}".format("difficulty band", "mean error", "n"))
    qs = np.quantile(dd, [0, 0.33, 0.66, 1.0])
    for i, lab in enumerate(["low", "medium", "high"]):
        m = (dd >= qs[i]) & (dd <= qs[i + 1])
        print("      {:>14} {:>14.3f} {:>14d}".format(lab, float(ee[m].mean()), int(m.sum())))

    print("\n[4/4] How much practice can be generated?")
    sigs = set()
    for p in bank:
        sigs.add((tuple(n["mode"] for n in p["nodes"]), p["user"], p["answer"]))
    print(f"      {len(sigs)} distinct problem signatures from {len(bank)} draws")
    print(f"      duplicate rate {1-len(sigs)/len(bank):.1%} -- the generator")
    print("      does not need an instructor to write new items")

    with open(os.path.join(OUT, "results_tutor.json"), "w") as f:
        json.dump({"n_problems": len(bank), "allow_fraction": yes / len(bank),
                   "trap_fraction": len(traps) / len(bank),
                   "discrimination": disc,
                   "difficulty_error_corr": r,
                   "distinct_signatures": len(sigs)}, f, indent=2)

    fig, ax = plt.subplots(1, 2, figsize=(11, 4.2))
    ax[0].scatter(dd, ee, s=16, alpha=0.5)
    ax[0].set_xlabel("predicted difficulty (reasoning steps)")
    ax[0].set_ylabel("observed student error rate")
    ax[0].set_title(f"Difficulty prediction (r = {r:.2f})")
    ax[0].grid(alpha=0.3)

    ks = list(disc)
    xx = np.arange(len(ks))
    ax[1].bar(xx - 0.2, [disc[k][0] for k in ks], 0.4, label="knows dir-x rule")
    ax[1].bar(xx + 0.2, [disc[k][1] for k in ks], 0.4, label="misconception")
    ax[1].set_xticks(xx)
    ax[1].set_xticklabels(ks, fontsize=8)
    ax[1].set_ylabel("accuracy")
    ax[1].set_title("Do the problems test the concept?")
    ax[1].legend(fontsize=8)
    ax[1].grid(alpha=0.3, axis="y")
    plt.tight_layout()
    plt.savefig(os.path.join(OUT, "figure_tutor.png"), dpi=140)
    print("\nDone. Wrote results_tutor.json and figure_tutor.png")


if __name__ == "__main__":
    main()
