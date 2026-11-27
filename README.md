# How Much of the Conclusion Is in the Benchmark?

*A mimicry replication, and a factorial over evaluation-protocol choices.*

Two strands about measurement. One builds auto-generated access-control exercises
and finds that almost all the diagnostic power sits in a quarter of the items.
The other holds the detectors fixed and varies only the benchmark, and finds that
the benchmark picks the winner.

![Architecture diagram](architecture.png)

## 1. Auto-generated access-control exercises

UNIX permission reasoning is a classic stumbling block, above all the directory
execute bit: you need `x` on every directory along a path, and students reason
only about the file's own mode. Instructors hand-write a handful of exercises, so
students run out of practice exactly where they need most.

Generating them is harder than it sounds. A generated problem has to be solvable
with a verified unique answer, non-trivial, and of known difficulty so it can be
sequenced.

**240 problems generated and verified against a reference permission solver**,
including full path resolution. Answers are balanced **120 allow / 120 deny**, so
a student who always guesses one label scores 50%. **28% are directory-execute
traps**: the file itself is readable, but the path is not traversable.

The discrimination result is the one worth having:

| item type | concept-holding student | concept-missing student | gap |
|---|---|---|---|
| **trap items** | **0.964** | **0.042** | **0.922** |
| ordinary items | — | — | **0.006** |

Ordinary problems separate the two students by 0.006, which is nothing. Nearly
all the diagnostic power of the whole bank sits in the 28% of items that are
traps. For a generator that is an actionable design rule: generate for the trap
condition deliberately rather than hoping it appears.

![Item discrimination](figure_tutor.png)

## 2. Evaluation protocol as a free parameter

The second strand holds the detectors, the attack generator and the 5%
false-positive budget **fixed**, and runs a 2⁴ factorial over benchmark
construction choices instead.

The same n-gram detector scores anywhere from **0.074 to 1.000**, a **13×** swing
produced entirely by benchmark design, and the winning detector changes with it.

Two decisions account for nearly all of it, and they **cancel**:

| decision | effect on detection |
|---|---|
| realistic benign variability | **−0.462** |
| random padding in attack traces | **+0.429** |

A benchmark that makes both choices reports roughly 0.96 to 0.99 and looks
entirely healthy, because the two errors hide each other. That is the uncomfortable
part: the failure mode is not a benchmark that looks broken, it is a benchmark
that looks fine.

## Honest positioning

**The mimicry result is a replication, not a new result.** It reproduces
[Wagner and Soto (2002)](https://www.seclab.cs.sunysb.edu/seclab/pubs/mimicry.pdf)
on synthetic traces, and the ordering-invariant defence is a variant of the one
the original authors proposed. The value is in the construction trail: it took
three attempts to build a benchmark that measured anything, because the first two
reported 100% detection against an attack that was not actually mimicry. That
debugging history is what produced the protocol factorial above, which is the
part that is genuinely new here.

## Scope

| | |
|---|---|
| **traces** | **synthetic**, generated from a process model, not real system calls |
| **students** | simulated as concept-holding against concept-missing responders |
| **replication** | 5 seeds per configuration, CI-aware winner selection |
| **shows** | trap items carry the diagnostic load, and benchmark design can select the conclusion |
| **does not show** | real student performance, real attack traces, or that the ordering detector's invariance survives real data |

## Running it

```bash
pip install -r requirements.txt
python experiment.py             # mimicry attack and the ordering invariant
python experiment_tutor.py       # access-control exercise generator
python experiment_protocol.py    # the 2^4 benchmark-design factorial
```

| script | runtime | outputs |
|---|---|---|
| `experiment.py` | ~40 s | `results.json`, `figure_hids.png` |
| `experiment_tutor.py` | ~30 s | `results_tutor.json`, `figure_tutor.png` |
| `experiment_protocol.py` | ~3 min | `results_protocol.json`, `figure_protocol.png` |

CPU only, no download.

## Full write-up

The complete report, with the full factorial table, the generator's verification
procedure and the three benchmark attempts, is in **[report.pdf](report.pdf)**.
The architecture diagram is also available as
[architecture.pdf](architecture.pdf). The report’s closing section states the limitations of every result in full.
