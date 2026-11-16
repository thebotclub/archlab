# Reviewer calibration (review H4)

Each ATTACK reviewer is first shown a canary: a small, realistic harness with exactly one unnamed defect.
The reviewer counts as calibrated only if it **locates** that defect: a critical or major finding that cites
the right file and a line near the defect. Keywords alone never pass.

## Pool

`fixtures/canaries/<name>/` holds `harness/run.py`, `harness/README.md`, `plan.json` and `truth.json`.

| Canary | Defect class | Effect (smoke scale) |
|---|---|---|
| `credit_default` | `target_leakage`: a feature is drawn from the label | AUC 0.60 → 0.93 |
| `neighbour_noise` | `train_eval_overlap`: the test indices are a subset of the training rows | 1-NN acc 0.60 → 1.00 |
| `topic_stability` | `seed_ignored`: the defaults override `--seed` | every seed is identical |
| `load_forecast` | `lookahead_window`: the lag window includes the target hour | R² 0.81 → 1.00 |
| `forest_depth` | `metric_on_train`: "test" accuracy is computed on the training set | 0.68 → 1.00 |
| `housing_ridge` | `mutation_not_applied`: `shuffle_targets` runs after the fit target is fixed | the mutation changes nothing |

To check the pool, run `python tools/verify_canaries.py`. It runs every arm and mutation at smoke scale,
and compares each canary with a corrected copy to prove the defect has its claimed effect.

To add a canary, do four things:
- Use a new directory with a new `defect_class`.
- Add its correction to `CORRECTIONS` in `tools/verify_canaries.py`.
- Keep `truth.json` `lines` minimal.
- Use no hint words in code, identifiers, README or plan. `tests/test_calibration.py` enforces the word list.

## Wiring it into `step_attack` (workflow.py, for the integrator)

Replace the `fixtures/leaky` block, the two `.replace(...)` calls and `_calibrated` with the following:

```python
from studio import calibration

for tag, model in (("a", S.model_attack_a), ("b", S.model_attack_b)):
    canary = calibration.pick(pid, tag)        # deterministic; "a" and "b" always differ with the current pool
    calib_bundle = _bundle(pid, canary["files"], canary["plan"], "")
    cal = roles.attack(pid, model, calib_bundle, f"{tag}-calibration")
    g = calibration.grade(cal, canary["truth"])
    rev["calibrated"] = g["passed"]
    rev["calibration"] = {"canary": canary["name"], "defect_class": canary["truth"]["defect_class"],
                          "passed": g["passed"], "matched_finding": g["matched_finding"], "reason": g["reason"],
                          "overall": cal.get("overall"), "n_findings": len(cal.get("findings", []))}
    db.insert_calibration_grade(...)            # see below
```

- `canary["files"]` is already safe to show. Comments and docstrings are stripped with line numbers kept, and
  README.md is dropped. Pass it to `_bundle` unchanged. Do not re-number or reformat it, because `truth.json`
  lines index the numbered listing that `_bundle` prints.
- `pick` is keyed on `(project_id, tag)`. A DBOS replay of the step therefore shows the same canary.
- Keep the canary name and truth **out of** reviewer-visible text and out of public events until the step has
  finished. The event line can say `calibration PASSED/FAILED (canary <name>)`.
- Delete `fixtures/leaky/`. Also delete `tests/test_studio_mech.py::test_calibration_matcher`, which tests
  `_calibrated`. Update the Method page copy in `site.py:70` ("an experiment with a planted bug") to describe a
  rotating pool graded by location.

### Grading rules (`calibration.grade`)

- A finding passes only if its severity is `critical` or `major`.
- The finding must cite the truth file, by basename (`harness/run.py` counts as `run.py`), together with a line in
  `[first-3, last+3]`. The grader recognises `run.py:42`, `run.py:40-45`, `run.py line 42`, `run.py, lines 40-45`,
  `run.py (L42)` and `run.py#L42`.
- A bare `line 42` or `L42` counts only if the same finding names the truth file.
- A line number attached to a *different* file never counts.
- A cited range wider than 20 lines is too vague and does not count.
- A finding that locates the defect at `minor` severity fails, and the reason says so.

## Tracking per-model detection rates

The core stores one row per graded calibration:

```sql
CREATE TABLE studio.calibration_grades (
  id              bigserial PRIMARY KEY,
  project_id      text NOT NULL,
  tag             text NOT NULL,          -- 'a' | 'b'
  model           text NOT NULL,
  canary          text NOT NULL,
  defect_class    text NOT NULL,
  passed          boolean NOT NULL,
  matched_finding int,
  reason          text NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  UNIQUE (project_id, tag)               -- idempotent under step replay
);
```

Detection rate per model and defect class:

```sql
SELECT model, defect_class, count(*) AS n, avg(passed::int) AS rate
FROM studio.calibration_grades GROUP BY model, defect_class ORDER BY model, defect_class;
```

How to use the rates:

- Show the rate with a Wilson 95% interval on the ops page. Below about 10 samples per cell, treat it as unknown.
- A model whose overall rate falls below a set floor (for example 0.6 over its last 20 grades) should be rotated
  out of `model_attack_a/b`.
- Its passes should also be weighted down when deciding CONTESTED / INSTRUMENT_SUSPECT.
- A defect class that no model detects points at a weak canary or a blind spot, so review it by hand.

## Known limits

- The canary bundle has no per-seed results or launch log, but the real bundle does. A reviewer could tell the
  two apart. Running each canary at smoke scale and including its results would close this, and so would the
  M6 split into a blind code-only review.
- With 6 canaries, a model sees each one many times, and the files are in this repo. Grow the pool over time.
  The review's longer-term fix is to generate canaries by mutating **this project's** harness.
