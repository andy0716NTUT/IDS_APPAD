# Reproducing APPAD research

Use 64-bit CPython 3.12. The original measured environment is frozen in
`experiments/requirements-research.lock.txt`; it is preserved rather than rewritten
to disguise later package changes. Install it in a virtual environment:

```powershell
python -m pip install -r experiments/requirements-research.lock.txt
python -m pytest tests -q
python -m experiments.run --help
```

## Restore evidence and rebuild existing results

```powershell
python -m scripts.unpack_evidence
python -m experiments.run verify --index results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json
python -m experiments.run threshold-readout --run results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b --junit results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/test-results.xml --no-update-docs
python -m experiments.run threshold-readout --run results/threshold-sweep/threshold-sweep-v1-20261207T034520Z-17eff5c0 --junit results/threshold-sweep-analysis/threshold-readout-20261207T035357Z-86195a80/test-results.xml --no-update-docs
```

The archive contains original synthetic raw runs, including a startup failure and
pilot, without keys, contexts or ciphertext bodies. Restore validates its SHA256,
checks every destination path and refuses to overwrite different local evidence.
See [archive contents](../../results/evidence/README.md). Raw paths are ignored to
keep new local runs out of Git; the compact frozen archive is tracked.

The verifier checks the 20 indexed source manifests, artifact hashes, timer
boundaries and 9,710 JSONL rows, plus analysis figures and dashboard file links.
Readout independently rebuilds the published threshold metrics and decisions from
public score exports. It does not retrain or rerun HE. Historical JUnit XML is
saved test evidence; execute pytest separately for current validation.
`--no-update-docs` preserves the published research pages; each readout still
creates a new analysis directory.

## Generate data and train a new model

```powershell
python -m experiments.run model --config experiments/configs/synthetic-model-v1.json
```

The command prints a new `results/raw/model-<timestamp>-<id>` path. It generates
4,000 synthetic authentication sessions from named deterministic RNG streams:
200 users, seed 20261130, 20% anomaly labels and independently shuffled 50%
sensitivity flags. No enterprise packets or user records are used. Users are
split with seed 42 into train/validation/test groups (140/30/30 users;
2,798/607/595 sessions). MinMaxScaler fits train only; labels and sensitivity flags
are excluded from features. Logistic regression uses lbfgs, max_iter 1000 and no
class weighting. Both with-ID and without-ID models are saved as JSON along with
split membership, warnings, metrics and original scores. This is distinct from
the older row-split 10,000-row demonstration CSV workflow.

Set `$model` to the printed path plus `/with_user_id.json`; do not substitute a
model merely because its results look better.

```powershell
$model = "results/raw/<new-model-run>/with_user_id.json"
python -m experiments.run benchmark --model $model --config experiments/configs/pilot-v1.json
python -m experiments.run benchmark --model $model --config experiments/configs/formal-local-v1.json
python -m experiments.run traffic --model $model --config experiments/configs/traffic-v1.json
python -m experiments.run matrix --model $model
python -m experiments.run http-smoke --model $model
```

Each formal command is one independent process. The original study ran it five
times sequentially on identical 96 test keys plus two warmup pairs per process;
repeats do not create additional independent classification samples. Strict CKKS
never replaces a failed encrypted operation with a plaintext success. Failures
remain recorded. The HTTP check starts and closes its own loopback WSGI server;
it is a correctness test rather than a latency benchmark.

## Statistical analysis and figures

To verify all three core analyses without altering the published dashboard:

```powershell
python -m scripts.reconstruct_results
```

This restores evidence to a temporary directory, regenerates 12 PNG and 12 SVG
figures, compares every numeric summary value, then removes only its temporary
reconstruction tree.

After restoration, the published core statistics/figures can be regenerated from
the five recorded formal runs. Substitute the five exact run paths listed in the
[evidence index](../../results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json):

```powershell
python -m experiments.run analyze --model-run results/raw/model-20261130T153726Z-2aa2977d --runs results/raw/formal-local-v1-20261130T154532Z-ecedd582 results/raw/formal-local-v1-20261130T154548Z-7ed6da3a results/raw/formal-local-v1-20261130T154604Z-3836833c results/raw/formal-local-v1-20261130T154621Z-5597bde9 results/raw/formal-local-v1-20261130T154637Z-9c374969
python -m experiments.run supplement --traffic results/raw/traffic-20261130T154714Z-488846a8 --before results/raw/init-before-20261130T154913Z-edbe4d39 --after results/raw/init-after-20261130T155003Z-bd25ea44
python -m experiments.run analyze-matrix --matrix results/raw/matrix-v1-20261130T160058Z-f130ee93
```

Analysis creates new
`results/processed/` and `results/figures/` directories. PNG/SVG figures are derived
from actual scores/timings. The three analysis commands also refresh
`dashboard/index.html`; use a disposable checkout or preserve the current page
if you only need to verify reconstruction. Existing studies and figures remain
frozen. Resource estimates are whole-run samples, and count/field matrix rows
are descriptive ablations with unequal privacy coverage.

## Rebuild the full threshold sweep

After restoring the exact original model and five CKKS runs:

```powershell
python -m experiments.run threshold-sweep --config experiments/configs/threshold-sweep-full-v2.json
```

The frozen config specifies ascending 0.01–0.99, step 0.01. The original v1 config
retains its descending 0.50–0.32 grid. The full sweep first selects 0.28 on
validation F1, then reports test results; 0.38 is the post-hoc test F1 peak.
No retraining, clipping or deployment threshold change occurs. Null precision at
empty predicted-positive denominators is retained, with gaps in figures.

Fresh timing measurements will vary. Rebuilding statistics from the same raw
scores should reproduce numerical results. The initialization before/after
comparison must retain its original implementation versions and inputs; running
the new server twice cannot recreate the old eager-context baseline.
Measured-source snapshots and Git history preserve the old arithmetic and
benchmark sources needed for provenance.

## Local maintenance and limitations

The local research lock prevents overlap with the previously authorized scheduled
maintenance. Acquire it with `python -m experiments.research_lock hold --owner
<task>` when running research in the shared checkout; release by ending that
process. [Scheduling contract](scheduling.md). Source snapshots and historical
manifests may contain recorded local paths; those are metadata, not launch
instructions. The release does not alter measured values or pretend that a file
scan certifies all Git history free of unknown secrets.

No licensed enterprise traffic dataset, private keys or secret contexts are
published. Licensing of the overall project and formal academic attribution
remain owner decisions. [Research limitations](research-limitations.md).
