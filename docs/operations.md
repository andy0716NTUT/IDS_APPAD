# Operation and deployment

Use 64-bit CPython 3.12 and Node.js 22. TenSEAL must import successfully;
HE checks are never replaced with simulated encryption. The measured Python
environment is recorded in `experiments/requirements-research.lock.txt`.

## Installation

From the repository root, with Python 3.12 selected:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m scripts.prepare_demo
cd frontend
npm ci --ignore-scripts
npm run build
cd ..
.\.venv\Scripts\python.exe main.py
```

On POSIX use `.venv/bin/python`; for subsequent `python` commands activate that
environment or substitute its executable explicitly. The Windows launcher accepts
`./start_demo.ps1 -Python ./.venv/Scripts/python.exe -PrepareOnly`. Without an
explicit interpreter it reuses `.venv`, then `.venv-research`, or creates `.venv`
with `py -3.12`. It does not change the persistent execution policy or PATH.

`requirements-core.txt` supports inference/HTTP. `requirements.txt` adds Web/CSV
tools, `requirements-research.txt` adds resource measurement, and
`requirements-dev.txt` adds pytest/Ruff. The original measured lock is preserved
as an environment record, including its transitive packages.

`scripts.prepare_demo` creates a trusted local joblib representation of the public
JSON weights and exports exact scaled train/validation/test splits. Existing
outputs cause an error, so the caller must inspect them before `--overwrite`.
It neither retrains nor adjusts the threshold. These scaled files may contain
values outside [0,1] because MinMaxScaler was fitted on train only; do not clip
them or fit on test to satisfy a range check.

## Separate processes

```powershell
python -m server_module.server_app --host 127.0.0.1 --port 5001
# Another terminal:
python frontend/backend_api.py --host 127.0.0.1 --port 8000 --server-url http://127.0.0.1:5001
# Another terminal, in frontend/:
npm run dev -- --host 127.0.0.1
```

The UI is at `http://127.0.0.1:5173`, the Demo health endpoint is
`http://127.0.0.1:8000/api/health`, and inference health is
`http://127.0.0.1:5001/health`. The Vite proxy forwards `/api`; serving `dist/`
alone does not provide a backend. Stop processes with Ctrl+C.

## Batch and routing

```powershell
python main.py --pipeline --inference-mode plaintext --sample-size 4 --skip-privacy-ratio-sweep
python main.py --pipeline --inference-mode ckks --sample-size 4 --skip-privacy-ratio-sweep
python main.py --pipeline --inference-mode mixed --sample-size 4 --skip-privacy-ratio-sweep
python main.py --pipeline --inference-mode ckks --sample-size 4 --skip-privacy-ratio-sweep --server-url http://127.0.0.1:5001
python -m adaptive_routing.run_adaptive_routing_demo --n 4
```

The batch program retains a strict [0,1] heuristic inherited from the older demo.
When using the exported train-only-scaled research data, use
`--allow-unscaled-dataset` if that heuristic rejects legitimate out-of-training-
range values; the model and scaler must remain paired. This flag does not scale
raw data. The Web `/api/run` endpoint uses its own batch request contract.

Batch/demo metrics include demonstration-specific rounding, routing and timing;
use `experiments.run` for published research comparisons. Remote `ckks` uses
field-sensitive protection, unlike the local full-field benchmark. See
[architecture](architecture/README.md).

## Docker

The deployment image builds from the repository root and copies canonical modules.
No copied deployment package or embedded unknown-provenance joblib is retained.

```powershell
docker build -f deployment/Dockerfile -t appad-inference .
$models = (Resolve-Path logistic_regression_model/output_lr).Path
docker run --rm -p 127.0.0.1:5001:5001 --mount "type=bind,source=$models,target=/models,readonly" appad-inference
```

Generate the model first. The image expects `/models/lr_model.joblib`; it does not
silently train or download one. The equivalent POSIX wrapper is
`bash deployment/start_server.sh --model-path <trusted-model>`, using
`APPAD_PYTHON` to select the environment if necessary. Docker engine availability
and actual container execution are recorded separately in the release validation.
The services are development/research services; no enterprise deployment claim
is made.
