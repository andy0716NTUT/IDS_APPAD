# Executed release validation

Commands below were executed with the project CPython 3.12.16 environment.
Frontend checks used project-local Node 22.23.5, npm 11.6.1 and the committed
lockfile. No successful result substitutes a mock for actual CKKS.

| Command/check | Result |
|---|---|
| `python -m pytest tests -q --tb=short --junitxml=.research-runtime/release-baseline.xml` | 95 passed, 0 failed, 0 skipped; 37.53 s |
| `python -m pytest tests -q --tb=short --junitxml=.research-runtime/release-final-tests.xml` | 103 passed, 0 failed, 0 skipped; 39.39 s |
| Clean Git export: prepare model, restore raw archive, verify hashes, then full pytest suite | 103 passed, 0 failed, 0 skipped; 39.66 s; no original ignored models/raw files copied |
| `python -m ruff check .` | All checks passed |
| `npm ci --ignore-scripts` / `npm run build` with Node 22 | Installation and production build passed; chunk-size warning retained |
| `npm audit --json` | 0 vulnerabilities |
| `python -m scripts.prepare_demo` | Exact public model export; 2,798/607/595 scaled rows |
| `./start_demo.ps1 -Python ./.venv-research/Scripts/python.exe -PrepareOnly` with Node 22 selected | Passed |
| `python -m adaptive_routing.run_adaptive_routing_demo --n 4` | Passed, actual client decryption observed |
| `python main.py --pipeline --inference-mode plaintext --sample-size 4 --skip-privacy-ratio-sweep` | Passed |
| `python main.py` then `python -m scripts.smoke_web` | Real Vite → Flask; three modes, batches, downloads and hex preview passed |
| Separate `server_module.server_app` plus documented four-row HTTP CKKS batch | Passed; four successful inference requests |
| `python -m experiments.run http-smoke --model <published-model.json>` | Two real clients, eight successful requests, two public contexts; server has no secret/local private context |
| `python -m experiments.run benchmark --model <published-model.json> --config experiments/configs/pilot-v1.json` | Pilot completed using real CKKS, no plaintext substitution |
| `python -m experiments.run model --config experiments/configs/synthetic-model-v1.json` | Data generation and both JSON model training entries completed |
| `python -m logistic_regression_model.training.train_logistic_regression --data-dir data_preprocessing/output/normalize --output-dir .research-runtime/release-trained-model --max-iter 1000` | Legacy CSV training entry completed; separate local outputs |
| `python -m scripts.unpack_evidence` then `experiments.run verify --index .../evidence-index.json` | 86 file hashes, 9,710 JSONL rows and 35 dashboard links verified |
| `python -m scripts.reconstruct_results` | 1,160 numeric values equal; 12 PNG + 12 SVG generated in isolation |
| Full `threshold-sweep --config experiments/configs/threshold-sweep-full-v2.json` | Summary plus seven CSV/selection artifacts exactly equal to the frozen study |
| `threshold-readout --run <published-full-study> --junit .research-runtime/release-final-tests.xml --no-update-docs` | 214,038 decisions independently reconstructed; 103-test evidence accepted |

The full `<published-model.json>` path is
`results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/source/model.json`.
The evidence-index path and full study commands are provided in the
[reproduction guide](../../research/reproducibility.md).

## Saved evidence

- [Baseline JUnit](baseline-tests.xml), [final JUnit](release-tests.xml), and [clean-export JUnit](clean-export-tests.xml).
- [Core integrity](core-integrity.json), [numeric reconstruction](reconstruction.json), and [threshold reconstruction](threshold-readout.json).
- [Live Web proxy check](web-proxy-smoke.json) and [final npm audit](npm-audit.json).

New raw smoke/pilot/training runs and duplicate sweep/readout files remain in
ignored local storage. They are validation, not replacements for original study
measurements. The four-row smoke metrics are not research performance estimates.

## Problems encountered and their disposition

- Initial new Web tests supplied a string where the existing API expects a Path,
  assumed seven stages instead of six, and expected HTTP 400 where the file API
  returns 404. Those new test setup/contract assumptions were corrected; existing
  assertions and tests were not weakened or removed.
- The evidence-restore test exceeded Windows' legacy path limit inside the deep
  sandbox temp directory. Pytest now uses the dedicated ignored
  `.pytest-tmp` directory. A clean-export check also caught and removed the
  original assumption that its parent directory already existed. The same restore/preservation assertions
  pass without skipping archive members.
- The first npm advisory scan reported nine vulnerable dependency entries.
  Compatible build-tool patches/transitive updates removed them. npm's missing
  optional native-package installation was repaired with a lockfile-driven clean
  install. The failed build on Node 24 persisted outside the sandbox; Node 22
  completed the same source build. Node 22 is therefore the documented prerequisite.
- Browser transport was unavailable. Native Chrome accessibility confirmed that
  the dashboard rendered, but window activation/input geometry failed even after
  reconnection. Tab/button clicking and mobile layout were not validated. Real
  HTTP/Vite flows and Flask functional tests passed independently.
- Docker is not installed locally. No local container-build success is claimed.
  The [release workflow](../../../.github/workflows/release.yml) runs actual Docker
  build/import/health smoke, Python/real CKKS tests and the Node 22 frontend checks
  on GitHub. Current run status is reported on the PR, not inferred from this file.

No original failed test was deleted, no adverse research result was suppressed,
and no enterprise/security/performance claim was inferred from smoke success.
