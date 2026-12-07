# APPAD

**Adaptive Privacy-Preserving Anomaly Detection**  
自適應隱私保護異常偵測系統

APPAD studies the trade-offs between privacy, detection quality and computational cost for authentication sessions. A client classifies sensitivity, encodes features and selects plaintext or mixed homomorphic protection. A server evaluates logistic regression; the client retains the private key and makes the final decision.

This repository contains the working Client–Server demonstration and a reproducible study of **4,000 synthetic sessions**. Results describe a controlled workload; real enterprise intrusion detection has not been validated.

## Key features

- Record and field sensitivity rules, adaptive routing and mixed plaintext/CKKS payloads.
- Real TenSEAL CKKS encryption, encrypted linear evaluation and client decryption. The strict local benchmark also evaluates a cubic sigmoid approximation in ciphertext.
- HTTP inference with bounded, application-local public-context registries and a React Web Demo.
- User-disjoint train/validation/test splits, train-only scaling and inspectable JSON models.
- Paired plaintext/CKKS measurements, encrypted-field cost analysis and simulated event-arrival replay.
- A complete **99-point threshold sweep from 0.01 to 0.99**, including raw scores, individual decisions, manifests and figures.

## System architecture

```mermaid
flowchart LR
    subgraph Client[Client trust boundary — private key stays here]
        I[Input events] --> S[Sensitivity classification]
        S --> F[Feature encoding]
        F --> R[Adaptive routing]
        R --> P[Plaintext protection path]
        R --> H[Mixed HE protection]
        D[Decrypt if encrypted] --> C[Sigmoid and client decision]
    end
    subgraph Server[Server — public context only for HTTP HE]
        L[Logistic regression linear evaluation]
    end
    P --> L
    H -->|Plain fields and CKKS ciphertexts| L
    L -->|Plain or encrypted logit| D
```

The HTTP/Demo path returns a logit and applies sigmoid on the client. The local research benchmark additionally evaluates an encrypted cubic activation; its score semantics differ. Plain fields, field names and request metadata remain visible to the server. [Architecture and trust boundaries](docs/architecture/README.md).

## Detection performance

Exact-sigmoid scores on the fixed **595-session test split**: 109 anomalies and 486 normal sessions. All metrics except F1 are percentages; F1 uses a 0–1 scale.

| Threshold | Accuracy | Precision | Recall | F1 | FPR | FNR |
|---:|---:|---:|---:|---:|---:|---:|
| 0.50 | 87.39% | 72.37% | 50.46% | 0.594595 | 4.32% | 49.54% |
| 0.38 | 87.23% | 65.71% | 63.30% | 0.644860 | 7.41% | 36.70% |
| 0.32 | 85.55% | 59.50% | 66.06% | 0.626087 | 10.08% | 33.94% |
| 0.28 | 84.87% | 56.93% | 71.56% | 0.634146 | 12.14% | 28.44% |

**0.50** remains the model/application default. The full sweep selected **0.28 using validation F1**. **0.38** is the highest F1 observed after inspecting the test curve: a descriptive, potentially optimistic result rather than an independently validated choice. **0.32** was selected within the earlier restricted 0.50–0.32 sweep, which remains preserved. No deployment threshold changed. [Results and confusion matrices](docs/research/threshold-sweep-full-results.md).

## Threshold sensitivity analysis

![Actual 99-point precision, recall and F1 curves](results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/precision-recall-f1.png)

Lower thresholds generally recover more anomalies while increasing false positives. Choosing an operating point requires explicit false-alarm and missed-anomaly costs; F1 alone does not establish a deployment optimum. Undefined precision is retained as null/blank/NA.

Five CKKS runs reuse the same 96 test sessions. On the primary paired run, plaintext versus raw encrypted-cubic decisions disagree on **0/96 at 0.50**, **2/96 at 0.38**, **2/96 at 0.32**, and **7/96 at 0.28**. Cubic scores outside [0,1] are preserved. Threshold selection and score calibration remain research questions. [Protocol](docs/research/threshold-sweep-full-protocol.md) · [Complete tables, scores and manifests](results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b/README.md).

## Homomorphic encryption performance

Measured on Windows 11 x86-64, CPython 3.12.16, TenSEAL 0.3.18, 12 logical CPUs and 31.67 GiB RAM. CKKS uses degree 16,384, coefficient bits [60,40,40,40,40,60], scale 2^40 and one scalar per ciphertext.

| Measurement | Observed result | Scope |
|---|---:|---|
| Plaintext inference median | 0.01465 ms | First formal process, 96 rows; evaluation stage |
| CKKS inference median | 25.16575 ms | Same process/rows; encrypted linear + cubic evaluation |
| Plaintext end-to-end median | 0.05805–0.07055 ms | Range of five process medians |
| CKKS end-to-end median | 70.809–77.385 ms | Same five runs, four encrypted model fields |
| Four input ciphertexts, mean total | 4,214,358 bytes (4.02 MiB) | Excludes auxiliary zero ciphertext and context |
| One / two / four encrypted fields | 39.780 / 52.421 / 80.418 ms | Separate 32-row ablations; unequal privacy coverage |
| Dispatch at target 20 sessions/s | 20.00 / 19.65 / 12.24 sessions/s | 0% / 50% / 100% HE, 40-event local replay |

Local end-to-end timing excludes cold initialization, serialization diagnostics and network transport. Replay includes dispatch delays and writer backpressure; it measures synthetic sessions, not packets or HTTP capacity. Background host load was uncontrolled. The two-client HTTP test establishes correctness, not network performance. [Measurements](docs/research/experiment-results.md) · [Timing limitations](docs/research/performance-analysis.md) · [Offline dashboard](dashboard/index.html).

## Quick start

Requirements: **64-bit CPython 3.12**, Node.js 22, and npm. TenSEAL is required for HE; Python 3.13+ is not supported by this setup. From the repository root, the PowerShell example assumes `python` selects your installed Python 3.12 before creating the environment:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m scripts.prepare_demo
Set-Location frontend
npm ci --ignore-scripts
npm run build
Set-Location ..
.\.venv\Scripts\python.exe main.py
```

Vite opens the Web Demo and proxies `/api` to Flask on **127.0.0.1:8000**. Use the single-record demonstration to inspect sensitivity, protected fields, server inference and client decision, or run a small batch. Stop with Ctrl+C. Generated artifacts go to ignored `output_results/`.

`prepare_demo` exports the published model and its exact scaled synthetic splits into the application's existing layout, without retraining or overwriting files. Inspect existing outputs before explicitly using `--overwrite`. The threshold stays at 0.50. Only load trusted joblib files.

Windows shortcut after installing Python/Node: `./start_demo.ps1` or `start_demo.bat`; `-PrepareOnly` validates setup without starting services. On Linux/macOS use `.venv/bin/python`. [Separate API/UI processes and Docker](docs/operations.md).

For a separate inference server and HTTP client batch, use two terminals after preparing the demo:

```powershell
.\.venv\Scripts\python.exe -m server_module.server_app --host 127.0.0.1 --port 5001
# Second terminal, from the repository root:
.\.venv\Scripts\python.exe main.py --pipeline --inference-mode ckks --sample-size 4 --skip-privacy-ratio-sweep --server-url http://127.0.0.1:5001
```

Services bind to loopback by default. Context identifiers provide routing, not authentication; enterprise deployment has not been validated.

## Reproduce the experiments

Install the measured environment with `python -m pip install -r experiments/requirements-research.lock.txt`, then run `python -m pytest tests -q`. The lock records the measured environment, including transitive packages. Direct application/research/test dependencies are separated in the root requirement files.

```powershell
python -m experiments.run --help
python -m scripts.unpack_evidence
python -m experiments.run verify --index results/processed/release-20261201T004821Z-eecc1af8/evidence-index.json
python -m experiments.run threshold-readout --run results/threshold-sweep/threshold-sweep-v2-20261207T052115Z-c048061b --junit results/threshold-sweep-analysis/threshold-readout-20261207T052243Z-c56253e3/test-results.xml --no-update-docs
```

The compact evidence archive restores original synthetic raw runs and the fixed measured-source snapshot, protecting different existing local files. The readout independently rebuilds all 214,038 decisions from public scores. Its historical test XML is evidence, not a new test execution.

For data generation/training, real CKKS benchmarks, threshold sweeps, statistics and figure generation, follow the [reproduction guide](docs/research/reproducibility.md). Every run gets a new directory; published numbers remain frozen. No enterprise traffic dataset is included.

## Repository structure

```text
classifier/                    Record and field sensitivity rules
adaptive_routing/              Encoding, routing policy and client orchestration
adaptive_module/               Plain/mixed protection payloads
ckks_homomorphic_encryption/    Client CKKS context and encryption
logistic_regression_model/     Model loading, inference and CSV training tools
server_module/                 Local/HTTP server, remote client, serialization
decision_module/               Client decryption, sigmoid and classification
pipeline/                      Batch and end-to-end application entry points
frontend/                      Flask Demo API and React interface
experiments/                   Research CLI, configs and measured environment lock
results/                       Frozen studies, figures, summaries and raw archive
docs/                          Architecture, operations, research and release audit
deployment/                    Docker using canonical source modules
scripts/                       Demo preparation, evidence restore and audit
tests/                         Functional, real CKKS, HTTP and research checks
```

The older 10,000-row CSVs in `dataset/` remain inputs to historical demonstration utilities, separate from the controlled 4,000-session study. [Cleanup decisions and inventory](docs/maintenance/README.md).

## Research limitations and future work

The workload is synthetic with overlapping feature distributions. False positives and missed anomalies remain substantial. User-disjoint splits do not establish cross-organization generalization. The test set has been reused for exploratory analyses. Cubic approximation can change classifications and produce values outside the probability interval. Partial-field ablations provide less privacy coverage. Enterprise deployment and comprehensive system security remain unvalidated.

Future work includes improving detection while controlling false positives, cost-sensitive threshold selection, multi-stage anomaly verification, plaintext/encrypted score calibration and cross-environment performance evaluation. [Detailed limitations](docs/research/research-limitations.md).

## Contributors and academic information

Project repository: [andy0716NTUT/IDS_APPAD](https://github.com/andy0716NTUT/IDS_APPAD). Original system work and subsequent research improvements are distinguished in [contribution provenance](docs/research/contributions.md); [Git contributors](https://github.com/andy0716NTUT/IDS_APPAD/graphs/contributors) record authorship. Team roles, advisor and formal academic affiliation require the team's confirmation and are not inferred here. Included papers are prior literature, not APPAD's measured results.

## License

No project-wide `LICENSE` file is present. Licensing terms require confirmation from the project owner. [Third-party frontend attribution](frontend/ATTRIBUTIONS.md) does not assign a license to the whole project.
