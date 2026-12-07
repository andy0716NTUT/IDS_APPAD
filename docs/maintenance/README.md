# Release maintenance audit

This release integrates the latest fetched research branch into
`release/appad-main-cleanup` for review against `main`. The starting research
commit is `8013ae61085293b0a04b90a3af8f694140846de2`; main was its ancestor,
five commits behind. The starting worktree was clean, with no unpushed research
commits or untracked user changes. Research/main history was not rewritten.

## Inventory and dependency review

[The complete baseline inventory](inventory-before.json) records every one of the
349 tracked files, purpose category, byte count and hash, Python import edges,
function/class definitions and symbol-name reference counts, and the frontend
entry-point dependency graph. It is a review aid rather than an automatic
dead-code deletion rule. Unknown or ambiguous research/reference files were
preserved. Categories distinguish Active, Research, Test, Documentation,
Deprecated, Duplicate, Generated and Temporary; no uninvestigated Unknown file
was deleted.

The review followed imports and `__all__` exports, lazy TenSEAL/Pandas imports,
the `experiments.run` runpy registry, `__main__` guards, argument parsers, Flask
routes, frontend fetch calls, TS/CSS imports, shell/BAT/PowerShell launchers,
Docker context/CMD, test fixtures, model loading and manifest references.
There is no discovered external plugin registration system. Configured research
inputs refer to fixed run IDs and preserved source hashes. Joblib loading remains
an explicitly trusted application-model interface; the scientific model and
necessary parameters are also JSON. Ruff checks undefined names and unused
imports across retained Python code. Dynamic entry points and HTTP handlers are
retained even when their symbol reference count is zero.

## Removal decisions

| Removed content | Evidence and replacement |
|---|---|
| `traffic_generation/` (4 files) | No remaining application/test/research imports call it. Both arms invoke plaintext prediction, and protection lacks a real encryptor. The A0 audit documents this defect. `experiments.benchmark` and `experiments.traffic` are the validated replacements. Historical protocol links now point to the exact Git version. |
| `deploy_server/` (14 files, including embedded joblib) | A separate copied namespace selected through its own working directory; never imported by canonical modules. Copies lack the latest HTTP-context/lazy-context/strict research changes. Root-context `deployment/Dockerfile` now copies canonical source and requires a mounted trusted model. The published JSON model has a reproducible application export. |
| `pipeline/appad_pipeline.py.bak_2026-03-26` | Version-control backup with a non-Python suffix, absent from import/CLI/config/Docker references. The canonical pipeline is retained and exercised. |
| Unreachable frontend template source files | The graph from `src/main.tsx` reaches only App, MetricCard, Tabs, their class helper and four CSS files. No dynamic import/glob registration or HTML asset reference uses the removed library. Production build and live proxy/API flows verify retained features. |
| `adaptive_routing/demo_output.json`, `adaptive_routing/report.md` | A generated demonstration snapshot and stale Paillier/FakeEncryptor description, neither referenced by study manifests. The current README documents real CKKS; output now goes to ignored `output_results/`. |
| `frontend/guidelines/Guidelines.md`, `docs/research/autonomous-mandate.md` | Template/agent instructions, not measured evidence or active configuration. Relevant protocol context is retained; original instructions remain in Git history. |
| `PaillierEncryptor` class/export | Only its own exports and the removed deployment copy referred to it; no live call, test, config or model artifact depends on the class. Current encryption is CKKS. |
| Fake `enc(value)` protection and dead imports/locals | Protected requests now fail without an encryptor; explicit tests cover that contract. Ruff's findings were checked against exports and runtime callers before fixing. |

No failing pre-existing test was removed. The duplicated-looking restricted/full
threshold studies and earlier analysis/figure sets remain: they record distinct
protocols, decisions and manifest references. The older CSV utilities remain
because classifier scripts, model preparation and the opt-in auto-training path
still use them. Protocol history, limitations, negative findings and original
reference PDFs remain. `TrainedModelServer` and the tuple-returning CKKS API remain
active compatibility contracts used by the application/tests, not dead wrappers.

## Scientific evidence preservation

Both threshold packages retain their exact bytes. The 0.50 baseline,
validation-selected 0.28, earlier restricted-sweep 0.32 and post-hoc test peak
0.38 keep their original meanings. All scores, decisions, confusion matrices,
model/scaler parameters, configurations, manifests, 99 thresholds, undefined
precision values and 19-point overlap records remain.

The original core study's JSON/SVG bytes had been normalized by Git, despite
manifests hashing the original Windows CRLF bytes. `.gitattributes` now preserves
those original bytes for `results/processed` and `results/figures` too. These are
newline-only restorations, with no scientific value or vector geometry changes.
This makes the recorded hashes portable to Linux checkouts. The 464,400-byte
[raw archive](../../results/evidence/README.md) adds the original synthetic raw
evidence and fixed measured source needed to reconstruct the study without the
previous author's private ignored directory.

`scripts.reconstruct_results` regenerates 12 PNG/12 SVG figures in isolation and
checks 703 primary, 214 supplementary and 243 matrix numeric values against the
published summaries. The complete 99-point sweep was rerun from existing scores:
its summary and seven key CSV/selection artifacts match the published study
exactly. New validation runs and duplicate readouts stay local under ignored
`results/private/`; they do not replace the formal evidence.

## Structure and operational changes

The existing module layout remains. Deployment has one source of truth, generated
demo outputs are ignored, and setup exports the public JSON model rather than
depending on an unexplained checked-in pickle. Scaled numeric features are no
longer truncated by the record encoder. Web artifact downloads are restricted to
the generated output directory. The launcher works with a selected Python
interpreter and the verified Node 22 runtime. Core, Web/CSV, research and test/tool
dependencies are split; the original measured 38-package lock is unchanged.
Unused frontend dependencies were removed and retained build tools patched; the
final npm advisory scan reports zero findings.

## Validation and limitations

Actual command results and saved test/advisory evidence are in
[validation](validation/README.md). The initial suite passed 95 tests. New checks
cover exact JSON-to-joblib export, fractional features, refusal of fake
ciphertext, real Web modes, download boundaries and safe evidence restoration.
No assertions were weakened to make a failure disappear.

The browser rendered the dashboard and its accessibility tree, but automated UI
input failed with `failed to activate captured window` and, after reconnection,
`coordinate input geometry is unavailable`. Clicking tabs/buttons was therefore
not completed. Real Vite-proxied requests covered all three single-record and
batch modes, results, file download and ciphertext hex preview. Mobile/browser
matrix and enterprise deployment remain unverified.

Node 24.11.0 caused a native build termination after the package fixes; Node
22.23.5 successfully built the same lockfile. Node 22 is the release prerequisite
and CI runtime. A >500 kB frontend chunk warning remains. Docker is absent
locally; the GitHub workflow performs its real build/import/health smoke when
Actions can run. License terms and formal team/academic attribution await owner
confirmation. None of these limitations is hidden by the release status.

## Security review scope

All locally fetched reachable Git blobs were scanned for PEM private keys,
GitHub tokens, AWS access keys and long literal secret assignments, with no
matches in the baseline. Tracked paths, scripts and selected archive members were
also reviewed for contexts, credentials, personal/raw enterprise data and local
launch paths. No key/context/ciphertext bodies are published in the evidence
archive. Original synthetic records and existing attribution/history metadata
are retained. Recorded historical machine paths remain immutable provenance;
current operation instructions use relative paths.

A pattern scan is not a guarantee about unrecognized secrets or inaccessible
history. No history purge or credential rotation was performed or claimed.
`.gitignore` covers caches, local tools/environments, outputs and scratch files.
