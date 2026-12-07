param(
    [string]$Python = "",
    [switch]$PrepareOnly
)
$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
Push-Location $Root
try {
    if (-not $Python) {
        foreach ($candidate in @(".venv\Scripts\python.exe", ".venv-research\Scripts\python.exe")) {
            if (Test-Path -LiteralPath $candidate) { $Python = (Resolve-Path -LiteralPath $candidate).Path; break }
        }
    }
    if (-not $Python) {
        & py -3.12 -m venv .venv
        if ($LASTEXITCODE -ne 0) { throw "Install 64-bit Python 3.12, then retry." }
        $Python = (Resolve-Path -LiteralPath ".venv\Scripts\python.exe").Path
    }
    & $Python -c 'import sys; assert (3, 10) <= sys.version_info[:2] <= (3, 12), "Use Python 3.10-3.12 for TenSEAL"'
    if ($LASTEXITCODE -ne 0) { throw "Incompatible Python." }
    & $Python -c 'import flask,tenseal,sklearn,pandas,matplotlib,joblib,requests'
    if ($LASTEXITCODE -ne 0) {
        & $Python -m pip install -r requirements.txt
        if ($LASTEXITCODE -ne 0) { throw "Python dependency installation failed." }
    }
    $model = "logistic_regression_model\output_lr\lr_model.joblib"
    $data = "data_preprocessing\output\normalize\test_normalized.csv"
    if (-not (Test-Path -LiteralPath $model) -or -not (Test-Path -LiteralPath $data)) {
        & $Python -m scripts.prepare_demo
        if ($LASTEXITCODE -ne 0) { throw "Demo preparation failed. Inspect existing outputs before using --overwrite." }
    }
    Push-Location frontend
    try {
        & node -e 'if(process.versions.node.split(".")[0] !== "22") { console.error("Use Node.js 22 for this release"); process.exit(1) }'
        if ($LASTEXITCODE -ne 0) { throw "Unsupported Node.js version. Install/select Node.js 22." }
        & npm.cmd ls --depth=0 *> $null
        if ($LASTEXITCODE -ne 0) {
            & npm.cmd ci --ignore-scripts
            if ($LASTEXITCODE -ne 0) { throw "Frontend installation failed." }
        }
    } finally { Pop-Location }
    if ($PrepareOnly) { Write-Host "APPAD environment and demo artifacts are ready."; exit 0 }
    & $Python main.py
    exit $LASTEXITCODE
} finally { Pop-Location }
