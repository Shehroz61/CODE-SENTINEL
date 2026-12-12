<#
.SYNOPSIS
    CODE SENTINEL environment setup, and the dependency-resolution dry run.

.DESCRIPTION
    Use the default mode to build and install the engine, or -DryRun to
    inspect dependency resolution separately.

    -DryRun   Resolves the pinned dependencies for Python 3.14 / win_amd64 WITHOUT
              installing anything, writes a report to .verify/, and then redacts
              it into docs/evidence/.

    (default) Creates .sentinel/venv, builds the engine wheel, installs that
              wheel (never editable) with its pinned dependencies plus the dev
              extra, and records the resolved versions. The wheel is what the
              extension launches, so the engine has to live in site-packages.

    Use -VenvDir and -EvidenceDir to verify a fresh installation without
    replacing an existing environment or its evidence.

.NOTES
    Pinned versions live in docs/dependencies.md and engine/pyproject.toml.
    pytest and setuptools are intentionally NOT patch-pinned there; this script
    records whatever was actually resolved so the tested build is known.
#>

[CmdletBinding()]
param(
    [switch]$DryRun,
    [string]$Python = "python",
    [string]$VenvDir = ".sentinel/venv",
    [string]$EvidenceDir = ".verify"
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$verifyDir = if ([IO.Path]::IsPathRooted($EvidenceDir)) { $EvidenceDir } else { Join-Path $repoRoot $EvidenceDir }
if (-not (Test-Path $verifyDir)) {
    New-Item -ItemType Directory -Path $verifyDir | Out-Null
}

# Same pins as engine/pyproject.toml. Kept explicit so the dry run can be read
# without installing the package under test.
$pinned = @(
    "bandit==1.9.4",
    "pydantic==2.14.4",
    "PyYAML==6.0.4",
    "stevedore==5.10.0"
)

function Invoke-Python {
    param([string[]]$Arguments)
    & $Python @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "python $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

if ($DryRun) {
    Write-Host "== dependency resolution dry run (nothing is installed)"

    $report = Join-Path $verifyDir "pip-dry-run-report.json"

    # --python-version requires --only-binary and a platform; nothing is fetched
    # for the running interpreter, so this can run under Python 3.13 without
    # pretending 3.14 is installed.
    $dryRunArgs = @(
        "-m", "pip", "install",
        "--dry-run",
        "--ignore-installed",
        "--quiet",
        "--report", $report,
        "--python-version", "3.14",
        "--platform", "win_amd64",
        "--only-binary=:all:"
    ) + $pinned
    Invoke-Python $dryRunArgs

    Write-Host "== report written to $report"
    Write-Host "== redacting into docs/evidence/"

    Invoke-Python @(
        (Join-Path $repoRoot "scripts/redact_report.py"),
        $report,
        "--out", (Join-Path $repoRoot "docs/evidence/pip-dry-run-report.json")
    )

    Write-Host "== dry run complete. Record the outcome in docs/evidence/dry-run-summary.md"
    exit 0
}

Write-Host "== checking the interpreter"

$version = & $Python -c "import sys; print('%d.%d' % sys.version_info[:2])"
if ($LASTEXITCODE -ne 0) {
    throw "could not run '$Python'"
}
if ($version -ne "3.14") {
    throw "Python 3.14 is required (found $version). Pass the path to Python 3.14 with -Python."
}

Write-Host "== creating $VenvDir"
Invoke-Python @("-m", "venv", $VenvDir)

$venvRoot = if ([IO.Path]::IsPathRooted($VenvDir)) { $VenvDir } else { Join-Path $repoRoot $VenvDir }
$venvPython = Join-Path $venvRoot "Scripts/python.exe"
if (-not (Test-Path $venvPython)) {
    throw "virtual environment interpreter not found at $venvPython"
}

Write-Host "== installing the build tooling into the environment"
& $venvPython -m pip install --disable-pip-version-check --upgrade pip setuptools
if ($LASTEXITCODE -ne 0) { throw "pip/setuptools upgrade failed" }

# Build a wheel and install that wheel. An editable install would only work
# while this checkout exists at this path, and the extension launches a real
# `python -m sentinel_engine` from the environment, so site-packages is the only
# supported distribution mechanism here.
$distDir = Join-Path $verifyDir ("dist-" + [Guid]::NewGuid().ToString("N").Substring(0, 12))
New-Item -ItemType Directory -Path $distDir | Out-Null

Write-Host "== building the engine wheel"
& $venvPython -m pip wheel --no-deps --no-build-isolation --wheel-dir $distDir (Join-Path $repoRoot "engine")
if ($LASTEXITCODE -ne 0) { throw "engine wheel build failed" }

$wheel = Get-ChildItem -Path $distDir -Filter "sentinel_engine-*.whl" |
    Sort-Object Name | Select-Object -Last 1
if ($null -eq $wheel) {
    throw "wheel build produced no sentinel_engine wheel in $distDir"
}

Write-Host "== installing $($wheel.Name) and its pinned dependencies"
& $venvPython -m pip install --force-reinstall "$($wheel.FullName)[audit]"
if ($LASTEXITCODE -ne 0) { throw "wheel install failed" }

Write-Host "== installing the dev extra (pytest)"
& $venvPython -m pip install pytest
if ($LASTEXITCODE -ne 0) { throw "dev extra install failed" }

Write-Host "== verifying the installed package, not the source tree"
$modulePath = & $venvPython -I -c "import sentinel_engine, pathlib; print(pathlib.Path(sentinel_engine.__file__).resolve())"
if ($LASTEXITCODE -ne 0) { throw "the installed package does not import" }
if ($modulePath -notlike "*site-packages*") {
    throw "sentinel_engine resolved to '$modulePath', not to site-packages: the install is not a wheel install"
}
Write-Host "   sentinel_engine: $modulePath"

$launch = & $venvPython -I -m sentinel_engine --help
if ($LASTEXITCODE -ne 0) { throw "'python -m sentinel_engine --help' failed" }

Write-Host "== recording the resolved environment"
$freeze = Join-Path $verifyDir "pip-freeze.txt"
& $venvPython -m pip freeze | Out-File -Encoding utf8 $freeze
if ($LASTEXITCODE -ne 0) { throw "could not record the installed environment" }
$pytestVersion = & $venvPython -c "import pytest; print(pytest.__version__)"
if ($LASTEXITCODE -ne 0) { throw "pytest could not be imported from the new environment" }
Write-Host "pytest resolved to $pytestVersion"

Write-Host "== done. Run the tests:"
Write-Host "   wheel: $($wheel.FullName)"
Write-Host "   $venvPython -m pytest engine/tests -q"
Write-Host "== in Code Sentinel Settings, choose '$venvPython' as the engine interpreter."
