[CmdletBinding()]
param(
    [string]$Python,
    [switch]$Launcher,
    [string]$Wheel,
    [string]$Wheelhouse,
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'CodeSentinel/engine')
)

$ErrorActionPreference = 'Stop'
if (-not $Wheel) {
    $matches = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter 'sentinel_engine-*.whl' -File)
    if ($matches.Count -ne 1) {
        throw 'Place the matching Code Sentinel engine wheel beside this script or pass its path with -Wheel.'
    }
    $Wheel = $matches[0].FullName
}
$Wheel = (Resolve-Path -LiteralPath $Wheel).Path
if (-not $Wheelhouse -and (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'wheelhouse') -PathType Container)) {
    $Wheelhouse = Join-Path $PSScriptRoot 'wheelhouse'
}

$bootstrapArgs = if ($Launcher) { @('-3.14') } else { @() }
if (-not $Python) {
    $pythonLauncher = Get-Command py.exe -ErrorAction SilentlyContinue
    if (-not $pythonLauncher) {
        throw 'Install 64-bit Python 3.14 or pass the full path to its python.exe using -Python.'
    }
    $Python = $pythonLauncher.Source
    $bootstrapArgs = @('-3.14')
}
$check = & $Python @bootstrapArgs -I -c "import sys, struct; print('%d.%d-%d' % (*sys.version_info[:2], struct.calcsize('P') * 8))"
if ($LASTEXITCODE -ne 0 -or $check -ne '3.14-64') {
    throw 'A working 64-bit CPython 3.14 interpreter is required. Pass its executable with -Python.'
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
if ((Test-Path -LiteralPath $InstallDir) -and @(Get-ChildItem -LiteralPath $InstallDir -Force).Count) {
    throw 'The destination already contains files. Choose a dedicated empty folder for the engine.'
}

& $Python @bootstrapArgs -I -m venv $InstallDir
if ($LASTEXITCODE -ne 0) { throw 'Python could not create the isolated engine environment.' }
$engine = Join-Path $InstallDir 'Scripts/python.exe'
$env:PIP_CONFIG_FILE = 'nul'
$installation = @('-I', '-m', 'pip', '--isolated', '--no-input', 'install', '--disable-pip-version-check',
    '--only-binary=:all:', '--retries', '2', '--timeout', '15', '--upgrade', "$Wheel[audit]")
if ($Wheelhouse) {
    $installation += @('--no-index', '--find-links', (Resolve-Path -LiteralPath $Wheelhouse).Path)
} else {
    $installation += @('--index-url', 'https://pypi.org/simple')
}
& $engine @installation
if ($LASTEXITCODE -ne 0) { throw 'Engine install failed. Check your Python version and wheel directory, then retry.' }
& $engine -I -m pip check
if ($LASTEXITCODE -ne 0) { throw 'The engine environment has incompatible dependencies.' }
$audit = & $engine -I -m pip_audit --version
if ($LASTEXITCODE -ne 0 -or ($audit -join ' ') -notmatch '^pip-audit 2\.10\.1$') {
    throw 'The installed environment could not start the pinned pip-audit. Check the approved wheelhouse or PyPI access.'
}
& $engine -I -m sentinel_engine --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The installed engine failed its launch check.' }

Write-Host "Engine interpreter: $engine"
Write-Host 'In VS Code, open the Code Sentinel shield and select Recheck engine.'
Write-Host 'For a custom installation folder, choose this interpreter in Code Sentinel Settings.'
