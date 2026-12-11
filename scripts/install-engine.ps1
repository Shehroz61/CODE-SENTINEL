[CmdletBinding()]
param(
    [string]$Python,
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

$bootstrapArgs = @()
if (-not $Python) {
    $launcher = Get-Command py.exe -ErrorAction SilentlyContinue
    if (-not $launcher) {
        throw 'Install 64-bit Python 3.14 or pass the full path to its python.exe using -Python.'
    }
    $Python = $launcher.Source
    $bootstrapArgs = @('-3.14')
}
$check = & $Python @bootstrapArgs -I -c "import sys, struct; print('%d.%d-%d' % (*sys.version_info[:2], struct.calcsize('P') * 8))"
if ($LASTEXITCODE -ne 0 -or $check -ne '3.14-64') {
    throw 'A working 64-bit CPython 3.14 interpreter is required. Pass its executable with -Python.'
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
if ((Test-Path -LiteralPath $InstallDir) -and
    -not (Test-Path -LiteralPath (Join-Path $InstallDir 'pyvenv.cfg')) -and
    @(Get-ChildItem -LiteralPath $InstallDir -Force).Count) {
    throw 'The destination already contains files. Choose a dedicated empty folder for the engine.'
}

& $Python @bootstrapArgs -I -m venv $InstallDir
if ($LASTEXITCODE -ne 0) { throw 'Python could not create the isolated engine environment.' }
$engine = Join-Path $InstallDir 'Scripts/python.exe'
$installation = @('-I', '-m', 'pip', '--isolated', 'install', '--disable-pip-version-check', '--only-binary=:all:', '--upgrade', $Wheel)
if ($Wheelhouse) {
    $installation += @('--no-index', '--find-links', (Resolve-Path -LiteralPath $Wheelhouse).Path)
}
& $engine @installation
if ($LASTEXITCODE -ne 0) { throw 'Engine install failed. Check your Python version and wheel directory, then retry.' }
& $engine -I -m pip check
if ($LASTEXITCODE -ne 0) { throw 'The engine environment has incompatible dependencies.' }
& $engine -I -m sentinel_engine --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The installed engine failed its launch check.' }

Write-Host "Engine interpreter: $engine"
Write-Host 'In VS Code, open the Code Sentinel shield and select Recheck engine.'
Write-Host 'For a custom installation folder, choose this interpreter in Code Sentinel Settings.'
