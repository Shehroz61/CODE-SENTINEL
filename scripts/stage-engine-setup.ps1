[CmdletBinding()]
param([Parameter(Mandatory)][string]$Wheel)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$extension = Join-Path $root 'extension'
$version = (Get-Content -LiteralPath (Join-Path $extension 'package.json') -Raw | ConvertFrom-Json).version
$engineWheel = Get-Item -LiteralPath $Wheel
if ($engineWheel.Name -cne "sentinel_engine-$version-py3-none-any.whl") {
    throw "Expected the first-party sentinel_engine-$version-py3-none-any.whl."
}
$out = Join-Path $extension 'engine-setup'
New-Item -ItemType Directory -Force -Path $out | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'install-engine.ps1') -Destination (Join-Path $out 'install-engine.ps1')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'scanner-setup.py') -Destination (Join-Path $out 'scanner-setup.py')
Copy-Item -LiteralPath (Join-Path $root 'engine/src/sentinel_engine/native_tools.py') -Destination (Join-Path $out 'native_tools.py')
Copy-Item -LiteralPath $engineWheel.FullName -Destination (Join-Path $out $engineWheel.Name)
