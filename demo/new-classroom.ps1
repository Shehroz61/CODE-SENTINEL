$ErrorActionPreference = 'Stop'
$destination = Join-Path ([IO.Path]::GetTempPath()) ('Sentinel-Classroom-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'classroom') -Destination $destination -Recurse
Write-Output $destination
