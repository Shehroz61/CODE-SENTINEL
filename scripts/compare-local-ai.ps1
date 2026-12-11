param(
    [Parameter(Mandatory)][string]$Model,
    [string]$RuntimeDir = ".verify/ollama-0.40.21",
    [string]$OutputDir = ".verify/model-comparison"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path -Parent $PSScriptRoot)
if ($Model -notmatch '^[A-Za-z0-9][A-Za-z0-9._:-]{0,149}$') {
    throw "Pass an installed tag without a registry path."
}
$runtimePrefix = (Resolve-Path -LiteralPath $RuntimeDir).Path + [IO.Path]::DirectorySeparatorChar
$outDir = (New-Item -ItemType Directory -Path $OutputDir -Force).FullName
$name = $Model.Replace(':', '-')

function Measure-Runtime {
    $processes = Get-Process -Name ollama,llama-server -ErrorAction SilentlyContinue | Where-Object {
        $_.Path -and $_.Path.StartsWith($runtimePrefix, [StringComparison]::OrdinalIgnoreCase)
    }
    return @{
        processes = @($processes).Count
        workingSetBytes = ($processes | Measure-Object -Property WorkingSet64 -Sum).Sum
        privateBytes = ($processes | Measure-Object -Property PrivateMemorySize64 -Sum).Sum
    }
}

$baseline = Measure-Runtime
if ($baseline.processes -eq 0) { throw "No running Ollama process was found in the specified runtime directory." }
$memory = @{
    intervalMs = 500
    baseline = $baseline
    peakWorkingSetBytes = [long]0
    peakPrivateBytes = [long]0
    maxProcesses = 0
}
$probe = Start-Process -FilePath (Get-Command node).Source -ArgumentList @("scripts/compare-local-ai.mjs", $Model) -WindowStyle Hidden -PassThru `
    -RedirectStandardOutput (Join-Path $outDir "$name.json") -RedirectStandardError (Join-Path $outDir "$name.err.log")
while (-not $probe.HasExited) {
    $sample = Measure-Runtime
    $memory.peakWorkingSetBytes = [Math]::Max([long]$memory.peakWorkingSetBytes, [long]$sample.workingSetBytes)
    $memory.peakPrivateBytes = [Math]::Max([long]$memory.peakPrivateBytes, [long]$sample.privateBytes)
    $memory.maxProcesses = [Math]::Max($memory.maxProcesses, $sample.processes)
    Start-Sleep -Milliseconds $memory.intervalMs
}
$probe.WaitForExit()
$memory | ConvertTo-Json -Depth 4 | Set-Content -Encoding utf8 (Join-Path $outDir "$name.memory.json")
if ($probe.ExitCode -ne 0) {
    Get-Content (Join-Path $outDir "$name.err.log")
    exit $probe.ExitCode
}
Write-Output "Comparison artifacts saved in $outDir"
