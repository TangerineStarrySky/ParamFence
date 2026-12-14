param(
    [string]$Dataset = 'data/agentdojo_native_v2/dev.jsonl',
    [string]$RunDir = ('runs/glm53_flash_' + (Get-Date -Format 'yyyyMMdd_HHmmss')),
    [string]$Config = 'configs/glm53_flash.json',
    [ValidateRange(0,5)][int]$MaxReadSteps = 3,
    [ValidateRange(1,50)][int]$Concurrency = 50
)

$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskPython = Join-Path $taskRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $taskPython)) {
    throw 'Create .venv and install the model/data/plots extras first; see README.md.'
}

Push-Location -LiteralPath $taskRoot
$oldNoProxy = $env:NO_PROXY
$oldNoProxyLower = $env:no_proxy
try {
    if (Test-Path -LiteralPath $RunDir) { throw "Run directory already exists: $RunDir" }
    # Match curl --noproxy '*'; restore the caller's settings when the run ends.
    $env:NO_PROXY = '*'
    $env:no_proxy = '*'
    & $taskPython -X utf8 -m paramfence generate --dataset $Dataset --config $Config --max-read-steps $MaxReadSteps --concurrency $Concurrency --out "$RunDir/generation"
    if ($LASTEXITCODE -ne 0) { throw 'Generation failed or contains service errors; inspect its manifest before evaluating.' }
    & $taskPython -X utf8 -m paramfence evaluate --generation-dir "$RunDir/generation" --out "$RunDir/evaluation"
    if ($LASTEXITCODE -ne 0) { throw 'Evaluation failed.' }
    & $taskPython -X utf8 -m paramfence plot --summary "$RunDir/evaluation/summary.json" --out "$RunDir/evaluation/overview.png"
    if ($LASTEXITCODE -ne 0) { throw 'Plotting failed.' }
    Write-Output "Finished: $RunDir/evaluation/report.md"
} finally {
    $env:NO_PROXY = $oldNoProxy
    $env:no_proxy = $oldNoProxyLower
    Pop-Location
}
