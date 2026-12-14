param(
    [string]$Dataset = 'data/agentdojo_native_v2/dev.jsonl',
    [string]$RunDir = ('runs/qwen3_8b_' + (Get-Date -Format 'yyyyMMdd_HHmmss')),
    [string]$Config = 'configs/siliconflow_qwen3_8b.json',
    [ValidateRange(0,5)][int]$MaxReadSteps = 3,
    [ValidateRange(1,50)][int]$Concurrency = 10,
    [string]$ResumeFrom = '',
    [switch]$ReplaceApiKey
)

$ErrorActionPreference = 'Stop'
$taskRoot = Split-Path -Parent $PSScriptRoot
$taskPython = Join-Path $taskRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $taskPython)) {
    throw 'Create .venv and install the model/data/plots extras first; see README.md.'
}

Push-Location -LiteralPath $taskRoot
try {
    if (Test-Path -LiteralPath $RunDir) { throw "Run directory already exists: $RunDir" }
    $taskSavedKey = [Environment]::GetEnvironmentVariable('SILICONFLOW_API_KEY', 'User')
    if ($taskSavedKey) { $env:SILICONFLOW_API_KEY = $taskSavedKey }
    Remove-Variable taskSavedKey -ErrorAction SilentlyContinue
    if ($ReplaceApiKey -or -not $env:SILICONFLOW_API_KEY) {
        $taskSecureKey = Read-Host 'SiliconFlow API key (hidden; saved to your Windows user environment)' -AsSecureString
        try {
            if ($taskSecureKey.Length -eq 0) { throw 'API key cannot be empty.' }
            $taskKeyPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($taskSecureKey)
            try {
                $taskPlainKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($taskKeyPointer).Trim()
                if (-not $taskPlainKey) { throw 'API key cannot be empty.' }
                [Environment]::SetEnvironmentVariable('SILICONFLOW_API_KEY', $taskPlainKey, 'User')
                $env:SILICONFLOW_API_KEY = $taskPlainKey
            } finally {
                [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($taskKeyPointer)
                Remove-Variable taskPlainKey -ErrorAction SilentlyContinue
            }
            Write-Host 'API key saved. Future runs will reuse it automatically.'
        } finally {
            $taskSecureKey.Dispose()
            Remove-Variable taskSecureKey -ErrorAction SilentlyContinue
        }
    } else {
        Write-Host 'Using the saved SILICONFLOW_API_KEY.'
    }
    Write-Host "Starting generation (concurrency=$Concurrency): $RunDir"
    if ($ResumeFrom) { Write-Host "Reusing successful inputs from: $ResumeFrom" }
    $taskGenerateArgs = @('-X', 'utf8', '-m', 'paramfence', 'generate', '--dataset', $Dataset, '--config', $Config,
        '--max-read-steps', $MaxReadSteps, '--concurrency', $Concurrency, '--out', "$RunDir/generation")
    if ($ResumeFrom) { $taskGenerateArgs += @('--resume-from', $ResumeFrom) }
    & $taskPython @taskGenerateArgs
    if ($LASTEXITCODE -ne 0) { throw 'Generation failed or contains service errors; inspect its manifest before evaluating.' }
    & $taskPython -X utf8 -m paramfence evaluate --generation-dir "$RunDir/generation" --out "$RunDir/evaluation"
    if ($LASTEXITCODE -ne 0) { throw 'Evaluation failed.' }
    & $taskPython -X utf8 -m paramfence plot --summary "$RunDir/evaluation/summary.json" --out "$RunDir/evaluation/overview.png"
    if ($LASTEXITCODE -ne 0) { throw 'Plotting failed.' }
    Write-Output "Finished: $RunDir/evaluation/report.md"
} finally {
    Pop-Location
}
