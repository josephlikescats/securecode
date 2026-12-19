param([int]$Port = 8000)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $pythonExe)) { throw 'Create .venv first; see demo/README.md.' }
$runtimePath = Join-Path $projectRoot 'demo\runtime'
New-Item -ItemType Directory -Path $runtimePath -Force | Out-Null
$env:SECURECODE_HISTORY_DB = Join-Path $runtimePath 'demo-history.db'
$env:PYTHONUTF8 = '1'
Set-Location -LiteralPath $projectRoot
Write-Host "Demo history: $env:SECURECODE_HISTORY_DB"
Write-Host "API docs: http://127.0.0.1:$Port/docs (Ctrl+C to stop)"
& $pythonExe -m uvicorn src.api.main:app --host 127.0.0.1 --port $Port
exit $LASTEXITCODE
