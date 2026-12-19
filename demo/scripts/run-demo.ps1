$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$pythonExe = Join-Path $projectRoot '.venv\Scripts\python.exe'
Set-Location -LiteralPath $projectRoot
$env:PYTHONUTF8 = '1'
& $pythonExe (Join-Path $PSScriptRoot 'verify_demo.py') @args
if ($LASTEXITCODE -ne 0) { throw "Rehearsal failed with exit code $LASTEXITCODE. Read demo/evidence/verification.json." }
