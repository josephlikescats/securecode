param([int]$Port = 3000)
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$webRoot = Join-Path $projectRoot 'src\web'
if (-not (Test-Path -LiteralPath (Join-Path $webRoot 'node_modules'))) { throw 'Run npm ci in src/web first.' }
Set-Location -LiteralPath $webRoot
Write-Host "Dashboard: http://127.0.0.1:$Port/scan (Ctrl+C to stop)"
& npm.cmd run dev -- --port $Port --strictPort
exit $LASTEXITCODE
