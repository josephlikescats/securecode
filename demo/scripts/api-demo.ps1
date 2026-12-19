param([string]$ApiUrl = 'http://127.0.0.1:8000')
$ErrorActionPreference = 'Stop'
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
Set-Location -LiteralPath $projectRoot
$sourcePath = Join-Path $projectRoot 'demo\fixtures\python\sql_vulnerable.py'
$code = [System.IO.File]::ReadAllText($sourcePath)
$body = @{code=$code; language='python'; file_path='demo/fixtures/python/sql_vulnerable.py'} | ConvertTo-Json
$scan = Invoke-RestMethod -Uri "$ApiUrl/api/v1/scan" -Method Post -ContentType 'application/json' -Body $body
Write-Host "Scan $($scan.scan_id): $($scan.findings.Count) findings; parse_ok=$($scan.parse_ok)"
$scan.findings | Select-Object title,cwe_id,severity,source_line,sink_line,sink_callee | Format-Table
$fixBody = @{code=$code; language='python'; file_path='demo/fixtures/python/sql_vulnerable.py'} | ConvertTo-Json
$fix = Invoke-RestMethod -Uri "$ApiUrl/api/v1/fix/suggest" -Method Post -ContentType 'application/json' -Body $fixBody
$fix.suggestions | Select-Object kind,title,applied | Format-Table
Write-Host $fix.suggestions[0].diff
$testBody = @{findings=@($scan.findings); language='python'; file_path='demo/fixtures/python/sql_vulnerable.py'} | ConvertTo-Json -Depth 30
$tests = Invoke-RestMethod -Uri "$ApiUrl/api/v1/tests/generate" -Method Post -ContentType 'application/json' -Body $testBody
$tests.tests | Select-Object name,kind,runnable | Format-Table
Invoke-RestMethod -Uri "$ApiUrl/api/v1/stats" | Format-List
