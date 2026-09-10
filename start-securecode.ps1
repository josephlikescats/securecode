$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$python = Join-Path $projectRoot ".venv\Scripts\uvicorn.exe"
$webRoot = Join-Path $projectRoot "src\web"

if (-not (Test-Path $python)) {
    throw "Python virtual environment not found at $python"
}

Start-Process -FilePath $python `
    -ArgumentList "src.api.main:app --host 127.0.0.1 --port 8000" `
    -WorkingDirectory $projectRoot `
    -WindowStyle Hidden

Start-Process -FilePath "npm.cmd" `
    -ArgumentList "run dev" `
    -WorkingDirectory $webRoot `
    -WindowStyle Hidden