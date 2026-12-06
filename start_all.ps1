# Launches all 3 tiers: Python Isolation Forest ML (:8000), Spring Boot (:8080), and React UI (:5173)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  ChronosTrace — Starting Full End-to-End Forensic Stack    " -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan

# Ensure trained Isolation Forest artifacts exist
if (-not (Test-Path "$Root\ml-service\artifacts\flow_iforest.joblib")) {
    Write-Host "[1/3] Training Isolation Forest models on UNSW-NB15..." -ForegroundColor Yellow
    py "$Root\ml-service\train_isolation_forest.py"
}

Write-Host "[1/3] Starting Python Isolation Forest ML Service (http://localhost:8000)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; py ml-service/app.py" -WindowStyle Normal

Write-Host "[2/3] Starting Spring Boot Forensic Backend (http://localhost:8080)..." -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "cd '$Root'; .\gradlew.bat bootRun" -WindowStyle Normal

Write-Host "[3/3] Starting React + Cytoscape.js Frontend (http://localhost:5173)..." -ForegroundColor Green
$NodePath = "C:\Program Files\nodejs"
Start-Process powershell -ArgumentList "-NoExit", "-Command", "`$env:PATH = '$NodePath;' + `$env:PATH; cd '$Root\frontend'; npm.cmd run dev" -WindowStyle Normal

Write-Host ""
Write-Host "All services launched! Open http://localhost:5173 once Spring Boot prints Started IngestionApplication." -ForegroundColor Cyan
