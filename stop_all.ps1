# Stops processes listening on ports 8000 (ML), 8080 (Spring Boot), and 5173 (Vite React UI)
$ports = @(8000, 8080, 5173)
foreach ($p in $ports) {
    $conns = Get-NetTCPConnection -LocalPort $p -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique
    foreach ($pidVal in $conns) {
        if ($pidVal -and $pidVal -gt 0) {
            Stop-Process -Id $pidVal -Force -ErrorAction SilentlyContinue
            Write-Host "Stopped PID $pidVal on port $p" -ForegroundColor Yellow
        }
    }
}
Write-Host "All ChronosTrace services stopped." -ForegroundColor Green
