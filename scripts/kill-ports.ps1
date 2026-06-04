# Frees backend (8010) and frontend (3000-3002) ports so npm start can bind.
$ports = @(8010, 3000, 3001, 3002)
foreach ($port in $ports) {
    # Method 1: Get-NetTCPConnection (PowerShell)
    $conn = Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue
    if ($conn) {
        $conn | ForEach-Object {
            $procId = $_.OwningProcess
            Write-Host "Stopping PID $procId on port $port"
            Stop-Process -Id $procId -Force -ErrorAction SilentlyContinue
        }
    }
    # Method 2: netstat fallback (finds PIDs even when Get-NetTCPConnection doesn't)
    $line = netstat -ano | Select-String ":\s*$port\s+.*LISTENING"
    if ($line) {
        $parts = $line -split '\s+'
        $procId = $parts[-1]
        if ($procId -match '^\d+$') {
            Write-Host "Stopping PID $procId on port $port (netstat)"
            taskkill /F /PID $procId 2>$null
        }
    }
}
Write-Host "Ports cleared. Starting..."
