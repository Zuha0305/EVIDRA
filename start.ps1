# Run .\start.ps1 to serve EVIDRA, or .\start.ps1 -Check to test and exit.
param([switch]$Check)

$ErrorActionPreference = 'Stop'
$listeners = [Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
foreach ($listener in $listeners) {
    if ($listener.Port -eq 8000) {
        throw "Port $($listener.Port) is already in use. Stop the existing server first."
    }
}

$python = Join-Path $PSScriptRoot 'backend\venv\Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) {
    $envDir = Join-Path $PSScriptRoot '.venv'
    $python = Join-Path $envDir 'Scripts\python.exe'
    if (!(Test-Path -LiteralPath $python)) {
        & py.exe -3.13 -m venv $envDir
        if ($LASTEXITCODE) { throw 'Could not create the Python 3.13 environment.' }
    }
    & $python -m pip install -r (Join-Path $PSScriptRoot 'requirements.txt')
    if ($LASTEXITCODE) { throw 'Backend dependency installation failed.' }
}

$servers = @()
try {
    $servers += Start-Process -FilePath $python -WorkingDirectory $PSScriptRoot -NoNewWindow -PassThru `
        -ArgumentList '-m uvicorn backend.app.main:app --host 127.0.0.1 --port 8000'

    $deadline = [DateTime]::UtcNow.AddSeconds(90)
    $ready = $false
    while ($true) {
        foreach ($server in $servers) {
            if ($server.HasExited) { throw "Server exited with code $($server.ExitCode). See output above." }
        }
        if (!$ready) {
            try {
                $null = Invoke-WebRequest 'http://127.0.0.1:8000/openapi.json' -UseBasicParsing -TimeoutSec 3
            } catch {
                if ([DateTime]::UtcNow -gt $deadline) { throw }
                Start-Sleep -Milliseconds 500
                continue
            }
            Write-Host 'EVIDRA is ready at http://127.0.0.1:8000/'
            Write-Host 'API docs at http://127.0.0.1:8000/docs'
            if ($Check) { break }
            $ready = $true
            Write-Host 'Press Ctrl+C to stop the server.'
        }
        Start-Sleep -Seconds 1
    }
} finally {
    # The Windows virtual environment launcher can spawn a child Python process.
    foreach ($server in $servers) {
        if (!$server.HasExited) {
            & taskkill.exe /PID $server.Id /T /F
        }
    }
}
