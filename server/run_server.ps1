param(
    [int]$Port = 8443,
    [switch]$UseTls
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

$env:PYTHONPATH = $root
$env:OGK_AUTO_SEED = "1"

if ($UseTls) {
    $certDir = Join-Path $root "certs_dev"
    & $py -c "from pathlib import Path; from common.crypto.tls import generate_lab_ca_and_server_cert; print(generate_lab_ca_and_server_cert(Path('$certDir')))"
    $env:OGK_COOKIE_SECURE = "true"
    & $py -m uvicorn server.app.main:app --host 0.0.0.0 --port $Port --workers 1 `
        --ssl-certfile "$certDir\server.crt" --ssl-keyfile "$certDir\server.key"
} else {
    & $py -m uvicorn server.app.main:app --host 127.0.0.1 --port $Port --workers 1
}
