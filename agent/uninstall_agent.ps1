param(
    [string]$Password = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

$env:PYTHONPATH = $root
$dataDir = "C:\ProgramData\OGK"

if ($Password -eq "") {
    & $py -m agent.cli --data-dir $dataDir uninstall
} else {
    & $py -m agent.cli --data-dir $dataDir uninstall --password $Password
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

sc.exe stop OpenGuardKidsAgent | Out-Null
& $py -m agent.service.win_service remove
Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "OpenGuardKidsTray" -ErrorAction SilentlyContinue
Write-Host "Da go cai dat hop phap va khoi phuc mang."
