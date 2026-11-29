# Yêu cầu chạy PowerShell với quyền Administrator
param(
    [string]$ServerUrl = "http://127.0.0.1:8443",
    [string]$EnrollCode = ""
)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$py = Join-Path $root ".venv\Scripts\python.exe"
if (-not (Test-Path $py)) { $py = "python" }

$dataDir = "C:\ProgramData\OGK"
New-Item -ItemType Directory -Force $dataDir | Out-Null
icacls $dataDir /inheritance:r /grant:r "SYSTEM:(OI)(CI)F" /grant:r "Administrators:(OI)(CI)F" /grant:r "Users:(OI)(CI)R" | Out-Null

$env:PYTHONPATH = $root
if ($EnrollCode -ne "") {
    & $py -m agent.cli --data-dir $dataDir --server $ServerUrl enroll $EnrollCode
}

# Cài đặt Windows Service chạy dưới LocalSystem + SCM Recovery
& $py -m agent.service.win_service --startup auto install
sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/5000/restart/10000 | Out-Null
sc.exe start OpenGuardKidsAgent

# Đăng ký Tray UI tự khởi động cho mọi người dùng
$trayCmd = "`"$py`" -m agent.tray.tray_app"
New-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "OpenGuardKidsTray" -Value $trayCmd -PropertyType String -Force | Out-Null

Write-Host "Da cai dat OpenGuard Kids Agent thanh cong."
