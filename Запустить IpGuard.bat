@echo off
pushd "%~dp0"
if exist ".\staging\IpGuard.exe" (
    powershell -NoProfile -Command "$ErrorActionPreference='Stop'; while (Get-Process IpGuard -ErrorAction SilentlyContinue) { Write-Host 'Close IpGuard in tray (Exit), then press Enter...'; Read-Host | Out-Null }; for ($i=0; $i -lt 15; $i++) { try { Copy-Item '.\staging\*' '.\app\' -Recurse -Force; break } catch { if ($i -eq 14) { throw }; Start-Sleep -Milliseconds 300 } }; $src=(Get-Item '.\staging\IpGuard.exe').Length; $dst=(Get-Item '.\app\IpGuard.exe').Length; if ($src -eq $dst) { Remove-Item '.\staging' -Recurse -Force }"
)
start "" "%~dp0app\IpGuard.exe"
popd
