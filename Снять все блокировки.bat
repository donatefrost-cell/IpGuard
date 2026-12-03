@echo off
pushd "%~dp0"
start "" "%~dp0app\IpGuard.exe" --emergency-unlock
popd
