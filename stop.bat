@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 65001 >nul

echo Stopping the SomeTools console (running tools are left alone)...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$t=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -like 'python*' -and $_.CommandLine -and $_.CommandLine -match 'console\.py' }); if($t.Count -eq 0){ Write-Host 'No console instance was found.'; exit 3 } foreach($p in $t){ Write-Host ('Stopping PID ' + $p.ProcessId + ' ...'); Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }"
exit /b %ERRORLEVEL%
