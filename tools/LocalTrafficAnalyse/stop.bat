@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "LIST_ONLY=0"
if /I "%~1"=="--list" set "LIST_ONLY=1"
set "NO_PAUSE=0"
if /I "%~1"=="--yes" set "NO_PAUSE=1"

if "%LIST_ONLY%"=="1" (
  echo Listing running instances only. No process will be stopped.
) else (
  echo Stopping the local traffic analyzer for this project...
  echo Packets still held in memory will be lost. Export them first if needed.
)
echo.

powershell -NoProfile -ExecutionPolicy Bypass -Command "$root=[IO.Path]::GetFullPath('.'); $venv=[IO.Path]::Combine($root,'.venv','Scripts','python.exe'); $targets=@(Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'LocalTrafficAnalyzer.exe' -or (($_.Name -eq 'msedge.exe' -or $_.Name -eq 'chrome.exe') -and $_.CommandLine -and $_.CommandLine -match 'LocalTrafficAnalyse-' -and $_.CommandLine -match '--app=') -or ($_.Name -eq 'python.exe' -and $_.CommandLine -and (($_.ExecutablePath -eq $venv -and $_.CommandLine -match 'run(_desktop)?\.py') -or ($_.CommandLine.IndexOf($root,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.CommandLine -match 'run(_desktop)?\.py'))) }); if ($targets.Count -eq 0) { Write-Host 'No running LocalTrafficAnalyse instance was found.'; exit 3 }; foreach ($target in $targets) { if ($env:LIST_ONLY -eq '1') { Write-Host ('Running LocalTrafficAnalyse PID: ' + $target.ProcessId + ' (' + $target.Name + ')'); continue }; Write-Host ('Stopping LocalTrafficAnalyse PID ' + $target.ProcessId + ' (' + $target.Name + ') ...'); try { Stop-Process -Id $target.ProcessId -Force -ErrorAction SilentlyContinue; if (Get-Process -Id $target.ProcessId -ErrorAction SilentlyContinue) { throw 'process is still running' }; Write-Host 'Stopped.' } catch { Write-Host ('Failed to stop PID ' + $target.ProcessId + ': ' + $_.Exception.Message); exit 1 } }"

set "RC=%ERRORLEVEL%"
if /I "%~1"=="--list" goto :end
if "%NO_PAUSE%"=="1" goto :end
echo.
pause
:end
exit /b %RC%
