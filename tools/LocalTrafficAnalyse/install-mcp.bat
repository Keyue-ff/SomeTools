@echo off
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
  echo [WARN] Packet capture and firewall blocking need Administrator rights.
  echo        Run this script as administrator for full functionality.
  echo.
)

if not exist ".venv\Scripts\python.exe" (
  echo [ERROR] .venv not found. Create it first:  python -m venv .venv
  pause
  exit /b 1
)

".venv\Scripts\python.exe" tools\install_mcp.py %*
set RC=%ERRORLEVEL%

echo.
if %RC% neq 0 (
  echo Some hosts failed to configure. See the messages above.
) else (
  echo Done.
)
if "%~1"=="" pause
exit /b %RC%
