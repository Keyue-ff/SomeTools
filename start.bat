@echo off
setlocal
cd /d "%~dp0"

net session >nul 2>&1
if errorlevel 1 (
  echo [INFO] Packet capture, firewall blocking and hosts blocking need Administrator rights.
  echo        The tool will show a UAC prompt on startup - click "Yes" to authorize.
  echo        To skip the prompt, run with --admin-mode off.
  echo.
)

if not exist ".venv\Scripts\python.exe" (
  echo [1/2] Creating local Python environment...
  python -m venv .venv
  if errorlevel 1 goto :error
  echo [2/2] Installing dependencies...
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 goto :error
)

".venv\Scripts\python.exe" run_desktop.py
if errorlevel 1 goto :error
goto :eof

:error
echo.
echo Startup failed. See the message above.
pause
exit /b 1
