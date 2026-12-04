@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 65001 >nul

set "PY="
where py >nul 2>&1
if not errorlevel 1 (
  set "PY=py -3"
) else (
  set "PY=python"
)

%PY% -c "import sys;raise SystemExit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3.10+ is required. https://www.python.org/downloads/
  pause
  exit /b 1
)

%PY% startupaudit.py %*
if errorlevel 1 pause
