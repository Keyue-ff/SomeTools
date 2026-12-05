@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 65001 >nul

rem ---- 找 Python：仓库自带的 .venv 优先，其次 py -3，最后 python ----
set "PY="
if exist ".venv\Scripts\python.exe" (
  set "PY=.venv\Scripts\python.exe"
) else (
  where py >nul 2>&1
  if not errorlevel 1 (
    set "PY=py -3"
  ) else (
    set "PY=python"
  )
)

%PY% -c "import sys;raise SystemExit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1
if errorlevel 1 (
  echo [ERROR] Python 3.10+ is required. https://www.python.org/downloads/
  pause
  exit /b 1
)

rem ---- 就绪速查：只说清楚「缺什么、怎么补」，不在这儿做耗时构建 ----
rem dotnet publish 可能要几分钟，那是 setup.bat 的活；这里只报状态，
rem 免得用户看着像卡住了。控制台照样起——没准备好的卡片会是灰的而已。
if exist "_meta\setup.py" (
  %PY% _meta\setup.py --quick
  if errorlevel 1 (
    echo.
    echo [提示] 上面的工具还没准备好，跑 setup.bat 可以把它们补齐。
  )
)

echo.
%PY% console.py %*
if errorlevel 1 pause
