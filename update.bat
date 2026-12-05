@echo off
setlocal EnableExtensions
cd /d "%~dp0"
chcp 65001 >nul

rem ---------------------------------------------------------------------------
rem 统一更新：拉取更新 + 重新分发母本 + 体检
rem
rem   update.bat              更新
rem   update.bat --check      只检查不动手
rem   update.bat --no-sync    拉取但不重新分发母本
rem   update.bat --dry        全程不写，只打印会做什么
rem
rem 跟 start.bat 一样优先用仓库自己的 .venv，没有再退 py -3 / python。
rem ---------------------------------------------------------------------------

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

%PY% _meta\update.py %*
set "RC=%ERRORLEVEL%"

rem 更新报告是给人看的：双击进来窗口一关就没了，所以这里一定要停一下。
echo.
pause
exit /b %RC%
