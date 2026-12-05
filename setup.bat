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

rem ---- 自检 + 准备。参数原样透传：setup.bat --check 只检查不动手 ----
%PY% _meta\setup.py %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
  echo [完成] 所有工具都已就绪，现在可以双击 start.bat 启动控制台。
) else (
  echo [完成] 还有工具没准备好——上面写了缺什么、怎么补。
  echo        控制台照样能用，那几张卡会是灰的；补齐后再跑一次 setup.bat。
)
pause
exit /b %RC%
