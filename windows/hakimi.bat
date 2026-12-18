@echo off
rem windows/hakimi.bat — 无参数双击时默认执行傻瓜式 up，出错自动 pause 防闪退；有参数时原样透传。
setlocal
set "ROOT=%~dp0.."

set "PYCMD="
where py >nul 2>nul && set "PYCMD=py -3"
if not defined PYCMD where python >nul 2>nul && set "PYCMD=python"
if not defined PYCMD where python3 >nul 2>nul && set "PYCMD=python3"
if not defined PYCMD (
  echo 未找到 Python 3，请先安装 Python 3.9+ 并勾选 PATH。 1>&2
  pause
  exit /b 1
)

if "%~1"=="" (
  %PYCMD% "%ROOT%\hakimi-linux.py" up
  if errorlevel 1 (
    pause
    exit /b %errorlevel%
  )
  exit /b 0
)

%PYCMD% "%ROOT%\hakimi-linux.py" %*
exit /b %errorlevel%
