@echo off
rem windows/agy-proxy.bat — 转发至 hakimi-linux.py proxy 子命令。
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

%PYCMD% "%ROOT%\hakimi-linux.py" proxy %*
exit /b %errorlevel%
