@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
"%SystemRoot%\System32\where.exe" py.exe >nul 2>&1
if errorlevel 1 goto python
py -3 -E -P -B -X utf8 "%~dp0guard.py"
goto done
:python
python -E -P -B -X utf8 "%~dp0guard.py"
:done
set "result=%errorlevel%"
pause
exit /b %result%
