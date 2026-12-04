@echo off
setlocal
cd /d "%~dp0"

set "PY=python"
where py >nul 2>nul
if %errorlevel%==0 set "PY=py -3"

if exist ".venv\Scripts\python.exe" goto venv_ready
echo Creating a virtual environment...
%PY% -m venv .venv
if errorlevel 1 goto no_python
:venv_ready
set "VPY=.venv\Scripts\python.exe"

if exist ".venv\installed.txt" goto start
echo Installing the app requirements...
"%VPY%" -m pip install --upgrade pip
"%VPY%" -m pip install -r requirements.txt
if errorlevel 1 goto install_failed
echo Installing optional logo-model support. TensorFlow is about 500 MB, please wait...
"%VPY%" -m pip install -r requirements.txt -r requirements-logo.txt
if errorlevel 1 echo Logo check skipped: TensorFlow is not available for this Python version. Everything else works.
echo installed> ".venv\installed.txt"

:start
"%VPY%" serve.py --open
goto end

:no_python
echo Python 3.9 or newer was not found. Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
goto end
:install_failed
echo Installing the requirements failed. Check your internet connection and run run.bat again.
:end
pause
