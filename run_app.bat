@echo off
cd /d "%~dp0"

where pyw >nul 2>nul
if %errorlevel%==0 (
    start "" pyw password_tool.py
    exit /b
)

where pythonw >nul 2>nul
if %errorlevel%==0 (
    start "" pythonw password_tool.py
    exit /b
)

where python >nul 2>nul
if %errorlevel%==0 (
    python password_tool.py
    exit /b
)

echo Python was not found on this computer.
echo Install it from https://www.python.org/downloads/
echo During setup, tick "Add python.exe to PATH".
pause
