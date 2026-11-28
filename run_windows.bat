@echo off
rem Email header checker - Windows launcher.
rem Double-click to be asked for a file or folder, or drag a file or folder onto this icon.
setlocal
set "SCRIPT=%~dp0email_fraud_check.py"
where py >nul 2>nul
if %errorlevel%==0 (
    py -3 "%SCRIPT%" %*
) else (
    where python >nul 2>nul
    if errorlevel 1 (
        echo Python 3 is not installed.
        echo Install it free from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
    ) else (
        python "%SCRIPT%" %*
    )
)
echo.
pause
