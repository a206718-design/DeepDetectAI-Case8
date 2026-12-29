@echo off
title DeepDetect AI (Case Study 8) - Security Verification Lab
echo Running DeepDetect AI (Case Study 8) Security Verification Lab...
echo.

python -c "import sys; sys.exit(0)" >nul 2>&1
if %errorlevel%==0 (
    python run_demo.py
    goto end
)

py -3 -c "import sys; sys.exit(0)" >nul 2>&1
if %errorlevel%==0 (
    py -3 run_demo.py
    goto end
)

echo [ERROR] Python 3.10+ was not found on PATH (or Microsoft Store alias intercepted 'python').
echo Install Python 3.12 from Microsoft Store or https://www.python.org/downloads/ (check 'Add python.exe to PATH').
echo Backup captured output is available in: demo\evidence\demo-output.txt

:end
echo.
pause
