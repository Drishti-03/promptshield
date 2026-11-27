@echo off
title PromptShield Setup
cd /d "%~dp0"
echo ============================================
echo   PromptShield - automatic setup and run
echo ============================================
echo.

REM ---- 1. Pick a Python command ----
set PYCMD=
py -3.11 --version >nul 2>nul && set PYCMD=py -3.11
if "%PYCMD%"=="" ( py -3.12 --version >nul 2>nul && set PYCMD=py -3.12 )
if "%PYCMD%"=="" ( py -3.10 --version >nul 2>nul && set PYCMD=py -3.10 )
if "%PYCMD%"=="" ( python --version >nul 2>nul && set PYCMD=python )
if "%PYCMD%"=="" (
  echo ERROR: Python was not found. Install Python 3.11 from python.org
  echo and tick "Add Python to PATH", then double-click this file again.
  pause
  exit /b 1
)
echo Using: %PYCMD%
%PYCMD% --version

REM ---- 2. Create the virtual environment (only if missing) ----
if not exist "venv\Scripts\python.exe" (
  echo Creating virtual environment...
  %PYCMD% -m venv venv
  if errorlevel 1 (
    echo ERROR: could not create venv. Take a screenshot and send it to me.
    pause
    exit /b 1
  )
)

REM ---- 3. Install packages ----
echo Installing packages (this can take 5-15 minutes the first time)...
venv\Scripts\python.exe -m pip install --upgrade pip
venv\Scripts\python.exe -m pip install -r requirements.txt
if errorlevel 1 (
  echo.
  echo ERROR: package install failed. Take a screenshot of the red text above and send it to me.
  pause
  exit /b 1
)
venv\Scripts\python.exe -m spacy download en_core_web_sm

REM ---- 4. Create .env with an API key ----
if not exist ".env" (
  if exist ".env.example" copy ".env.example" ".env" >nul
)
if exist ".env" (
  powershell -NoProfile -Command "(Get-Content .env) -replace '^API_KEY=.*','API_KEY=promptshield123' | Set-Content .env"
) else (
  echo API_KEY=promptshield123> .env
)
set API_KEY=promptshield123

REM ---- 5. Run the app ----
echo.
echo Starting PromptShield... open http://localhost:8501 in your browser.
echo Keep this window open. Press Ctrl+C to stop.
echo.
venv\Scripts\python.exe run.py
pause
