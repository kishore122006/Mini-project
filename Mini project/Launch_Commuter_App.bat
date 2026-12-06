@echo off
title NagarTransit Commuter App
cd /d "%~dp0"

:: Kill any old instance running on port 8000
for /f "tokens=5" %%a in ('netstat -aon ^| findstr :8000') do taskkill /f /pid %%a >nul 2>&1

:: Start Commuter Backend (Port 8000) minimized in background
start /min cmd /c "uvicorn main:app --port 8000"

:: Wait 2 seconds for server to start
timeout /t 2 /nobreak >nul

:: Launch directly as an isolated desktop app window
start msedge --app=http://127.0.0.1:8000/
exit