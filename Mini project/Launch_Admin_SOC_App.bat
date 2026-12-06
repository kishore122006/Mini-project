@echo off
cd /d "%~dp0"

powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8001 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }"

start "Admin SOC Server" /min cmd /c "cd /d "%~dp0" && python -m uvicorn admin_app:app --host 127.0.0.1 --port 8001"
timeout /t 3 /nobreak >nul
start "" msedge --app=http://127.0.0.1:8001/