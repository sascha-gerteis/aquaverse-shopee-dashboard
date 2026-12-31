@echo off
cd /d "%~dp0"
echo Close the sandbox server window before starting this live-mode server.
set SHOPEE_ENV=live
start "Aquaverse Commerce Live" cmd /k python server.py
timeout /t 2 /nobreak >nul
start http://127.0.0.1:8766/
