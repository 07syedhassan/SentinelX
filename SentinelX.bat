
@echo off
title SentinelX Launcher

cd /d D:\SentinelX

echo Starting SentinelX...

start "SentinelX Server" cmd /k "cd /d D:\SentinelX && venv\Scripts\python.exe run.py"

timeout /t 4 /nobreak >nul

start "" http://127.0.0.1:5000/

exit
