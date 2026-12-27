@echo off
rem Starts the whole project: Docker Desktop, GRC, Blue, Juice Shop and the console, then opens the browser.
rem Closing this window stops the console. To stop the rest: docker compose stop
title Purple-team console
cd /d "%~dp0"

curl -s -o nul http://127.0.0.1:8080
if not errorlevel 1 set RUNNING=1

docker info >nul 2>&1
if not errorlevel 1 goto parts
echo Starting Docker Desktop. This can take a minute or two...
docker desktop start
docker info >nul 2>&1
if errorlevel 1 goto nodocker

:parts
echo Starting GRC, Blue and Juice Shop...
docker compose up -d
if errorlevel 1 echo WARNING: some parts did not start, so their pages will be empty. The reason is above.

if defined RUNNING (
    echo The console is already running. If you changed .env, close its window and run this again.
    start http://127.0.0.1:8080
    pause
    exit /b
)
start "" /b cmd /c "curl -s -o nul --retry 30 --retry-delay 1 --retry-connrefused http://127.0.0.1:8080 & start http://127.0.0.1:8080"
".venv\Scripts\python.exe" -m console
pause
exit /b

:nodocker
echo Docker Desktop did not start. Open it yourself, wait until it is ready, and run this again.
pause
exit /b 1
