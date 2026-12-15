@echo off
rem Starts one copy of the test app with the env file you name, e.g.  start-copy.cmd .env.entra.pilot
rem The audit log is also written to evidence\<name>-app.log (e.g. evidence\entra.pilot-app.log).
setlocal
cd /d "%~dp0"
if "%~1"=="" (
  echo Usage: start-copy.cmd ^<env file^>     e.g. start-copy.cmd .env.entra.pilot
  exit /b 1
)
if not exist "%~1" (
  echo %~1 not found. Run the setup script first, or copy the matching .example file and fill it in.
  exit /b 1
)
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\check-env.js "%~1" || exit /b 1
set "COPY=%~nx1"
set "COPY=%COPY:.env.=%"
if not exist evidence mkdir evidence
if not defined APP_LOG_FILE set "APP_LOG_FILE=%~dp0evidence\%COPY%-app.log"
echo Starting %~1   log: %APP_LOG_FILE%   stop: Ctrl+C
"%NODE%" --env-file="%~1" src\server.js
