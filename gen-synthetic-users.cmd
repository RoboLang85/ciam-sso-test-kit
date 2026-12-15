@echo off
rem Runbook W13: synthetic pilot users in Okta export shape (no secrets). Help: gen-synthetic-users.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\gen-synthetic-users.js %*
