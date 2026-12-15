@echo off
rem Runbook W13: load users into an Entra external tenant with Graph $batch; reconciliation log in evidence\.
rem Help: load-users.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\load-users.js %*
