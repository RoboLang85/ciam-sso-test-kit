@echo off
rem Registers the just-in-time password migration objects in Entra (runbook W13 step 4). Help: setup-jit.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" setup\jit-setup.js %*
