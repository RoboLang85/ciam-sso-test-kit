@echo off
rem Read-only export of the Okta baseline (runbook Step 0) to 01-okta-export\<yyyymmdd>\. Help: okta-export.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\okta-export.js %*
