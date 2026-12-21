@echo off
rem Pre-flight for one app copy against its tenant: check-idp.cmd <env file> [--probe] [--no-network]
rem Checks the values for copy mistakes, fetches discovery and JWKS; --probe also tests client ID, redirect URI and credential.
rem Never prints secrets or tokens.
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\check-idp.js %*
