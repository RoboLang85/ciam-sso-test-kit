@echo off
rem Registers the test app in an Entra External ID tenant. Help: setup-entra.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" setup\entra-setup.js %*
