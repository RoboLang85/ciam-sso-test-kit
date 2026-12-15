@echo off
rem Registers the test app in an Okta org. Help: setup-okta.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" setup\okta-setup.js %*
