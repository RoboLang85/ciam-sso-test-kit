@echo off
rem Prints a random value for SESSION_SECRET.
setlocal
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" "%~dp0setup\new-secret.js"
