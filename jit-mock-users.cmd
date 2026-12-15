@echo off
rem Just-in-time demo: builds the MOCK_LEGACY_USERS setting (scrypt hashes only) for the Azure Function.
rem Example: jit-mock-users.cmd certs\synthetic-credentials-<tenant>.csv
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" jit\mock-users-setting.js %*
