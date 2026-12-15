@echo off
rem Creates certs\<name>.key and certs\<name>.crt (RSA 2048, self-signed). No OpenSSL needed.
rem Example: make-cert.cmd ciam-config-automation --days 90
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" setup\make-cert.js %*
