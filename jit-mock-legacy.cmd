@echo off
rem Just-in-time demo: mock legacy IdP (Okta /api/v1/authn emulation) on 127.0.0.1:4600 for local tests.
rem Example: jit-mock-legacy.cmd certs\synthetic-credentials-<tenant>.csv --expired <email>
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" jit\mock-legacy-idp.js %*
