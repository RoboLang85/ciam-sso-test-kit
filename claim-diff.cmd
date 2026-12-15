@echo off
rem Compares Okta and Entra claim exports. Example: claim-diff.cmd evidence\okta-id.json evidence\entra-id.json claim_map.json
setlocal
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" "%~dp0tools\claim-diff.js" %*
