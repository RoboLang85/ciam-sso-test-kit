@echo off
rem Runbook W1: Okta user schema export -> Entra custom attribute bodies. Example: schema-to-attributes.cmd 01-okta-export\20261215\user-schema.ndjson 02-mapping\w1-attributes.ndjson
setlocal
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" "%~dp0tools\schema-to-attributes.js" %*
