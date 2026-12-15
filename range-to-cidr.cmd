@echo off
rem Runbook W5: Okta network zones -> Entra IP named locations. Example: range-to-cidr.cmd 01-okta-export\20261215\network-zones.ndjson 02-mapping\w5-named-locations.ndjson
setlocal
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" "%~dp0tools\range-to-cidr.js" %*
