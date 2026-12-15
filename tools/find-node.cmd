@echo off
rem Sets NODE to the bundled Node.js (tools\node\node.exe) or, if absent, the installed one.
rem Refuses versions older than 22.12. Called by the other .cmd launchers; not meant to be run directly.
set "NODE=%~dp0node\node.exe"
if exist "%NODE%" goto check
set "NODE="
for /f "delims=" %%i in ('where node.exe 2^>nul') do if not defined NODE set "NODE=%%i"
if not defined NODE (
  echo Node.js not found. Use the Windows package, which carries tools\node, or install node-v26.15.0-x64.msi.
  exit /b 1
)
:check
"%NODE%" -e "const [a,b]=process.versions.node.split('.').map(Number);process.exit(a>22||(a===22&&b>=12)?0:1)"
if errorlevel 1 (
  echo Node.js 22.12 or later is required. Found:
  "%NODE%" --version
  exit /b 1
)
exit /b 0
