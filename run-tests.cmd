@echo off
rem Offline self-test: mock IdPs and mock admin APIs on ports 3000-3002, 4000, 4100, 4200, 4300, 4400, 4500, 4600, 4700, 4800.
rem Touches no tenant. Run once after copying the app to a new laptop.
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" --version
"%NODE%" devtools\e2e.js
set "E2E=%errorlevel%"
"%NODE%" devtools\setup-test.js
set "SETUP=%errorlevel%"
"%NODE%" devtools\tools-test.js
set "TOOLS=%errorlevel%"
"%NODE%" devtools\users-test.js
set "USERS=%errorlevel%"
"%NODE%" devtools\jit-test.js
set "JIT=%errorlevel%"
"%NODE%" devtools\jit-setup-test.js
set "JITSETUP=%errorlevel%"
"%NODE%" devtools\planner-test.js
set "PLANNER=%errorlevel%"
"%NODE%" devtools\check-idp-test.js
set "CHECKIDP=%errorlevel%"
if not "%E2E%%SETUP%%TOOLS%%USERS%%JIT%%JITSETUP%%PLANNER%%CHECKIDP%"=="00000000" (
  echo.
  echo SELF-TEST FAILED. Check that ports 3000-3002 and 4000-4800 are free, then see Troubleshooting.
  exit /b 1
)
echo.
echo SELF-TEST PASSED
