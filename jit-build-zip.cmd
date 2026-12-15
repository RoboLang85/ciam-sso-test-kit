@echo off
rem Packages the OnPasswordSubmit Azure Function (code + production node_modules) to jit\dist\jit-function.zip.
setlocal
cd /d "%~dp0jit\function"
if not exist node_modules\jose (
  echo jit\function\node_modules is missing. Use the Windows package, or run npm ci --omit=dev in jit\function.
  exit /b 1
)
if not exist ..\dist mkdir ..\dist
powershell -NoProfile -Command "Compress-Archive -Path host.json, package.json, package-lock.json, src, node_modules -DestinationPath ..\dist\jit-function.zip -Force"
if errorlevel 1 exit /b 1
echo Built jit\dist\jit-function.zip. Deploy: az functionapp deployment source config-zip -g ^<rg^> -n ^<app^> --src jit\dist\jit-function.zip
