@echo off
rem Imports a task list CSV into a Microsoft Planner plan via Graph. Help: planner-import.cmd --help
setlocal
cd /d "%~dp0"
call "%~dp0tools\find-node.cmd" || exit /b 1
"%NODE%" tools\planner-import.js %*
