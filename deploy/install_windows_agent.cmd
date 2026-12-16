@echo off
setlocal
set "ROOT=%~dp0.."
set "PYTHON=%~1"
if "%PYTHON%"=="" set "PYTHON=python"
set "BASELINE=%ROOT%\netaudit-agent-baseline.json"
schtasks.exe /Create /TN "NetAudit Read-Only Agent" /SC MINUTE /MO 5 /TR "\"%PYTHON%\" \"%ROOT%\agent_service.py\" --once --baseline \"%BASELINE%\"" /F
if errorlevel 1 exit /b 1
echo Installed scheduled read-only NetAudit snapshot task.
echo Remove it with: schtasks.exe /Delete /TN "NetAudit Read-Only Agent" /F
