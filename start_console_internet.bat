@echo off
rem S3 Sentinel console for this computer, your Wi-Fi AND the internet (through a Cloudflare quick tunnel; links need the key).
rem The internet address changes every time. Close this window to stop it.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set PY=.venv\Scripts\python.exe) else (set PY=python)
%PY% webapp\server.py --lan --internet --open %*
pause
