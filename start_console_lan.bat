@echo off
rem S3 Sentinel console for this computer AND phones or laptops on the same Wi-Fi (they open the link with the key). Close this window to stop it.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set PY=.venv\Scripts\python.exe) else (set PY=python)
%PY% webapp\server.py --lan --open %*
pause
