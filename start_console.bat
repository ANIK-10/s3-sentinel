@echo off
rem S3 Sentinel local console: http://127.0.0.1:8765 (this computer only). Close this window to stop it.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set PY=.venv\Scripts\python.exe) else (set PY=python)
%PY% webapp\server.py --open %*
pause
