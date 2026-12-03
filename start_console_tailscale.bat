@echo off
rem S3 Sentinel console for your Tailscale network: friends you share this laptop with in Tailscale open the link with the key.
rem Needs Tailscale running and logged in on this laptop (README, "Friends anywhere: Tailscale"). Close this window to stop it.
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (set PY=.venv\Scripts\python.exe) else (set PY=python)
%PY% webapp\server.py --tailscale --open %*
pause
