@echo off
echo Starting Secure Device Authentication System Frontend...
cd /d "%~dp0\frontend"
npm.cmd run dev
pause
