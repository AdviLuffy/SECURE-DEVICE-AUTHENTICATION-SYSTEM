@echo off
echo Running Automated Cryptographic Security Test Suite...
cd /d "%~dp0\backend"
python -m pytest -v
pause
