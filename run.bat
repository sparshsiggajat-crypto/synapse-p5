@echo off
setlocal
cd /d "%~dp0"
python watch.py --open %*
if errorlevel 1 (
  echo.
  echo Network Watch did not finish. Check the error above.
  pause
  exit /b 1
)
