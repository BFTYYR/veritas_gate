@echo off
rem VERITAS-GATE audit pilot installer. No administrator rights, no network, installs for the current user only.
setlocal
cd /d "%~dp0"
echo.
echo  VERITAS-GATE audit pilot - what will happen:
echo.
python -B -m veritas_gate install --mode audit-only
if errorlevel 1 (
  echo.
  echo  Nothing was installed. See the message above.
  pause
  exit /b 1
)
echo.
set "ANSWER=n"
set /p "ANSWER=Install now? [y/N] "
if /i "%ANSWER%"=="y" (
  python -B -m veritas_gate install --apply --mode audit-only
  if errorlevel 1 (
    echo.
    echo  Install failed. Nothing else was changed.
    pause
    exit /b 1
  )
  echo.
  echo  Done. Open "launch_veritas_gate.pyw" in the install folder to start the control panel.
) else (
  echo  Cancelled. Nothing was written.
)
pause
