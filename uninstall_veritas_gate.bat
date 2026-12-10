@echo off
rem VERITAS-GATE uninstaller. Removes program files and its own autostart entry; your audit data is KEPT.
setlocal
cd /d "%~dp0"
echo.
echo  VERITAS-GATE uninstall - what will happen:
echo.
python -B -m veritas_gate uninstall
if errorlevel 1 (
  echo.
  echo  Nothing was removed. See the message above.
  pause
  exit /b 1
)
echo.
set "ANSWER=n"
set /p "ANSWER=Uninstall now (your audit ledger and reports stay)? [y/N] "
if /i "%ANSWER%"=="y" (
  python -B -m veritas_gate uninstall --apply
) else (
  echo  Cancelled. Nothing was removed.
)
pause
