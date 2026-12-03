@echo off
rem Second environment: the same laptop running on battery (charger unplugged).
rem Runs the unchanged my_project.py into results\run-2, then builds tables and plots.
cd /d "%~dp0"

powershell -NoProfile -Command "$b = Get-CimInstance Win32_Battery; if (-not $b -or $b.BatteryStatus -ne 1) { exit 1 }"
if errorlevel 1 (
    echo The laptop seems to be on mains power. Unplug the charger and run this again.
    pause
    exit /b 1
)

if not exist "results\run-2" mkdir "results\run-2"
powershell -NoProfile -Command "Get-CimInstance Win32_Battery | Format-List Name,BatteryStatus,EstimatedChargeRemaining; powercfg /getactivescheme" > "results\run-2\power_status_before.txt"

echo Running the benchmark on battery (about 5 minutes). Please don't use the laptop meanwhile.
".venv\Scripts\python.exe" my_project.py results\run-2 || goto :error

powershell -NoProfile -Command "Get-CimInstance Win32_Battery | Format-List Name,BatteryStatus,EstimatedChargeRemaining; powercfg /getactivescheme" > "results\run-2\power_status_after.txt"
".venv\Scripts\python.exe" analyse.py results\run-2 "Second environment (same laptop on battery)" || goto :error
".venv\Scripts\python.exe" -m pip freeze > results\run-2\pip_freeze.txt

echo.
echo ALL DONE - results are in results\run-2
pause
exit /b 0

:error
echo.
echo SOMETHING FAILED - see the messages above.
pause
exit /b 1
