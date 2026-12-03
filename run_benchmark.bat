@echo off
rem Sets up the virtual environment, runs the benchmark on this machine
rem (results\run-1), then builds the tables and plots.
cd /d "%~dp0"

where py >nul 2>nul
if %errorlevel%==0 (set "PY=py -3") else (set "PY=python")

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment...
    %PY% -m venv .venv || goto :error
)

echo Installing requirements...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto :error

echo.
echo Running the benchmark (about 5 minutes). Please don't use the laptop meanwhile.
".venv\Scripts\python.exe" my_project.py results\run-1 || goto :error

".venv\Scripts\python.exe" analyse.py results\run-1 "Usual machine" || goto :error
".venv\Scripts\python.exe" -m pip freeze > results\run-1\pip_freeze.txt

echo.
echo ALL DONE - results are in results\run-1
pause
exit /b 0

:error
echo.
echo SOMETHING FAILED - see the messages above.
pause
exit /b 1
