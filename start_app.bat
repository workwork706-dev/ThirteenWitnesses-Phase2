@echo off
rem Thirteen Witnesses: start the local analyst dashboard and open it in the browser.
cd /d "%~dp0"
if "%TW_DATA%"=="" set TW_DATA=D:/tw_data
set DET=outputs_p2e\detector.pkl
if not exist "%DET%" set DET=outputs_p2c\detector.pkl
if not exist ".venv\Scripts\python.exe" (
  echo Python environment not found. Run:  py -3.11 -m venv .venv ^&^& .venv\Scripts\pip install -r requirements.txt
  pause
  exit /b 1
)
start "" /b cmd /c "timeout /t 12 >nul && start http://127.0.0.1:8013"
".venv\Scripts\python.exe" -m tw.service --detector "%DET%" --keydir keys --ledger ledger.jsonl --port 8013
pause
