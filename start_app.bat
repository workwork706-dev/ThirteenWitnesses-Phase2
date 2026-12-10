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
rem Trust the PUBLIC key of the test samples (samples\trust), so samples\01_genuine_signed.npy verifies. Its private
rem key was thrown away when the samples were made: nobody can sign anything new with it.
".venv\Scripts\python.exe" -c "import json,os;os.makedirs('keys',exist_ok=True);p='keys/trust_list.json';t=json.load(open(p)) if os.path.exists(p) else {};s=json.load(open('samples/trust/trust_list.json'));n=[k for k in s if t.get(k)!=s[k]];t.update({k:s[k] for k in n});json.dump(t,open(p,'w'),indent=1);print('trusted sample key' if n else '')"
start "" /b cmd /c "timeout /t 12 >nul && start http://127.0.0.1:8013"
".venv\Scripts\python.exe" -m tw.service --detector "%DET%" --keydir keys --ledger ledger.jsonl --port 8013
pause
