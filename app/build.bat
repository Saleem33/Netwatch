@echo off
REM Builds NetWatch.exe. Run this on Windows, in the same folder as netwatch.py.
REM Requires Python 3 (only on the PC where you BUILD; the finished exe needs nothing).

where python >nul 2>nul
if errorlevel 1 (
  echo Python was not found. Install it from python.org and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist netwatch.py (
  echo netwatch.py not found in this folder.
  pause
  exit /b 1
)

python -m pip install --upgrade pip psutil pyinstaller
if errorlevel 1 goto fail

REM --uac-admin: Windows asks for Administrator on launch so every process path is readable.
python -m PyInstaller --noconfirm --clean --onefile --uac-admin --name NetWatch netwatch.py
if errorlevel 1 goto fail

echo.
echo Done. Your program is: %cd%\dist\NetWatch.exe
echo Double-click it, accept the Administrator prompt, and the dashboard opens in your browser.
pause
exit /b 0

:fail
echo.
echo Build failed - copy the messages above and send them to Claude.
pause
exit /b 1
