@echo off
title Build InPlaceUnzip.exe
where python >nul 2>nul
if errorlevel 1 (
    echo Python 3 was not found in PATH.
    echo Download Python 3.8+ from https://www.python.org/downloads/windows/
    echo Check "Add python.exe to PATH" during install.
    pause
    exit /b 1
)
echo [1/2] Installing PyInstaller and optional drag-and-drop support...
python -m pip install --upgrade pyinstaller tkinterdnd2
echo [2/2] Building standalone InPlaceUnzip.exe...
python -m PyInstaller --onefile --windowed --collect-all tkinterdnd2 --name InPlaceUnzip "%~dp0inplace_unzip.py"
echo.
echo Done! Your standalone Windows app is ready at:
echo   dist\InPlaceUnzip.exe
pause
