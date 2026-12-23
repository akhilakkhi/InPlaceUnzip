@echo off
title InPlaceUnzip Launcher
where python >nul 2>nul
if errorlevel 1 (
    echo Python 3 was not found in PATH.
    echo Download Python 3.8+ from https://www.python.org/downloads/windows/
    echo Check "Add python.exe to PATH" during install.
    pause
    exit /b 1
)
python "%~dp0inplace_unzip.py" gui
if errorlevel 1 pause
