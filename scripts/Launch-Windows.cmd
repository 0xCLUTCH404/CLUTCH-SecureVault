@echo off
cd /d "%~dp0.."
if not exist "target\release\clutch-securevault.exe" (echo Run cargo build --release --locked first.& pause & exit /b 1)
py -3 src/desktop.py
if errorlevel 1 pause
