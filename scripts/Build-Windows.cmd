@echo off
cd /d "%~dp0.."
cargo build --release --locked || exit /b 1
py -3 -m pip install pyinstaller==6.14.2 || exit /b 1
py -3 -m PyInstaller --clean --noconfirm --onefile --icon assets/clutch.ico --windowed --name CLUTCH-SecureVault --add-binary "target\release\clutch-securevault.exe;." src/desktop.py || exit /b 1
pause
