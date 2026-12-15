@echo off
REM Gera GSBoost.exe (Windows) usando PyInstaller.
REM Requer Python 3.10+ com "Add to PATH".
pip install --upgrade pyinstaller
python assets\make_icon.py
pyinstaller --onefile --windowed --name GSBoost --icon assets\gsboost.ico --version-file version_info.txt gabriel_boost.py
echo.
echo Pronto: dist\GSBoost.exe
pause
