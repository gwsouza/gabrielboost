@echo off
REM Gera GabrielBoost.exe (Windows) usando PyInstaller.
REM Requer Python 3.10+ com "Add to PATH".
pip install --upgrade pyinstaller
pyinstaller --onefile --windowed --name GabrielBoost gabriel_boost.py
echo.
echo Pronto: dist\GabrielBoost.exe
pause
