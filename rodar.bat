@echo off
REM Abre a interface do GabrielBoost (requer Python 3.10+ no PATH).
python gabriel_boost.py
if errorlevel 1 (
  echo.
  echo Nao consegui abrir. Instale o Python em python.org marcando "Add to PATH".
  pause
)
