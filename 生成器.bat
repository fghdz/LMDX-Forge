@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 goto use_py
python "%~dp0lmdx_generator.py"
if errorlevel 1 pause
goto done
:use_py
where py >nul 2>nul
if errorlevel 1 goto no_python
py -3 "%~dp0lmdx_generator.py"
if errorlevel 1 pause
goto done
:no_python
echo Python 3 was not found. Please install Python 3 first.
pause
:done
