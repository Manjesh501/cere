@echo off
setlocal EnableDelayedExpansion
title Cerberus AI Cybershield

REM ========================================================================
REM  Cerberus AI Cybershield — One-Click Launcher for Windows
REM  Double-click this file to set up and run the entire project.
REM  Works from scratch: installs Python packages, creates config, starts.
REM ========================================================================

color 0B
cls
echo.
echo   ============================================================
echo    CERBERUS AI CYBERSHIELD - Malware Detection System
echo   ============================================================
echo.

REM --- Remember where we are ------------------------------------------------
set "PROJECT_DIR=%~dp0"
cd /d "%PROJECT_DIR%"

REM --- STEP 1: Find Python -------------------------------------------------
echo  [1/7] Looking for Python ...
set "PYTHON_CMD="

REM Try the Windows Python Launcher first (py)
where py >nul 2>&1
if %ERRORLEVEL%==0 (
    for /f "tokens=*" %%v in ('py -3 --version 2^>^&1') do set "PY_VER_STR=%%v"
    echo        Found: !PY_VER_STR!
    set "PYTHON_CMD=py -3"
    goto :found_python
)

REM Try python
where python >nul 2>&1
if %ERRORLEVEL%==0 (
    for /f "tokens=*" %%v in ('python --version 2^>^&1') do set "PY_VER_STR=%%v"
    echo        Found: !PY_VER_STR!
    set "PYTHON_CMD=python"
    goto :found_python
)

REM Try python3 (rare on Windows but possible)
where python3 >nul 2>&1
if %ERRORLEVEL%==0 (
    for /f "tokens=*" %%v in ('python3 --version 2^>^&1') do set "PY_VER_STR=%%v"
    echo        Found: !PY_VER_STR!
    set "PYTHON_CMD=python3"
    goto :found_python
)

REM Not found
echo.
echo  [ERROR] Python is NOT installed or not in PATH.
echo.
echo  Please install Python 3.10 or later from:
echo    https://www.python.org/downloads/
echo.
echo  IMPORTANT: During installation, check the box
echo    "Add Python to PATH"
echo.
goto :exit_pause

:found_python

REM --- STEP 2: Verify Python version >= 3.9 --------------------------------
echo  [2/7] Checking Python version ...

REM Write a tiny helper to check version
%PYTHON_CMD% -c "import sys; sys.exit(0 if sys.version_info >= (3,9) else 1)" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo  [ERROR] Python 3.9+ is required. You have an older version.
    echo          Please upgrade from https://www.python.org/downloads/
    goto :exit_pause
)
echo        Version OK (3.9+)

REM --- STEP 3: Create virtual environment -----------------------------------
echo  [3/7] Setting up project environment ...

if not exist "%PROJECT_DIR%venv\Scripts\activate.bat" (
    echo        Creating virtual environment (first run, please wait^) ...
    %PYTHON_CMD% -m venv "%PROJECT_DIR%venv"
    if %ERRORLEVEL% neq 0 (
        echo  [ERROR] Failed to create virtual environment.
        goto :exit_pause
    )
    echo        Virtual environment created.
) else (
    echo        Virtual environment already exists.
)

REM Activate venv
call "%PROJECT_DIR%venv\Scripts\activate.bat"

REM IMPORTANT: from here on use the venv's own python, NOT "py -3".
REM The Windows launcher (py) ignores the activated venv, so installs and the
REM final run must go through the venv interpreter directly.
set "PYTHON_CMD=python"

REM Upgrade pip quietly
%PYTHON_CMD% -m pip install --upgrade pip --quiet 2>nul

REM --- STEP 4: Install dependencies -----------------------------------------
echo  [4/7] Installing dependencies (first run may take 2-5 minutes^) ...

REM Consider deps "installed" only if the packages needed to actually START
REM the server are all present (flask + waitress) AND the analysis modules
REM (pefile + olefile) import. Checking flask alone is not enough.
%PYTHON_CMD% -c "import flask, waitress, pefile, olefile" >nul 2>&1
if %ERRORLEVEL%==0 (
    echo        Core packages already installed. Skipping.
    goto :deps_done
)

echo        Installing core packages ...
%PYTHON_CMD% -m pip install -r "%PROJECT_DIR%requirements-core.txt" --quiet
if %ERRORLEVEL% neq 0 (
    echo.
    echo  [WARNING] Some packages failed. Retrying individually ...
    echo            This is normal on first run. Please wait.
    echo.
    %PYTHON_CMD% -m pip install Flask Werkzeug Jinja2 MarkupSafe --quiet 2>nul
    %PYTHON_CMD% -m pip install "numpy>=2.0" "pandas>=2.0" "scikit-learn>=1.3" joblib --quiet 2>nul
    %PYTHON_CMD% -m pip install python-magic-bin pefile --quiet 2>nul
    %PYTHON_CMD% -m pip install olefile lxml --quiet 2>nul
    %PYTHON_CMD% -m pip install vt-py requests --quiet 2>nul
    %PYTHON_CMD% -m pip install Flask-Bootstrap Flask-WTF WTForms --quiet 2>nul
    %PYTHON_CMD% -m pip install watchdog psutil --quiet 2>nul
    %PYTHON_CMD% -m pip install matplotlib seaborn plotly --quiet 2>nul
    %PYTHON_CMD% -m pip install tqdm openpyxl validators --quiet 2>nul
    %PYTHON_CMD% -m pip install waitress python-dotenv --quiet 2>nul
    %PYTHON_CMD% -m pip install pywin32 --quiet 2>nul
    %PYTHON_CMD% -m pip install pytest click --quiet 2>nul
)

:deps_done

REM Try optional packages (non-critical, failures are silently ignored)
echo        Checking optional packages ...
%PYTHON_CMD% -c "import yara" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    %PYTHON_CMD% -m pip install yara-python --quiet 2>nul
)
%PYTHON_CMD% -c "import shap" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    %PYTHON_CMD% -m pip install shap --quiet 2>nul
)
%PYTHON_CMD% -c "import docker" >nul 2>&1
if %ERRORLEVEL% neq 0 (
    %PYTHON_CMD% -m pip install docker --quiet 2>nul
)

echo        All done.

REM --- STEP 5: Create .env file ---------------------------------------------
echo  [5/7] Checking configuration ...

if not exist "%PROJECT_DIR%.env" (
    echo        Creating .env configuration file ...
    for /f "tokens=*" %%k in ('%PYTHON_CMD% -c "import secrets;print(secrets.token_hex(32))"') do set "SECRET_KEY=%%k"
    echo # Cerberus AI Cybershield - Auto-generated configuration> "%PROJECT_DIR%.env"
    echo FLASK_SECRET_KEY=!SECRET_KEY!>> "%PROJECT_DIR%.env"
    echo VT_API_KEY=>> "%PROJECT_DIR%.env"
    echo MODEL_PATH=ML_model/malwareclassifier-V2.pkl>> "%PROJECT_DIR%.env"
    echo FLASK_DEBUG=false>> "%PROJECT_DIR%.env"
    echo FLASK_HOST=0.0.0.0>> "%PROJECT_DIR%.env"
    echo FLASK_PORT=5000>> "%PROJECT_DIR%.env"
    echo        .env file created with secure secret key.
) else (
    echo        .env file exists.
)

REM --- STEP 6: Find available port ------------------------------------------
echo  [6/7] Finding available port ...

for /f "tokens=*" %%p in ('%PYTHON_CMD% -c "import socket;s=socket.socket();s.settimeout(0.5);[print(p^) or exit() for p in range(5000,5020^) if s.connect_ex(('127.0.0.1',p^)^)!=0]" 2^>nul') do set "PORT=%%p"

if "!PORT!"=="" set "PORT=5000"

echo        Using port !PORT!

REM --- STEP 7: Start the server ---------------------------------------------
echo  [7/7] Starting Cerberus AI Cybershield ...
echo.
echo   ============================================================
echo.
echo    Server is starting on port !PORT!
echo.
echo    Open your browser and go to:
echo      http://localhost:!PORT!
echo.
echo    Press  Ctrl+C  in this window to stop the server.
echo    Or just close this window.
echo.
echo   ============================================================
echo.

REM Set the port in environment
set FLASK_PORT=!PORT!

REM Try to open the browser after a short delay (non-blocking)
start /B "" %PYTHON_CMD% -c "import time,webbrowser;time.sleep(3);webbrowser.open('http://localhost:!PORT!')" >nul 2>&1

REM Start the server (this blocks until Ctrl+C)
%PYTHON_CMD% app.py --port !PORT!

REM If we get here, the server stopped
if %ERRORLEVEL% neq 0 (
    echo.
    echo   [ERROR] Server exited with an error ^(code %ERRORLEVEL%^).
    echo.
    echo   Common fixes:
    echo     - Make sure port !PORT! is not used by another program
    echo     - Try running this script as Administrator
    echo     - Check that the ML_model folder exists
    echo.
) else (
    echo.
    echo   Server has stopped.
)

:exit_pause
echo.
echo   Press any key to close this window ...
pause >nul
endlocal
