@echo off
title MU Main.exe GUI Analyzer PRO - Admin Launcher
color 0B

:: ==========================================================
:: MU Main.exe GUI Analyzer PRO
:: Ejecuta el script Python como Administrador
:: ==========================================================

set "SCRIPT_NAME=main.py"
set "SCRIPT_DIR=%~dp0"
set "SCRIPT_PATH=%SCRIPT_DIR%%SCRIPT_NAME%"

echo.
echo ==========================================================
echo   MU Main.exe GUI Analyzer PRO - Admin Launcher
echo ==========================================================
echo.

:: Verificar si el script existe
if not exist "%SCRIPT_PATH%" (
    echo [ERROR] No se encontro el archivo:
    echo "%SCRIPT_PATH%"
    echo.
    pause
    exit /b 1
)

:: Verificar permisos de administrador
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Solicitando permisos de Administrador...
    echo.

    powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "Start-Process -FilePath '%~f0' -Verb RunAs"

    exit /b
)

echo [OK] Ejecutando con permisos de Administrador.
echo.

:: Ir a la carpeta del BAT/script
cd /d "%SCRIPT_DIR%"

:: Verificar Python
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python no fue encontrado en PATH.
    echo Instala Python o agrega Python al PATH.
    echo.
    pause
    exit /b 1
)

:: Instalar dependencias opcionalmente si faltan
echo [INFO] Verificando dependencias...
python -c "import psutil" >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Instalando psutil...
    python -m pip install psutil
)

python -c "import pefile" >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Instalando pefile...
    python -m pip install pefile
)

echo.
echo [INFO] Iniciando GUI...
echo.

python "%SCRIPT_PATH%"

echo.
echo [INFO] El programa se cerro.
pause