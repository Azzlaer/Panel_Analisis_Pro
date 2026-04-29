# 🛡️ MU Main.exe GUI Analyzer PRO

Herramienta en **Python + Tkinter** creada para analizar y monitorear archivos ejecutables de clientes **MU Online**, especialmente archivos como `Main.exe`, cuando Windows Defender, antivirus o VirusTotal los detectan como sospechosos.

Este proyecto permite revisar el comportamiento del ejecutable en Windows 10/11 mediante una interfaz gráfica profesional, mostrando en tiempo real DLLs cargadas, conexiones de red, procesos hijos, cambios de archivos y señales potencialmente peligrosas.

> Proyecto desarrollado por **Azzlaer** con apoyo de **ChatGPT OpenAI** para análisis local de clientes MU Online y ejecutables sospechosos en Windows.

---

## ⚠️ Advertencia importante

Esta herramienta **no garantiza al 100%** si un archivo es seguro o malicioso. Su objetivo es ayudarte a observar señales de riesgo y comportamiento sospechoso.

Si vas a ejecutar un archivo desconocido o detectado como virus, se recomienda hacerlo dentro de:

- **Windows Sandbox**
- Máquina virtual
- Equipo secundario sin cuentas personales
- Entorno aislado sin contraseñas guardadas

No ejecutes archivos sospechosos en tu Windows principal sin antes revisarlos.

---

## 📌 Características principales

- Interfaz gráfica moderna usando **Tkinter/ttk**.
- Selección manual de `Main.exe` u otro `.exe`.
- Análisis estático sin ejecutar el archivo.
- Monitoreo dinámico ejecutando el archivo de forma controlada.
- Registro en tiempo real dentro de la GUI.
- Tabla de eventos importantes.
- Tabla de DLLs cargadas.
- Tabla de conexiones de red.
- Tabla de procesos hijos.
- Tabla de archivos creados, modificados o eliminados.
- Detección de APIs sensibles.
- Detección de strings sospechosas.
- Detección de posible packer/protector como VMProtect.
- Exportación de reportes en formato `.json` y `.txt`.
- Lanzador `.bat` para ejecutar como administrador.

---

## 🧪 Qué analiza la herramienta

### 🔍 Análisis estático

El análisis estático revisa el archivo sin ejecutarlo.

Incluye:

- Hashes:
  - MD5
  - SHA1
  - SHA256
- Firma digital del archivo.
- Información PE del ejecutable.
- Secciones internas del binario.
- Entropía de secciones.
- Posible empaquetado/ofuscación.
- Imports de DLLs.
- APIs sensibles.
- Strings sospechosas.

Ejemplos de APIs o strings que pueden generar alertas:

```text
VirtualAlloc
VirtualProtect
WriteProcessMemory
CreateRemoteThread
SetWindowsHookEx
GetAsyncKeyState
GetClipboardData
OpenClipboard
wininet.dll
urlmon.dll
ws2_32.dll
powershell
cmd.exe
AppData
Startup
RunOnce
```

---

### ▶️ Análisis dinámico

El análisis dinámico ejecuta el archivo y observa qué hace en tiempo real.

Incluye:

- DLLs cargadas por el proceso.
- Procesos hijos creados.
- Conexiones TCP/UDP.
- Archivos creados.
- Archivos modificados.
- Archivos eliminados.
- Cambios en rutas sensibles como:
  - `AppData`
  - `Temp`
  - `ProgramData`
  - `Startup`
  - Carpeta del cliente MU

---

## 🖥️ Requisitos

- Windows 10 o Windows 11.
- Python 3.10 o superior.
- Permisos de administrador recomendados.
- Dependencias Python:

```powershell
pip install psutil pefile
```

---

## 📁 Archivos del proyecto

```text
MU_Main_Exe_Analyzer/
│
├─ mu_main_exe_gui_analyzer.py
├─ run_admin_gui_analyzer.bat
└─ analysis_reports_gui/
```

### `mu_main_exe_gui_analyzer.py`

Archivo principal de la herramienta GUI.

### `run_admin_gui_analyzer.bat`

Lanzador para abrir el script con permisos de administrador.

### `analysis_reports_gui/`

Carpeta donde se guardan los reportes exportados.

---

## 🚀 Instalación

1. Instala Python desde:

```text
https://www.python.org/
```

Durante la instalación marca:

```text
Add Python to PATH
```

2. Abre CMD o PowerShell en la carpeta del proyecto.

3. Instala dependencias:

```powershell
pip install psutil pefile
```

4. Ejecuta la herramienta:

```powershell
python mu_main_exe_gui_analyzer.py
```

O usando el `.bat` como administrador:

```text
run_admin_gui_analyzer.bat
```

---

## 🔐 Ejecutar como administrador

Para obtener mejores resultados al leer procesos, DLLs y conexiones, se recomienda ejecutar como administrador.

Ejemplo de `run_admin_gui_analyzer.bat`:

```bat
@echo off
title MU Main.exe GUI Analyzer PRO - Admin Launcher
color 0B

set "SCRIPT_NAME=mu_main_exe_gui_analyzer.py"
set "SCRIPT_DIR=%~dp0"
set "SCRIPT_PATH=%SCRIPT_DIR%%SCRIPT_NAME%"

if not exist "%SCRIPT_PATH%" (
    echo [ERROR] No se encontro el archivo:
    echo "%SCRIPT_PATH%"
    pause
    exit /b 1
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Solicitando permisos de Administrador...
    powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%SCRIPT_DIR%"

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python no fue encontrado en PATH.
    pause
    exit /b 1
)

python -c "import psutil" >nul 2>&1
if %errorlevel% neq 0 (
    python -m pip install psutil
)

python -c "import pefile" >nul 2>&1
if %errorlevel% neq 0 (
    python -m pip install pefile
)

python "%SCRIPT_PATH%"
pause
```

---

## 🧭 Uso recomendado

1. Abre la herramienta.
2. Presiona **Buscar Main.exe**.
3. Selecciona el archivo a revisar.
4. Presiona **Análisis estático**.
5. Revisa:
   - Firma digital.
   - Hash SHA256.
   - Imports sospechosos.
   - Strings sospechosas.
   - Posible packer/protector.
6. Si quieres observar comportamiento, presiona **Iniciar monitor**.
7. Observa las pestañas:
   - Dashboard
   - Eventos
   - DLLs
   - Red
   - Procesos
   - Archivos
   - Log
8. Presiona **Detener** cuando termines.
9. Presiona **Exportar reporte**.

---

## 📊 Interpretación de resultados

La herramienta genera un score aproximado de riesgo:

```text
BAJO
BAJO-MEDIO
MEDIO
ALTO
```

### Riesgo bajo

Puede indicar que no se observaron señales fuertes durante el análisis.

### Riesgo medio

Puede indicar uso de funciones sensibles, conexiones de red o empaquetado.

### Riesgo alto

Se recomienda no ejecutar el archivo en tu Windows principal.

Puede deberse a:

- Archivo sin firma digital.
- Uso de packer/protector.
- APIs de inyección o hooks.
- Lectura de teclado o portapapeles.
- Conexiones desconocidas.
- Archivos creados en rutas sensibles.
- Procesos hijos sospechosos.

---

## 🚩 Señales peligrosas

Presta atención si el reporte muestra:

```text
Trojan
Stealer
Backdoor
Keylogger
Clipper
Loader
Agent
PasswordStealer
CreateRemoteThread
WriteProcessMemory
GetAsyncKeyState
SetWindowsHookEx
GetClipboardData
powershell.exe
cmd.exe
mshta.exe
wscript.exe
schtasks.exe
```

También revisa si el ejecutable crea archivos en:

```text
C:\Users\TU_USUARIO\AppData\Roaming
C:\Users\TU_USUARIO\AppData\Local\Temp
C:\ProgramData
Startup
```

Especialmente si crea archivos `.exe`, `.dll`, `.bat`, `.cmd`, `.ps1`, `.vbs` o `.js`.

---

## 🌐 Conexiones de red

Los clientes MU Online normalmente se conectan al servidor del juego, por ejemplo:

- ConnectServer
- GameServer
- Launcher/update server
- Anti-cheat

Pero debes verificar que las IPs detectadas correspondan realmente al servidor donde quieres jugar.

Si el proceso se conecta a una IP desconocida o dominio extraño, se recomienda investigar antes de usarlo.

---

## 🧩 DLLs cargadas

Es normal que un cliente MU cargue DLLs como:

```text
kernel32.dll
user32.dll
gdi32.dll
ws2_32.dll
winmm.dll
dsound.dll
opengl32.dll
dinput.dll
```

También puede cargar DLLs propias del cliente, por ejemplo:

```text
Main.dll
wzaudio.dll
ogg.dll
vorbisfile.dll
```

Pero es sospechoso si carga DLLs desde:

```text
AppData
Temp
ProgramData
Carpetas ocultas
Rutas aleatorias
```

---

## 🧬 Procesos hijos

Es mala señal si `Main.exe` ejecuta procesos como:

```text
powershell.exe
cmd.exe
wscript.exe
cscript.exe
mshta.exe
rundll32.exe
regsvr32.exe
schtasks.exe
certutil.exe
bitsadmin.exe
```

Un cliente MU normal no debería necesitar lanzar esos procesos.

---

## 🧾 Reportes generados

Al exportar, se generan archivos en:

```text
analysis_reports_gui/
```

Ejemplo:

```text
main_gui_report_20260427_224004.json
main_gui_report_20260427_224004.txt
```

El `.json` sirve para análisis técnico o procesamiento posterior.

El `.txt` sirve para revisar y compartir fácilmente.

---

## 🦠 Uso junto con VirusTotal

Después de obtener el SHA256, puedes buscarlo en VirusTotal.

Ejemplo:

```text
SHA256: 5f1277d1e05e1c456e5f1ee43e3b433e07d97141560d8b1df85f0815cd6a422c
```

Si VirusTotal muestra detecciones como:

```text
Trojan
Stealer
Backdoor
Keylogger
Clipper
PasswordStealer
```

No uses el archivo en tu PC principal.

Si solo muestra detecciones genéricas como:

```text
Packed
VMProtect
Suspicious
GameHack
Generic
```

Podría ser falso positivo, pero igual se recomienda usar VM/Sandbox.

---

## 🧱 Limitaciones

Esta herramienta no reemplaza:

- Antivirus profesional.
- Sandbox avanzado.
- Análisis forense completo.
- Reversing manual con IDA, Ghidra o x64dbg.
- Análisis avanzado con Procmon, Process Explorer, TCPView, Wireshark o Sysmon.

Tampoco puede asegurar que un archivo sea limpio solo porque no se detectó nada en una prueba corta.

Algunos malware esperan minutos, detectan máquinas virtuales o solo actúan bajo ciertas condiciones.

---

## 🛡️ Recomendaciones de seguridad

Antes de probar un cliente MU desconocido:

- Usa Windows Sandbox o VM.
- No abras Discord, navegador ni cuentas personales en la VM.
- No guardes contraseñas en ese entorno.
- Bloquea el acceso a carpetas personales.
- Revisa IPs de conexión.
- Compara el SHA256 en VirusTotal.
- Haz backup antes de probar.
- No ejecutes como administrador salvo que sea necesario para el análisis.
- Si lo ejecutas como administrador, hazlo solo en entorno aislado.

---

## 🧰 Herramientas complementarias recomendadas

Para análisis más avanzado puedes usar:

- Process Monitor
- Process Explorer
- TCPView
- Autoruns
- Sigcheck
- Strings
- Sysmon
- Wireshark
- Detect It Easy
- PEStudio
- CFF Explorer
- Ghidra
- x64dbg

---

## 📌 Conclusión

**MU Main.exe GUI Analyzer PRO** ayuda a revisar ejecutables de MU Online con una interfaz clara y registros en tiempo real.

Es especialmente útil para detectar comportamientos como:

- Hooks de teclado.
- Acceso al portapapeles.
- Conexiones sospechosas.
- DLLs cargadas desde rutas raras.
- Creación de archivos en zonas sensibles.
- Uso de APIs típicas de loaders o protectores.

Aun así, la decisión final debe tomarse combinando:

- Resultado de esta herramienta.
- Resultado de VirusTotal.
- Origen del cliente.
- IPs a las que conecta.
- Comportamiento observado.
- Confianza en quien distribuyó el archivo.

---

## 👤 Créditos

Proyecto creado por:

- **Azzlaer**
- **ChatGPT OpenAI**

Diseñado para análisis de clientes MU Online, investigación local y revisión de seguridad en Windows 10/11.
