# -*- coding: utf-8 -*-
"""
MU Main.exe GUI Analyzer / Monitor PRO
Autor: ChatGPT OpenAI + Azzlaer
Proyecto recomendado para analizar Main.exe de MU Online en Windows 10/11.

Funciones:
- GUI profesional en Tkinter/ttk.
- Selección de Main.exe.
- Análisis estático sin ejecutar:
  - Hash MD5/SHA1/SHA256.
  - Firma digital usando PowerShell Get-AuthenticodeSignature.
  - Imports / secciones PE si está instalado pefile.
  - Strings sospechosas.
- Monitor dinámico opcional:
  - Ejecuta Main.exe controlado desde la GUI.
  - Botón Iniciar Monitor.
  - Botón Detener Monitor.
  - Log en tiempo real.
  - Tabla de eventos en vivo.
  - DLLs cargadas.
  - Conexiones de red.
  - Procesos hijos.
  - Archivos creados/modificados en rutas sensibles.
  - Alertas por comportamiento sospechoso.
- Exporta reporte JSON y TXT.

Instalación:
    pip install psutil pefile

Ejecutar:
    python mu_main_exe_gui_analyzer.py

Recomendación de seguridad:
    Usa esta herramienta dentro de Windows Sandbox o una VM cuando vayas a ejecutar el archivo sospechoso.
"""

from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import tkinter as tk
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    import pefile  # type: ignore
except ImportError:
    pefile = None

APP_TITLE = "Analyzer PRO - TuServerMu.com.ve by Azzlaer"
APP_VERSION = "1.0.0"

SUSPICIOUS_STRINGS = [
    "powershell", "cmd.exe", "wscript", "cscript", "mshta", "rundll32", "regsvr32",
    "schtasks", "taskkill", "netsh", "certutil", "bitsadmin", "curl", "wget",
    "AppData", "ProgramData", "Temp", "Startup", "RunOnce",
    "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
    "CreateRemoteThread", "VirtualAlloc", "VirtualProtect", "WriteProcessMemory",
    "SetWindowsHookEx", "GetAsyncKeyState", "keylog", "clipboard",
    "http://", "https://", "discord", "webhook", "telegram", "api.ipify",
    "wininet", "winhttp", "urlmon", "socket", "WSAStartup",
    "Defender", "Windows Defender", "DisableAntiSpyware", "Firewall",
]

SUSPICIOUS_DLL_NAMES = {
    "wininet.dll", "winhttp.dll", "urlmon.dll", "crypt32.dll", "advapi32.dll",
    "psapi.dll", "dbghelp.dll", "iphlpapi.dll", "ws2_32.dll", "ntdll.dll",
    "shell32.dll", "bcrypt.dll", "secur32.dll",
}

SUSPICIOUS_PROCESS_NAMES = {
    "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
    "rundll32.exe", "regsvr32.exe", "schtasks.exe", "certutil.exe", "bitsadmin.exe",
    "curl.exe", "wget.exe", "netsh.exe", "taskkill.exe", "wmic.exe",
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".sys", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msi"
}

REGISTRY_SENSITIVE_HINTS = [
    "CurrentVersion\\Run",
    "CurrentVersion\\RunOnce",
    "Policies\\System",
    "Windows Defender",
    "Winlogon",
]

DARK_BG = "#111827"
DARK_PANEL = "#1f2937"
DARK_PANEL_2 = "#172033"
DARK_TEXT = "#e5e7eb"
MUTED_TEXT = "#9ca3af"
ACCENT = "#38bdf8"
DANGER = "#ef4444"
WARNING = "#f59e0b"
SUCCESS = "#22c55e"
BORDER = "#374151"


def now_str() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def safe_iso_from_ts(ts: float) -> str:
    try:
        return dt.datetime.fromtimestamp(ts).isoformat(sep=" ", timespec="seconds")
    except Exception:
        return "N/A"


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_sensitive_dirs() -> List[Path]:
    dirs = []
    for value in [
        os.environ.get("APPDATA", ""),
        os.environ.get("LOCALAPPDATA", ""),
        os.environ.get("TEMP", ""),
        os.environ.get("PROGRAMDATA", r"C:\ProgramData"),
    ]:
        if value:
            dirs.append(Path(value))

    userprofile = os.environ.get("USERPROFILE", "")
    if userprofile:
        dirs.append(
            Path(userprofile)
            / "AppData"
            / "Roaming"
            / "Microsoft"
            / "Windows"
            / "Start Menu"
            / "Programs"
            / "Startup"
        )
    return dirs


def calculate_hashes(path: Path) -> Dict[str, str]:
    hashes = {
        "MD5": hashlib.md5(),
        "SHA1": hashlib.sha1(),
        "SHA256": hashlib.sha256(),
    }
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}


def powershell_json(command: str, timeout: int = 25) -> Optional[Any]:
    try:
        result = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0,
        )
        if result.returncode != 0:
            return {"error": result.stderr.strip() or result.stdout.strip()}
        text = result.stdout.strip()
        if not text:
            return None
        return json.loads(text)
    except Exception as e:
        return {"error": str(e)}


def get_authenticode_signature(path: Path) -> Dict[str, Any]:
    p = str(path).replace("'", "''")
    cmd = (
        f"$sig = Get-AuthenticodeSignature -FilePath '{p}'; "
        "$obj = [PSCustomObject]@{"
        "Status=$sig.Status.ToString(); "
        "StatusMessage=$sig.StatusMessage; "
        "SignerSubject=if($sig.SignerCertificate){$sig.SignerCertificate.Subject}else{$null}; "
        "SignerIssuer=if($sig.SignerCertificate){$sig.SignerCertificate.Issuer}else{$null}; "
        "SignerThumbprint=if($sig.SignerCertificate){$sig.SignerCertificate.Thumbprint}else{$null}; "
        "TimestampSubject=if($sig.TimeStamperCertificate){$sig.TimeStamperCertificate.Subject}else{$null}"
        "}; $obj | ConvertTo-Json -Depth 4"
    )
    data = powershell_json(cmd)
    return data if isinstance(data, dict) else {"error": "No se pudo leer firma digital"}


def extract_strings(path: Path, min_len: int = 6, max_results: int = 8000, max_bytes: int = 120 * 1024 * 1024) -> List[str]:
    size = path.stat().st_size
    if size > max_bytes:
        # Leer solo el inicio y final para evitar congelar la GUI en archivos enormes.
        with path.open("rb") as f:
            head = f.read(max_bytes // 2)
            f.seek(max(0, size - max_bytes // 2))
            tail = f.read(max_bytes // 2)
            data = head + tail
    else:
        data = path.read_bytes()

    ascii_re = rb"[\x20-\x7E]{%d,}" % min_len
    ascii_strings = [m.group(0).decode("latin-1", errors="ignore") for m in re.finditer(ascii_re, data)]

    uni_pattern = rb"(?:[\x20-\x7E]\x00){%d,}" % min_len
    unicode_strings = []
    for m in re.finditer(uni_pattern, data):
        try:
            unicode_strings.append(m.group(0).decode("utf-16le", errors="ignore"))
        except Exception:
            pass

    seen = set()
    output = []
    for s in ascii_strings + unicode_strings:
        s = s.strip()
        if s and s not in seen:
            seen.add(s)
            output.append(s)
            if len(output) >= max_results:
                break
    return output


def find_suspicious_strings(strings: List[str]) -> List[Dict[str, str]]:
    hits = []
    keys = [(x, x.lower()) for x in SUSPICIOUS_STRINGS]
    for s in strings:
        sl = s.lower()
        for original, key in keys:
            if key in sl:
                hits.append({"keyword": original, "value": s[:700]})
                break
    return hits


def analyze_pe(path: Path) -> Dict[str, Any]:
    if pefile is None:
        return {
            "available": False,
            "message": "Módulo pefile no instalado. Ejecuta: pip install pefile",
        }

    info: Dict[str, Any] = {"available": True}
    try:
        pe = pefile.PE(str(path), fast_load=False)
        info["machine"] = hex(pe.FILE_HEADER.Machine)
        info["sections_count"] = pe.FILE_HEADER.NumberOfSections
        info["timestamp"] = safe_iso_from_ts(pe.FILE_HEADER.TimeDateStamp)
        info["entry_point"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        info["image_base"] = hex(pe.OPTIONAL_HEADER.ImageBase)
        info["subsystem"] = pe.OPTIONAL_HEADER.Subsystem

        sections = []
        for sec in pe.sections:
            name = sec.Name.decode(errors="ignore").strip("\x00")
            entropy = round(sec.get_entropy(), 3)
            sections.append(
                {
                    "name": name,
                    "virtual_address": hex(sec.VirtualAddress),
                    "virtual_size": sec.Misc_VirtualSize,
                    "raw_size": sec.SizeOfRawData,
                    "entropy": entropy,
                    "high_entropy": entropy >= 7.2,
                }
            )
        info["sections"] = sections
        info["packed_hint"] = any(s.get("high_entropy") for s in sections)

        imports = []
        suspicious_imports = []
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode(errors="ignore")
                funcs = []
                for imp in entry.imports:
                    func_name = imp.name.decode(errors="ignore") if imp.name else f"ordinal_{imp.ordinal}"
                    funcs.append(func_name)
                    fl = func_name.lower()
                    for key in [
                        "createremotethread",
                        "writeprocessmemory",
                        "virtualalloc",
                        "virtualprotect",
                        "setwindowshookex",
                        "getasynckeystate",
                        "urldownloadtofile",
                        "internetopen",
                        "internetconnect",
                    ]:
                        if key in fl:
                            suspicious_imports.append(
                                {
                                    "dll": dll,
                                    "function": func_name,
                                    "reason": "API sensible usada por loaders/hooks/red/inyección",
                                }
                            )
                imports.append({"dll": dll, "functions": funcs[:500]})
                if dll.lower() in SUSPICIOUS_DLL_NAMES:
                    suspicious_imports.append(
                        {
                            "dll": dll,
                            "function": "*",
                            "reason": "DLL sensible relacionada a red/sistema/procesos",
                        }
                    )
        info["imports"] = imports
        info["suspicious_imports"] = suspicious_imports
        pe.close()
    except Exception as e:
        info["error"] = str(e)
    return info


def snapshot_files(paths: List[Path], max_files_per_root: int = 7000) -> Dict[str, Dict[str, Any]]:
    snap: Dict[str, Dict[str, Any]] = {}
    for root in paths:
        if not root or not root.exists():
            continue
        try:
            count = 0
            for dirpath, dirnames, filenames in os.walk(root):
                current = Path(dirpath)
                try:
                    depth = len(current.relative_to(root).parts) if current != root else 0
                except Exception:
                    depth = 0
                if depth > 3:
                    dirnames[:] = []
                    continue

                for filename in filenames:
                    if count >= max_files_per_root:
                        break
                    p = current / filename
                    try:
                        st = p.stat()
                        snap[str(p)] = {
                            "size": st.st_size,
                            "mtime": st.st_mtime,
                            "mtime_text": safe_iso_from_ts(st.st_mtime),
                            "ext": p.suffix.lower(),
                        }
                        count += 1
                    except Exception:
                        pass
                if count >= max_files_per_root:
                    break
        except Exception:
            pass
    return snap


def diff_file_snapshots(before: Dict[str, Dict[str, Any]], after: Dict[str, Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    created = []
    modified = []
    deleted = []

    before_keys = set(before)
    after_keys = set(after)

    for p in sorted(after_keys - before_keys):
        item = dict(after[p])
        item["path"] = p
        item["is_executable_type"] = Path(p).suffix.lower() in EXECUTABLE_EXTENSIONS
        created.append(item)

    for p in sorted(before_keys & after_keys):
        if before[p].get("size") != after[p].get("size") or before[p].get("mtime") != after[p].get("mtime"):
            item = dict(after[p])
            item["path"] = p
            item["old_size"] = before[p].get("size")
            item["old_mtime_text"] = before[p].get("mtime_text")
            item["is_executable_type"] = Path(p).suffix.lower() in EXECUTABLE_EXTENSIONS
            modified.append(item)

    for p in sorted(before_keys - after_keys):
        item = dict(before[p])
        item["path"] = p
        deleted.append(item)

    return {"created": created, "modified": modified, "deleted": deleted}


def get_proc_info(proc: psutil.Process) -> Dict[str, Any]:
    try:
        with proc.oneshot():
            return {
                "pid": proc.pid,
                "name": proc.name(),
                "exe": proc.exe() if proc.exe() else None,
                "cmdline": proc.cmdline(),
                "username": proc.username(),
                "create_time": safe_iso_from_ts(proc.create_time()),
                "status": proc.status(),
            }
    except Exception as e:
        return {"pid": getattr(proc, "pid", None), "error": str(e)}


def get_loaded_dlls(proc: psutil.Process, exe_folder: Path) -> List[Dict[str, Any]]:
    dlls = []
    try:
        maps = proc.memory_maps(grouped=False)
        seen = set()
        exe_folder_lower = str(exe_folder).lower()
        for m in maps:
            path = getattr(m, "path", "")
            if not path:
                continue
            lower = path.lower()
            if not lower.endswith((".dll", ".ocx", ".sys")):
                continue
            if lower in seen:
                continue
            seen.add(lower)
            p = Path(path)
            dlls.append(
                {
                    "pid": proc.pid,
                    "path": path,
                    "name": p.name,
                    "suspicious_name": p.name.lower() in SUSPICIOUS_DLL_NAMES,
                    "from_temp_or_appdata": any(x in lower for x in ["\\appdata\\", "\\temp\\", "\\programdata\\"]),
                    "from_exe_folder": lower.startswith(exe_folder_lower),
                }
            )
    except Exception as e:
        dlls.append({"pid": getattr(proc, "pid", None), "error": str(e)})
    return dlls


def get_connections_for_pids(pids: Set[int]) -> List[Dict[str, Any]]:
    results = []
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid not in pids:
                continue
            laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
            raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else ""
            results.append(
                {
                    "pid": c.pid,
                    "local": laddr,
                    "remote": raddr,
                    "status": c.status,
                    "family": str(c.family),
                    "type": str(c.type),
                }
            )
    except Exception as e:
        results.append({"error": str(e)})
    return results


def terminate_process_tree(popen_obj: subprocess.Popen, log_func=None) -> None:
    if psutil is None:
        try:
            popen_obj.terminate()
        except Exception:
            pass
        return

    try:
        parent = psutil.Process(popen_obj.pid)
        children = parent.children(recursive=True)
        for child in children:
            try:
                if log_func:
                    log_func("WARN", f"Terminando proceso hijo PID {child.pid} {child.name()}")
                child.terminate()
            except Exception:
                pass
        try:
            if log_func:
                log_func("WARN", f"Terminando proceso principal PID {parent.pid} {parent.name()}")
            parent.terminate()
        except Exception:
            pass
        gone, alive = psutil.wait_procs([parent] + children, timeout=5)
        for proc in alive:
            try:
                if log_func:
                    log_func("WARN", f"Forzando cierre PID {proc.pid} {proc.name()}")
                proc.kill()
            except Exception:
                pass
    except Exception:
        try:
            popen_obj.terminate()
        except Exception:
            pass


@dataclass
class AnalyzerState:
    exe_path: Optional[Path] = None
    static_report: Dict[str, Any] = field(default_factory=dict)
    dynamic_report: Dict[str, Any] = field(default_factory=dict)
    full_report: Dict[str, Any] = field(default_factory=dict)
    monitoring: bool = False
    process_handle: Optional[subprocess.Popen] = None
    root_pid: Optional[int] = None
    monitor_thread: Optional[threading.Thread] = None
    stop_event: threading.Event = field(default_factory=threading.Event)
    events: List[Dict[str, Any]] = field(default_factory=list)


class MainApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_TITLE} v{APP_VERSION}")
        self.geometry("1320x820")
        self.minsize(1120, 720)
        self.configure(bg=DARK_BG)

        if psutil is None:
            messagebox.showerror(
                "Dependencia faltante",
                "Falta psutil. Instala con:\n\npip install psutil pefile",
            )
            self.destroy()
            return

        self.state_data = AnalyzerState()
        self.ui_queue: queue.Queue = queue.Queue()
        self.watch_extra_dirs: List[Path] = []
        self.base_output_dir = Path.cwd() / "analysis_reports_gui"

        self.var_exe_path = tk.StringVar()
        self.var_status = tk.StringVar(value="Listo")
        self.var_risk = tk.StringVar(value="Riesgo: N/A")
        self.var_duration = tk.IntVar(value=120)
        self.var_monitor_exe_folder = tk.BooleanVar(value=True)
        self.var_monitor_sensitive_dirs = tk.BooleanVar(value=True)
        self.var_auto_stop = tk.BooleanVar(value=False)
        self.var_kill_on_stop = tk.BooleanVar(value=True)

        self._setup_style()
        self._build_ui()
        self._schedule_queue_reader()
        self._log("INFO", "Herramienta iniciada.")
        if not is_admin():
            self._log("WARN", "No estás ejecutando como Administrador. Algunas DLLs/conexiones podrían no verse completas.")

    # ----------------------------- UI -----------------------------
    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass

        style.configure("TFrame", background=DARK_BG)
        style.configure("Panel.TFrame", background=DARK_PANEL)
        style.configure("TLabel", background=DARK_BG, foreground=DARK_TEXT, font=("Segoe UI", 10))
        style.configure("Muted.TLabel", background=DARK_BG, foreground=MUTED_TEXT, font=("Segoe UI", 9))
        style.configure("Title.TLabel", background=DARK_BG, foreground=DARK_TEXT, font=("Segoe UI", 18, "bold"))
        style.configure("PanelTitle.TLabel", background=DARK_PANEL, foreground=DARK_TEXT, font=("Segoe UI", 11, "bold"))
        style.configure("PanelText.TLabel", background=DARK_PANEL, foreground=DARK_TEXT, font=("Segoe UI", 10))

        style.configure(
            "TButton",
            font=("Segoe UI", 10, "bold"),
            padding=(10, 6),
            background=DARK_PANEL,
            foreground=DARK_TEXT,
            bordercolor=BORDER,
        )
        style.map(
            "TButton",
            background=[("active", "#334155"), ("disabled", "#1f2937")],
            foreground=[("disabled", "#6b7280")],
        )
        style.configure("Accent.TButton", background="#075985", foreground="#ffffff")
        style.map("Accent.TButton", background=[("active", "#0369a1")])
        style.configure("Danger.TButton", background="#7f1d1d", foreground="#ffffff")
        style.map("Danger.TButton", background=[("active", "#991b1b")])
        style.configure("Success.TButton", background="#14532d", foreground="#ffffff")
        style.map("Success.TButton", background=[("active", "#166534")])
        style.configure("Warning.TButton", background="#78350f", foreground="#ffffff")
        style.map("Warning.TButton", background=[("active", "#92400e")])

        style.configure("TNotebook", background=DARK_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=DARK_PANEL, foreground=DARK_TEXT, padding=(14, 8), font=("Segoe UI", 10, "bold"))
        style.map("TNotebook.Tab", background=[("selected", "#0f172a")], foreground=[("selected", ACCENT)])

        style.configure(
            "Treeview",
            background="#0b1220",
            fieldbackground="#0b1220",
            foreground=DARK_TEXT,
            rowheight=26,
            bordercolor=BORDER,
            font=("Consolas", 9),
        )
        style.configure("Treeview.Heading", background=DARK_PANEL, foreground=DARK_TEXT, font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#075985")])

        style.configure("Horizontal.TProgressbar", troughcolor="#0b1220", background=ACCENT)
        style.configure("TCheckbutton", background=DARK_BG, foreground=DARK_TEXT, font=("Segoe UI", 9))
        style.map("TCheckbutton", background=[("active", DARK_BG)], foreground=[("active", DARK_TEXT)])
        style.configure("TSpinbox", fieldbackground="#0b1220", foreground=DARK_TEXT, background=DARK_PANEL)

    def _build_ui(self):
        root = ttk.Frame(self, padding=12)
        root.pack(fill=tk.BOTH, expand=True)

        header = ttk.Frame(root)
        header.pack(fill=tk.X, pady=(0, 10))

        title_box = ttk.Frame(header)
        title_box.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Label(title_box, text="🛡️ MU Main.exe GUI Analyzer PRO", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            title_box,
            text="Analiza Main.exe de MU Online: hashes, firma, imports, DLLs, conexiones, procesos hijos y cambios de archivos en tiempo real.",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(3, 0))

        status_box = ttk.Frame(header, style="Panel.TFrame", padding=10)
        status_box.pack(side=tk.RIGHT, padx=(10, 0))
        self.lbl_status = ttk.Label(status_box, textvariable=self.var_status, style="PanelText.TLabel")
        self.lbl_status.pack(anchor="e")
        self.lbl_risk = ttk.Label(status_box, textvariable=self.var_risk, style="PanelText.TLabel")
        self.lbl_risk.pack(anchor="e", pady=(4, 0))

        file_panel = ttk.Frame(root, style="Panel.TFrame", padding=12)
        file_panel.pack(fill=tk.X, pady=(0, 10))

        ttk.Label(file_panel, text="Archivo a analizar", style="PanelTitle.TLabel").grid(row=0, column=0, sticky="w", pady=(0, 6))
        self.entry_path = tk.Entry(
            file_panel,
            textvariable=self.var_exe_path,
            bg="#0b1220",
            fg=DARK_TEXT,
            insertbackground=DARK_TEXT,
            relief=tk.FLAT,
            font=("Consolas", 10),
        )
        self.entry_path.grid(row=1, column=0, sticky="ew", padx=(0, 8))
        ttk.Button(file_panel, text="📂 Buscar Main.exe", style="Accent.TButton", command=self.select_exe).grid(row=1, column=1, padx=4)
        ttk.Button(file_panel, text="🔍 Análisis estático", style="Success.TButton", command=self.start_static_analysis).grid(row=1, column=2, padx=4)
        ttk.Button(file_panel, text="▶ Iniciar monitor", style="Warning.TButton", command=self.start_monitor).grid(row=1, column=3, padx=4)
        ttk.Button(file_panel, text="■ Detener", style="Danger.TButton", command=self.stop_monitor).grid(row=1, column=4, padx=4)
        ttk.Button(file_panel, text="💾 Exportar reporte", command=self.export_report).grid(row=1, column=5, padx=(4, 0))
        file_panel.columnconfigure(0, weight=1)

        options = ttk.Frame(root)
        options.pack(fill=tk.X, pady=(0, 10))

        left_options = ttk.Frame(options, style="Panel.TFrame", padding=10)
        left_options.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        ttk.Label(left_options, text="Opciones de monitoreo", style="PanelTitle.TLabel").pack(anchor="w", pady=(0, 6))

        opt_row = ttk.Frame(left_options, style="Panel.TFrame")
        opt_row.pack(fill=tk.X)
        ttk.Checkbutton(opt_row, text="Vigilar carpeta del EXE", variable=self.var_monitor_exe_folder).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Checkbutton(opt_row, text="Vigilar AppData/Temp/ProgramData/Startup", variable=self.var_monitor_sensitive_dirs).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Checkbutton(opt_row, text="Auto detener por duración", variable=self.var_auto_stop).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Checkbutton(opt_row, text="Cerrar proceso al detener", variable=self.var_kill_on_stop).pack(side=tk.LEFT, padx=(0, 14))
        ttk.Label(opt_row, text="Duración:", style="PanelText.TLabel").pack(side=tk.LEFT, padx=(6, 4))
        tk.Spinbox(
            opt_row,
            from_=10,
            to=3600,
            increment=10,
            textvariable=self.var_duration,
            width=7,
            bg="#0b1220",
            fg=DARK_TEXT,
            insertbackground=DARK_TEXT,
            buttonbackground=DARK_PANEL,
            relief=tk.FLAT,
        ).pack(side=tk.LEFT)
        ttk.Label(opt_row, text="segundos", style="PanelText.TLabel").pack(side=tk.LEFT, padx=(4, 0))

        right_options = ttk.Frame(options, style="Panel.TFrame", padding=10)
        right_options.pack(side=tk.RIGHT, fill=tk.X, padx=(5, 0))
        ttk.Label(right_options, text="Carpetas extra", style="PanelTitle.TLabel").pack(anchor="w", pady=(0, 6))
        row_extra = ttk.Frame(right_options, style="Panel.TFrame")
        row_extra.pack(fill=tk.X)
        ttk.Button(row_extra, text="➕ Agregar carpeta", command=self.add_watch_dir).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(row_extra, text="🧹 Limpiar extras", command=self.clear_watch_dirs).pack(side=tk.LEFT)

        self.progress = ttk.Progressbar(root, mode="indeterminate")
        self.progress.pack(fill=tk.X, pady=(0, 10))

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        self.tab_dashboard = ttk.Frame(self.notebook, padding=8)
        self.tab_events = ttk.Frame(self.notebook, padding=8)
        self.tab_dlls = ttk.Frame(self.notebook, padding=8)
        self.tab_network = ttk.Frame(self.notebook, padding=8)
        self.tab_children = ttk.Frame(self.notebook, padding=8)
        self.tab_files = ttk.Frame(self.notebook, padding=8)
        self.tab_static = ttk.Frame(self.notebook, padding=8)
        self.tab_log = ttk.Frame(self.notebook, padding=8)

        self.notebook.add(self.tab_dashboard, text="📊 Dashboard")
        self.notebook.add(self.tab_events, text="⚠️ Eventos")
        self.notebook.add(self.tab_dlls, text="🧩 DLLs")
        self.notebook.add(self.tab_network, text="🌐 Red")
        self.notebook.add(self.tab_children, text="🧬 Procesos")
        self.notebook.add(self.tab_files, text="📁 Archivos")
        self.notebook.add(self.tab_static, text="🔎 Estático")
        self.notebook.add(self.tab_log, text="📜 Log")

        self._build_dashboard_tab()
        self._build_events_tab()
        self._build_dlls_tab()
        self._build_network_tab()
        self._build_children_tab()
        self._build_files_tab()
        self._build_static_tab()
        self._build_log_tab()

    def _build_dashboard_tab(self):
        top = ttk.Frame(self.tab_dashboard)
        top.pack(fill=tk.X)

        self.cards = {}
        card_data = [
            ("hash", "Hash SHA256", "N/A"),
            ("signature", "Firma digital", "N/A"),
            ("imports", "Imports sospechosos", "0"),
            ("strings", "Strings sospechosas", "0"),
            ("dlls", "DLLs vistas", "0"),
            ("net", "Conexiones", "0"),
            ("children", "Procesos hijos", "0"),
            ("files", "Cambios archivos", "0"),
        ]

        for idx, (key, title, value) in enumerate(card_data):
            card = ttk.Frame(top, style="Panel.TFrame", padding=12)
            card.grid(row=idx // 4, column=idx % 4, sticky="nsew", padx=5, pady=5)
            ttk.Label(card, text=title, style="PanelTitle.TLabel").pack(anchor="w")
            val = ttk.Label(card, text=value, style="PanelText.TLabel", wraplength=260)
            val.pack(anchor="w", pady=(8, 0))
            self.cards[key] = val
        for i in range(4):
            top.columnconfigure(i, weight=1)

        alerts_panel = ttk.Frame(self.tab_dashboard, style="Panel.TFrame", padding=10)
        alerts_panel.pack(fill=tk.BOTH, expand=True, pady=(12, 0))
        ttk.Label(alerts_panel, text="Últimas alertas importantes", style="PanelTitle.TLabel").pack(anchor="w", pady=(0, 8))
        self.alerts_text = tk.Text(
            alerts_panel,
            bg="#0b1220",
            fg=DARK_TEXT,
            insertbackground=DARK_TEXT,
            relief=tk.FLAT,
            height=12,
            font=("Consolas", 10),
        )
        self.alerts_text.pack(fill=tk.BOTH, expand=True)
        self.alerts_text.tag_configure("danger", foreground="#fca5a5")
        self.alerts_text.tag_configure("warn", foreground="#fcd34d")
        self.alerts_text.tag_configure("info", foreground="#93c5fd")

    def _make_tree(self, parent, columns: Tuple[str, ...], headings: Dict[str, str], widths: Dict[str, int]) -> ttk.Treeview:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        tree = ttk.Treeview(frame, columns=columns, show="headings")
        yscroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        xscroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        tree.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        for col in columns:
            tree.heading(col, text=headings.get(col, col))
            tree.column(col, width=widths.get(col, 120), minwidth=60, stretch=True)
        tree.tag_configure("danger", foreground="#fca5a5")
        tree.tag_configure("warn", foreground="#fcd34d")
        tree.tag_configure("ok", foreground="#bbf7d0")
        tree.tag_configure("info", foreground="#bfdbfe")
        return tree

    def _build_events_tab(self):
        self.events_tree = self._make_tree(
            self.tab_events,
            ("time", "level", "type", "detail"),
            {"time": "Hora", "level": "Nivel", "type": "Tipo", "detail": "Detalle"},
            {"time": 150, "level": 80, "type": 190, "detail": 760},
        )

    def _build_dlls_tab(self):
        self.dll_tree = self._make_tree(
            self.tab_dlls,
            ("time", "pid", "name", "flag", "path"),
            {"time": "Hora", "pid": "PID", "name": "DLL", "flag": "Flag", "path": "Ruta"},
            {"time": 150, "pid": 80, "name": 190, "flag": 180, "path": 760},
        )

    def _build_network_tab(self):
        self.net_tree = self._make_tree(
            self.tab_network,
            ("time", "pid", "local", "remote", "status"),
            {"time": "Hora", "pid": "PID", "local": "Local", "remote": "Remoto", "status": "Estado"},
            {"time": 150, "pid": 80, "local": 230, "remote": 230, "status": 130},
        )

    def _build_children_tab(self):
        self.child_tree = self._make_tree(
            self.tab_children,
            ("time", "pid", "name", "status", "cmdline"),
            {"time": "Hora", "pid": "PID", "name": "Proceso", "status": "Estado", "cmdline": "Comando"},
            {"time": 150, "pid": 80, "name": 180, "status": 110, "cmdline": 780},
        )

    def _build_files_tab(self):
        self.file_tree = self._make_tree(
            self.tab_files,
            ("time", "action", "flag", "size", "path"),
            {"time": "Hora", "action": "Acción", "flag": "Flag", "size": "Tamaño", "path": "Ruta"},
            {"time": 150, "action": 100, "flag": 180, "size": 120, "path": 850},
        )

    def _build_static_tab(self):
        frame = ttk.Frame(self.tab_static)
        frame.pack(fill=tk.BOTH, expand=True)
        self.static_text = tk.Text(
            frame,
            bg="#0b1220",
            fg=DARK_TEXT,
            insertbackground=DARK_TEXT,
            relief=tk.FLAT,
            font=("Consolas", 10),
            wrap=tk.NONE,
        )
        yscroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.static_text.yview)
        xscroll = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=self.static_text.xview)
        self.static_text.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        self.static_text.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        xscroll.grid(row=1, column=0, sticky="ew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)

    def _build_log_tab(self):
        frame = ttk.Frame(self.tab_log)
        frame.pack(fill=tk.BOTH, expand=True)
        self.log_text = tk.Text(
            frame,
            bg="#050b14",
            fg=DARK_TEXT,
            insertbackground=DARK_TEXT,
            relief=tk.FLAT,
            font=("Consolas", 10),
            wrap=tk.WORD,
        )
        yscroll = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=yscroll.set)
        self.log_text.grid(row=0, column=0, sticky="nsew")
        yscroll.grid(row=0, column=1, sticky="ns")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(0, weight=1)
        self.log_text.tag_configure("INFO", foreground="#93c5fd")
        self.log_text.tag_configure("WARN", foreground="#fcd34d")
        self.log_text.tag_configure("ERROR", foreground="#fca5a5")
        self.log_text.tag_configure("OK", foreground="#bbf7d0")

    # ----------------------------- UI helpers -----------------------------
    def select_exe(self):
        path = filedialog.askopenfilename(
            title="Selecciona Main.exe",
            filetypes=[("Ejecutables", "*.exe"), ("Todos los archivos", "*.*")],
        )
        if path:
            self.var_exe_path.set(path)
            self.state_data.exe_path = Path(path).resolve()
            self._log("INFO", f"Archivo seleccionado: {self.state_data.exe_path}")

    def add_watch_dir(self):
        path = filedialog.askdirectory(title="Selecciona carpeta extra a vigilar")
        if path:
            p = Path(path).resolve()
            if p not in self.watch_extra_dirs:
                self.watch_extra_dirs.append(p)
                self._log("INFO", f"Carpeta extra agregada: {p}")

    def clear_watch_dirs(self):
        self.watch_extra_dirs.clear()
        self._log("INFO", "Carpetas extra limpiadas.")

    def _log(self, level: str, message: str):
        line = f"[{now_str()}] [{level}] {message}\n"
        try:
            self.log_text.insert(tk.END, line, level if level in ["INFO", "WARN", "ERROR", "OK"] else "INFO")
            self.log_text.see(tk.END)
        except Exception:
            pass

    def _queue_log(self, level: str, message: str):
        self.ui_queue.put({"kind": "log", "level": level, "message": message})

    def _set_status(self, text: str):
        self.var_status.set(text)

    def _add_event(self, level: str, event_type: str, detail: str, payload: Optional[Dict[str, Any]] = None):
        event = {
            "time": now_str(),
            "level": level,
            "type": event_type,
            "detail": detail,
            "payload": payload or {},
        }
        self.state_data.events.append(event)
        self.ui_queue.put({"kind": "event", "event": event})

    def _insert_tree(self, tree: ttk.Treeview, values: Tuple[Any, ...], tag: str = "info"):
        tree.insert("", tk.END, values=values, tags=(tag,))
        children = tree.get_children()
        if len(children) > 2000:
            for item in children[:500]:
                tree.delete(item)
        tree.yview_moveto(1.0)

    def _alert_text(self, level: str, text: str):
        tag = "danger" if level == "ERROR" else "warn" if level == "WARN" else "info"
        self.alerts_text.insert(tk.END, f"[{now_str()}] [{level}] {text}\n", tag)
        self.alerts_text.see(tk.END)

    def _schedule_queue_reader(self):
        self._process_ui_queue()
        self.after(200, self._schedule_queue_reader)

    def _process_ui_queue(self):
        try:
            while True:
                item = self.ui_queue.get_nowait()
                kind = item.get("kind")
                if kind == "log":
                    self._log(item.get("level", "INFO"), item.get("message", ""))
                elif kind == "status":
                    self._set_status(item.get("text", ""))
                elif kind == "progress_start":
                    self.progress.start(10)
                elif kind == "progress_stop":
                    self.progress.stop()
                elif kind == "event":
                    event = item["event"]
                    level = event["level"]
                    tag = "danger" if level == "ERROR" else "warn" if level == "WARN" else "ok" if level == "OK" else "info"
                    self._insert_tree(
                        self.events_tree,
                        (event["time"], event["level"], event["type"], event["detail"]),
                        tag,
                    )
                    if level in ["WARN", "ERROR"]:
                        self._alert_text(level, f"{event['type']}: {event['detail']}")
                elif kind == "dll":
                    d = item["data"]
                    flag = item.get("flag", "")
                    tag = "danger" if flag else "info"
                    self._insert_tree(
                        self.dll_tree,
                        (now_str(), d.get("pid"), d.get("name", ""), flag, d.get("path", d.get("error", ""))),
                        tag,
                    )
                elif kind == "net":
                    c = item["data"]
                    tag = "warn" if c.get("remote") else "info"
                    self._insert_tree(
                        self.net_tree,
                        (now_str(), c.get("pid"), c.get("local"), c.get("remote"), c.get("status")),
                        tag,
                    )
                elif kind == "child":
                    c = item["data"]
                    name = str(c.get("name", "")).lower()
                    tag = "danger" if name in SUSPICIOUS_PROCESS_NAMES else "info"
                    self._insert_tree(
                        self.child_tree,
                        (now_str(), c.get("pid"), c.get("name"), c.get("status"), " ".join(map(str, c.get("cmdline", [])))),
                        tag,
                    )
                elif kind == "file":
                    f = item["data"]
                    action = item.get("action", "?")
                    flag = item.get("flag", "")
                    tag = "danger" if flag else "info"
                    self._insert_tree(
                        self.file_tree,
                        (now_str(), action, flag, f.get("size", ""), f.get("path", "")),
                        tag,
                    )
                elif kind == "static_done":
                    self._render_static_report(item["report"])
                    self._update_dashboard()
                    self.ui_queue.put({"kind": "progress_stop"})
                    self._set_status("Análisis estático completado")
                elif kind == "dashboard":
                    self._update_dashboard()
        except queue.Empty:
            pass

    # ----------------------------- Static analysis -----------------------------
    def _get_exe_path_or_error(self) -> Optional[Path]:
        raw = self.var_exe_path.get().strip().strip('"')
        if not raw:
            messagebox.showwarning("Falta archivo", "Selecciona primero el Main.exe que deseas analizar.")
            return None
        path = Path(raw).resolve()
        if not path.exists() or not path.is_file():
            messagebox.showerror("Archivo inválido", f"No existe o no es archivo:\n{path}")
            return None
        self.state_data.exe_path = path
        return path

    def start_static_analysis(self):
        exe_path = self._get_exe_path_or_error()
        if not exe_path:
            return
        thread = threading.Thread(target=self._static_worker, args=(exe_path,), daemon=True)
        thread.start()

    def _static_worker(self, exe_path: Path):
        self.ui_queue.put({"kind": "progress_start"})
        self.ui_queue.put({"kind": "status", "text": "Analizando estático..."})
        self._queue_log("INFO", f"Iniciando análisis estático: {exe_path}")

        report: Dict[str, Any] = {
            "path": str(exe_path),
            "size": exe_path.stat().st_size,
            "created_at": now_str(),
            "hashes": {},
            "signature": {},
            "pe": {},
            "suspicious_strings": [],
            "total_strings": 0,
        }

        try:
            self._queue_log("INFO", "Calculando hashes...")
            report["hashes"] = calculate_hashes(exe_path)

            self._queue_log("INFO", "Revisando firma digital...")
            report["signature"] = get_authenticode_signature(exe_path)

            self._queue_log("INFO", "Analizando estructura PE/imports...")
            report["pe"] = analyze_pe(exe_path)

            self._queue_log("INFO", "Extrayendo strings sospechosas...")
            strings = extract_strings(exe_path)
            report["total_strings"] = len(strings)
            report["suspicious_strings"] = find_suspicious_strings(strings)

            self.state_data.static_report = report
            self._queue_log("OK", "Análisis estático terminado.")
            self._add_event("OK", "STATIC_ANALYSIS", "Análisis estático completado", report)
        except Exception as e:
            report["error"] = str(e)
            self._queue_log("ERROR", f"Error en análisis estático: {e}")
            self._add_event("ERROR", "STATIC_ANALYSIS_ERROR", str(e), report)
        finally:
            self.ui_queue.put({"kind": "static_done", "report": report})

    def _render_static_report(self, report: Dict[str, Any]):
        self.static_text.delete("1.0", tk.END)
        lines = []
        lines.append("MU Main.exe GUI Analyzer PRO - Análisis estático")
        lines.append("=" * 90)
        lines.append(f"Archivo: {report.get('path')}")
        lines.append(f"Tamaño: {report.get('size')} bytes")
        lines.append(f"Fecha: {report.get('created_at')}")
        lines.append("")

        lines.append("HASHES")
        lines.append("-" * 90)
        for k, v in report.get("hashes", {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")

        lines.append("FIRMA DIGITAL")
        lines.append("-" * 90)
        for k, v in report.get("signature", {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")

        pe = report.get("pe", {})
        lines.append("PE / SECCIONES / IMPORTS")
        lines.append("-" * 90)
        if pe.get("available") is False:
            lines.append(str(pe.get("message")))
        else:
            for key in ["machine", "sections_count", "timestamp", "entry_point", "image_base", "subsystem", "packed_hint"]:
                lines.append(f"{key}: {pe.get(key)}")
            lines.append("")
            lines.append("Secciones:")
            for sec in pe.get("sections", []):
                flag = "  <-- ALTA ENTROPÍA" if sec.get("high_entropy") else ""
                lines.append(
                    f"  {sec.get('name'):12} entropy={sec.get('entropy')} raw={sec.get('raw_size')} virtual={sec.get('virtual_size')}{flag}"
                )
            lines.append("")
            lines.append("Imports sospechosos:")
            for imp in pe.get("suspicious_imports", [])[:300]:
                lines.append(f"  {imp}")
        lines.append("")

        sus = report.get("suspicious_strings", [])
        lines.append(f"STRINGS SOSPECHOSAS: {len(sus)} / total extraídas: {report.get('total_strings')}")
        lines.append("-" * 90)
        for item in sus[:500]:
            lines.append(f"[{item.get('keyword')}] {item.get('value')}")

        self.static_text.insert(tk.END, "\n".join(lines))

    # ----------------------------- Dynamic monitoring -----------------------------
    def start_monitor(self):
        exe_path = self._get_exe_path_or_error()
        if not exe_path:
            return
        if self.state_data.monitoring:
            messagebox.showinfo("Monitor activo", "El monitoreo ya está en ejecución.")
            return

        if not self.state_data.static_report:
            self._log("WARN", "No hay análisis estático previo. Ejecutaré monitoreo igualmente, pero se recomienda analizar estático primero.")

        self.state_data.stop_event.clear()
        self.state_data.monitoring = True
        self.state_data.dynamic_report = {
            "started_at": now_str(),
            "dlls_seen": [],
            "connections_seen": [],
            "children_seen": [],
            "file_changes": {"created": [], "modified": [], "deleted": []},
            "alerts": [],
        }
        self._set_status("Monitor activo")
        self._log("WARN", "Iniciando monitor dinámico. Usa Windows Sandbox/VM si el archivo es sospechoso.")
        self._add_event("WARN", "MONITOR_START", "Se inició el monitor dinámico. El EXE será ejecutado.")
        self.progress.start(10)

        t = threading.Thread(target=self._monitor_worker, args=(exe_path,), daemon=True)
        self.state_data.monitor_thread = t
        t.start()

    def stop_monitor(self):
        if not self.state_data.monitoring:
            self._log("INFO", "No hay monitoreo activo.")
            return
        self._log("WARN", "Solicitando detención del monitor...")
        self.state_data.stop_event.set()
        self._set_status("Deteniendo monitor...")

    def _monitor_worker(self, exe_path: Path):
        before_files: Dict[str, Dict[str, Any]] = {}
        process: Optional[subprocess.Popen] = None
        dll_seen: Set[str] = set()
        conn_seen: Set[Tuple[Any, ...]] = set()
        child_seen: Set[int] = set()
        start_time = time.time()
        duration = max(10, int(self.var_duration.get() or 120))

        watch_dirs: List[Path] = []
        if self.var_monitor_exe_folder.get():
            watch_dirs.append(exe_path.parent)
        if self.var_monitor_sensitive_dirs.get():
            watch_dirs.extend(get_sensitive_dirs())
        watch_dirs.extend(self.watch_extra_dirs)

        try:
            self._queue_log("INFO", "Creando snapshot de archivos antes de ejecutar...")
            before_files = snapshot_files(watch_dirs)

            self._queue_log("WARN", f"Ejecutando archivo monitoreado: {exe_path}")
            flags = subprocess.CREATE_NO_WINDOW if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
            process = subprocess.Popen([str(exe_path)], cwd=str(exe_path.parent), creationflags=flags)
            self.state_data.process_handle = process
            self.state_data.root_pid = process.pid
            self.state_data.dynamic_report["root_pid"] = process.pid
            self._add_event("WARN", "PROCESS_STARTED", f"Main.exe ejecutado con PID {process.pid}", {"pid": process.pid})

            while not self.state_data.stop_event.is_set():
                if self.var_auto_stop.get() and time.time() - start_time >= duration:
                    self._queue_log("INFO", "Duración configurada alcanzada. Deteniendo monitor.")
                    self.state_data.stop_event.set()
                    break

                if process.poll() is not None:
                    self._queue_log("INFO", "El proceso principal terminó por sí solo.")
                    break

                pids = {process.pid}
                try:
                    root = psutil.Process(process.pid)
                    children = root.children(recursive=True)
                    for child in children:
                        pids.add(child.pid)
                        if child.pid not in child_seen:
                            child_seen.add(child.pid)
                            cinfo = get_proc_info(child)
                            self.state_data.dynamic_report["children_seen"].append(cinfo)
                            self.ui_queue.put({"kind": "child", "data": cinfo})
                            name = str(cinfo.get("name", "")).lower()
                            if name in SUSPICIOUS_PROCESS_NAMES:
                                detail = f"Proceso hijo sensible detectado: {name} PID {child.pid}"
                                self._add_dynamic_alert("ERROR", "SUSPICIOUS_CHILD_PROCESS", detail, cinfo)
                            else:
                                self._add_event("INFO", "CHILD_PROCESS", f"Proceso hijo: {name} PID {child.pid}", cinfo)
                except Exception:
                    pass

                for pid in list(pids):
                    try:
                        proc = psutil.Process(pid)
                        for dll in get_loaded_dlls(proc, exe_path.parent):
                            key = str(dll.get("path") or dll.get("error"))
                            if not key or key in dll_seen:
                                continue
                            dll_seen.add(key)
                            self.state_data.dynamic_report["dlls_seen"].append(dll)
                            flag = ""
                            if dll.get("from_temp_or_appdata"):
                                flag = "APPDATA/TEMP/PROGRAMDATA"
                            elif dll.get("suspicious_name"):
                                flag = "DLL SENSIBLE"
                            elif dll.get("from_exe_folder"):
                                flag = "CARPETA DEL EXE"
                            self.ui_queue.put({"kind": "dll", "data": dll, "flag": flag})
                            if dll.get("from_temp_or_appdata"):
                                self._add_dynamic_alert("ERROR", "DLL_FROM_SENSITIVE_PATH", f"DLL cargada desde ruta sensible: {dll.get('path')}", dll)
                            elif dll.get("suspicious_name"):
                                self._add_event("WARN", "SENSITIVE_DLL", f"DLL sensible cargada: {dll.get('name')}", dll)
                    except Exception:
                        pass

                conns = get_connections_for_pids(pids)
                for conn in conns:
                    key = (conn.get("pid"), conn.get("local"), conn.get("remote"), conn.get("status"))
                    if key in conn_seen:
                        continue
                    conn_seen.add(key)
                    conn["time"] = now_str()
                    self.state_data.dynamic_report["connections_seen"].append(conn)
                    self.ui_queue.put({"kind": "net", "data": conn})
                    if conn.get("remote"):
                        self._add_dynamic_alert("WARN", "NETWORK_CONNECTION", f"Conexión remota: PID {conn.get('pid')} -> {conn.get('remote')}", conn)

                self.ui_queue.put({"kind": "dashboard"})
                time.sleep(1)

        except Exception as e:
            self._queue_log("ERROR", f"Error en monitor: {e}")
            self._add_event("ERROR", "MONITOR_ERROR", str(e))
        finally:
            try:
                if process is not None and process.poll() is None and self.var_kill_on_stop.get():
                    terminate_process_tree(process, log_func=self._queue_log)
            except Exception:
                pass

            self._queue_log("INFO", "Creando snapshot de archivos después de la ejecución...")
            try:
                after_files = snapshot_files(watch_dirs)
                changes = diff_file_snapshots(before_files, after_files)
                self.state_data.dynamic_report["file_changes"] = changes
                self._emit_file_changes(changes)
            except Exception as e:
                self._queue_log("ERROR", f"No se pudo comparar cambios de archivos: {e}")

            self.state_data.dynamic_report["ended_at"] = now_str()
            self.state_data.monitoring = False
            self.state_data.process_handle = None
            self.state_data.root_pid = None
            self._build_full_report()
            self.ui_queue.put({"kind": "progress_stop"})
            self.ui_queue.put({"kind": "status", "text": "Monitor detenido"})
            self._queue_log("OK", "Monitor dinámico detenido.")
            self._add_event("OK", "MONITOR_STOP", "Monitor dinámico detenido")
            self.ui_queue.put({"kind": "dashboard"})

    def _add_dynamic_alert(self, level: str, alert_type: str, detail: str, payload: Dict[str, Any]):
        alert = {
            "time": now_str(),
            "level": level,
            "type": alert_type,
            "detail": detail,
            "payload": payload,
        }
        self.state_data.dynamic_report.setdefault("alerts", []).append(alert)
        self._add_event(level, alert_type, detail, payload)
        self._queue_log(level, detail)

    def _emit_file_changes(self, changes: Dict[str, List[Dict[str, Any]]]):
        for action_key, label in [("created", "CREADO"), ("modified", "MODIFICADO"), ("deleted", "ELIMINADO")]:
            for item in changes.get(action_key, [])[:1000]:
                path = str(item.get("path", ""))
                lower = path.lower()
                flag = ""
                if item.get("is_executable_type"):
                    flag = "EJECUTABLE/DLL/SCRIPT"
                elif any(x in lower for x in ["\\startup\\", "\\appdata\\", "\\temp\\", "\\programdata\\"]):
                    flag = "RUTA SENSIBLE"

                self.ui_queue.put({"kind": "file", "action": label, "data": item, "flag": flag})
                if flag:
                    self._add_dynamic_alert("WARN", f"FILE_{label}", f"Archivo {label.lower()} en zona sensible: {path}", item)
                else:
                    self._add_event("INFO", f"FILE_{label}", f"Archivo {label.lower()}: {path}", item)

    # ----------------------------- Report / risk -----------------------------
    def _build_risk_summary(self) -> Dict[str, Any]:
        score = 0
        reasons = []
        static = self.state_data.static_report or {}
        dynamic = self.state_data.dynamic_report or {}

        sig = static.get("signature", {})
        status = str(sig.get("Status", "")).lower()
        if status and status != "valid":
            score += 10
            reasons.append(f"Firma digital no válida o ausente: {sig.get('Status')}")

        pe = static.get("pe", {})
        if pe.get("packed_hint"):
            score += 15
            reasons.append("Alta entropía en secciones: posible packer/protector/ofuscación")
        if pe.get("suspicious_imports"):
            score += min(25, len(pe.get("suspicious_imports", [])) * 3)
            reasons.append(f"Imports/API sensibles: {len(pe.get('suspicious_imports', []))}")

        sus_strings = static.get("suspicious_strings", [])
        if sus_strings:
            score += min(25, len(sus_strings))
            reasons.append(f"Strings sospechosas: {len(sus_strings)}")

        alerts = dynamic.get("alerts", [])
        if alerts:
            score += min(50, len(alerts) * 5)
            reasons.append(f"Alertas dinámicas: {len(alerts)}")

        if dynamic.get("connections_seen"):
            score += 10
            reasons.append(f"Conexiones de red vistas: {len(dynamic.get('connections_seen', []))}")

        children = dynamic.get("children_seen", [])
        child_names = [str(x.get("name", "")).lower() for x in children]
        if any(name in SUSPICIOUS_PROCESS_NAMES for name in child_names):
            score += 30
            reasons.append("Proceso hijo sensible detectado")

        file_changes = dynamic.get("file_changes", {})
        sensitive_file_changes = 0
        for group in ["created", "modified"]:
            for item in file_changes.get(group, []):
                p = str(item.get("path", "")).lower()
                if item.get("is_executable_type") or any(x in p for x in ["\\startup\\", "\\appdata\\", "\\temp\\", "\\programdata\\"]):
                    sensitive_file_changes += 1
        if sensitive_file_changes:
            score += min(35, sensitive_file_changes * 5)
            reasons.append(f"Cambios en archivos sensibles: {sensitive_file_changes}")

        score = min(100, score)
        if score >= 70:
            level = "ALTO"
        elif score >= 40:
            level = "MEDIO"
        elif score >= 15:
            level = "BAJO-MEDIO"
        else:
            level = "BAJO"
        return {"score": score, "level": level, "reasons": reasons}

    def _build_full_report(self):
        self.state_data.full_report = {
            "tool": APP_TITLE,
            "version": APP_VERSION,
            "created_at": now_str(),
            "file": str(self.state_data.exe_path) if self.state_data.exe_path else None,
            "static": self.state_data.static_report,
            "dynamic": self.state_data.dynamic_report,
            "events": self.state_data.events,
            "risk": self._build_risk_summary(),
        }
        return self.state_data.full_report

    def _update_dashboard(self):
        static = self.state_data.static_report or {}
        dynamic = self.state_data.dynamic_report or {}
        risk = self._build_risk_summary()
        self.var_risk.set(f"Riesgo: {risk['level']} / {risk['score']}/100")

        sha = static.get("hashes", {}).get("SHA256", "N/A")
        self.cards["hash"].configure(text=sha[:32] + "..." if sha != "N/A" else "N/A")
        self.cards["signature"].configure(text=str(static.get("signature", {}).get("Status", "N/A")))
        self.cards["imports"].configure(text=str(len(static.get("pe", {}).get("suspicious_imports", []))))
        self.cards["strings"].configure(text=str(len(static.get("suspicious_strings", []))))
        self.cards["dlls"].configure(text=str(len(dynamic.get("dlls_seen", []))))
        self.cards["net"].configure(text=str(len(dynamic.get("connections_seen", []))))
        self.cards["children"].configure(text=str(len(dynamic.get("children_seen", []))))
        fc = dynamic.get("file_changes", {})
        count_files = len(fc.get("created", [])) + len(fc.get("modified", [])) + len(fc.get("deleted", []))
        self.cards["files"].configure(text=str(count_files))

    def export_report(self):
        report = self._build_full_report()
        if not report.get("file"):
            messagebox.showwarning("Sin archivo", "Selecciona y analiza un archivo primero.")
            return

        self.base_output_dir.mkdir(parents=True, exist_ok=True)
        stem = Path(report.get("file", "Main.exe")).stem
        ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
        json_path = self.base_output_dir / f"{stem}_gui_report_{ts}.json"
        txt_path = self.base_output_dir / f"{stem}_gui_report_{ts}.txt"

        try:
            json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
            txt_path.write_text(self._make_txt_report(report), encoding="utf-8")
            self._log("OK", f"Reporte exportado JSON: {json_path}")
            self._log("OK", f"Reporte exportado TXT : {txt_path}")
            messagebox.showinfo("Reporte exportado", f"Reporte guardado en:\n\n{json_path}\n{txt_path}")
        except Exception as e:
            messagebox.showerror("Error exportando", str(e))
            self._log("ERROR", f"Error exportando reporte: {e}")

    def _make_txt_report(self, report: Dict[str, Any]) -> str:
        lines = []
        lines.append(f"{APP_TITLE} v{APP_VERSION}")
        lines.append("=" * 100)
        lines.append(f"Fecha: {now_str()}")
        lines.append(f"Archivo: {report.get('file')}")
        lines.append("")

        risk = report.get("risk", {})
        lines.append(f"RIESGO ESTIMADO: {risk.get('level')} / {risk.get('score')}/100")
        for reason in risk.get("reasons", []):
            lines.append(f"- {reason}")
        lines.append("")

        static = report.get("static", {})
        lines.append("HASHES")
        lines.append("-" * 100)
        for k, v in static.get("hashes", {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")

        lines.append("FIRMA DIGITAL")
        lines.append("-" * 100)
        for k, v in static.get("signature", {}).items():
            lines.append(f"{k}: {v}")
        lines.append("")

        pe = static.get("pe", {})
        lines.append("PE / SECCIONES")
        lines.append("-" * 100)
        for key in ["machine", "sections_count", "timestamp", "entry_point", "image_base", "subsystem", "packed_hint"]:
            lines.append(f"{key}: {pe.get(key)}")
        for sec in pe.get("sections", []):
            lines.append(f"SECTION {sec}")
        lines.append("")

        lines.append("IMPORTS SOSPECHOSOS")
        lines.append("-" * 100)
        for imp in pe.get("suspicious_imports", [])[:500]:
            lines.append(str(imp))
        lines.append("")

        lines.append("STRINGS SOSPECHOSAS")
        lines.append("-" * 100)
        for item in static.get("suspicious_strings", [])[:500]:
            lines.append(f"[{item.get('keyword')}] {item.get('value')}")
        lines.append("")

        dynamic = report.get("dynamic", {})
        lines.append("ANÁLISIS DINÁMICO")
        lines.append("-" * 100)
        lines.append(f"Inicio: {dynamic.get('started_at')}")
        lines.append(f"Fin: {dynamic.get('ended_at')}")
        lines.append(f"PID raíz: {dynamic.get('root_pid')}")
        lines.append("")

        lines.append("PROCESOS HIJOS")
        for child in dynamic.get("children_seen", [])[:500]:
            lines.append(str(child))
        lines.append("")

        lines.append("DLLS CARGADAS")
        for dll in dynamic.get("dlls_seen", [])[:1500]:
            lines.append(str(dll))
        lines.append("")

        lines.append("CONEXIONES")
        for conn in dynamic.get("connections_seen", [])[:500]:
            lines.append(str(conn))
        lines.append("")

        lines.append("CAMBIOS DE ARCHIVOS")
        fc = dynamic.get("file_changes", {})
        for group in ["created", "modified", "deleted"]:
            lines.append(group.upper())
            for item in fc.get(group, [])[:500]:
                lines.append(str(item))
        lines.append("")

        lines.append("EVENTOS")
        lines.append("-" * 100)
        for event in report.get("events", [])[-1000:]:
            lines.append(f"[{event.get('time')}] [{event.get('level')}] {event.get('type')}: {event.get('detail')}")

        return "\n".join(lines)

    def on_close(self):
        if self.state_data.monitoring:
            if not messagebox.askyesno("Monitor activo", "El monitor está activo. ¿Deseas detenerlo y cerrar?"):
                return
            self.stop_monitor()
            time.sleep(0.5)
        self.destroy()


def main():
    app = MainApp()
    try:
        app.protocol("WM_DELETE_WINDOW", app.on_close)
        app.mainloop()
    except Exception as e:
        messagebox.showerror("Error crítico", str(e))


if __name__ == "__main__":
    main()
