#!/usr/bin/env python3
"""
GS Boost 0.5 — otimizador transparente e reversível para CS2/Windows.

Princípios:
- Nunca abre, lê ou injeta código no processo do CS2.
- Nunca desativa antivírus/Defender, Secure Boot, TPM ou anticheat.
- Toda alteração guarda o valor anterior e pode ser revertida.
- Tweaks duvidosos ficam desmarcados e rotulados como experimentais.

Uso:
  python gabriel_boost.py              # interface gráfica (Windows)
  python gabriel_boost.py --scan       # diagnóstico somente leitura
  python gabriel_boost.py --apply-safe --dry-run
  python gabriel_boost.py --apply-safe
  python gabriel_boost.py --restore
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import secrets
import urllib.request
import json
import os
import re
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

APP_NAME = "GS Boost"
EXE_NAME = "GSBoost"  # nome do executável publicado
LEGACY_APP_NAME = "GabrielBoost"  # nome antigo (compat. de dados)
VERSION = "0.5.0"
IS_WINDOWS = sys.platform.startswith("win")

if IS_WINDOWS:
    import winreg  # type: ignore
else:
    winreg = None  # type: ignore


# ---------------------------------------------------------------------------
# Definições de tweaks (somente registro; o plano de energia é tratado à parte)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RegValue:
    hive: str          # HKCU ou HKLM
    path: str
    name: str
    value: Any
    reg_type: str = "DWORD"  # DWORD ou SZ


@dataclass(frozen=True)
class Tweak:
    id: str
    title: str
    description: str
    evidence: str      # alta | média | experimental
    default: bool
    values: tuple[RegValue, ...] = ()
    needs_admin: bool = False
    needs_reboot: bool = False


STATIC_TWEAKS: tuple[Tweak, ...] = (
    Tweak(
        id="game_mode",
        title="Windows Game Mode ligado",
        description="Prioriza o jogo em primeiro plano e reduz interrupções de tarefas de fundo.",
        evidence="média",
        default=True,
        values=(
            RegValue("HKCU", r"Software\Microsoft\GameBar", "AllowAutoGameMode", 1),
            RegValue("HKCU", r"Software\Microsoft\GameBar", "AutoGameModeEnabled", 1),
        ),
    ),
    Tweak(
        id="game_dvr_off",
        title="Gravação em segundo plano (Game DVR) desligada",
        description="Impede o Windows de gravar gameplay continuamente. Não afeta gravação manual nem OBS.",
        evidence="média",
        default=True,
        values=(
            RegValue("HKCU", r"System\GameConfigStore", "GameDVR_Enabled", 0),
            RegValue("HKCU", r"Software\Microsoft\Windows\CurrentVersion\GameDVR",
                     "AppCaptureEnabled", 0),
        ),
    ),
    Tweak(
        id="mouse_accel_off",
        title="Aceleração do mouse desligada (Windows)",
        description="Movimento linear 1:1, padrão competitivo. Afeta também a área de trabalho.",
        evidence="alta (consistência de mira)",
        default=True,
        values=(
            RegValue("HKCU", r"Control Panel\Mouse", "MouseSpeed", "0", "SZ"),
            RegValue("HKCU", r"Control Panel\Mouse", "MouseThreshold1", "0", "SZ"),
            RegValue("HKCU", r"Control Panel\Mouse", "MouseThreshold2", "0", "SZ"),
        ),
    ),
    Tweak(
        id="hags",
        title="Agendamento de GPU por hardware (HAGS)",
        description="Pode reduzir latência em GPUs atuais; em alguns PCs causa stutter. Teste A/B e reverta se piorar.",
        evidence="experimental",
        default=False,
        values=(
            RegValue("HKLM", r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
                     "HwSchMode", 2),
        ),
        needs_admin=True,
        needs_reboot=True,
    ),
    Tweak(
        id="usb_selective_suspend_off",
        title="Suspensão seletiva de USB desligada",
        description="Evita que mouse/teclado USB entrem em economia de energia. Efeito em input lag é incerto; teste A/B.",
        evidence="experimental",
        default=False,
        values=(
            RegValue("HKLM", r"SYSTEM\CurrentControlSet\Services\USB",
                     "DisableSelectiveSuspend", 1),
        ),
        needs_admin=True,
        needs_reboot=True,
    ),
    Tweak(
        id="network_throttling_off",
        title="NetworkThrottlingIndex / SystemResponsiveness (clássico)",
        description="Tweak clássico dos guias de otimização. Evidência fraca e pode piorar; incluído só para teste A/B reversível.",
        evidence="experimental (placebo provável)",
        default=False,
        values=(
            RegValue("HKLM",
                     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
                     "NetworkThrottlingIndex", 0xFFFFFFFF),
            RegValue("HKLM",
                     r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
                     "SystemResponsiveness", 0),
        ),
        needs_admin=True,
        needs_reboot=True,
    ),
)

ULTIMATE_PERFORMANCE_GUID = "e9a42b02-d5df-448d-aa00-03f14749eb61"
GUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


# ---------------------------------------------------------------------------
# Funções puras (testáveis fora do Windows)
# ---------------------------------------------------------------------------

def parse_active_power_scheme(output: str) -> str | None:
    """Extrai o GUID do `powercfg /getactivescheme` (qualquer idioma)."""
    m = GUID_RE.search(output or "")
    return m.group(0).lower() if m else None


def parse_libraryfolders(vdf_text: str) -> list[str]:
    """Extrai os caminhos das bibliotecas Steam de um libraryfolders.vdf."""
    paths = re.findall(r'"path"\s+"([^"]+)"', vdf_text or "")
    return [p.replace("\\\\", "\\") for p in paths]


def cs2_candidates(steam_path: str | None, library_paths: list[str]) -> list[Path]:
    roots = ([steam_path] if steam_path else []) + list(library_paths)
    seen: list[Path] = []
    for root in roots:
        exe = (Path(root) / "steamapps" / "common" /
               "Counter-Strike Global Offensive" / "game" / "bin" / "win64" / "cs2.exe")
        if exe not in seen:
            seen.append(exe)
    return seen


def merge_backup(existing: dict, new_entries: dict) -> dict:
    """Preserva o valor ORIGINAL: se já há backup de uma chave, não sobrescreve."""
    merged = dict(existing)
    for key, value in new_entries.items():
        merged.setdefault(key, value)
    return merged


def autoexec_content() -> str:
    return (
        "// Gerado pelo GS Boost — edite à vontade.\n"
        "// Sem limite de FPS (o limite, se quiser, fica no painel da NVIDIA/RTSS).\n"
        'fps_max "0"\n'
        'echo "GS Boost autoexec carregado"\n'
    )


# ---------------------------------------------------------------------------
# Registro do Windows
# ---------------------------------------------------------------------------

HIVES = {"HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
         "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None)}


def reg_read(rv: RegValue) -> Any:
    """Retorna o valor atual, ou None se a chave/valor não existir."""
    if not IS_WINDOWS:
        return None
    try:
        with winreg.OpenKey(HIVES[rv.hive], rv.path) as key:
            value, _ = winreg.QueryValueEx(key, rv.name)
            return value
    except OSError:
        return None


def reg_write(rv: RegValue, value: Any) -> None:
    if not IS_WINDOWS:
        raise RuntimeError("Registro só existe no Windows.")
    reg_type = winreg.REG_SZ if rv.reg_type == "SZ" else winreg.REG_DWORD
    with winreg.CreateKey(HIVES[rv.hive], rv.path) as key:
        if value is None:
            try:
                winreg.DeleteValue(key, rv.name)
            except OSError:
                pass
        else:
            winreg.SetValueEx(key, rv.name, 0, reg_type, value)


def backup_key(rv: RegValue) -> str:
    return f"{rv.hive}\\{rv.path}\\{rv.name}"


def backup_file() -> Path:
    return app_data_dir() / "backup.json"


def log_file() -> Path:
    return app_data_dir() / "admin.log"


def log_event(action: str, detail: str = "") -> None:
    """Registra comandos/ações executados (visível na guia Administrador)."""
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with log_file().open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {action}" + (f" :: {detail}" if detail else "") + "\n")
    except OSError:
        pass


def read_admin_log(max_lines: int = 300) -> str:
    f = log_file()
    if not f.exists():
        return "(nenhum comando registrado ainda)"
    lines = f.read_text(encoding="utf-8", errors="ignore").splitlines()
    return "\n".join(lines[-max_lines:])


def load_backup() -> dict:
    f = backup_file()
    if f.exists():
        try:
            return json.loads(f.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {}
    return {}


def save_backup(data: dict) -> None:
    backup_file().write_text(json.dumps(data, indent=2, ensure_ascii=False),
                             encoding="utf-8")


# ---------------------------------------------------------------------------
# Diagnóstico (somente leitura)
# ---------------------------------------------------------------------------

CREATE_NO_WINDOW = 0x08000000  # Win32: não criar janela de console


def hidden_subprocess_kwargs() -> dict:
    """Kwargs p/ rodar comandos SEM abrir janela de console/PowerShell.

    No Windows usa CREATE_NO_WINDOW + STARTUPINFO oculto; fora dele, {}.
    """
    if not IS_WINDOWS:
        return {}
    kwargs: dict[str, Any] = {
        "creationflags": getattr(subprocess, "CREATE_NO_WINDOW",
                                 CREATE_NO_WINDOW)}
    try:
        startupinfo = subprocess.STARTUPINFO()  # type: ignore[attr-defined]
        startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW  # type: ignore[attr-defined]
        startupinfo.wShowWindow = 0  # SW_HIDE
        kwargs["startupinfo"] = startupinfo
    except (AttributeError, OSError):
        pass
    return kwargs


def run(cmd: list[str], timeout: int = 30) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout, errors="replace",
                             **hidden_subprocess_kwargs())
        return (out.stdout or "") + (out.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"(erro: {exc})"


def powershell_json(script: str) -> Any:
    raw = run(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
         "-Command", script])
    try:
        return json.loads(raw)
    except ValueError:
        return {"raw": raw.strip()[:2000]}


def scan_system() -> dict:
    info: dict[str, Any] = {"app": APP_NAME, "version": VERSION,
                            "platform": sys.platform}
    if not IS_WINDOWS:
        info["aviso"] = "Diagnóstico completo só roda no Windows."
        return info

    info["hardware"] = powershell_json(
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors,MaxClockSpeed;"
        "$gpu=Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,AdapterRAM;"
        "$ram=Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity,Speed,ConfiguredClockSpeed,Manufacturer;"
        "$os=Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber;"
        "$board=Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product;"
        "[pscustomobject]@{cpu=$cpu;gpu=$gpu;ram=$ram;os=$os;board=$board} | ConvertTo-Json -Depth 4"
    )
    info["plano_energia_ativo"] = parse_active_power_scheme(
        run(["powercfg", "/getactivescheme"]))
    info["tweaks_estado_atual"] = {
        t.id: {backup_key(v): reg_read(v) for v in t.values} for t in STATIC_TWEAKS
    }
    cs2 = find_cs2()
    info["cs2_exe"] = str(cs2) if cs2 else None
    info["monitor_hz"] = monitor_refresh_hz()
    return info


def monitor_refresh_hz() -> int | None:
    if not IS_WINDOWS:
        return None
    try:
        import ctypes

        class DEVMODE(ctypes.Structure):
            _fields_ = [("dmDeviceName", ctypes.c_wchar * 32),
                        ("dmSpecVersion", ctypes.c_ushort),
                        ("dmDriverVersion", ctypes.c_ushort),
                        ("dmSize", ctypes.c_ushort),
                        ("dmDriverExtra", ctypes.c_ushort),
                        ("dmFields", ctypes.c_ulong),
                        ("dmPositionX", ctypes.c_long),
                        ("dmPositionY", ctypes.c_long),
                        ("dmDisplayOrientation", ctypes.c_ulong),
                        ("dmDisplayFixedOutput", ctypes.c_ulong),
                        ("dmColor", ctypes.c_short),
                        ("dmDuplex", ctypes.c_short),
                        ("dmYResolution", ctypes.c_short),
                        ("dmTTOption", ctypes.c_short),
                        ("dmCollate", ctypes.c_short),
                        ("dmFormName", ctypes.c_wchar * 32),
                        ("dmLogPixels", ctypes.c_ushort),
                        ("dmBitsPerPel", ctypes.c_ulong),
                        ("dmPelsWidth", ctypes.c_ulong),
                        ("dmPelsHeight", ctypes.c_ulong),
                        ("dmDisplayFlags", ctypes.c_ulong),
                        ("dmDisplayFrequency", ctypes.c_ulong)]

        dm = DEVMODE()
        dm.dmSize = ctypes.sizeof(DEVMODE)
        if ctypes.windll.user32.EnumDisplaySettingsW(None, -1, ctypes.byref(dm)):
            return int(dm.dmDisplayFrequency) or None
    except Exception:
        return None
    return None


def find_cs2() -> Path | None:
    if not IS_WINDOWS:
        return None
    steam_path = reg_read(RegValue("HKCU", r"Software\Valve\Steam", "SteamPath", None, "SZ"))
    libraries: list[str] = []
    if steam_path:
        vdf = Path(steam_path) / "steamapps" / "libraryfolders.vdf"
        if vdf.exists():
            libraries = parse_libraryfolders(vdf.read_text(encoding="utf-8", errors="ignore"))
    for exe in cs2_candidates(steam_path, libraries):
        if exe.exists():
            return exe
    return None


def dynamic_tweaks() -> list[Tweak]:
    """Tweaks que dependem do caminho do cs2.exe."""
    cs2 = find_cs2()
    if not cs2:
        return []
    return [
        Tweak(
            id="gpu_preference_cs2",
            title="CS2 sempre na GPU dedicada (alto desempenho)",
            description="Define a preferência gráfica do Windows para o cs2.exe.",
            evidence="média",
            default=True,
            values=(RegValue(
                "HKCU",
                r"Software\Microsoft\DirectX\UserGpuPreferences",
                str(cs2), "GpuPreference=2;", "SZ"),),
        ),
        Tweak(
            id="fullscreen_opt_off",
            title="Desativar otimizações de tela cheia (CS2)",
            description="Clássico dos guias de CS; testes mostram efeito perto de zero. Só com benchmark A/B.",
            evidence="experimental",
            default=False,
            values=(RegValue(
                "HKCU",
                r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers",
                str(cs2), "~ DISABLEDXMAXIMIZEDWINDOWEDMODE", "SZ"),),
        ),
    ]


def all_tweaks() -> list[Tweak]:
    return list(STATIC_TWEAKS) + dynamic_tweaks()


# ---------------------------------------------------------------------------
# Aplicar / reverter
# ---------------------------------------------------------------------------

def apply_tweaks(selected_ids: set[str], dry_run: bool = False,
                 include_power_plan: bool = True) -> list[str]:
    log: list[str] = []
    if not IS_WINDOWS and not dry_run:
        return ["Este app aplica alterações apenas no Windows. Use --dry-run para simular."]

    backup = load_backup() if IS_WINDOWS else {}
    new_entries: dict[str, Any] = {}

    for tweak in all_tweaks():
        if tweak.id not in selected_ids:
            continue
        for rv in tweak.values:
            current = reg_read(rv)
            new_entries[backup_key(rv)] = current
            log.append(f"[{'SIMULAÇÃO' if dry_run else 'APLICAR'}] {tweak.title}: "
                       f"{backup_key(rv)} = {rv.value!r} (antes: {current!r})")
            if not dry_run:
                reg_write(rv, rv.value)

    if include_power_plan:
        current_guid = parse_active_power_scheme(run(["powercfg", "/getactivescheme"])) \
            if IS_WINDOWS else None
        log.append(f"[{'SIMULAÇÃO' if dry_run else 'APLICAR'}] Plano de energia "
                   f"Desempenho Máximo (antes: {current_guid})")
        if not dry_run and IS_WINDOWS:
            new_entries["power_scheme_guid"] = current_guid
            out = run(["powercfg", "-duplicatescheme", ULTIMATE_PERFORMANCE_GUID])
            guid = parse_active_power_scheme(out) or ULTIMATE_PERFORMANCE_GUID
            run(["powercfg", "/setactive", guid])

    if not dry_run and IS_WINDOWS:
        backup = merge_backup(backup, new_entries)
        backup.setdefault("criado_em", time.strftime("%Y-%m-%d %H:%M:%S"))
        save_backup(backup)
        log.append(f"Backup salvo em {backup_file()}")
    if not dry_run:
        for line in log:
            log_event("APLICAR", line)
    else:
        log_event("SIMULAR", f"tweaks={sorted(selected_ids)} power_plan={include_power_plan}")
    return log


def restore_all(dry_run: bool = False) -> list[str]:
    log: list[str] = []
    backup = load_backup() if IS_WINDOWS else {}
    if not backup:
        return ["Nenhum backup encontrado — nada para reverter."]

    by_key = {backup_key(v): v for t in all_tweaks() for v in t.values}
    for key, original in backup.items():
        if key in ("criado_em",):
            continue
        if key == "power_scheme_guid":
            log.append(f"[{'SIMULAÇÃO' if dry_run else 'REVERTER'}] Plano de energia -> {original}")
            if not dry_run and original:
                run(["powercfg", "/setactive", str(original)])
            continue
        rv = by_key.get(key)
        if rv is None:
            log.append(f"(ignorado, chave desconhecida) {key}")
            continue
        log.append(f"[{'SIMULAÇÃO' if dry_run else 'REVERTER'}] {key} -> {original!r}")
        if not dry_run:
            reg_write(rv, original)
    if not dry_run:
        for line in log:
            log_event("REVERTER", line)
    return log


def create_restore_point() -> str:
    if not IS_WINDOWS:
        return "Ponto de restauração só existe no Windows."
    return run(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                "-Command",
                "Checkpoint-Computer -Description 'GS Boost' "
                "-RestorePointType 'MODIFY_SETTINGS'"], timeout=120).strip() \
        or "Ponto de restauração solicitado (verifique se o Windows aceitou; exige admin)."


# ---------------------------------------------------------------------------
# Limpeza segura (prévia primeiro; só temporários antigos do usuário)
# ---------------------------------------------------------------------------

def temp_candidates(days: int = 7) -> list[Path]:
    folder = Path(os.environ.get("TEMP", "/tmp"))
    cutoff = time.time() - days * 86400
    result: list[Path] = []
    try:
        for item in folder.iterdir():
            try:
                if item.is_file() and item.stat().st_mtime < cutoff:
                    result.append(item)
            except OSError:
                continue
    except OSError:
        pass
    return result


def cleanup_temp(days: int = 7, dry_run: bool = True) -> str:
    files = temp_candidates(days)
    total_mb = sum(f.stat().st_size for f in files if f.exists()) / (1024 * 1024)
    if dry_run:
        return (f"Prévia: {len(files)} arquivos temporários com mais de {days} dias, "
                f"totalizando {total_mb:.1f} MB. Nada foi apagado.")
    removed = 0
    for f in files:
        try:
            f.unlink()
            removed += 1
        except OSError:
            continue
    return f"Removidos {removed} de {len(files)} arquivos temporários ({total_mb:.1f} MB)."


def write_autoexec() -> str:
    cs2 = find_cs2()
    if not cs2:
        return "CS2 não encontrado nas bibliotecas Steam deste PC."
    cfg_dir = cs2.parents[2] / "csgo" / "cfg"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    target = cfg_dir / "autoexec.cfg"
    if target.exists():
        backup = target.with_suffix(".cfg.gabrielboost-backup")
        if not backup.exists():
            backup.write_text(target.read_text(encoding="utf-8", errors="ignore"),
                              encoding="utf-8")
        return (f"autoexec.cfg já existe — não sobrescrevi. Backup em {backup}. "
                f"Adicione manualmente a linha: fps_max \"0\"")
    target.write_text(autoexec_content(), encoding="utf-8")
    return f"Criado {target}. Nas opções de inicialização do CS2, adicione: +exec autoexec"


# ---------------------------------------------------------------------------
# Visão geral: informações simples (conexão, monitor) — só leitura
# ---------------------------------------------------------------------------

def classify_connection(adapters: list[dict]) -> str:
    """Classifica a conexão ativa como Cabo (Ethernet), Wi-Fi ou Desconhecida."""
    active = [a for a in adapters if str(a.get("Status", "")).lower() == "up"]
    for adapter in active:
        text = " ".join(str(adapter.get(k, "")) for k in
                        ("Name", "InterfaceDescription", "MediaType")).lower()
        if any(w in text for w in ("wi-fi", "wifi", "wireless", "802.11")):
            return "Wi-Fi"
    for adapter in active:
        text = " ".join(str(adapter.get(k, "")) for k in
                        ("Name", "InterfaceDescription", "MediaType")).lower()
        if "ethernet" in text or "gigabit" in text or "realtek" in text:
            return "Cabo (Ethernet)"
    return "Desconhecida"


def detect_connection() -> str:
    if not IS_WINDOWS:
        return "Desconhecida (diagnóstico completo só no Windows)"
    data = powershell_json(
        "Get-NetAdapter -Physical | Select-Object Name,InterfaceDescription,Status,MediaType "
        "| ConvertTo-Json")
    adapters = data if isinstance(data, list) else [data]
    return classify_connection([a for a in adapters if isinstance(a, dict)])


def overview_info() -> dict:
    hz = monitor_refresh_hz()
    return {
        "conexao": detect_connection(),
        "monitor_hz_atual": hz,
        "ms_por_quadro": round(1000 / hz, 2) if hz else None,
        "cs2_encontrado": bool(find_cs2()),
    }


# Categorias das guias da interface
TWEAK_CATEGORY = {
    "game_mode": "Windows",
    "game_dvr_off": "Windows",
    "mouse_accel_off": "Mouse",
    "hags": "Registro",
    "usb_selective_suspend_off": "Registro",
    "network_throttling_off": "Rede",
    "gpu_preference_cs2": "CS2",
    "fullscreen_opt_off": "Registro",
}


# ---------------------------------------------------------------------------
# Rede: diagnóstico, ping/jitter/perda e MTU (somente leitura)
# ---------------------------------------------------------------------------

def parse_ping_times(output: str) -> list[int]:
    """Extrai tempos de resposta de `ping` em pt-BR ou en-US."""
    return [int(x) for x in re.findall(r"(?:tempo|time)[=<](\d+)\s*ms", output or "",
                                       flags=re.IGNORECASE)]


def parse_ping_samples(output: str) -> list[float]:
    """Tempos de cada resposta (ms). `tempo<1ms`/`time<1ms` vira 0.5 ms."""
    samples: list[float] = []
    for op, value in re.findall(r"(?:tempo|time)\s*([=<])\s*(\d+(?:[.,]\d+)?)\s*ms",
                                output or "", flags=re.IGNORECASE):
        ms = float(value.replace(",", "."))
        samples.append(0.5 if op == "<" and ms <= 1 else ms)
    return samples


def ping_statistics(times: list[float], sent: int) -> dict:
    """Latência, jitter (variação média entre respostas seguidas) e perda %."""
    sent = max(int(sent), len(times), 1)
    received = len(times)
    stats: dict[str, Any] = {
        "enviados": sent, "respostas": received,
        "perda_pct": round(100.0 * (sent - received) / sent, 1),
    }
    if times:
        diffs = [abs(b - a) for a, b in zip(times, times[1:])]
        stats.update({
            "min_ms": round(min(times), 1),
            "media_ms": round(statistics.fmean(times), 1),
            "max_ms": round(max(times), 1),
            "jitter_ms": round(statistics.fmean(diffs), 1) if diffs else 0.0,
        })
    return stats


def summarize_ping_output(output: str, sent: int) -> dict:
    return ping_statistics(parse_ping_samples(output), sent)


def interpret_ping(stats: dict) -> list[str]:
    """Interpretação simples do resultado (sem promessas)."""
    notes: list[str] = []
    if not stats.get("respostas"):
        return ["Sem respostas: host inacessível, ICMP bloqueado ou rede fora do ar."]
    loss = stats.get("perda_pct", 0)
    jitter = stats.get("jitter_ms", 0)
    avg = stats.get("media_ms", 0)
    if loss >= 5:
        notes.append(f"Perda de {loss}% é alta: tende a causar teleporte/rubber-banding no jogo.")
    elif loss > 0:
        notes.append(f"Perda de {loss}%: pequena, mas em jogo competitivo qualquer perda aparece.")
    else:
        notes.append("Sem perda de pacotes neste teste. 👍")
    if jitter >= 10:
        notes.append(f"Jitter de {jitter} ms é alto (instabilidade): tiros podem parecer atrasados. "
                     "Teste no cabo e pingando o gateway para isolar se é rede local ou internet.")
    elif jitter >= 3:
        notes.append(f"Jitter de {jitter} ms: moderado; em Wi-Fi é comum, no cabo deveria ser menor.")
    else:
        notes.append(f"Jitter de {jitter} ms: conexão estável neste teste.")
    if avg >= 80:
        notes.append(f"Latência média de {avg} ms é alta para servidor brasileiro; "
                     "confira a região do servidor e a rota do provedor.")
    return notes


def ping_test(host: str, count: int = 20, runner=run) -> dict:
    """Ping sob demanda com N amostras (comando oculto via run())."""
    host = (host or "").strip() or "1.1.1.1"
    if IS_WINDOWS:
        cmd = ["ping", "-n", str(count), "-w", "1000", host]
    else:
        cmd = ["ping", "-c", str(count), "-W", "1", host]
    output = runner(cmd, timeout=count * 2 + 15)
    stats = summarize_ping_output(output, count)
    stats["host"] = host
    stats["interpretacao"] = interpret_ping(stats)
    return stats


def ping_stats(host: str, count: int = 10) -> dict:
    return ping_test(host, count)


# --- MTU: maior payload sem fragmentação (diagnóstico; nada é alterado) ---

_FRAGMENT_HINTS = ("fragmentado", "fragmented", "fragmentation needed",
                   "message too long", "pacote precisa")


def mtu_probe_succeeded(output: str) -> bool:
    """True se o ping com DF respondeu sem precisar fragmentar."""
    text = (output or "").lower()
    if any(hint in text for hint in _FRAGMENT_HINTS):
        return False
    return bool(parse_ping_samples(output))


def mtu_probe(host: str, payload: int, runner=run) -> bool:
    if IS_WINDOWS:
        cmd = ["ping", "-f", "-l", str(payload), "-n", "1", "-w", "2000", host]
    else:
        cmd = ["ping", "-M", "do", "-s", str(payload), "-c", "1", "-W", "2", host]
    return mtu_probe_succeeded(runner(cmd, timeout=10))


def find_max_payload(probe, lo: int = 576, hi: int = 1472) -> int | None:
    """Busca binária do maior payload (bytes) aceito sem fragmentação.

    `probe(payload) -> bool`. Retorna None se nem `lo` passa (host não
    responde a ICMP ou caminho muito restrito).
    """
    if not probe(lo):
        return None
    if probe(hi):
        return hi
    # invariante: lo passa, hi não passa
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if probe(mid):
            lo = mid
        else:
            hi = mid
    return lo


def mtu_test(host: str = "1.1.1.1", runner=run) -> dict:
    """Descobre o MTU do caminho. Somente diagnóstico: NÃO altera nada."""
    host = (host or "").strip() or "1.1.1.1"
    payload = find_max_payload(lambda p: mtu_probe(host, p, runner))
    if payload is None:
        return {"host": host, "ok": False,
                "interpretacao": ["Não consegui medir: o host pode bloquear ICMP "
                                  "ou o caminho exige MTU muito baixo. "
                                  "Nada foi alterado no seu PC."]}
    mtu = payload + 28  # 20 bytes IP + 8 bytes ICMP
    notes = [f"Maior payload sem fragmentação: {payload} bytes → MTU do caminho ≈ {mtu}."]
    if mtu >= 1500:
        notes.append("MTU padrão de Ethernet (1500): nada a ajustar.")
    elif mtu >= 1492:
        notes.append("MTU típico de PPPoE/fibra (1492): normal, sem ação necessária.")
    else:
        notes.append("MTU abaixo do usual: pode ser VPN, túnel ou provedor. "
                     "Só vale mexer com teste A/B e reversão — o GS Boost não "
                     "altera MTU automaticamente.")
    return {"host": host, "ok": True, "payload_max": payload,
            "mtu_recomendado": mtu, "interpretacao": notes}


def normalize_network_info(raw: Any, adapters: Any = None) -> dict:
    """Normaliza a saída do PowerShell (Get-NetIPConfiguration/Get-NetAdapter)."""
    cfg = raw if isinstance(raw, dict) else {}
    adapter_list = adapters if isinstance(adapters, list) else (
        [adapters] if isinstance(adapters, dict) else [])
    adapter_list = [a for a in adapter_list if isinstance(a, dict)]

    def first(value: Any) -> Any:
        if isinstance(value, list):
            return value[0] if value else None
        return value

    dns = cfg.get("DNSServer") or cfg.get("dns") or []
    if isinstance(dns, dict):
        dns = dns.get("ServerAddresses") or []
    if isinstance(dns, str):
        dns = [dns]
    active = next((a for a in adapter_list
                   if str(a.get("Status", "")).lower() == "up"), {})
    return {
        "conexao": classify_connection(adapter_list) if adapter_list else "Desconhecida",
        "adaptador": cfg.get("InterfaceAlias") or active.get("Name"),
        "descricao": active.get("InterfaceDescription"),
        "ip_local": first(cfg.get("IPv4Address")),
        "gateway": first(cfg.get("IPv4DefaultGateway")),
        "dns": [str(d) for d in dns if d],
        "velocidade_link": active.get("LinkSpeed") or cfg.get("LinkSpeed"),
    }


def network_info() -> dict:
    """Diagnóstico de rede somente leitura (Windows)."""
    if not IS_WINDOWS:
        return {"conexao": "Desconhecida", "adaptador": None, "descricao": None,
                "ip_local": None, "gateway": None, "dns": [],
                "velocidade_link": None,
                "aviso": "Diagnóstico de rede completo só roda no Windows."}
    raw = powershell_json(
        "$c=Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway} | Select-Object -First 1;"
        "[pscustomobject]@{InterfaceAlias=$c.InterfaceAlias;"
        "IPv4Address=@($c.IPv4Address.IPAddress);"
        "IPv4DefaultGateway=@($c.IPv4DefaultGateway.NextHop);"
        "DNSServer=@($c.DNSServer.ServerAddresses)} | ConvertTo-Json -Depth 4")
    adapters = powershell_json(
        "Get-NetAdapter -Physical | Select-Object Name,InterfaceDescription,Status,MediaType,LinkSpeed "
        "| ConvertTo-Json")
    return normalize_network_info(raw, adapters)


# ---------------------------------------------------------------------------
# Área de input lag (monitor/mouse/Reflex; rede fica na página Rede)
# ---------------------------------------------------------------------------


def input_lag_recommendations(hz: int | None, mouse_speed: Any,
                              game_dvr: Any) -> list[str]:
    recs: list[str] = []
    if hz and hz <= 60:
        recs.append("Monitor em 60 Hz ou menos: confira se ele suporta mais Hz "
                    "e selecione o máximo em Configurações > Tela > Taxa de atualização.")
    elif hz:
        recs.append(f"Monitor a {hz} Hz ({1000/hz:.2f} ms por quadro). "
                    "Mantenha o 1% low o mais perto disso que der.")
    else:
        recs.append("Não consegui ler o Hz do monitor; confira manualmente.")
    if str(mouse_speed) not in ("0", "None"):
        recs.append("Aceleração do mouse ligada no Windows: desligue para mira 1:1.")
    if game_dvr not in (0, None):
        recs.append("Game DVR gravando em segundo plano: desligue.")
    recs += [
        "CS2: NVIDIA Reflex em 'Ativado' e depois teste 'Ativado + Boost' no benchmark.",
        "CS2: V-Sync desligado; se usar G-Sync, teste com cap de FPS um pouco abaixo do Hz.",
        "Mouse: polling rate de 1000 Hz (ou mais, se o sensor aguentar sem instabilidade).",
        "Meça frametime/1% low (CapFrameX/PresentMon), não só FPS médio.",
    ]
    return recs


def input_lag_report() -> dict:
    hz = monitor_refresh_hz()
    mouse = reg_read(RegValue("HKCU", r"Control Panel\Mouse", "MouseSpeed", None, "SZ"))
    dvr = reg_read(RegValue("HKCU", r"System\GameConfigStore", "GameDVR_Enabled", None))
    return {
        "monitor_hz": hz,
        "ms_por_quadro_no_hz_atual": round(1000 / hz, 2) if hz else None,
        "aceleracao_mouse_windows": mouse,
        "game_dvr": dvr,
        "plano_energia_ativo": parse_active_power_scheme(
            run(["powercfg", "/getactivescheme"])) if IS_WINDOWS else None,
        "recomendacoes": input_lag_recommendations(hz, mouse, dvr),
        "nao_fazemos": [
            "alterar/injetar no processo do CS2",
            "desativar Defender/antivírus",
            "tweaks de kernel ou contorno de anticheat",
        ],
    }


# ---------------------------------------------------------------------------
# Atualização automática (manifesto JSON + SHA256; troca do .exe no Windows)
# ---------------------------------------------------------------------------

# Depois de publicar no GitHub, troque gwsouza pelo seu usuário.
# Também pode ser definido pela variável de ambiente GABRIELBOOST_UPDATE_URL.
DEFAULT_UPDATE_MANIFEST_URL = (
    "https://github.com/gwsouza/gabrielboost/releases/latest/download/update.json")


def update_manifest_url() -> str:
    return os.environ.get("GABRIELBOOST_UPDATE_URL", DEFAULT_UPDATE_MANIFEST_URL)


def parse_version(text: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", str(text or ""))
    return tuple(int(x) for x in parts) if parts else (0,)


def is_newer(candidate: str, current: str = VERSION) -> bool:
    a, b = parse_version(candidate), parse_version(current)
    size = max(len(a), len(b))
    return a + (0,) * (size - len(a)) > b + (0,) * (size - len(b))


def validate_manifest(data: Any) -> dict:
    if not isinstance(data, dict):
        raise ValueError("Manifesto de atualização inválido (não é um objeto JSON).")
    version = str(data.get("version", "")).strip()
    url = str(data.get("url", "")).strip()
    sha = str(data.get("sha256", "")).strip().lower()
    if not version or not url.startswith("https://"):
        raise ValueError("Manifesto sem versão ou sem URL https válida.")
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError("Manifesto sem SHA256 válido — atualização recusada por segurança.")
    return {"version": version, "url": url, "sha256": sha,
            "notes": str(data.get("notes", ""))}


def fetch_manifest(url: str | None = None) -> dict:
    target = url or update_manifest_url()
    request = urllib.request.Request(target, headers={"User-Agent": f"{APP_NAME}/{VERSION}"})
    with urllib.request.urlopen(request, timeout=20) as response:
        return validate_manifest(json.loads(response.read().decode("utf-8")))


def check_update(url: str | None = None) -> dict:
    manifest = fetch_manifest(url)
    return {"versao_atual": VERSION, "versao_disponivel": manifest["version"],
            "atualizacao_disponivel": is_newer(manifest["version"]),
            "notas": manifest["notes"], "url": manifest["url"]}


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_update(url: str | None = None) -> str:
    """Baixa a nova versão, confere o SHA256 e agenda a troca do .exe.

    Em modo script (.py) apenas baixa e informa o caminho — não substitui nada.
    """
    manifest = fetch_manifest(url)
    if not is_newer(manifest["version"]):
        return f"Você já está na versão mais recente ({VERSION})."
    dest_dir = app_data_dir() / "updates"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{EXE_NAME}-{manifest['version']}.exe"
    request = urllib.request.Request(manifest["url"],
                                     headers={"User-Agent": f"{APP_NAME}/{VERSION}"})
    with urllib.request.urlopen(request, timeout=120) as response, dest.open("wb") as fh:
        while True:
            chunk = response.read(1024 * 256)
            if not chunk:
                break
            fh.write(chunk)
    actual = sha256_of(dest)
    if actual != manifest["sha256"]:
        dest.unlink(missing_ok=True)
        log_event("UPDATE_RECUSADO", f"sha256 divergente v{manifest['version']}")
        return "Download recusado: o SHA256 não confere. Nada foi instalado."
    log_event("UPDATE_BAIXADO", f"v{manifest['version']} sha256 ok -> {dest}")

    frozen = getattr(sys, "frozen", False)
    if not (IS_WINDOWS and frozen):
        return (f"Nova versão {manifest['version']} baixada e verificada em {dest}. "
                "Como você está rodando pelo script Python, a troca automática "
                "só acontece na versão .exe compilada.")
    current_exe = Path(sys.executable)
    bat = dest_dir / "aplicar-atualizacao.bat"
    bat.write_text(
        "@echo off\r\n"
        "timeout /t 2 /nobreak >nul\r\n"
        f'copy /y "{current_exe}" "{current_exe}.bak" >nul\r\n'
        f'copy /y "{dest}" "{current_exe}" >nul\r\n'
        f'start "" "{current_exe}"\r\n', encoding="utf-8")
    subprocess.Popen(["cmd", "/c", str(bat)], **hidden_subprocess_kwargs())
    log_event("UPDATE_APLICANDO", f"v{manifest['version']} via {bat}")
    return (f"Atualização {manifest['version']} verificada. O app vai fechar, "
            "trocar o executável (guardando .bak da versão atual) e reabrir.")




# ---------------------------------------------------------------------------
# Estado real / toggle individual (liga-desliga por modificação)
# ---------------------------------------------------------------------------

BALANCED_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e"


def _values_equal(current: Any, expected: Any) -> bool:
    if current is None:
        return False
    return str(current).strip().lower() == str(expected).strip().lower()


def tweak_is_active(tweak: Tweak) -> bool:
    """True se TODOS os valores do tweak já estão no estado aplicado."""
    if not tweak.values:
        return False
    return all(_values_equal(reg_read(rv), rv.value) for rv in tweak.values)


def is_ultimate_performance_output(output: str) -> bool:
    text = (output or "").lower()
    if ULTIMATE_PERFORMANCE_GUID in text:
        return True
    return any(name in text for name in
               ("desempenho máximo", "desempenho maximo",
                "ultimate performance", "alto desempenho"))


def power_plan_is_active() -> bool:
    if not IS_WINDOWS:
        return False
    return is_ultimate_performance_output(run(["powercfg", "/getactivescheme"]))


# ---------------------------------------------------------------------------
# Página inicial: informações do PC + checklist de otimização (✓/✗/?)
# ---------------------------------------------------------------------------

def monitor_modes() -> dict:
    """Resolução/Hz atuais e maior Hz detectado nessa resolução (Windows)."""
    result: dict[str, Any] = {"largura": None, "altura": None,
                              "hz_atual": monitor_refresh_hz(), "hz_maximo": None}
    if not IS_WINDOWS:
        return result
    try:
        import ctypes

        class DEVMODE(ctypes.Structure):
            _fields_ = [("dmDeviceName", ctypes.c_wchar * 32),
                        ("dmSpecVersion", ctypes.c_ushort),
                        ("dmDriverVersion", ctypes.c_ushort),
                        ("dmSize", ctypes.c_ushort),
                        ("dmDriverExtra", ctypes.c_ushort),
                        ("dmFields", ctypes.c_ulong),
                        ("dmPositionX", ctypes.c_long),
                        ("dmPositionY", ctypes.c_long),
                        ("dmDisplayOrientation", ctypes.c_ulong),
                        ("dmDisplayFixedOutput", ctypes.c_ulong),
                        ("dmColor", ctypes.c_short),
                        ("dmDuplex", ctypes.c_short),
                        ("dmYResolution", ctypes.c_short),
                        ("dmTTOption", ctypes.c_short),
                        ("dmCollate", ctypes.c_short),
                        ("dmFormName", ctypes.c_wchar * 32),
                        ("dmLogPixels", ctypes.c_ushort),
                        ("dmBitsPerPel", ctypes.c_ulong),
                        ("dmPelsWidth", ctypes.c_ulong),
                        ("dmPelsHeight", ctypes.c_ulong),
                        ("dmDisplayFlags", ctypes.c_ulong),
                        ("dmDisplayFrequency", ctypes.c_ulong)]

        dm = DEVMODE()
        dm.dmSize = ctypes.sizeof(DEVMODE)
        if ctypes.windll.user32.EnumDisplaySettingsW(None, -1, ctypes.byref(dm)):
            result.update(largura=int(dm.dmPelsWidth) or None,
                          altura=int(dm.dmPelsHeight) or None,
                          hz_atual=int(dm.dmDisplayFrequency) or result["hz_atual"])
        best = result["hz_atual"] or 0
        index = 0
        while True:
            mode = DEVMODE()
            mode.dmSize = ctypes.sizeof(DEVMODE)
            if not ctypes.windll.user32.EnumDisplaySettingsW(
                    None, index, ctypes.byref(mode)):
                break
            index += 1
            if (result["largura"] and mode.dmPelsWidth == result["largura"]
                    and mode.dmPelsHeight == result["altura"]):
                best = max(best, int(mode.dmDisplayFrequency))
        result["hz_maximo"] = best or None
    except Exception:
        pass
    return result


def normalize_pc_info(raw: Any, monitor: dict | None = None,
                      conexao: str | None = None,
                      cs2_encontrado: bool | None = None) -> dict:
    """Normaliza hardware (PowerShell) para a página inicial. Só leitura."""
    hw = raw if isinstance(raw, dict) else {}
    cpu = hw.get("cpu") if isinstance(hw.get("cpu"), dict) else {}
    gpus = hw.get("gpu") if isinstance(hw.get("gpu"), list) else (
        [hw.get("gpu")] if isinstance(hw.get("gpu"), dict) else [])
    gpu = next((g for g in gpus if isinstance(g, dict) and g.get("Name")), {})
    sticks = hw.get("ram") if isinstance(hw.get("ram"), list) else (
        [hw.get("ram")] if isinstance(hw.get("ram"), dict) else [])
    sticks = [s for s in sticks if isinstance(s, dict)]
    os_info = hw.get("os") if isinstance(hw.get("os"), dict) else {}
    board = hw.get("board") if isinstance(hw.get("board"), dict) else {}
    monitor = monitor or {}

    def _int(value: Any) -> int | None:
        try:
            return int(value) or None
        except (TypeError, ValueError):
            return None

    total_bytes = sum(_int(s.get("Capacity")) or 0 for s in sticks)
    speeds = [_int(s.get("ConfiguredClockSpeed")) for s in sticks]
    nominal = [_int(s.get("Speed")) for s in sticks]
    return {
        "cpu": cpu.get("Name"),
        "cpu_nucleos": _int(cpu.get("NumberOfCores")),
        "cpu_threads": _int(cpu.get("NumberOfLogicalProcessors")),
        "gpu": gpu.get("Name"),
        "gpu_driver": gpu.get("DriverVersion"),
        "ram_total_gb": round(total_bytes / (1024 ** 3)) if total_bytes else None,
        "ram_velocidade_mhz": min([s for s in speeds if s], default=None),
        "ram_nominal_mhz": min([s for s in nominal if s], default=None),
        "placa_mae": " ".join(str(x) for x in
                              (board.get("Manufacturer"), board.get("Product")) if x) or None,
        "windows": os_info.get("Caption"),
        "windows_build": os_info.get("BuildNumber"),
        "monitor_largura": monitor.get("largura"),
        "monitor_altura": monitor.get("altura"),
        "monitor_hz": monitor.get("hz_atual"),
        "monitor_hz_maximo": monitor.get("hz_maximo"),
        "conexao": conexao,
        "cs2_encontrado": cs2_encontrado,
    }


def pc_info() -> dict:
    if not IS_WINDOWS:
        return normalize_pc_info({}, monitor_modes(),
                                 "Desconhecida", False)
    raw = powershell_json(
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors;"
        "$gpu=Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion;"
        "$ram=Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity,Speed,ConfiguredClockSpeed;"
        "$os=Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber;"
        "$board=Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product;"
        "[pscustomobject]@{cpu=$cpu;gpu=$gpu;ram=$ram;os=$os;board=$board} | ConvertTo-Json -Depth 4")
    return normalize_pc_info(raw, monitor_modes(), detect_connection(),
                             bool(find_cs2()))


def _check_status(value: bool | None) -> str:
    return "ok" if value is True else ("off" if value is False else "unknown")


def build_checklist(tweak_states: dict[str, bool | None],
                    power_active: bool | None, info: dict) -> list[dict]:
    """Checklist ✓/✗/? da página inicial a partir do estado real detectado.

    `tweak_states`: id -> True (otimizado) / False / None (não detectável).
    Itens informativos (RAM/XMP, Hz máximo, cabo) usam `info`; sem dado
    confiável, o status é "unknown" (?) — nunca chute.
    """
    items: list[dict] = []

    def add(item_id: str, title: str, page: str, value: bool | None,
            detail: str = "") -> None:
        items.append({"id": item_id, "titulo": title, "pagina": page,
                      "status": _check_status(value), "detalhe": detail})

    for tweak in all_tweaks():
        add(tweak.id, tweak.title, TWEAK_CATEGORY.get(tweak.id, "Windows"),
            tweak_states.get(tweak.id))
    add("power_plan", "Plano de energia: Desempenho Máximo", "Windows",
        power_active)

    ram_speed, ram_nominal = info.get("ram_velocidade_mhz"), info.get("ram_nominal_mhz")
    if ram_speed and ram_nominal:
        add("ram_xmp", "RAM na velocidade nominal (XMP/DOCP)", "Visão geral",
            ram_speed >= ram_nominal - 1,
            f"{ram_speed} MHz de {ram_nominal} MHz nominais")
    else:
        add("ram_xmp", "RAM na velocidade nominal (XMP/DOCP)", "Visão geral", None,
            "velocidade da RAM não detectada")

    hz, hz_max = info.get("monitor_hz"), info.get("monitor_hz_maximo")
    if hz and hz_max:
        add("monitor_hz_max", "Monitor no Hz máximo detectado", "Input Lag",
            hz >= hz_max, f"{hz} Hz de {hz_max} Hz")
    else:
        add("monitor_hz_max", "Monitor no Hz máximo detectado", "Input Lag", None,
            "Hz do monitor não detectado")

    conexao = str(info.get("conexao") or "")
    if conexao.startswith("Cabo"):
        add("conexao_cabo", "Conexão por cabo (Ethernet)", "Rede", True, conexao)
    elif conexao.startswith("Wi-Fi"):
        add("conexao_cabo", "Conexão por cabo (Ethernet)", "Rede", False,
            "Wi-Fi — cabo tende a ter menos jitter")
    else:
        add("conexao_cabo", "Conexão por cabo (Ethernet)", "Rede", None,
            "tipo de conexão não detectado")
    return items


def checklist_summary(items: list[dict]) -> dict:
    """Resumo 'X de Y otimizações ativas' (itens ? ficam fora da conta)."""
    known = [i for i in items if i["status"] in ("ok", "off")]
    active = sum(1 for i in known if i["status"] == "ok")
    return {"ativas": active, "total": len(known),
            "desconhecidas": len(items) - len(known),
            "fracao": (active / len(known)) if known else 0.0}


def home_data() -> tuple[dict, list[dict]]:
    """Dados da página inicial: infos do PC + checklist pelo estado real."""
    info = pc_info()
    if IS_WINDOWS:
        states: dict[str, bool | None] = {
            t.id: tweak_is_active(t) for t in all_tweaks()}
        power: bool | None = power_plan_is_active()
    else:
        states = {t.id: None for t in all_tweaks()}
        power = None
    return info, build_checklist(states, power, info)


def set_tweak(tweak_id: str, enabled: bool) -> list[str]:
    """Liga/desliga UMA modificação, com backup prévio e log no Administrador."""
    tweak = next((t for t in all_tweaks() if t.id == tweak_id), None)
    if tweak is None:
        return [f"Tweak desconhecido: {tweak_id}"]
    if enabled:
        lines = apply_tweaks({tweak_id}, dry_run=False, include_power_plan=False)
    else:
        backup = load_backup() if IS_WINDOWS else {}
        lines = []
        for rv in tweak.values:
            original = backup.get(backup_key(rv))
            lines.append(f"[DESLIGAR] {tweak.title}: {backup_key(rv)} "
                         f"-> {original!r} (valor original do backup)")
            if IS_WINDOWS:
                reg_write(rv, original)  # None = apaga o valor (estado padrão)
        if not IS_WINDOWS:
            lines.append("Alterações de registro só acontecem no Windows.")
    log_event("TOGGLE_ON" if enabled else "TOGGLE_OFF",
              f"{tweak_id} :: {tweak.title}")
    return lines


def set_power_plan(enabled: bool) -> list[str]:
    if enabled:
        lines = apply_tweaks(set(), dry_run=False, include_power_plan=True)
    else:
        original = load_backup().get("power_scheme_guid") or BALANCED_GUID
        lines = [f"[DESLIGAR] Plano de energia -> {original}"]
        if IS_WINDOWS:
            run(["powercfg", "/setactive", str(original)])
    log_event("TOGGLE_ON" if enabled else "TOGGLE_OFF", "power_plan")
    return lines


# ---------------------------------------------------------------------------
# Senha local do Administrador (trava de conveniência, NÃO segurança forte)
# Guardamos apenas hash PBKDF2-HMAC-SHA256 com salt aleatório.
# ---------------------------------------------------------------------------

ADMIN_PBKDF2_ITERATIONS = 200_000
ADMIN_MIN_PASSWORD = 6


def app_data_dir() -> Path:
    """Pasta de dados (%LOCALAPPDATA%\\GSBoost).

    Compatibilidade: se a pasta do nome antigo (GabrielBoost) já existir,
    continua usando ela — backup, log e senha do Administrador não se perdem
    na troca de nome.
    """
    base = Path(os.environ.get("LOCALAPPDATA") or str(Path.home()))
    legacy = base / LEGACY_APP_NAME
    folder = legacy if legacy.exists() else base / EXE_NAME
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def admin_file() -> Path:
    return app_data_dir() / "admin.json"


def hash_password(password: str, salt: bytes | None = None,
                  iterations: int = ADMIN_PBKDF2_ITERATIONS) -> dict:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                 salt, iterations)
    return {"algoritmo": "pbkdf2_hmac_sha256", "iteracoes": iterations,
            "salt": salt.hex(), "hash": digest.hex()}


def verify_password(password: str, record: dict) -> bool:
    try:
        candidate = hash_password(password, bytes.fromhex(record["salt"]),
                                  int(record["iteracoes"]))
    except (KeyError, ValueError, TypeError):
        return False
    return hmac.compare_digest(candidate["hash"], str(record.get("hash", "")))


def has_admin_password() -> bool:
    return admin_file().exists()


def set_admin_password(password: str) -> None:
    if len(password or "") < ADMIN_MIN_PASSWORD:
        raise ValueError(f"A senha precisa de pelo menos "
                         f"{ADMIN_MIN_PASSWORD} caracteres.")
    admin_file().write_text(json.dumps(hash_password(password), indent=2),
                            encoding="utf-8")


def check_admin_password(password: str) -> bool:
    try:
        record = json.loads(admin_file().read_text(encoding="utf-8"))
    except (ValueError, OSError):
        return False
    return verify_password(password or "", record)


# ---------------------------------------------------------------------------
# Interface gráfica (Tkinter, sem dependências) — layout v0.5
# Tema escuro premium com barra lateral, cards arredondados e toggles.
# Estilo inspirado em otimizadores gamers, sem copiar marca/arte de terceiros.
# ---------------------------------------------------------------------------

def _safe_update_check() -> str:
    try:
        return json.dumps(check_update(), indent=2, ensure_ascii=False)
    except Exception as exc:  # rede/manifesto — mostrar sem quebrar a GUI
        return (f"Não consegui verificar atualização: {exc}\n"
                f"Manifesto configurado: {update_manifest_url()}")


def _safe_update_install() -> str:
    try:
        return download_update()
    except Exception as exc:
        return f"Falha na atualização: {exc}"


def launch_gui() -> None:
    import tkinter as tk
    from tkinter import messagebox, scrolledtext

    # Paleta: grafite azulado + ciano/verde neon de destaque
    BG = "#070708"        # fundo geral
    SIDEBAR = "#0c0c0e"   # barra lateral
    CARD = "#121215"      # cards
    CARD_EDGE = "#3a151c"
    FG = "#f5ecec"
    MUTED = "#a89a9d"
    ACCENT = "#ff2a3c"    # vermelho neon
    ACCENT2 = "#ff6b4a"   # laranja-avermelhado (apoio)
    OFF = "#33262a"

    root = tk.Tk()
    root.title(f"{APP_NAME} {VERSION}")
    root.geometry("1020x720")
    root.minsize(900, 620)
    root.configure(bg=BG)

    outputs: dict[str, scrolledtext.ScrolledText] = {}
    pages: dict[str, tk.Frame] = {}
    nav_buttons: dict[str, tk.Canvas] = {}
    toggles: dict[str, Any] = {}

    # ---- cabeçalho ----
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=18, pady=(14, 4))
    tk.Label(header, text="⚡", font=("Segoe UI", 20, "bold"),
             fg=ACCENT, bg=BG).pack(side="left")
    title_box = tk.Frame(header, bg=BG)
    title_box.pack(side="left", padx=6)
    tk.Label(title_box, text=APP_NAME.upper(), font=("Segoe UI", 17, "bold"),
             fg=FG, bg=BG).pack(anchor="w")
    tk.Label(title_box, text="Diagnóstico primeiro · tudo reversível · sem snake oil",
             font=("Segoe UI", 9), fg=MUTED, bg=BG).pack(anchor="w")
    tk.Label(header, text=f"v{VERSION}", font=("Segoe UI", 10, "bold"),
             fg=ACCENT2, bg=CARD, padx=10, pady=4).pack(side="right")
    status = tk.Label(root, text="Pronto.", font=("Segoe UI", 9),
                      fg=MUTED, bg=BG)
    status.pack(side="bottom", anchor="w", padx=18, pady=(2, 10))

    body = tk.Frame(root, bg=BG)
    body.pack(fill="both", expand=True, padx=12, pady=6)

    # ---- barra lateral ----
    sidebar = tk.Frame(body, bg=SIDEBAR, width=196)
    sidebar.pack(side="left", fill="y", padx=(0, 10))
    sidebar.pack_propagate(False)
    tk.Label(sidebar, text="MENU", font=("Segoe UI", 8, "bold"),
             fg=MUTED, bg=SIDEBAR).pack(anchor="w", padx=16, pady=(14, 6))

    content = tk.Frame(body, bg=BG)
    content.pack(side="left", fill="both", expand=True)

    def show(key: str, text: str) -> None:
        out = outputs.get(key)
        if out is not None:
            out.delete("1.0", "end")
            out.insert("end", text)
        status.config(text=(text.splitlines()[0][:110] if text else "Pronto."))

    def rounded_card(parent: tk.Frame, height: int = 76) -> tk.Canvas:
        canvas = tk.Canvas(parent, height=height, bg=BG, highlightthickness=0)
        canvas.pack(fill="x", padx=4, pady=5)

        def draw(_event=None) -> None:
            canvas.delete("card")
            w = canvas.winfo_width()
            if w < 40:
                return
            r = 14
            # retângulo arredondado via polígono suavizado
            canvas.create_polygon(
                r, 1, w - r, 1, w - 1, r, w - 1, height - r, w - r, height - 1,
                r, height - 1, 1, height - r, 1, r,
                smooth=True, fill=CARD, outline=CARD_EDGE, width=1, tags="card")
            canvas.tag_lower("card")

        canvas.bind("<Configure>", draw)
        return canvas

    def make_page(name: str) -> tk.Frame:
        frame = tk.Frame(content, bg=BG)
        pages[name] = frame
        return frame

    def select_page(name: str) -> None:
        for key, frame in pages.items():
            frame.pack_forget()
        pages[name].pack(fill="both", expand=True)
        for key, canvas in nav_buttons.items():
            draw_nav(canvas, key, active=(key == name),
                     hover=getattr(canvas, "_hover", False))
        status.config(text=name)

    def draw_nav(canvas: tk.Canvas, name: str, active: bool, hover: bool) -> None:
        canvas.delete("all")
        w, h = 172, 40
        fill = "#2e1016" if active else ("#1c0d11" if hover else SIDEBAR)
        r = 10
        canvas.create_polygon(r, 1, w - r, 1, w - 1, r, w - 1, h - r,
                              w - r, h - 1, r, h - 1, 1, h - r, 1, r,
                              smooth=True, fill=fill, outline="")
        if active:
            canvas.create_rectangle(0, 8, 3, h - 8, fill=ACCENT, outline="")
        icons = {"Visão geral": "◉", "Windows": "▦", "Registro": "⌘",
                 "Mouse": "◎", "CS2": "🎯", "Rede": "🌐", "Input Lag": "⏱",
                 "Administrador": "🔒"}
        canvas.create_text(16, h // 2, text=icons.get(name, "•"), anchor="w",
                           fill=ACCENT if active else MUTED,
                           font=("Segoe UI", 11, "bold"))
        canvas.create_text(42, h // 2, text=name, anchor="w",
                           fill=FG if active else MUTED,
                           font=("Segoe UI", 10, "bold" if active else "normal"))

    def add_nav(name: str) -> None:
        canvas = tk.Canvas(sidebar, width=172, height=40, bg=SIDEBAR,
                           highlightthickness=0, cursor="hand2")
        canvas.pack(padx=12, pady=2)
        canvas._hover = False  # type: ignore[attr-defined]
        nav_buttons[name] = canvas
        draw_nav(canvas, name, active=False, hover=False)
        canvas.bind("<Button-1>", lambda _e, n=name: select_page(n))
        canvas.bind("<Enter>", lambda _e, c=canvas, n=name: (
            setattr(c, "_hover", True),
            draw_nav(c, n, active=pages[n].winfo_ismapped(), hover=True)))
        canvas.bind("<Leave>", lambda _e, c=canvas, n=name: (
            setattr(c, "_hover", False),
            draw_nav(c, n, active=pages[n].winfo_ismapped(), hover=False)))

    def scrollable_page(name: str) -> tk.Frame:
        """Página com rolagem vertical (conteúdo mais alto que a janela)."""
        outer = make_page(name)
        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0)
        scrollbar = tk.Scrollbar(outer, orient="vertical",
                                 command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=BG)
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda _e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(
            window, width=e.width))
        canvas.bind_all("<MouseWheel>", lambda e: canvas.yview_scroll(
            int(-e.delta / 120), "units") if pages[name].winfo_ismapped()
            else None)
        return inner

    def run_async(fn, done) -> None:
        """Roda fn() em thread (UI não trava) e chama done(resultado)."""
        import queue as queue_module
        results: queue_module.Queue = queue_module.Queue()

        def worker() -> None:
            try:
                results.put((True, fn()))
            except Exception as exc:  # mostrar sem quebrar a GUI
                results.put((False, exc))

        def poll() -> None:
            try:
                ok, value = results.get_nowait()
            except queue_module.Empty:
                root.after(120, poll)
                return
            done(value if ok else f"Erro: {value}")

        threading.Thread(target=worker, daemon=True).start()
        root.after(120, poll)

    def add_output(frame: tk.Frame, key: str, height: int = 9) -> None:
        out = scrolledtext.ScrolledText(
            frame, height=height, bg="#0a0708", fg="#f0d7da",
            font=("Consolas", 9), relief="flat", insertbackground=ACCENT)
        out.pack(fill="both", expand=True, padx=4, pady=6)
        outputs[key] = out

    def btn(parent: tk.Frame, text: str, command, primary: bool = False) -> None:
        tk.Button(parent, text=text, command=command,
                  bg=ACCENT if primary else "#241116",
                  fg="#ffffff" if primary else FG,
                  activebackground=ACCENT2 if primary else "#3a1820",
                  activeforeground="#ffffff",
                  relief="flat", padx=14, pady=7, cursor="hand2",
                  font=("Segoe UI", 9, "bold")).pack(side="left", padx=4)

    # ---- toggle switch animado ----
    class Toggle:
        W, H = 52, 28

        def __init__(self, parent: tk.Canvas, x: int, y: int,
                     initial: bool, on_change) -> None:
            self.canvas, self.x, self.y = parent, x, y
            self.state = bool(initial)
            self.pos = 1.0 if self.state else 0.0
            self.on_change = on_change
            self.busy = False
            self.draw()
            parent.tag_bind("toggle", "<Button-1>", self._click)

        def draw(self) -> None:
            c = self.canvas
            c.delete("toggle")
            x, y, w, h = self.x, self.y, self.W, self.H
            track = ACCENT if self.pos > 0.5 else OFF
            c.create_oval(x, y, x + h, y + h, fill=track, outline="", tags="toggle")
            c.create_oval(x + w - h, y, x + w, y + h, fill=track, outline="",
                          tags="toggle")
            c.create_rectangle(x + h // 2, y, x + w - h // 2, y + h,
                               fill=track, outline="", tags="toggle")
            knob_x = x + 3 + self.pos * (w - h)
            c.create_oval(knob_x, y + 3, knob_x + h - 6, y + h - 3,
                          fill="#ffffff", outline="", tags="toggle")
            c.create_text(x - 8, y + h // 2, anchor="e",
                          text="ON" if self.state else "OFF",
                          fill=ACCENT if self.state else MUTED,
                          font=("Segoe UI", 8, "bold"), tags="toggle")

        def _animate(self, target: float) -> None:
            step = 0.18 if target > self.pos else -0.18
            self.pos = min(1.0, max(0.0, self.pos + step))
            self.draw()
            if abs(self.pos - target) > 0.01:
                self.canvas.after(16, lambda: self._animate(target))

        def set_state(self, value: bool, animate: bool = True) -> None:
            self.state = bool(value)
            if animate:
                self._animate(1.0 if value else 0.0)
            else:
                self.pos = 1.0 if value else 0.0
                self.draw()

        def _click(self, _event=None) -> None:
            if self.busy:
                return
            new_value = not self.state
            self.set_state(new_value)
            try:
                ok = self.on_change(new_value)
            except Exception as exc:  # nunca deixar a UI quebrada
                ok = False
                messagebox.showerror(APP_NAME, f"Falha ao alternar: {exc}")
            if not ok:
                self.set_state(not new_value)

    def tweak_card(frame: tk.Frame, tweak: Tweak, key: str) -> None:
        card = rounded_card(frame, height=84)
        tags = tweak.evidence
        if tweak.needs_admin:
            tags += " · admin"
        if tweak.needs_reboot:
            tags += " · reiniciar"
        card.create_text(18, 16, anchor="nw", text=tweak.title, fill=FG,
                         font=("Segoe UI", 10, "bold"))
        card.create_text(18, 38, anchor="nw", text=tweak.description,
                         fill=MUTED, font=("Segoe UI", 8), width=560)
        card.create_text(18, 66, anchor="nw", text=f"evidência: {tags}",
                         fill=ACCENT2, font=("Segoe UI", 8, "bold"))

        def on_change(enabled: bool) -> bool:
            if enabled and tweak.needs_admin and not messagebox.askyesno(
                    APP_NAME, f"'{tweak.title}' exige executar o app como "
                              "administrador e reiniciar o PC. Continuar?"):
                return False
            lines = set_tweak(tweak.id, enabled)
            show(key, "\n".join(lines))
            refresh_admin_log()
            return True

        def place_toggle(_event=None) -> None:
            if tweak.id in toggles:
                t = toggles[tweak.id]
                t.x = max(620, card.winfo_width() - 84)
                t.draw()
            else:
                toggles[tweak.id] = Toggle(
                    card, max(620, card.winfo_width() - 84), 28,
                    tweak_is_active(tweak) if IS_WINDOWS else tweak.default,
                    on_change)

        card.bind("<Configure>", place_toggle, add="+")

    def category_page(name: str, key: str, intro: str | None = None) -> list[str]:
        frame = make_page(name)
        tk.Label(frame, text=name, font=("Segoe UI", 15, "bold"),
                 fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
        if intro:
            tk.Label(frame, text=intro, font=("Segoe UI", 9), fg=MUTED, bg=BG,
                     wraplength=720, justify="left").pack(anchor="w", padx=6,
                                                          pady=(0, 6))
        ids = []
        for tweak in all_tweaks():
            if TWEAK_CATEGORY.get(tweak.id, "Windows") == name:
                ids.append(tweak.id)
                tweak_card(frame, tweak, key)
        return ids

    def page_actions(frame: tk.Frame, ids: list[str], key: str,
                     extra=None) -> None:
        bar = tk.Frame(frame, bg=BG)
        bar.pack(anchor="w", padx=2, pady=6)
        btn(bar, "Simular selecionados (ON)",
            lambda: show(key, "\n".join(apply_tweaks(
                {i for i in ids if toggles[i].state}, dry_run=True,
                include_power_plan=False))))
        btn(bar, "Reverter tudo (backup)", lambda: (
            messagebox.askyesno(APP_NAME, "Reverter todas as alterações "
                                          "usando o backup?")
            and (show(key, "\n".join(restore_all())), refresh_toggles(),
                 refresh_admin_log())))
        if extra:
            extra(bar)
        add_output(frame, key)

    def refresh_toggles() -> None:
        if not IS_WINDOWS:
            return
        for tweak in all_tweaks():
            if tweak.id in toggles:
                toggles[tweak.id].set_state(tweak_is_active(tweak),
                                            animate=False)
        if "power_plan" in toggles:
            toggles["power_plan"].set_state(power_plan_is_active(),
                                            animate=False)

    # ---- Visão geral: infos do PC + checklist ✓/✗/? ----
    frame = scrollable_page("Visão geral")
    tk.Label(frame, text="Visão geral", font=("Segoe UI", 15, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    summary_label = tk.Label(frame, text="Lendo informações do PC…",
                             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG)
    summary_label.pack(anchor="w", padx=6, pady=(2, 4))
    progress = tk.Canvas(frame, height=14, bg=BG, highlightthickness=0)
    progress.pack(fill="x", padx=6, pady=(0, 8))
    progress_state = {"fracao": 0.0}

    def draw_progress(_event=None) -> None:
        progress.delete("all")
        w = progress.winfo_width()
        if w < 40:
            return
        progress.create_rectangle(0, 2, w, 12, fill=OFF, outline="")
        fill_w = int(w * max(0.0, min(1.0, progress_state["fracao"])))
        if fill_w:
            progress.create_rectangle(0, 2, fill_w, 12, fill=ACCENT, outline="")

    progress.bind("<Configure>", draw_progress)
    info_label = tk.Label(frame, text="", font=("Segoe UI", 10), fg=FG, bg=BG,
                          justify="left")
    info_label.pack(anchor="w", padx=10, pady=4)
    tk.Label(frame, text="Checklist de otimização (clique para ir à página)",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(10, 4))
    checklist_box = tk.Frame(frame, bg=BG)
    checklist_box.pack(fill="x", padx=2)

    def render_home(data) -> None:
        if isinstance(data, str):  # erro vindo do run_async
            summary_label.config(text=data)
            return
        info, items = data
        summary = checklist_summary(items)
        progress_state["fracao"] = summary["fracao"]
        draw_progress()
        extra = (f" · {summary['desconhecidas']} não detectável(is)"
                 if summary["desconhecidas"] else "")
        summary_label.config(
            text=f"{summary['ativas']} de {summary['total']} otimizações ativas{extra}")

        def show(value, suffix=""):
            return f"{value}{suffix}" if value not in (None, "") else "?"

        res = (f"{info['monitor_largura']}×{info['monitor_altura']}"
               if info.get("monitor_largura") else "?")
        hz = info.get("monitor_hz")
        info_label.config(text=(
            f"🧠  CPU: {show(info.get('cpu'))}"
            f"  ({show(info.get('cpu_nucleos'))} núcleos / "
            f"{show(info.get('cpu_threads'))} threads)\n"
            f"🎮  GPU: {show(info.get('gpu'))}  ·  driver {show(info.get('gpu_driver'))}\n"
            f"💾  RAM: {show(info.get('ram_total_gb'), ' GB')} a "
            f"{show(info.get('ram_velocidade_mhz'), ' MHz')}"
            f" (nominal {show(info.get('ram_nominal_mhz'), ' MHz')})\n"
            f"🧩  Placa-mãe: {show(info.get('placa_mae'))}\n"
            f"🪟  Windows: {show(info.get('windows'))} "
            f"(build {show(info.get('windows_build'))})\n"
            f"🖥️  Monitor: {res} @ {show(hz, ' Hz')}"
            + (f"  ({1000 / hz:.2f} ms/quadro)" if hz else "") + "\n"
            f"🌐  Conexão: {show(info.get('conexao'))}   ·   "
            f"CS2 encontrado: {'sim' if info.get('cs2_encontrado') else 'não'}"))
        for child in checklist_box.winfo_children():
            child.destroy()
        symbols = {"ok": ("✓", "#2ee66b"), "off": ("✗", ACCENT),
                   "unknown": ("?", MUTED)}
        for item in items:
            symbol, color = symbols[item["status"]]
            row = tk.Canvas(checklist_box, height=34, bg=CARD,
                            highlightthickness=1, highlightbackground=CARD_EDGE,
                            cursor="hand2")
            row.pack(fill="x", padx=4, pady=2)
            row.create_text(16, 17, text=symbol, fill=color,
                            font=("Segoe UI", 13, "bold"))
            row.create_text(38, 17, anchor="w", text=item["titulo"], fill=FG,
                            font=("Segoe UI", 9, "bold"))
            if item["detalhe"]:
                row.create_text(760, 17, anchor="e", text=item["detalhe"],
                                fill=MUTED, font=("Segoe UI", 8))
            row.bind("<Button-1>",
                     lambda _e, p=item["pagina"]: select_page(p))
        log_event("VISAO_GERAL", f"checklist={summary}")

    def refresh_home() -> None:
        summary_label.config(text="Lendo informações do PC…")
        run_async(home_data, render_home)

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Atualizar informações", refresh_home, primary=True)
    btn(bar, "Diagnóstico completo do PC", lambda: (
        log_event("DIAGNOSTICO", "scan_system"),
        run_async(lambda: json.dumps(scan_system(), indent=2,
                                     ensure_ascii=False),
                  lambda text: show("geral", text))))
    add_output(frame, "geral", height=10)

    # ---- Windows (+ plano de energia como toggle) ----
    ids_windows = category_page("Windows", "windows")
    frame = pages["Windows"]
    card = rounded_card(frame, height=84)
    card.create_text(18, 16, anchor="nw",
                     text="Plano de energia: Desempenho Máximo", fill=FG,
                     font=("Segoe UI", 10, "bold"))
    card.create_text(18, 38, anchor="nw", width=560, fill=MUTED,
                     font=("Segoe UI", 8),
                     text="Reduz economia de energia da CPU. Pode aumentar "
                          "consumo/temperatura em idle.")
    card.create_text(18, 66, anchor="nw", text="evidência: média",
                     fill=ACCENT2, font=("Segoe UI", 8, "bold"))

    def power_change(enabled: bool) -> bool:
        show("windows", "\n".join(set_power_plan(enabled)))
        refresh_admin_log()
        return True

    def place_power(_event=None) -> None:
        if "power_plan" in toggles:
            t = toggles["power_plan"]
            t.x = max(620, card.winfo_width() - 84)
            t.draw()
        else:
            toggles["power_plan"] = Toggle(
                card, max(620, card.winfo_width() - 84), 28,
                power_plan_is_active() if IS_WINDOWS else True, power_change)

    card.bind("<Configure>", place_power, add="+")
    page_actions(frame, ids_windows, "windows", extra=lambda bar: btn(
        bar, "Limpeza de temporários (prévia)",
        lambda: show("windows", cleanup_temp(dry_run=True))))

    # ---- Registro / Mouse / CS2 ----
    ids_reg = category_page(
        "Registro", "registro",
        "Experimentos de registro: um de cada vez, com benchmark antes/depois. "
        "Todos reversíveis pelo toggle ou pela página Administrador.")
    page_actions(pages["Registro"], ids_reg, "registro")

    ids_mouse = category_page(
        "Mouse", "mouse",
        "Polling rate: 1000 Hz (ou mais, se estável) no software do mouse. "
        "DPI/sensibilidade é preferência pessoal — o app não mexe nisso.")
    page_actions(pages["Mouse"], ids_mouse, "mouse")

    ids_cs2 = category_page(
        "CS2", "cs2",
        "No jogo: NVIDIA Reflex 'Ativado' (depois teste '+ Boost'), "
        "V-Sync desligado, sombras/shader no baixo para FPS máximo.")
    page_actions(pages["CS2"], ids_cs2, "cs2", extra=lambda bar: btn(
        bar, "Criar autoexec.cfg", lambda: (
            log_event("AUTOEXEC", "write_autoexec"),
            show("cs2", write_autoexec()))))

    # ---- Rede: diagnóstico, ping/jitter/perda, MTU + tweak de rede ----
    frame = scrollable_page("Rede")
    tk.Label(frame, text="Rede", font=("Segoe UI", 15, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Diagnóstico da internet somente leitura: conexão, "
                         "latência, jitter, perda de pacotes e MTU. "
                         "Cabo tende a ter menos jitter que Wi-Fi. "
                         "Nenhum teste altera sua rede.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=720,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    net_label = tk.Label(frame, text="Clique em 'Diagnóstico de rede' para ler "
                                     "adaptador, IP, gateway e DNS.",
                         font=("Segoe UI", 10), fg=FG, bg=BG, justify="left")
    net_label.pack(anchor="w", padx=10, pady=4)
    target_box = tk.Frame(frame, bg=BG)
    target_box.pack(anchor="w", padx=2, pady=4)
    tk.Label(target_box, text="Alvo do ping/MTU:", font=("Segoe UI", 9, "bold"),
             fg=FG, bg=BG).pack(side="left", padx=4)
    target_entry = tk.Entry(target_box, width=22, bg=CARD, fg=FG,
                            insertbackground=ACCENT, relief="flat",
                            font=("Segoe UI", 10))
    target_entry.insert(0, "1.1.1.1")
    target_entry.pack(side="left", padx=4, ipady=4)
    tk.Label(target_box, text="(gateway, 1.1.1.1, 8.8.8.8…)",
             font=("Segoe UI", 8), fg=MUTED, bg=BG).pack(side="left", padx=4)

    def format_ping(stats: dict) -> str:
        if isinstance(stats, str):
            return stats
        lines = [f"Ping {stats['host']} — {stats['respostas']}/{stats['enviados']} "
                 f"respostas · perda {stats['perda_pct']}%"]
        if stats.get("respostas"):
            lines.append(f"Latência mín/média/máx: {stats['min_ms']} / "
                         f"{stats['media_ms']} / {stats['max_ms']} ms · "
                         f"jitter {stats['jitter_ms']} ms")
        lines += stats.get("interpretacao", [])
        return "\n".join(lines)

    def do_network_info() -> None:
        def done(info) -> None:
            if isinstance(info, str):
                show("rede", info)
                return
            net_label.config(text=(
                f"🌐  Conexão: {info.get('conexao') or '?'}\n"
                f"🔌  Adaptador: {info.get('adaptador') or '?'}"
                + (f" ({info['descricao']})" if info.get("descricao") else "")
                + f"\n🏠  IP local: {info.get('ip_local') or '?'}   ·   "
                  f"Gateway: {info.get('gateway') or '?'}\n"
                f"🧭  DNS: {', '.join(info.get('dns') or []) or '?'}\n"
                f"⚡  Velocidade do link: {info.get('velocidade_link') or '?'}"))
            if info.get("gateway"):
                target_entry.delete(0, "end")
                target_entry.insert(0, str(info["gateway"]))
            log_event("REDE_DIAGNOSTICO", str(info))
            show("rede", json.dumps(info, indent=2, ensure_ascii=False))

        status.config(text="Lendo diagnóstico de rede…")
        run_async(network_info, done)

    def do_ping(host: str) -> None:
        status.config(text=f"Pingando {host} (20 amostras)…")
        run_async(lambda: ping_test(host, 20),
                  lambda stats: (log_event("REDE_PING", str(stats)),
                                 show("rede", format_ping(stats))))

    def do_mtu() -> None:
        host = target_entry.get().strip() or "1.1.1.1"
        status.config(text=f"Medindo MTU até {host} (só diagnóstico)…")

        def done(result) -> None:
            if isinstance(result, str):
                show("rede", result)
                return
            log_event("REDE_MTU", str(result))
            show("rede", "\n".join(result.get("interpretacao", [])))

        run_async(lambda: mtu_test(host), done)

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Diagnóstico de rede", do_network_info, primary=True)
    btn(bar, "Ping no alvo (20x)",
        lambda: do_ping(target_entry.get().strip() or "1.1.1.1"))
    btn(bar, "Ping 1.1.1.1", lambda: do_ping("1.1.1.1"))
    btn(bar, "Ping 8.8.8.8", lambda: do_ping("8.8.8.8"))
    btn(bar, "Teste de MTU (diagnóstico)", do_mtu)
    add_output(frame, "rede", height=11)
    tk.Label(frame, text="Modificação de rede (experimental)",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(8, 2))
    ids_rede = []
    for tweak in all_tweaks():
        if TWEAK_CATEGORY.get(tweak.id) == "Rede":
            ids_rede.append(tweak.id)
            tweak_card(frame, tweak, "rede")
    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Simular selecionados (ON)",
        lambda: show("rede", "\n".join(apply_tweaks(
            {i for i in ids_rede if toggles[i].state}, dry_run=True,
            include_power_plan=False))))
    btn(bar, "Reverter tudo (backup)", lambda: (
        messagebox.askyesno(APP_NAME, "Reverter todas as alterações "
                                      "usando o backup?")
        and (show("rede", "\n".join(restore_all())), refresh_toggles(),
             refresh_admin_log())))

    # ---- Input Lag ----
    frame = make_page("Input Lag")
    tk.Label(frame, text="Input Lag", font=("Segoe UI", 15, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Monitor, mouse e Reflex. Diagnóstico de rede "
                         "(ping, jitter, MTU) fica na página Rede.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=720,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Gerar relatório de input lag", lambda: (
        log_event("INPUT_LAG", "relatorio"),
        show("lag", json.dumps(input_lag_report(), indent=2,
                               ensure_ascii=False))), primary=True)
    add_output(frame, "lag", height=20)

    # ---- Administrador (com login local) ----
    frame = make_page("Administrador")
    tk.Label(frame, text="Administrador", font=("Segoe UI", 15, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))

    lock_frame = tk.Frame(frame, bg=BG)
    admin_frame = tk.Frame(frame, bg=BG)

    def refresh_admin_log() -> None:
        if "admin" in outputs:
            show("admin", read_admin_log())

    # conteúdo desbloqueado
    tk.Label(admin_frame, text="Log de comandos executados, ponto de "
                               "restauração, reversão completa e atualizações.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=720,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    bar = tk.Frame(admin_frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Atualizar log", refresh_admin_log)
    btn(bar, "Criar ponto de restauração", lambda: (
        log_event("RESTORE_POINT", "Checkpoint-Computer"),
        show("admin", create_restore_point() + "\n\n" + read_admin_log())))
    btn(bar, "Reverter tudo (backup)", lambda: (
        messagebox.askyesno(APP_NAME, "Reverter todas as alterações usando o backup?")
        and (show("admin", "\n".join(restore_all()) + "\n\n" + read_admin_log()),
             refresh_toggles())))
    btn(bar, "Verificar atualização",
        lambda: show("admin", _safe_update_check()))
    btn(bar, "Baixar e instalar atualização", lambda: (
        messagebox.askyesno(APP_NAME, "Baixar a nova versão, conferir o "
                                      "SHA256 e atualizar?")
        and show("admin", _safe_update_install())), primary=True)
    add_output(admin_frame, "admin", height=15)

    change_box = tk.Frame(admin_frame, bg=BG)
    change_box.pack(anchor="w", padx=2, pady=4)
    tk.Label(change_box, text="Trocar senha:", font=("Segoe UI", 9, "bold"),
             fg=FG, bg=BG).pack(side="left", padx=4)
    new_pw = tk.Entry(change_box, show="•", width=22, bg=CARD, fg=FG,
                      insertbackground=ACCENT, relief="flat")
    new_pw.pack(side="left", padx=4)

    def do_change_password() -> None:
        try:
            set_admin_password(new_pw.get())
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc))
            return
        new_pw.delete(0, "end")
        log_event("ADMIN_SENHA_TROCADA", "")
        messagebox.showinfo(APP_NAME, "Senha do Administrador atualizada.")

    btn(change_box, "Salvar nova senha", do_change_password)
    btn(change_box, "🔒 Bloquear", lambda: show_lock())

    # tela de login / criação de senha
    lock_title = tk.Label(lock_frame, text="", font=("Segoe UI", 13, "bold"),
                          fg=FG, bg=BG)
    lock_title.pack(anchor="w", padx=10, pady=(18, 4))
    lock_hint = tk.Label(lock_frame, text="", font=("Segoe UI", 9),
                         fg=MUTED, bg=BG, wraplength=640, justify="left")
    lock_hint.pack(anchor="w", padx=10, pady=(0, 10))
    pw_entry = tk.Entry(lock_frame, show="•", width=30, bg=CARD, fg=FG,
                        insertbackground=ACCENT, relief="flat",
                        font=("Segoe UI", 11))
    pw_entry.pack(anchor="w", padx=10, pady=4, ipady=6)
    pw_confirm = tk.Entry(lock_frame, show="•", width=30, bg=CARD, fg=FG,
                          insertbackground=ACCENT, relief="flat",
                          font=("Segoe UI", 11))

    def unlock() -> None:
        lock_frame.pack_forget()
        admin_frame.pack(fill="both", expand=True)
        refresh_admin_log()
        status.config(text="Administrador desbloqueado nesta sessão.")

    def show_lock() -> None:
        admin_frame.pack_forget()
        lock_frame.pack(fill="both", expand=True)
        pw_entry.delete(0, "end")
        pw_confirm.delete(0, "end")
        if has_admin_password():
            lock_title.config(text="🔒 Área do Administrador")
            lock_hint.config(text="Digite a senha para desbloquear nesta sessão. "
                                  "É uma trava local de conveniência (hash com "
                                  "salt no seu PC), não segurança forte.")
            pw_confirm.pack_forget()
        else:
            lock_title.config(text="Criar senha do Administrador")
            lock_hint.config(text="Primeiro acesso: defina uma senha (mín. 6 "
                                  "caracteres) e confirme. Guardamos apenas o "
                                  "hash com salt — nunca a senha em texto puro.")
            pw_confirm.pack(anchor="w", padx=10, pady=4, ipady=6)
        pw_entry.focus_set()

    def submit_login() -> None:
        if has_admin_password():
            if check_admin_password(pw_entry.get()):
                log_event("ADMIN_LOGIN", "ok")
                unlock()
            else:
                log_event("ADMIN_LOGIN", "senha incorreta")
                messagebox.showerror(APP_NAME, "Senha incorreta.")
                pw_entry.delete(0, "end")
        else:
            if pw_entry.get() != pw_confirm.get():
                messagebox.showerror(APP_NAME, "As senhas não conferem.")
                return
            try:
                set_admin_password(pw_entry.get())
            except ValueError as exc:
                messagebox.showerror(APP_NAME, str(exc))
                return
            log_event("ADMIN_SENHA_CRIADA", "")
            unlock()

    login_bar = tk.Frame(lock_frame, bg=BG)
    login_bar.pack(anchor="w", padx=6, pady=10)
    btn(login_bar, "Desbloquear", submit_login, primary=True)
    pw_entry.bind("<Return>", lambda _e: submit_login())
    pw_confirm.bind("<Return>", lambda _e: submit_login())
    show_lock()

    for name in ("Visão geral", "Windows", "Registro", "Mouse", "CS2",
                 "Rede", "Input Lag", "Administrador"):
        add_nav(name)
    tk.Label(sidebar, text="Sem tocar no processo\ndo CS2 · sem desativar\nantivírus",
             font=("Segoe UI", 8), fg=MUTED, bg=SIDEBAR,
             justify="left").pack(side="bottom", anchor="w", padx=16, pady=14)

    select_page("Visão geral")
    root.after(300, refresh_home)
    log_event("APP_ABERTO", f"versao={VERSION}")
    root.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser(description=f"{APP_NAME} {VERSION}")
    parser.add_argument("--scan", action="store_true", help="diagnóstico somente leitura")
    parser.add_argument("--apply-safe", action="store_true",
                        help="aplica os tweaks marcados como padrão + plano de energia")
    parser.add_argument("--restore", action="store_true", help="reverte usando o backup")
    parser.add_argument("--dry-run", action="store_true", help="só mostra o que faria")
    parser.add_argument("--cleanup-preview", action="store_true")
    parser.add_argument("--version", action="store_true", help="mostra a versão")
    parser.add_argument("--check-update", action="store_true",
                        help="verifica se há nova versão no manifesto")
    parser.add_argument("--update", action="store_true",
                        help="baixa, verifica o SHA256 e instala a nova versão")
    parser.add_argument("--overview", action="store_true",
                        help="conexão atual e Hz do monitor (só informação)")
    parser.add_argument("--admin-log", action="store_true",
                        help="mostra o log de comandos executados")
    parser.add_argument("--input-lag", action="store_true",
                        help="relatório de input lag (medição + recomendações)")
    parser.add_argument("--rede", action="store_true",
                        help="diagnóstico de rede + ping (somente leitura)")
    parser.add_argument("--mtu", action="store_true",
                        help="mede o MTU do caminho (diagnóstico, não altera nada)")
    parser.add_argument("--checklist", action="store_true",
                        help="infos do PC + checklist de otimização (✓/✗/?)")
    args = parser.parse_args()

    if args.version:
        print(f"{APP_NAME} {VERSION}")
    elif args.check_update:
        print(_safe_update_check())
    elif args.update:
        print(_safe_update_install())
    elif args.scan:
        print(json.dumps(scan_system(), indent=2, ensure_ascii=False))
    elif args.apply_safe:
        ids = {t.id for t in all_tweaks() if t.default}
        print("\n".join(apply_tweaks(ids, dry_run=args.dry_run)))
    elif args.restore:
        print("\n".join(restore_all(dry_run=args.dry_run)))
    elif args.overview:
        print(json.dumps(overview_info(), indent=2, ensure_ascii=False))
    elif args.admin_log:
        print(read_admin_log())
    elif args.input_lag:
        print(json.dumps(input_lag_report(), indent=2, ensure_ascii=False))
    elif args.rede:
        print(json.dumps({"rede": network_info(),
                          "ping_1_1_1_1": ping_test("1.1.1.1", 20)},
                         indent=2, ensure_ascii=False))
    elif args.mtu:
        print(json.dumps(mtu_test(), indent=2, ensure_ascii=False))
    elif args.checklist:
        info, items = home_data()
        print(json.dumps({"pc": info, "resumo": checklist_summary(items),
                          "checklist": items}, indent=2, ensure_ascii=False))
    elif args.cleanup_preview:
        print(cleanup_temp(dry_run=True))
    elif IS_WINDOWS:
        launch_gui()
    else:
        parser.print_help()
        print("\nInterface gráfica disponível apenas no Windows.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
