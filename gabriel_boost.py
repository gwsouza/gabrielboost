#!/usr/bin/env python3
"""
GabrielBoost MVP 0.4 — otimizador transparente e reversível para CS2/Windows.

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
import urllib.request
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

APP_NAME = "GabrielBoost"
VERSION = "0.4.0"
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
        "// Gerado pelo GabrielBoost — edite à vontade.\n"
        "// Sem limite de FPS (o limite, se quiser, fica no painel da NVIDIA/RTSS).\n"
        'fps_max "0"\n'
        'echo "GabrielBoost autoexec carregado"\n'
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
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    folder = Path(base) / APP_NAME
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "backup.json"


def log_file() -> Path:
    base = os.environ.get("LOCALAPPDATA") or str(Path.home())
    folder = Path(base) / APP_NAME
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "admin.log"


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

def run(cmd: list[str], timeout: int = 30) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True,
                             timeout=timeout, errors="replace")
        return (out.stdout or "") + (out.stderr or "")
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"(erro: {exc})"


def powershell_json(script: str) -> Any:
    raw = run(["powershell", "-NoProfile", "-Command", script])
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
    return run(["powershell", "-NoProfile", "-Command",
                "Checkpoint-Computer -Description 'GabrielBoost' "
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
    "network_throttling_off": "Registro",
    "gpu_preference_cs2": "CS2",
    "fullscreen_opt_off": "Registro",
}


# ---------------------------------------------------------------------------
# Área de input lag (medição + recomendações; sem tocar no processo do jogo)
# ---------------------------------------------------------------------------

def parse_ping_times(output: str) -> list[int]:
    """Extrai tempos de resposta de `ping` em pt-BR ou en-US."""
    return [int(x) for x in re.findall(r"(?:tempo|time)[=<](\d+)\s*ms", output or "",
                                       flags=re.IGNORECASE)]


def ping_stats(host: str, count: int = 10) -> dict:
    flag = "-n" if IS_WINDOWS else "-c"
    times = parse_ping_times(run(["ping", flag, str(count), host], timeout=30))
    if not times:
        return {"host": host, "respostas": 0}
    return {"host": host, "respostas": len(times), "min_ms": min(times),
            "media_ms": round(sum(times) / len(times), 1), "max_ms": max(times),
            "jitter_ms": max(times) - min(times)}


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
        "Rede: cabo > Wi-Fi. Jitter alto no ping do gateway indica problema local.",
        "Meça frametime/1% low (CapFrameX/PresentMon), não só FPS médio.",
    ]
    return recs


def input_lag_report() -> dict:
    hz = monitor_refresh_hz()
    mouse = reg_read(RegValue("HKCU", r"Control Panel\Mouse", "MouseSpeed", None, "SZ"))
    dvr = reg_read(RegValue("HKCU", r"System\GameConfigStore", "GameDVR_Enabled", None))
    return {
        "conexao": detect_connection(),
        "monitor_hz": hz,
        "ms_por_quadro_no_hz_atual": round(1000 / hz, 2) if hz else None,
        "aceleracao_mouse_windows": mouse,
        "game_dvr": dvr,
        "plano_energia_ativo": parse_active_power_scheme(
            run(["powercfg", "/getactivescheme"])) if IS_WINDOWS else None,
        "ping_1_1_1_1": ping_stats("1.1.1.1", 10),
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
    dest_dir = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / APP_NAME / "updates"
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"GabrielBoost-{manifest['version']}.exe"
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
    subprocess.Popen(["cmd", "/c", str(bat)],
                     creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
    log_event("UPDATE_APLICANDO", f"v{manifest['version']} via {bat}")
    return (f"Atualização {manifest['version']} verificada. O app vai fechar, "
            "trocar o executável (guardando .bak da versão atual) e reabrir.")


# ---------------------------------------------------------------------------
# Interface gráfica (Tkinter, sem dependências)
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
    from tkinter import messagebox, scrolledtext, ttk

    BG, PANEL, FG, MUTED, ACCENT = "#0e1310", "#16211a", "#e8f2ea", "#9db8a6", "#39d353"
    root = tk.Tk()
    root.title(f"{APP_NAME} {VERSION} — CS2 sem snake oil")
    root.geometry("920x680")
    root.configure(bg=BG)

    style = ttk.Style(root)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure("TNotebook", background=BG, borderwidth=0)
    style.configure("TNotebook.Tab", background=PANEL, foreground=MUTED,
                    padding=(14, 7), font=("Segoe UI", 10, "bold"))
    style.map("TNotebook.Tab", background=[("selected", "#1f3325")],
              foreground=[("selected", ACCENT)])
    style.configure("TFrame", background=BG)

    tk.Label(root, text=f"⚡ {APP_NAME}", font=("Segoe UI", 18, "bold"),
             fg=ACCENT, bg=BG).pack(anchor="w", padx=16, pady=(12, 0))
    tk.Label(root, text="Diagnóstico primeiro, tweak depois. Tudo reversível, "
                        "nada toca no processo do CS2 nem desativa antivírus.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG).pack(anchor="w", padx=16, pady=(0, 8))

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=12, pady=(0, 6))
    status = tk.Label(root, text="Pronto.", font=("Segoe UI", 9), fg=MUTED, bg=BG)
    status.pack(anchor="w", padx=16, pady=(0, 10))

    checks: dict[str, tk.BooleanVar] = {}
    power_var = tk.BooleanVar(value=True)
    outputs: dict[str, scrolledtext.ScrolledText] = {}

    def make_tab(name: str) -> tk.Frame:
        frame = tk.Frame(notebook, bg=BG)
        notebook.add(frame, text=name)
        return frame

    def add_output(frame: tk.Frame, key: str, height: int = 14) -> None:
        out = scrolledtext.ScrolledText(frame, height=height, bg="#0a0f0c", fg="#cfe8d4",
                                        font=("Consolas", 9), relief="flat")
        out.pack(fill="both", expand=True, padx=10, pady=8)
        outputs[key] = out

    def show(key: str, text: str) -> None:
        out = outputs[key]
        out.delete("1.0", "end")
        out.insert("end", text)
        status.config(text=text.splitlines()[0][:110] if text else "Pronto.")

    def btn(parent: tk.Frame, text: str, command) -> None:
        tk.Button(parent, text=text, command=command, bg="#1f3325", fg=FG,
                  activebackground="#2a4a33", activeforeground="#ffffff",
                  relief="flat", padx=12, pady=7,
                  font=("Segoe UI", 9, "bold")).pack(side="left", padx=4)

    def tweak_rows(frame: tk.Frame, category: str) -> list[str]:
        ids = []
        for tweak in all_tweaks():
            if TWEAK_CATEGORY.get(tweak.id, "Windows") != category:
                continue
            ids.append(tweak.id)
            var = tk.BooleanVar(value=tweak.default)
            checks[tweak.id] = var
            tags = f"[{tweak.evidence}]"
            if tweak.needs_admin:
                tags += " [admin]"
            if tweak.needs_reboot:
                tags += " [reiniciar]"
            tk.Checkbutton(frame, text=f"{tweak.title}  {tags}", variable=var,
                           bg=BG, fg=FG, selectcolor=PANEL, activebackground=BG,
                           activeforeground="#ffffff", anchor="w",
                           font=("Segoe UI", 10)).pack(fill="x", padx=12, pady=1)
            tk.Label(frame, text=tweak.description, font=("Segoe UI", 8),
                     fg=MUTED, bg=BG, wraplength=840, justify="left").pack(
                         anchor="w", padx=34, pady=(0, 4))
        return ids

    def apply_ids(ids: list[str], key: str, with_power: bool = False) -> None:
        selected = {i for i in ids if checks[i].get()}
        if not messagebox.askyesno(APP_NAME, "Aplicar os itens selecionados nesta guia? "
                                             "O backup dos valores atuais será salvo antes."):
            return
        show(key, "\n".join(apply_tweaks(selected, dry_run=False,
                                         include_power_plan=with_power and power_var.get())))
        refresh_admin_log()

    def simulate_ids(ids: list[str], key: str, with_power: bool = False) -> None:
        selected = {i for i in ids if checks[i].get()}
        show(key, "\n".join(apply_tweaks(selected, dry_run=True,
                                         include_power_plan=with_power and power_var.get())))

    # ---- Visão geral (só informação) ----
    tab = make_tab("Visão geral")
    info_label = tk.Label(tab, text="Clique em atualizar para ler conexão e monitor.",
                          font=("Segoe UI", 12), fg=FG, bg=BG, justify="left")
    info_label.pack(anchor="w", padx=16, pady=12)

    def refresh_overview() -> None:
        info = overview_info()
        hz = info["monitor_hz_atual"]
        info_label.config(text=(
            f"🌐 Conexão atual: {info['conexao']}\n"
            f"🖥️ Monitor: {hz if hz else '?'} Hz"
            + (f"  ({info['ms_por_quadro']} ms por quadro)" if hz else "") + "\n"
            f"🎮 CS2 encontrado neste PC: {'sim' if info['cs2_encontrado'] else 'não'}"))
        log_event("VISAO_GERAL", str(info))

    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12)
    btn(bar, "Atualizar informações", refresh_overview)
    btn(bar, "Diagnóstico completo do PC", lambda: (
        log_event("DIAGNOSTICO", "scan_system"),
        show("geral", json.dumps(scan_system(), indent=2, ensure_ascii=False))))
    add_output(tab, "geral")

    # ---- Guias por categoria ----
    tab = make_tab("Windows")
    ids_windows = tweak_rows(tab, "Windows")
    tk.Checkbutton(tab, text="Plano de energia: Desempenho Máximo  [média]",
                   variable=power_var, bg=BG, fg=FG, selectcolor=PANEL,
                   activebackground=BG, activeforeground="#ffffff",
                   font=("Segoe UI", 10)).pack(anchor="w", padx=12, pady=2)
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)
    btn(bar, "Simular", lambda: simulate_ids(ids_windows, "windows", True))
    btn(bar, "Aplicar selecionados", lambda: apply_ids(ids_windows, "windows", True))
    btn(bar, "Limpeza de temporários (prévia)",
        lambda: show("windows", cleanup_temp(dry_run=True)))
    add_output(tab, "windows", height=10)

    tab = make_tab("Registro")
    tk.Label(tab, text="Experimentos de registro: um de cada vez, com benchmark "
                       "antes/depois. Todos reversíveis pela guia Administrador.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=840,
             justify="left").pack(anchor="w", padx=14, pady=8)
    ids_reg = tweak_rows(tab, "Registro")
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)
    btn(bar, "Simular", lambda: simulate_ids(ids_reg, "registro"))
    btn(bar, "Aplicar selecionados", lambda: apply_ids(ids_reg, "registro"))
    add_output(tab, "registro", height=10)

    tab = make_tab("Mouse")
    ids_mouse = tweak_rows(tab, "Mouse")
    tk.Label(tab, text="Polling rate: use 1000 Hz (ou mais, se estável) no software "
                       "do mouse. DPI/sensibilidade é preferência pessoal — o app "
                       "não mexe nisso.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=840,
             justify="left").pack(anchor="w", padx=14, pady=8)
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)
    btn(bar, "Simular", lambda: simulate_ids(ids_mouse, "mouse"))
    btn(bar, "Aplicar selecionados", lambda: apply_ids(ids_mouse, "mouse"))
    add_output(tab, "mouse", height=10)

    tab = make_tab("CS2")
    ids_cs2 = tweak_rows(tab, "CS2")
    tk.Label(tab, text="No jogo: NVIDIA Reflex 'Ativado' (depois teste '+ Boost'), "
                       "V-Sync desligado, sombras/shader no baixo para FPS máximo.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=840,
             justify="left").pack(anchor="w", padx=14, pady=8)
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)
    btn(bar, "Simular", lambda: simulate_ids(ids_cs2, "cs2"))
    btn(bar, "Aplicar selecionados", lambda: apply_ids(ids_cs2, "cs2"))
    btn(bar, "Criar autoexec.cfg", lambda: (
        log_event("AUTOEXEC", "write_autoexec"), show("cs2", write_autoexec())))
    add_output(tab, "cs2", height=10)

    tab = make_tab("Input Lag")
    tk.Label(tab, text="Medição e recomendações. Conexão e Hz do monitor ficam "
                       "como informação na Visão geral.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=840,
             justify="left").pack(anchor="w", padx=14, pady=8)
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)
    btn(bar, "Gerar relatório de input lag", lambda: (
        log_event("INPUT_LAG", "relatorio"),
        show("lag", json.dumps(input_lag_report(), indent=2, ensure_ascii=False))))
    add_output(tab, "lag")

    # ---- Administrador (log + reversão) ----
    tab = make_tab("Administrador")
    tk.Label(tab, text="Log de comandos executados pelo app, ponto de restauração "
                       "e reversão completa usando o backup.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=840,
             justify="left").pack(anchor="w", padx=14, pady=8)
    bar = tk.Frame(tab, bg=BG); bar.pack(anchor="w", padx=12, pady=6)

    def refresh_admin_log() -> None:
        if "admin" in outputs:
            show("admin", read_admin_log())

    btn(bar, "Atualizar log", refresh_admin_log)
    btn(bar, "Criar ponto de restauração", lambda: (
        log_event("RESTORE_POINT", "Checkpoint-Computer"),
        show("admin", create_restore_point() + "\n\n" + read_admin_log())))
    btn(bar, "Reverter tudo (backup)", lambda: (
        messagebox.askyesno(APP_NAME, "Reverter todas as alterações usando o backup?")
        and show("admin", "\n".join(restore_all()) + "\n\n" + read_admin_log())))
    btn(bar, "Verificar atualização", lambda: show("admin", _safe_update_check()))
    btn(bar, "Baixar e instalar atualização", lambda: (
        messagebox.askyesno(APP_NAME, "Baixar a nova versão, conferir a assinatura "
                                     "SHA256 e atualizar?")
        and show("admin", _safe_update_install())))
    add_output(tab, "admin")
    refresh_admin_log()
    refresh_overview()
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
