#!/usr/bin/env python3
"""
GS Boost 0.5.30 — otimizador de PC transparente e reversível (Windows).

Princípios:
- Nunca abre, lê ou injeta código no processo de jogos/aplicativos.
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
import base64
import hashlib
import hmac
import secrets
import struct
import urllib.request
import json
import os
import re
import shutil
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
VERSION = "0.5.30"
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
        description="Pode reduzir latência em placas de vídeo dedicadas atuais (NVIDIA/AMD) e também em vídeo integrado. ⚠️ Em alguns jogos/drivers causa travadinhas e até fechamento do jogo: teste um de cada vez, reinicie o PC e desligue aqui se piorar.",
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
    Tweak(
        id="visual_fx_performance",
        title="Efeitos visuais para desempenho",
        description="Reduz sombras/animações do Explorer. Muda a estética do Windows; ganho maior em PC fraco.",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects",
                         "VisualFXSetting", 2),),
    ),
    Tweak(
        id="transparency_off",
        title="Transparência do Windows desligada",
        description="Desliga o efeito acrílico/transparente de janelas e barra de tarefas.",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                         "EnableTransparency", 0),),
    ),
    Tweak(
        id="animations_off",
        title="Animações do Windows desligadas",
        description="Janelas e barra de tarefas sem animação: sensação de resposta mais rápida.",
        evidence="média",
        default=False,
        values=(
            RegValue("HKCU",
                     r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                     "TaskbarAnimations", 0),
            RegValue("HKCU", r"Control Panel\Desktop\WindowMetrics",
                     "MinAnimate", "0", "SZ"),
        ),
    ),
    Tweak(
        id="background_apps_off",
        title="Apps em segundo plano desligados",
        description="Apps da Microsoft Store param de rodar em fundo (menos CPU/RAM em idle).",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications",
                         "GlobalUserDisabled", 1),),
    ),
    Tweak(
        id="delivery_optimization_off",
        title="Delivery Optimization sem upload P2P",
        description="Windows Update baixa só da Microsoft, sem enviar atualizações para outros PCs (economiza upload).",
        evidence="média",
        default=False,
        values=(RegValue("HKLM",
                         r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                         "DODownloadMode", 0),),
        needs_admin=True,
    ),
    Tweak(
        id="notifications_off",
        title="Não perturbar: notificações desligadas",
        description="Sem banners de notificação interrompendo o jogo (o Game Mode já reduz, isto desliga de vez).",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\Windows\CurrentVersion\PushNotifications",
                         "ToastEnabled", 0),),
    ),
    Tweak(
        id="widgets_off",
        title="Widgets/Notícias da barra de tarefas desligados",
        description="Remove o painel de notícias/clima da barra de tarefas e seus processos em fundo.",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                         "TaskbarDa", 0),),
    ),
    Tweak(
        id="copilot_off",
        title="Copilot desligado",
        description="Desativa o Copilot do Windows para o seu usuário.",
        evidence="média",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Policies\Microsoft\Windows\WindowsCopilot",
                         "TurnOffWindowsCopilot", 1),),
    ),
    Tweak(
        id="web_search_off",
        title="Busca da web no menu Iniciar desligada",
        description="A busca do Iniciar procura só no PC: mais rápida e sem resultados da web.",
        evidence="média",
        default=False,
        values=(
            RegValue("HKCU",
                     r"Software\Microsoft\Windows\CurrentVersion\Search",
                     "BingSearchEnabled", 0),
            RegValue("HKCU",
                     r"Software\Policies\Microsoft\Windows\Explorer",
                     "DisableSearchBoxSuggestions", 1),
        ),
    ),
    Tweak(
        id="telemetry_min",
        title="Telemetria no mínimo (básico)",
        description="Reduz os dados de diagnóstico enviados à Microsoft ao nível básico permitido.",
        evidence="experimental",
        default=False,
        values=(RegValue("HKLM",
                         r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                         "AllowTelemetry", 1),),
        needs_admin=True,
    ),
    Tweak(
        id="fast_startup_off",
        title="Inicialização rápida desligada (Fast Startup)",
        description="Desligar de verdade ao encerrar: evita drivers presos entre sessões. Boot pode ficar alguns segundos mais lento.",
        evidence="experimental",
        default=False,
        values=(RegValue("HKLM",
                         r"SYSTEM\CurrentControlSet\Control\Session Manager\Power",
                         "HiberbootEnabled", 0),),
        needs_admin=True,
        needs_reboot=True,
    ),
    Tweak(
        id="keyboard_repeat_fast",
        title="Teclado: repetição rápida (atraso mínimo)",
        description="Atraso de repetição no mínimo e taxa no máximo, padrão de quem joga no teclado.",
        evidence="média",
        default=False,
        values=(
            RegValue("HKCU", r"Control Panel\Keyboard",
                     "KeyboardDelay", "0", "SZ"),
            RegValue("HKCU", r"Control Panel\Keyboard",
                     "KeyboardSpeed", "31", "SZ"),
        ),
    ),
    Tweak(
        id="sticky_filter_keys_off",
        title="Atalhos de acessibilidade desligados (Shift 5x)",
        description="Desliga o atalho/pop-up do Shift 5x (Teclas de "
                    "Aderência, Filtragem e Alternância). Vale na hora, sem "
                    "relogar; a função continua nas Configurações.",
        evidence="alta (evita interrupção)",
        default=False,
        values=(
            RegValue("HKCU", r"Control Panel\Accessibility\StickyKeys",
                     "Flags", "506", "SZ"),
            RegValue("HKCU", r"Control Panel\Accessibility\Keyboard Response",
                     "Flags", "122", "SZ"),
            RegValue("HKCU", r"Control Panel\Accessibility\ToggleKeys",
                     "Flags", "58", "SZ"),
        ),
    ),
    Tweak(
        id="power_throttling_off",
        title="Power Throttling desligado",
        description="Impede o Windows de reduzir a CPU de tarefas em fundo. Pode aumentar consumo; teste A/B.",
        evidence="experimental",
        default=False,
        values=(RegValue("HKLM",
                         r"SYSTEM\CurrentControlSet\Control\Power\PowerThrottling",
                         "PowerThrottlingOff", 1),),
        needs_admin=True,
        needs_reboot=True,
    ),
    Tweak(
        id="mpo_off",
        title="MPO (Multi-Plane Overlay) desligado",
        description="Correção conhecida para flicker/stutter com alguns drivers. Só ligue se tiver o sintoma.",
        evidence="experimental",
        default=False,
        values=(RegValue("HKLM",
                         r"SOFTWARE\Microsoft\Windows\Dwm",
                         "OverlayTestMode", 5),),
        needs_admin=True,
        needs_reboot=True,
    ),
    Tweak(
        id="vrr_on",
        title="Taxa de atualização variável (VRR) ligada",
        description="Otimização de VRR do Windows para monitores FreeSync/G-Sync compatíveis.",
        evidence="experimental",
        default=False,
        values=(RegValue("HKCU",
                         r"Software\Microsoft\DirectX\UserGpuPreferences",
                         "DirectXUserGlobalSettings",
                         "VRROptimizeEnable=1;", "SZ"),),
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


ULTIMATE_PLAN_NAMES = ("desempenho máximo", "desempenho maximo",
                       "ultimate performance")


def _normalize_plan_name(text: str) -> str:
    """Nome do plano sem acento/espaço, imune à codificação do console.

    O powercfg escreve na página de código OEM (cp850) e o Python lê
    como cp1252: "Desempenho Máximo" chega como "Desempenho M\\xa0ximo"
    (o á vira espaço não separável). Comparar o nome cru não achava
    plano nenhum e cada abertura criava outra cópia (bug real
    17/12/2026). Normalizando, "desempenhomximo" e
    "desempenhomaximo" são aceitos.
    """
    import unicodedata
    decomposed = unicodedata.normalize("NFKD", (text or "").lower())
    return "".join(c for c in decomposed if c.isascii() and c.isalpha())


ULTIMATE_PLAN_NAMES_NORM = ("desempenhomaximo", "desempenhomximo",
                            "ultimateperformance")


def parse_power_schemes(output: str) -> list[dict]:
    """Lê o `powercfg /list`: GUID, nome e se é o plano ativo (*).

    Formato de cada linha (pt-BR/en-US):
    ``GUID do Esquema de Energia: <guid>  (Desempenho Máximo) *``
    """
    schemes = []
    for line in (output or "").splitlines():
        m = GUID_RE.search(line)
        if not m:
            continue
        name_match = re.search(r"\(([^)]*)\)", line[m.end():])
        schemes.append({
            "guid": m.group(0).lower(),
            "nome": name_match.group(1).strip() if name_match else "",
            "ativo": line.rstrip().endswith("*"),
        })
    return schemes


def ultimate_power_schemes(schemes: list[dict]) -> list[dict]:
    """Só os planos Desempenho Máximo/Ultimate (não o Alto desempenho)."""
    return [s for s in schemes
            if any(name in _normalize_plan_name(s["nome"])
                   for name in ULTIMATE_PLAN_NAMES_NORM)]


def ensure_ultimate_power_plan(runner=None) -> tuple[str, int]:
    """Ativa o Desempenho Máximo sem criar cópias a cada abertura.

    Reutiliza um plano já existente (o ativo, se houver), apaga as
    cópias duplicadas inativas que versões antigas criaram e só
    duplica o modelo do Windows se não existir nenhum plano.
    Retorna (guid_ativado, duplicados_removidos).
    """
    # Timeout curto por comando: um powercfg travado não pode segurar
    # a abertura do app (tela preta em 17/12/2026, v0.5.8).
    runner = runner or (lambda cmd: run(cmd, timeout=5))
    existing = ultimate_power_schemes(
        parse_power_schemes(runner(["powercfg", "/list"])))
    if existing:
        chosen = next((s for s in existing if s["ativo"]), existing[0])
        guid = chosen["guid"]
    else:
        out = runner(["powercfg", "-duplicatescheme",
                      ULTIMATE_PERFORMANCE_GUID])
        guid = parse_active_power_scheme(out) or ULTIMATE_PERFORMANCE_GUID
        existing = [{"guid": guid, "nome": "", "ativo": False}]
    runner(["powercfg", "/setactive", guid])
    removed = 0
    for scheme in existing:
        if scheme["guid"] != guid:
            out = runner(["powercfg", "/delete", scheme["guid"]])
            if "(erro" in (out or ""):
                log_event("PLANO_ENERGIA",
                          f"não consegui apagar duplicado "
                          f"{scheme['guid']}: {out.strip()[:200]}")
            else:
                removed += 1
    if existing and len(existing) > 1:
        log_event("PLANO_ENERGIA",
                  f"duplicados removidos={removed} mantido={guid}")
    return guid, removed


def merge_backup(existing: dict, new_entries: dict) -> dict:
    """Preserva o valor ORIGINAL: se já há backup de uma chave, não sobrescreve."""
    merged = dict(existing)
    for key, value in new_entries.items():
        merged.setdefault(key, value)
    return merged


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
    reg_type = {"SZ": winreg.REG_SZ, "BINARY": winreg.REG_BINARY}.get(
        rv.reg_type, winreg.REG_DWORD)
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


def parse_backup_key(key: str, original: Any = None) -> RegValue | None:
    """Reconstrói o RegValue de uma chave do backup.json.

    Permite reverter entradas dinâmicas antigas (jogo trocado,
    interface de rede que sumiu) que não estão mais em all_tweaks().
    O tipo é inferido do valor original guardado.
    """
    parts = str(key).split("\\")
    if len(parts) < 3 or parts[0] not in ("HKCU", "HKLM"):
        return None
    if isinstance(original, (bytes, bytearray)) or (
            isinstance(original, dict) and "__bytes_hex__" in original):
        reg_type = "BINARY"
    elif isinstance(original, str):
        reg_type = "SZ"
    else:
        reg_type = "DWORD"
    # legados por aplicativo: o nome do valor é o caminho do .exe
    # (contém barras) — UserGpuPreferences\C:\Games\cs2.exe
    for marker in (r"DirectX\UserGpuPreferences",
                   r"AppCompatFlags\Layers"):
        if marker in key:
            path, _, name = key.partition(marker + "\\")
            hive = path.split("\\", 1)[0]
            return RegValue(hive, path.split("\\", 1)[1] + marker,
                            name, None, "SZ")
    return RegValue(parts[0], "\\".join(parts[1:-1]), parts[-1],
                    None, reg_type)


def encode_backup_value(value: Any) -> Any:
    """Valor de registro -> JSON (bytes viram marcador hex)."""
    if isinstance(value, (bytes, bytearray)):
        return {"__bytes_hex__": bytes(value).hex()}
    return value


def decode_backup_value(value: Any) -> Any:
    if isinstance(value, dict) and "__bytes_hex__" in value:
        try:
            return bytes.fromhex(str(value["__bytes_hex__"]))
        except ValueError:
            return None
    return value


# Valores compostos: o mesmo valor de registro guarda vários ajustes
# (ex.: "GpuPreference=2;AutoHDREnable=1;"). Sobrescrever o texto
# inteiro apaga os ajustes vizinhos; o certo é mexer só no nosso par.
def semicolon_setting_value(current: Any, key: str) -> str | None:
    for part in str(current or "").split(";"):
        name, sep, value = part.partition("=")
        if sep and name.strip().lower() == key.lower():
            return value.strip()
    return None


def merge_semicolon_setting(current: Any, key: str, value: str) -> str:
    parts, done = [], False
    for part in str(current or "").split(";"):
        if not part.strip():
            continue
        name, sep, _old = part.partition("=")
        if sep and name.strip().lower() == key.lower():
            if not done:
                parts.append(f"{key}={value}")
                done = True
            continue  # duplicado do mesmo par: fica um só
        parts.append(part.strip())
    if not done:
        parts.append(f"{key}={value}")
    return ";".join(parts) + ";"


def remove_semicolon_setting(current: Any, key: str) -> str | None:
    parts = [part.strip() for part in str(current or "").split(";")
             if part.strip() and not (
                 part.partition("=")[1]
                 and part.partition("=")[0].strip().lower() == key.lower())]
    return ";".join(parts) + ";" if parts else None


# AppCompatFlags\Layers: "~ FLAG1 FLAG2" — idem, só a nossa flag.
def layers_has_flag(current: Any, flag: str) -> bool:
    return flag.upper() in str(current or "").upper().split()


def merge_layers_flag(current: Any, flag: str) -> str:
    tokens = str(current or "").split()
    if flag.upper() not in [t.upper() for t in tokens]:
        tokens.append(flag)
    if "~" not in tokens:
        tokens.insert(0, "~")
    return " ".join(tokens)


def remove_layers_flag(current: Any, flag: str) -> str | None:
    tokens = [t for t in str(current or "").split()
              if t.upper() != flag.upper()]
    if not tokens or tokens == ["~"]:
        return None
    return " ".join(tokens)


FULLSCREEN_FLAG = "DISABLEDXMAXIMIZEDWINDOWEDMODE"


def effective_tweak_value(tweak_id: str, rv: RegValue, current: Any) -> Any:
    """Valor a gravar ao LIGAR, preservando ajustes vizinhos."""
    if tweak_id == "vrr_on":
        return merge_semicolon_setting(current, "VRROptimizeEnable", "1")
    if tweak_id == "gpu_preference_jogo":
        return merge_semicolon_setting(current, "GpuPreference", "2")
    if tweak_id == "fullscreen_opt_off":
        return merge_layers_flag(current, FULLSCREEN_FLAG)
    if tweak_id == "sticky_filter_keys_off":
        # limpa só o bit do atalho, preservando os outros bits
        try:
            flags = int(str(current).strip())
        except (TypeError, ValueError):
            return rv.value
        return str(flags & ~ACCESSIBILITY_HOTKEY_ACTIVE)
    return rv.value


def removed_tweak_value(tweak_id: str, current: Any) -> tuple[bool, Any]:
    """(é_composto, valor_ao_DESLIGAR) removendo só a nossa parte."""
    if tweak_id == "vrr_on":
        return True, remove_semicolon_setting(current, "VRROptimizeEnable")
    if tweak_id == "gpu_preference_jogo":
        return True, remove_semicolon_setting(current, "GpuPreference")
    if tweak_id == "fullscreen_opt_off":
        return True, remove_layers_flag(current, FULLSCREEN_FLAG)
    return False, None


# ---------------------------------------------------------------------------
# Acessibilidade (Sticky/Filter/Toggle Keys): só gravar "Flags" no registro
# NÃO basta — o Windows mantém os atalhos carregados na sessão e só relê no
# próximo logon. Para valer na hora é preciso SystemParametersInfo com
# SPI_SETSTICKYKEYS/SPI_SETFILTERKEYS/SPI_SETTOGGLEKEYS + SPIF_SENDCHANGE
# (broadcast WM_SETTINGCHANGE). Era esse o bug do "marquei e não funcionou".
#
# Bits (dwFlags): *_ON=0x1, *_AVAILABLE=0x2, *_HOTKEYACTIVE=0x4,
# *_CONFIRMHOTKEY=0x8, *_HOTKEYSOUND=0x10 (+ SKF_INDICATOR=0x20,
# SKF_AUDIBLEFEEDBACK=0x40, SKF_TRISTATE=0x80, SKF_TWOKEYSOFF=0x100;
# FKF_INDICATOR=0x20, FKF_CLICKSOUND=0x40). Padrões do Windows com atalho
# ligado: StickyKeys=510, Keyboard Response=126, ToggleKeys=62. Desligar o
# atalho = limpar o bit 0x4: 506 / 122 / 58 (valores do tweak, REG_SZ).
# ---------------------------------------------------------------------------

ACCESSIBILITY_HOTKEY_ACTIVE = 0x4
ACCESSIBILITY_DEFAULT_FLAGS = {
    r"Control Panel\Accessibility\StickyKeys": 510,
    r"Control Panel\Accessibility\Keyboard Response": 126,
    r"Control Panel\Accessibility\ToggleKeys": 62,
}
SPI_SETFILTERKEYS = 0x0033
SPI_SETTOGGLEKEYS = 0x0035
SPI_SETSTICKYKEYS = 0x003B
SPIF_UPDATEINIFILE = 0x1
SPIF_SENDCHANGE = 0x2  # dispara WM_SETTINGCHANGE para todas as janelas


def accessibility_hotkey_off(flags: Any) -> bool:
    """True se o bit do atalho (HOTKEYACTIVE) está limpo nestas Flags."""
    try:
        return not (int(str(flags).strip()) & ACCESSIBILITY_HOTKEY_ACTIVE)
    except (TypeError, ValueError):
        return False


def accessibility_spi_plan(flags_by_path: dict[str, Any],
                           filter_timings: dict[str, Any] | None = None,
                           ) -> list[tuple[int, tuple[int, ...]]]:
    """Plano puro das chamadas SystemParametersInfo: [(ação SPI, campos)].

    Campos = dwFlags (+ tempos do FilterKeys, preservados do registro).
    Flags ausentes/inválidas caem no padrão do Windows (atalho ligado),
    que é o estado real quando o valor é apagado na reversão.
    """
    def flags(path: str) -> int:
        try:
            return int(str(flags_by_path.get(path)).strip())
        except (TypeError, ValueError):
            return ACCESSIBILITY_DEFAULT_FLAGS[path]

    timings = filter_timings or {}

    def timing(name: str, default: int) -> int:
        try:
            return int(str(timings.get(name)).strip())
        except (TypeError, ValueError):
            return default

    return [
        (SPI_SETSTICKYKEYS,
         (flags(r"Control Panel\Accessibility\StickyKeys"),)),
        (SPI_SETFILTERKEYS,
         (flags(r"Control Panel\Accessibility\Keyboard Response"),
          timing("DelayBeforeAcceptance", 1000),
          timing("AutoRepeatDelay", 1000),
          timing("AutoRepeatRate", 500),
          timing("BounceTime", 0))),
        (SPI_SETTOGGLEKEYS,
         (flags(r"Control Panel\Accessibility\ToggleKeys"),)),
    ]


def refresh_accessibility_settings() -> bool:
    """Aplica na sessão atual as Flags de acessibilidade do registro.

    Lê os valores recém-gravados e chama SystemParametersInfo com
    SPIF_UPDATEINIFILE|SPIF_SENDCHANGE. Sem isso, o atalho do Shift 5x
    continua ativo até relogar, mesmo com o registro correto.
    """
    if not IS_WINDOWS:
        return False
    flags_by_path = {
        path: reg_read(RegValue("HKCU", path, "Flags", None, "SZ"))
        for path in ACCESSIBILITY_DEFAULT_FLAGS
    }
    kb = r"Control Panel\Accessibility\Keyboard Response"
    timings = {
        name: reg_read(RegValue("HKCU", kb, name, None, "SZ"))
        for name in ("DelayBeforeAcceptance", "AutoRepeatDelay",
                     "AutoRepeatRate", "BounceTime")
    }
    try:
        import ctypes

        class _Keys(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint),
                        ("dwFlags", ctypes.c_ulong)]

        class _FilterKeys(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint),
                        ("dwFlags", ctypes.c_ulong),
                        ("iWaitMSec", ctypes.c_ulong),
                        ("iDelayMSec", ctypes.c_ulong),
                        ("iRepeatMSec", ctypes.c_ulong),
                        ("iBounceMSec", ctypes.c_ulong)]

        ok = True
        for action, fields in accessibility_spi_plan(flags_by_path, timings):
            if action == SPI_SETFILTERKEYS:
                struct = _FilterKeys(0, *fields)
            else:
                struct = _Keys(0, *fields)
            struct.cbSize = ctypes.sizeof(struct)
            if not ctypes.windll.user32.SystemParametersInfoW(
                    action, struct.cbSize, ctypes.byref(struct),
                    SPIF_UPDATEINIFILE | SPIF_SENDCHANGE):
                ok = False
        log_event("ACESSIBILIDADE",
                  f"SystemParametersInfo sticky/filter/toggle ok={ok} "
                  f"flags={flags_by_path}")
        return ok
    except Exception as exc:  # nunca derrubar o toggle por causa do refresh
        log_event("ACESSIBILIDADE_ERRO", repr(exc))
        return False


def backup_file() -> Path:
    return app_data_dir() / "backup.json"


def log_file() -> Path:
    return app_data_dir() / "admin.log"


LOG_MAX_BYTES = 512 * 1024  # teto por log; passou, fica só a metade nova


def _append_log_capped(path: Path, line: str,
                       max_bytes: int = LOG_MAX_BYTES) -> None:
    """Append com teto: log não cresce sem limite a cada abertura."""
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
    try:
        if path.stat().st_size <= max_bytes:
            return
        data = path.read_bytes()
        tail = data[-(max_bytes // 2):]
        # corta na primeira quebra de linha p/ não deixar linha partida
        cut = tail.find(b"\n")
        path.write_bytes(tail[cut + 1:] if cut >= 0 else tail)
    except OSError:
        pass


def log_event(action: str, detail: str = "") -> None:
    """Registra comandos/ações executados (visível na guia Administrador)."""
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        _append_log_capped(
            log_file(),
            f"[{stamp}] {action}" + (f" :: {detail}" if detail else "") + "\n")
    except OSError:
        pass


def update_log_file() -> Path:
    """Log dedicado do atualizador (cada passo da troca, com erro)."""
    return app_data_dir() / "update.log"


def log_update(message: str) -> None:
    """Registra um passo da atualização em update.log E no admin.log."""
    try:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        _append_log_capped(update_log_file(),
                           f"[{stamp}] UPDATE :: {message}\n")
    except OSError:
        pass
    log_event("UPDATE", message)


def read_admin_log(max_lines: int = 300) -> str:
    f = log_file()
    if not f.exists():
        return "(nenhum comando registrado ainda)"
    try:
        # lê só o rabo do arquivo (log antigo gigante não trava a UI)
        with f.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - LOG_MAX_BYTES))
            text = fh.read().decode("utf-8", errors="ignore")
    except OSError:
        return "(não consegui ler o log)"
    return "\n".join(text.splitlines()[-max_lines:])


def user_history_lines(log_text: str, max_items: int = 100) -> list[str]:
    """Histórico em linguagem simples para o usuário final (guia
    Histórico): só ações que importam, sem jargão nem eventos
    internos/de administração. Mais recentes primeiro."""
    import re as _re
    lines: list[str] = []
    for raw in log_text.splitlines():
        match = _re.match(r"\[(\d{4})-(\d{2})-(\d{2}) (\d{2}:\d{2})"
                          r":\d{2}\] ([A-Z_]+)(?: :: (.*))?$", raw)
        if not match:
            continue
        _y, month, day, hour, action, detail = match.groups()
        detail = (detail or "").strip()
        when = f"{day}/{month} {hour}"
        title = detail.split(" :: ", 1)[-1] if " :: " in detail else detail
        text = None
        if title == "power_plan":
            title = "Plano de energia Desempenho Máximo"
        if action == "TOGGLE_ON":
            text = f"Ligado: {title}"
        elif action == "TOGGLE_OFF":
            text = f"Desligado: {title}"
        elif action == "INICIALIZACAO_ON":
            text = f"Inicialização: {detail.split(' (')[0]} volta a abrir com o Windows"
        elif action == "INICIALIZACAO_OFF":
            text = f"Inicialização: {detail.split(' (')[0]} não abre mais com o Windows"
        elif action == "LIMPEZA":
            mb = _re.search(r"mb=([\d.]+)", detail)
            files = _re.search(r"arquivos=(\d+)", detail)
            text = ("Limpeza: "
                    + (f"{float(mb.group(1)):.0f} MB liberados"
                       if mb else "concluída")
                    + (f" ({files.group(1)} arquivos)" if files else ""))
        elif action == "REVERTER":
            text = "Alterações revertidas pelo backup"
        elif action == "DNS":
            choice = detail.rsplit("->", 1)[-1].strip()
            label = {"automatico": "automático (provedor)",
                     "cloudflare": "1.1.1.1 (Cloudflare)",
                     "google": "8.8.8.8 (Google)"}.get(choice, choice)
            text = f"DNS alterado para {label}"
        elif action == "UPDATE_DISPONIVEL":
            text = f"Nova versão disponível: {detail}"
        elif action == "UPDATE_BAIXADO":
            text = f"Atualização baixada: {detail.split(' sha256')[0]}"
        elif action == "BENCHMARK_ADD":
            fps = _re.search(r"fps=([\d.]+)", detail)
            label = detail.split(" fps=")[0]
            text = (f"Benchmark ({label}): "
                    + (f"{float(fps.group(1)):.0f} FPS" if fps else ""))
        elif action == "MEDICAO":
            text = detail
        elif action == "LICENCA_ATIVADA":
            text = "GS Boost ativado neste PC"
        elif action == "PLANO_ENERGIA" and "removidos=" in detail \
                and "removidos=0" not in detail:
            text = "Planos de energia duplicados removidos"
        elif action == "REINICIO_PENDENTE":
            text = "Reinicialização pendente para aplicar mudanças"
        if text:
            entry = f"{when} — {text}"
            if not lines or lines[-1] != entry:
                lines.append(entry)
    return list(reversed(lines[-max_items:]))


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


_backup_lock = threading.RLock()


def merge_and_save_backup(new_entries: dict) -> dict:
    """Mescla no backup sob trava (toggle, DNS em thread e máxima
    performance não podem perder entradas um do outro)."""
    with _backup_lock:
        backup = merge_backup(load_backup(), new_entries)
        backup.setdefault("criado_em", time.strftime("%Y-%m-%d %H:%M:%S"))
        save_backup(backup)
        return backup


def remove_backup_keys(keys: Any) -> None:
    """Tira entradas já revertidas/desligadas: a próxima aplicação
    registra o original fresco, não o de meses atrás."""
    with _backup_lock:
        backup = load_backup()
        changed = False
        for key in keys:
            if key in backup:
                del backup[key]
                changed = True
        if changed:
            save_backup(backup)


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


def nagle_tweak(interface_guids: list[str]) -> Tweak | None:
    """Tweak do algoritmo de Nagle por interface de rede (experimental)."""
    values = []
    for guid in dict.fromkeys(interface_guids):  # sem GUID repetido
        base = (r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
                rf"\Interfaces\{guid}")
        values.append(RegValue("HKLM", base, "TcpAckFrequency", 1))
        values.append(RegValue("HKLM", base, "TCPNoDelay", 1))
    if not values:
        return None
    return Tweak(
        id="nagle_off",
        title="Algoritmo de Nagle desligado (TcpAckFrequency/TCPNoDelay)",
        description="Clássico dos guias de ping. Evidência fraca em jogos "
                    "modernos (UDP); incluído só para teste A/B reversível.",
        evidence="experimental (placebo provável)",
        default=False,
        values=tuple(values),
        needs_admin=True,
        needs_reboot=True,
    )


def network_interface_guids() -> list[str]:
    """GUIDs das interfaces TCP/IP com IP configurado (Windows)."""
    if not IS_WINDOWS:
        return []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    guids = []
    try:
        with winreg.OpenKey(HIVES["HKLM"], base) as key:
            index = 0
            while True:
                try:
                    guid = winreg.EnumKey(key, index)
                except OSError:
                    break
                index += 1
                try:
                    with winreg.OpenKey(key, guid) as sub:
                        for name in ("DhcpIPAddress", "IPAddress"):
                            try:
                                value, _ = winreg.QueryValueEx(sub, name)
                            except OSError:
                                continue
                            text = (value[0] if isinstance(value, list)
                                    and value else value)
                            if text and str(text) != "0.0.0.0":
                                guids.append(guid)
                                break
                except OSError:
                    continue
    except OSError:
        return []
    return guids


def dynamic_tweaks() -> list[Tweak]:
    """Tweaks dinâmicos: Nagle por interface de rede."""
    nagle = nagle_tweak(network_interface_guids())
    return [nagle] if nagle else []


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

    new_entries: dict[str, Any] = {}
    pending_writes: list[tuple[RegValue, Any]] = []

    for tweak in all_tweaks():
        if tweak.id not in selected_ids:
            continue
        for rv in tweak.values:
            current = reg_read(rv)
            effective = effective_tweak_value(tweak.id, rv, current)
            # já está no estado desejado: não grava nem registra o
            # estado aplicado como se fosse o "original" do backup
            if current is not None and str(current) == str(effective):
                continue
            new_entries[backup_key(rv)] = encode_backup_value(current)
            log.append(f"[{'SIMULAÇÃO' if dry_run else 'APLICAR'}] {tweak.title}: "
                       f"{backup_key(rv)} = {effective!r} (antes: {current!r})")
            if not dry_run:
                pending_writes.append((rv, effective))

    if not dry_run and IS_WINDOWS and new_entries:
        # backup ANTES de gravar: falha no meio não deixa alteração órfã
        merge_and_save_backup(new_entries)
        log.append(f"Backup salvo em {backup_file()}")
    for rv, effective in pending_writes:
        try:
            reg_write(rv, effective)
        except OSError as exc:
            log.append(f"[FALHA] {backup_key(rv)}: {exc} "
                       "(pode exigir permissão do Windows)")

    if not dry_run and IS_WINDOWS and "sticky_filter_keys_off" in selected_ids:
        # Registro sozinho não desliga o atalho na sessão: broadcast SPI.
        refresh_accessibility_settings()

    if include_power_plan:
        active_out = run(["powercfg", "/getactivescheme"]) \
            if IS_WINDOWS else ""
        current_guid = parse_active_power_scheme(active_out)
        log.append(f"[{'SIMULAÇÃO' if dry_run else 'APLICAR'}] Plano de energia "
                   f"Desempenho Máximo (antes: {current_guid})")
        if not dry_run and IS_WINDOWS:
            # já no Desempenho Máximo: o plano aplicado não vira
            # "original" (desligar depois cairia nele de novo)
            if not is_ultimate_performance_output(active_out):
                new_entries["power_scheme_guid"] = current_guid
            guid, removed = ensure_ultimate_power_plan()
            if removed:
                log.append(f"Planos Desempenho Máximo duplicados "
                           f"removidos: {removed} (mantido {guid})")

    if not dry_run and IS_WINDOWS and "power_scheme_guid" in new_entries:
        merge_and_save_backup(
            {"power_scheme_guid": new_entries["power_scheme_guid"]})
    if not dry_run:
        for line in log:
            log_event("APLICAR", line)
    else:
        # detalhe da simulação fica no log do Administrador (a página
        # mostra só uma mensagem curta de status)
        log_event("SIMULAR", f"tweaks={sorted(selected_ids)} power_plan={include_power_plan}")
        for line in log:
            log_event("SIMULAR_DETALHE", line)
    return log


def restore_all(dry_run: bool = False) -> list[str]:
    """Reverte tudo pelo backup e limpa as entradas revertidas.

    Cobre também entradas dinâmicas antigas (jogo/interface que não
    existem mais), o DNS anterior e o StartupApproved binário —
    antes essas chaves eram "desconhecidas" e ficavam para sempre.
    """
    log: list[str] = []
    backup = load_backup() if IS_WINDOWS else {}
    if not backup:
        return ["Nenhum backup encontrado — nada para reverter."]

    by_key = {backup_key(v): v for t in all_tweaks() for v in t.values}
    restored: list[str] = []
    for key, original in backup.items():
        if key in ("criado_em",):
            continue
        if key == "power_scheme_guid":
            target = str(original) if original else BALANCED_GUID
            if IS_WINDOWS and not dry_run:
                schemes = parse_power_schemes(run(["powercfg", "/list"]))
                if schemes and target.lower() not in {
                        sc["guid"] for sc in schemes}:
                    # plano original sumiu (ex.: duplicado limpo na
                    # v0.5.7): volta para o Equilibrado, com aviso
                    log.append(f"[REVERTER] Plano original {target} não "
                               "existe mais; usando o Equilibrado.")
                    target = BALANCED_GUID
            log.append(f"[{'SIMULAÇÃO' if dry_run else 'REVERTER'}] "
                       f"Plano de energia -> {target}")
            if not dry_run and IS_WINDOWS:
                run(["powercfg", "/setactive", target])
            restored.append(key)
            continue
        if key == "dns_anterior":
            previous = original if isinstance(original, dict) else {}
            for adapter, servers in previous.items():
                servers = [str(x) for x in (servers or [])]
                log.append(f"[{'SIMULAÇÃO' if dry_run else 'REVERTER'}] "
                           f"DNS de '{adapter}' -> "
                           f"{', '.join(servers) or 'automático (DHCP)'}")
                if not dry_run and IS_WINDOWS:
                    run(["powershell", "-NoProfile", "-WindowStyle",
                         "Hidden", "-Command",
                         build_dns_restore_command(str(adapter), servers)],
                        timeout=30)
            restored.append(key)
            continue
        rv = by_key.get(key) or parse_backup_key(key, original)
        if rv is None:
            log.append(f"(ignorado, chave desconhecida) {key}")
            continue
        value = decode_backup_value(original)
        log.append(f"[{'SIMULAÇÃO' if dry_run else 'REVERTER'}] "
                   f"{key} -> {value!r}")
        if not dry_run and IS_WINDOWS:
            try:
                reg_write(rv, value)
            except OSError as exc:
                log.append(f"[FALHA] {key}: {exc} — mantido no backup")
                continue
        restored.append(key)
    if not dry_run and IS_WINDOWS and any(
            backup_key(v) in backup
            for t in all_tweaks() if t.id == "sticky_filter_keys_off"
            for v in t.values):
        refresh_accessibility_settings()
    if not dry_run:
        for line in log:
            log_event("REVERTER", line)
        if IS_WINDOWS:
            for tweak in all_tweaks():
                if tweak.needs_reboot and any(
                        backup_key(v) in backup for v in tweak.values):
                    mark_restart_pending(tweak.id, tweak.title)
            # revertido não fica no backup: reaplicar registra o
            # original fresco em vez de restaurar valor antigo
            remove_backup_keys(restored)
    return log


def create_restore_point() -> str:
    if not IS_WINDOWS:
        return "Ponto de restauração só existe no Windows."
    return run(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
                "-Command",
                "Checkpoint-Computer -Description 'GS Boost' "
                "-RestorePointType 'MODIFY_SETTINGS'"], timeout=120).strip() \
        or "Ponto de restauração solicitado (verifique se o Windows aceitou; exige permissão do Windows)."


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
    }


# Categorias das guias da interface
TWEAK_CATEGORY = {
    "game_mode": "Windows",
    "game_dvr_off": "Windows",
    "mouse_accel_off": "Mouse",
    "hags": "Registro",
    "usb_selective_suspend_off": "Registro",
    "network_throttling_off": "Rede",
    "visual_fx_performance": "Windows",
    "transparency_off": "Windows",
    "animations_off": "Windows",
    "background_apps_off": "Windows",
    "delivery_optimization_off": "Windows",
    "notifications_off": "Windows",
    "widgets_off": "Windows",
    "copilot_off": "Windows",
    "web_search_off": "Windows",
    "telemetry_min": "Windows",
    "fast_startup_off": "Windows",
    "keyboard_repeat_fast": "Mouse",
    "sticky_filter_keys_off": "Mouse",
    "power_throttling_off": "Registro",
    "mpo_off": "Registro",
    "vrr_on": "Registro",
    "nagle_off": "Rede",
}

# Checklist da Visão geral: só os itens principais (sem poluir).
CHECKLIST_TWEAK_IDS = (
    "game_mode", "game_dvr_off", "mouse_accel_off", "hags",
    "usb_selective_suspend_off", "background_apps_off",
)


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


# Medição durante a partida (Benchmark): detecta o jogo em primeiro
# plano e mede ping em segundo plano. FPS automático (PresentMon)
# fica para uma próxima etapa — aqui o FPS continua manual/importado.
KNOWN_GAMES = {
    "cs2.exe": "Counter-Strike 2",
    "league of legends.exe": "League of Legends",
    "valorant-win64-shipping.exe": "VALORANT",
    "fortniteclient-win64-shipping.exe": "Fortnite",
    "r5apex.exe": "Apex Legends",
    "overwatch.exe": "Overwatch 2",
    "dota2.exe": "Dota 2",
    "rocketleague.exe": "Rocket League",
    "gta5.exe": "GTA V",
    "cod.exe": "Call of Duty",
    "rainbowsix.exe": "Rainbow Six Siege",
    "pubg.exe": "PUBG",
    "tslgame.exe": "PUBG",
    "minecraft.exe": "Minecraft",
    "javaw.exe": "Minecraft (Java)",
    "robloxplayerbeta.exe": "Roblox",
    "deadbydaylight-win64-shipping.exe": "Dead by Daylight",
    "eldenring.exe": "Elden Ring",
    "witcher3.exe": "The Witcher 3",
    "cyberpunk2077.exe": "Cyberpunk 2077",
}


def game_display_name(exe_name: str | None) -> str | None:
    """Nome amigável do jogo pelo executável; None se não for jogo
    conhecido (aí mostramos o próprio .exe)."""
    if not exe_name:
        return None
    return KNOWN_GAMES.get(exe_name.strip().lower())


def foreground_process_name() -> str | None:
    """Executável da janela em primeiro plano (Windows, só leitura)."""
    if not IS_WINDOWS:
        return None
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        # tipos declarados: sem isso, HANDLE de 64 bits é truncado
        # para int e pode derrubar o processo (crash 17/12/2026)
        user32.GetForegroundWindow.restype = wintypes.HWND
        user32.GetWindowThreadProcessId.argtypes = [
            wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = [
            wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.QueryFullProcessImageNameW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD)]
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        hwnd = user32.GetForegroundWindow()
        if not hwnd:
            return None
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        if not pid.value or pid.value == os.getpid():
            return None
        handle = kernel32.OpenProcess(0x1000, False, pid.value)
        if not handle:
            return None
        try:
            buffer = ctypes.create_unicode_buffer(512)
            size = wintypes.DWORD(512)
            if kernel32.QueryFullProcessImageNameW(
                    handle, 0, buffer, ctypes.byref(size)):
                return Path(buffer.value).name
        finally:
            kernel32.CloseHandle(handle)
    except Exception:
        return None
    return None


def measurement_verdict(stats: dict, game: str | None,
                        seconds: float) -> str:
    """Resumo + sinalização da medição, em linguagem simples."""
    minutes = max(1, round(seconds / 60))
    head = (f"Medição de {minutes} min"
            + (f" em {game}" if game else "") + ": ")
    if not stats.get("respostas"):
        return head + "sem respostas de ping (rede/ICMP indisponível)."
    avg, worst = stats["media_ms"], stats["max_ms"]
    loss, jitter = stats["perda_pct"], stats["jitter_ms"]
    parts = [f"ping médio {avg:.0f} ms", f"pior momento {worst:.0f} ms",
             f"perda {loss}%"]
    if loss >= 5 or jitter >= 10:
        signal = "⚠️ conexão instável — tende a travar/teleportar no jogo"
    elif loss > 0 or jitter >= 3 or worst >= avg * 3:
        signal = "🟡 conexão ok, com oscilações perceptíveis"
    else:
        signal = "✅ conexão estável durante a partida"
    return head + " · ".join(parts) + f" — {signal}."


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


# --- Ping ao vivo (streaming): cada amostra aparece na hora (v0.5.2) ---
# O teste antigo rodava o ping inteiro e so mostrava no fim: parecia
# travado. Agora cada linha do processo e parseada e emitida em tempo
# real, com contador, timeout por amostra, timeout total e cancelamento.

_PING_TIMEOUT_HINTS = ("esgotado o tempo", "tempo limite", "timed out",
                       "time out", "request timeout")
_PING_UNREACHABLE_HINTS = ("inacessível", "inacessivel", "unreachable",
                           "não foi possível encontrar", "could not find",
                           "falha geral", "general failure")


def parse_ping_line(line: str) -> dict | None:
    """Uma linha da saída do ping -> evento, ou None (cabeçalho/resumo).

    Evento: {"tipo": "resposta"|"timeout"|"erro", "ms": float|None,
    "texto": linha limpa}. Entende pt-BR e en-US.
    """
    text = (line or "").strip()
    if not text:
        return None
    lowered = text.lower()
    samples = parse_ping_samples(text)
    if samples and ("resposta" in lowered or "reply" in lowered
                    or "bytes=" in lowered or "bytes:" in lowered):
        return {"tipo": "resposta", "ms": samples[0], "texto": text}
    if any(hint in lowered for hint in _PING_TIMEOUT_HINTS):
        return {"tipo": "timeout", "ms": None, "texto": text}
    if any(hint in lowered for hint in _PING_UNREACHABLE_HINTS):
        return {"tipo": "erro", "ms": None, "texto": text}
    if samples:  # linha de resposta sem rotulo reconhecido
        return {"tipo": "resposta", "ms": samples[0], "texto": text}
    return None


def format_ping_sample(index: int, count: int, host: str,
                       event: dict) -> str:
    """Linha ao vivo da caixinha: contador + resultado da amostra."""
    prefix = f"[{index}/{count}]"
    if event.get("tipo") == "resposta":
        ms = event.get("ms")
        shown = "<1" if ms is not None and ms <= 0.5 else f"{ms:.0f}"
        return f"{prefix} Resposta de {host}: tempo={shown}ms"
    if event.get("tipo") == "timeout":
        return f"{prefix} Esgotado o tempo limite do pedido (timeout)."
    return f"{prefix} {event.get('texto') or 'Sem resposta.'}"


def _ping_command(host: str, count: int,
                  timeout_ms: int = 1000) -> list[str]:
    if IS_WINDOWS:
        return ["ping", "-n", str(count), "-w", str(timeout_ms), host]
    return ["ping", "-c", str(count), "-W",
            str(max(1, round(timeout_ms / 1000))), host]


def _spawn_ping(cmd: list[str]):
    return subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, errors="replace", bufsize=1,
        **hidden_subprocess_kwargs())


def ping_test_stream(host: str, count: int = 20, on_event=None,
                     cancel_event=None, process_factory=None,
                     timeout_per_sample: float = 3.5,
                     total_timeout: float | None = None) -> dict:
    """Ping com progresso ao vivo.

    on_event(linha_formatada, indice, total) e chamado a cada amostra
    (resposta, timeout ou erro) assim que ela acontece. Nunca fica
    parado: sem linha nova por `timeout_per_sample` segundos o processo
    e encerrado; `total_timeout` (padrao: count*2+10) e o teto absoluto;
    `cancel_event` (threading.Event) cancela e mata o processo.
    Retorna as mesmas estatisticas de ping_test + "cancelado".
    """
    import queue as queue_module

    host = (host or "").strip() or "1.1.1.1"
    count = max(1, int(count))
    if total_timeout is None:
        total_timeout = count * 2 + 10
    factory = process_factory or _spawn_ping
    samples: list[float] = []
    seen = 0
    cancelled = False
    timed_out = False
    try:
        proc = factory(_ping_command(host, count))
    except OSError as exc:
        stats = ping_statistics([], count)
        stats.update({"host": host, "cancelado": False,
                      "interpretacao": [f"Não consegui iniciar o ping: {exc}"]})
        return stats

    lines: queue_module.Queue = queue_module.Queue()

    def reader() -> None:
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                lines.put(line)
        except Exception:
            pass
        finally:
            lines.put(None)

    threading.Thread(target=reader, daemon=True).start()
    started = time.monotonic()
    last_event_at = started
    finished = False
    while not finished and seen < count:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        now = time.monotonic()
        if now - started > total_timeout:
            timed_out = True
            break
        if now - last_event_at > timeout_per_sample and seen < count:
            # processo mudo alem do timeout da amostra: nao espera para
            # sempre (host que nao responde nem imprime timeout)
            timed_out = True
            break
        try:
            line = lines.get(timeout=0.1)
        except queue_module.Empty:
            if proc.poll() is not None and lines.empty():
                break
            continue
        if line is None:
            break
        last_event_at = time.monotonic()  # qualquer linha = processo vivo
        event = parse_ping_line(line)
        if event is None:
            continue
        seen += 1
        last_event_at = time.monotonic()
        if event["tipo"] == "resposta" and event["ms"] is not None:
            samples.append(event["ms"])
        if on_event is not None:
            on_event(format_ping_sample(seen, count, host, event),
                     seen, count)
    if cancelled or timed_out or seen < count:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=3)
    except Exception:
        pass
    sent = seen if cancelled else count
    stats = ping_statistics(samples, max(sent, 1))
    stats["host"] = host
    stats["cancelado"] = cancelled
    stats["timeout"] = timed_out
    notes = interpret_ping(stats)
    if cancelled:
        notes = [f"Teste cancelado na amostra {seen}/{count}."] + notes
    elif timed_out and seen < count:
        notes = [f"Teste encerrado por timeout na amostra {seen}/{count} "
                 f"(sem resposta do processo)."] + notes
    stats["interpretacao"] = notes
    return stats


# --- MTU: maior payload sem fragmentação (diagnóstico; nada é alterado) ---

_FRAGMENT_HINTS = ("fragmentado", "fragmented", "fragmentation needed",
                   "message too long", "pacote precisa")


def mtu_probe_succeeded(output: str) -> bool:
    """True se o ping com DF respondeu sem precisar fragmentar."""
    text = (output or "").lower()
    if any(hint in text for hint in _FRAGMENT_HINTS):
        return False
    return bool(parse_ping_samples(output))


def mtu_probe_detail(host: str, payload: int,
                     runner=run) -> tuple[bool, str]:
    """(passou, motivo): motivo em ok|fragmentou|sem-resposta."""
    if IS_WINDOWS:
        cmd = ["ping", "-f", "-l", str(payload), "-n", "1", "-w", "2000", host]
    else:
        cmd = ["ping", "-M", "do", "-s", str(payload), "-c", "1", "-W", "2", host]
    output = runner(cmd, timeout=6)
    if mtu_probe_succeeded(output):
        return True, "ok"
    text = (output or "").lower()
    if any(hint in text for hint in _FRAGMENT_HINTS):
        return False, "fragmentou"
    return False, "sem-resposta"


def mtu_probe(host: str, payload: int, runner=run) -> bool:
    return mtu_probe_detail(host, payload, runner)[0]


def find_max_payload(probe, lo: int = 576, hi: int = 1472,
                     should_cancel=None) -> int | None:
    """Busca binária do maior payload (bytes) aceito sem fragmentação.

    `probe(payload) -> bool`. Retorna None se nem `lo` passa (host não
    responde a ICMP ou caminho muito restrito) ou se cancelado.
    """
    def cancelled() -> bool:
        return bool(should_cancel and should_cancel())

    if cancelled() or not probe(lo):
        return None
    if cancelled():
        return None
    if probe(hi):
        return hi
    # invariante: lo passa, hi não passa
    while hi - lo > 1:
        if cancelled():
            return None
        mid = (lo + hi) // 2
        if probe(mid):
            lo = mid
        else:
            hi = mid
    return lo


def mtu_test(host: str = "1.1.1.1", runner=run, on_event=None,
             cancel_event=None) -> dict:
    """Descobre o MTU do caminho. Somente diagnóstico: NÃO altera nada.

    on_event(linha) recebe cada tamanho testado ao vivo (v0.5.2);
    cancel_event interrompe entre probes. Cada probe tem timeout
    proprio (ping -w 2000 + teto de 6s no runner).
    """
    host = (host or "").strip() or "1.1.1.1"
    tested = {"n": 0}

    def probe(payload: int) -> bool:
        tested["n"] += 1
        ok, reason = mtu_probe_detail(host, payload, runner)
        if on_event is not None:
            verdict = {"ok": "passou sem fragmentar ✓",
                       "fragmentou": "precisaria fragmentar ✗",
                       "sem-resposta": "sem resposta ✗"}[reason]
            on_event(f"[{tested['n']}] payload {payload} bytes "
                     f"(MTU {payload + 28}): {verdict}")
        return ok

    def should_cancel() -> bool:
        return bool(cancel_event is not None and cancel_event.is_set())

    payload = find_max_payload(probe, should_cancel=should_cancel)
    if payload is None:
        if should_cancel():
            return {"host": host, "ok": False, "cancelado": True,
                    "interpretacao": ["Teste de MTU cancelado. "
                                      "Nada foi alterado no seu PC."]}
        return {"host": host, "ok": False, "cancelado": False,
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
    return {"host": host, "ok": True, "cancelado": False,
            "payload_max": payload,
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
        "No jogo: Reflex/low latency em 'Ativado' e depois teste o modo reforçado no benchmark.",
        "No jogo: V-Sync desligado; se usar G-Sync/FreeSync, teste com cap de FPS um pouco abaixo do Hz.",
        "Mouse: polling rate de 1000 Hz (ou mais, se o sensor aguentar sem instabilidade).",
        "Meça frametime/1% low (CapFrameX/PresentMon), não só FPS médio.",
    ]
    return recs


# Funções da página Input Lag: os MESMOS tweaks das outras páginas
# (estado único, toggle sincronizado), só reunidos pelo efeito em latência.
INPUT_LAG_TWEAK_IDS = ("game_dvr_off", "mouse_accel_off",
                       "usb_selective_suspend_off")

# Margem ESTIMADA (ms) que cada otimização pendente pode custar. São valores
# conservadores de modelo para o gráfico — não são medição. A aceleração do
# mouse não entra: ela afeta consistência da mira, não latência.
INPUT_LAG_MARGIN_MS = {
    "game_dvr_off": 0.5,            # gravação em fundo disputando CPU/GPU
    "usb_selective_suspend_off": 0.2,
    "power_plan": 0.3,              # CPU em economia de energia
}

INPUT_LAG_EFFECTS = {
    "game_dvr_off": "Sem gravação em segundo plano disputando CPU/GPU: "
                    "menos fila e menos stutter no quadro.",
    "mouse_accel_off": "Mira 1:1 e previsível. Não muda a latência em ms, "
                       "mas tira a sensação de atraso na mira.",
    "usb_selective_suspend_off": "Mouse/teclado USB nunca dormem por "
                                 "economia de energia. Experimental, "
                                 "exige permissão do Windows e reinício.",
    "power_plan": "CPU sem economia de energia: quadro mais consistente, "
                  "menos variação de frametime.",
}

INPUT_LAG_ITEM_TITLES = {
    "game_dvr_off": "Game DVR (gravação em fundo) desligado",
    "mouse_accel_off": "Aceleração do mouse desligada",
    "usb_selective_suspend_off": "Suspensão seletiva de USB desligada",
    "power_plan": "Plano de energia: Desempenho Máximo",
}


def format_ms(value: float | None) -> str:
    """ms com vírgula decimal (pt-BR), ex.: 4,17 ms."""
    if value is None:
        return "?"
    return f"{value:.2f}".replace(".", ",") + " ms"


def _clamp_number(value: Any, default: float, low: float,
                  high: float) -> float:
    try:
        number = float(str(value).replace(",", "."))
    except (TypeError, ValueError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return max(low, min(high, number))


def latency_estimate(hz: int | None, hz_max: int | None = None,
                     fps: float | None = None,
                     polling_hz: float = 1000,
                     states: dict[str, bool | None] | None = None) -> dict:
    """Orçamento ESTIMADO de latência mouse -> jogo -> monitor (ms).

    Não é medição: input lag de ponta a ponta (clique->pixel) só se mede
    com hardware (ex.: LDAT, câmera de alta velocidade). O modelo soma:
    - mouse: espera média de meio intervalo de polling (500/polling_hz);
    - jogo: 1,5 quadro no FPS informado (amostragem média de meio quadro
      + 1 quadro de renderização/fila);
    - monitor: espera média de meio quadro no Hz atual (500/hz);
    - margem das otimizações pendentes (INPUT_LAG_MARGIN_MS).
    "Com recomendações": polling >= 1000 Hz, monitor no Hz máximo
    detectado e margem zerada. O FPS não muda (não prometemos ganho).
    """
    states = states or {}
    if not hz or hz <= 0:
        return {"disponivel": False, "etapas": [], "total_atual_ms": None,
                "total_recomendado_ms": None, "diferenca_ms": None,
                "aviso": "Hz do monitor não detectado — sem estimativa."}
    fps_used = _clamp_number(fps, float(hz), 30, 1000) if fps else float(hz)
    polling_used = _clamp_number(polling_hz, 1000, 125, 8000)
    hz_rec = max(int(hz), int(hz_max)) if hz_max else int(hz)
    margin = sum(ms for tweak_id, ms in INPUT_LAG_MARGIN_MS.items()
                 if states.get(tweak_id) is not True)
    etapas = [
        {"id": "mouse", "rotulo": "Mouse (polling)",
         "atual_ms": round(500 / polling_used, 2),
         "recomendado_ms": round(500 / max(polling_used, 1000), 2)},
        {"id": "jogo", "rotulo": "Jogo (quadro/render)",
         "atual_ms": round(1.5 * 1000 / fps_used, 2),
         "recomendado_ms": round(1.5 * 1000 / fps_used, 2)},
        {"id": "monitor", "rotulo": "Monitor (espera do quadro)",
         "atual_ms": round(500 / hz, 2),
         "recomendado_ms": round(500 / hz_rec, 2)},
        {"id": "margem", "rotulo": "Margem das otimizações pendentes",
         "atual_ms": round(margin, 2), "recomendado_ms": 0.0},
    ]
    total_atual = round(sum(e["atual_ms"] for e in etapas), 2)
    total_rec = round(sum(e["recomendado_ms"] for e in etapas), 2)
    return {
        "disponivel": True, "etapas": etapas,
        "total_atual_ms": total_atual,
        "total_recomendado_ms": total_rec,
        "diferenca_ms": round(total_atual - total_rec, 2),
        "hz": int(hz), "hz_recomendado": hz_rec,
        "fps_usado": fps_used, "polling_usado": polling_used,
        "aviso": "Estimativa — medição real exige hardware (ex.: LDAT).",
    }


def latency_chart_layout(estimate: dict, max_width: float) -> dict:
    """Geometria das barras empilhadas (atual x recomendado), testável."""
    if not estimate.get("disponivel") or max_width <= 0:
        return {"atual": [], "recomendado": [], "escala_ms": None}
    escala = max(estimate["total_atual_ms"],
                 estimate["total_recomendado_ms"], 0.01)
    layout: dict[str, Any] = {"escala_ms": escala}
    for key, field in (("atual", "atual_ms"),
                       ("recomendado", "recomendado_ms")):
        segments, x = [], 0.0
        for etapa in estimate["etapas"]:
            width = max_width * etapa[field] / escala
            segments.append({"id": etapa["id"], "rotulo": etapa["rotulo"],
                             "ms": etapa[field], "x": round(x, 1),
                             "largura": round(width, 1)})
            x += width
        layout[key] = segments
    return layout


def input_lag_items(states: dict[str, bool | None], hz: int | None,
                    hz_max: int | None) -> list[dict]:
    """Itens ✓/✗/? que afetam a latência (mesmo estado dos toggles)."""
    items: list[dict] = []
    if hz and hz_max:
        items.append({"id": "monitor_hz_max",
                      "titulo": f"Monitor no Hz máximo ({hz} de {hz_max} Hz)",
                      "status": _check_status(hz >= hz_max)})
    else:
        items.append({"id": "monitor_hz_max",
                      "titulo": "Monitor no Hz máximo detectado",
                      "status": "unknown"})
    for tweak_id in (*INPUT_LAG_TWEAK_IDS, "power_plan"):
        items.append({"id": tweak_id,
                      "titulo": INPUT_LAG_ITEM_TITLES[tweak_id],
                      "status": _check_status(states.get(tweak_id))})
    return items


def input_lag_clean_recommendations(data: dict) -> list[str]:
    """No máximo 3 recomendações práticas, sem textão técnico."""
    recs: list[str] = []
    hz, hz_max = data.get("monitor_hz"), data.get("monitor_hz_maximo")
    if hz and hz_max and hz < hz_max:
        recs.append(f"Suba o monitor para {hz_max} Hz em Configurações > "
                    "Tela > Taxa de atualização.")
    recs.append("No jogo, Reflex/low latency em \"Ativado\" (depois "
                "teste o modo reforçado) e V-Sync desligado; com "
                "G-Sync/FreeSync, limite o FPS um pouco abaixo do Hz.")
    if _clamp_number(data.get("polling_hz"), 1000, 125, 8000) < 1000:
        recs.append("Polling do mouse em 1000 Hz ou mais no software "
                    "do mouse — e, se der, cabo no lugar do Wi-Fi.")
    else:
        recs.append("Polling do mouse em 1000 Hz+ já está bom; se der, "
                    "use cabo no lugar do Wi-Fi.")
    return recs[:3]


def format_latency_report(data: dict) -> str:
    """Relatório limpo para o cliente: só o que é útil, sem textão."""
    hz = data.get("monitor_hz")
    estimate = data.get("estimativa") or latency_estimate(
        hz, data.get("monitor_hz_maximo"), data.get("fps"),
        data.get("polling_hz") or 1000, data.get("estados"))
    lines = ["Input Lag — resumo"]
    if hz:
        lines.append(f"Monitor: {hz} Hz ({format_ms(1000 / hz)} por quadro)")
    else:
        lines.append("Monitor: Hz não detectado")
    if estimate.get("disponivel"):
        lines.append(
            f"Estimativa atual: ~{format_ms(estimate['total_atual_ms'])}"
            f"  ·  com recomendações: "
            f"~{format_ms(estimate['total_recomendado_ms'])}")
        lines.append("(estimativa mouse → jogo → monitor; medição real "
                     "exige hardware, ex.: LDAT)")
    lines.append("")
    symbols = {"ok": "✓", "off": "✗", "unknown": "?"}
    for item in input_lag_items(data.get("estados") or {}, hz,
                                data.get("monitor_hz_maximo")):
        lines.append(f"{symbols[item['status']]}  {item['titulo']}")
    lines.append("")
    lines.append("Recomendações:")
    lines += [f"•  {rec}" for rec in input_lag_clean_recommendations(data)]
    return "\n".join(lines)


def input_lag_states() -> dict[str, bool | None]:
    """Estado real das funções de latência (None = não detectável aqui)."""
    states: dict[str, bool | None] = {tid: None
                                      for tid in INPUT_LAG_TWEAK_IDS}
    if IS_WINDOWS:
        for tweak in all_tweaks():
            if tweak.id in states:
                states[tweak.id] = tweak_is_active(tweak)
        states["power_plan"] = power_plan_is_active()
    else:
        states["power_plan"] = None
    return states


def input_lag_data(fps: float | None = None, polling_hz: float = 1000,
                   states: dict[str, bool | None] | None = None,
                   monitor: dict | None = None) -> dict:
    monitor = monitor if monitor is not None else monitor_modes()
    states = states if states is not None else input_lag_states()
    data: dict[str, Any] = {
        "monitor_hz": monitor.get("hz_atual"),
        "monitor_hz_maximo": monitor.get("hz_maximo"),
        "fps": fps, "polling_hz": polling_hz, "estados": states,
    }
    data["estimativa"] = latency_estimate(
        data["monitor_hz"], data["monitor_hz_maximo"], fps, polling_hz,
        states)
    data["itens"] = input_lag_items(states, data["monitor_hz"],
                                    data["monitor_hz_maximo"])
    data["recomendacoes"] = input_lag_clean_recommendations(data)
    data["relatorio"] = format_latency_report(data)
    return data


def input_lag_report(fps: float | None = None,
                     polling_hz: float = 1000) -> dict:
    data = input_lag_data(fps=fps, polling_hz=polling_hz)
    hz = data["monitor_hz"]
    data["ms_por_quadro_no_hz_atual"] = round(1000 / hz, 2) if hz else None
    return data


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
    if not re.fullmatch(r"\d+(\.\d+){1,3}", version) \
            or not url.startswith("https://"):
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


def update_decision(manifest: dict, current: str = VERSION,
                    dismissed_version: str = "") -> dict:
    """Decisão pura do aviso de update (banner na tela inicial).

    Mostra o banner só se há versão mais nova E o usuário não dispensou
    exatamente essa versão ("Depois" vale para aquela versão; a próxima
    volta a avisar)."""
    version = str((manifest or {}).get("version", "")).strip()
    available = bool(version) and is_newer(version, current)
    dismissed = bool(version) and version == str(dismissed_version or "").strip()
    return {"versao_disponivel": version,
            "atualizacao_disponivel": available,
            "dispensada": dismissed,
            "mostrar_banner": available and not dismissed}


def dismissed_update_version() -> str:
    return str(_load_preferences().get("update_dispensado_versao") or "")


def dismiss_update_version(version: str) -> None:
    """'Depois' no banner: não avisa de novo para esta versão."""
    update_preferences(
        lambda data: data.__setitem__(
            "update_dispensado_versao", str(version)))
    log_event("UPDATE_DISPENSADO", f"v{version}")


def update_failure_flag() -> Path:
    return app_data_dir() / "update-falhou.txt"


def consume_update_failure() -> str:
    """Mensagem de falha da troca anterior (helper), uma única vez."""
    flag = update_failure_flag()
    try:
        message = flag.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    try:
        flag.unlink(missing_ok=True)
    except OSError:
        pass
    return message


def _ps_quote(value: Any) -> str:
    """Aspas simples do PowerShell (caminho com espaços/aspas seguro)."""
    return "'" + str(value).replace("'", "''") + "'"


def build_update_helper_script(current_exe: Path, new_exe: Path, pid: int,
                               log_path: Path, failure_flag: Path,
                               version: str = "") -> str:
    """Script PowerShell destacado que faz a troca do executável.

    Correção do bug da v0.5.1→0.5.3: o .bat antigo esperava só 2s,
    copiava por cima do .exe ainda em uso (falha silenciosa com >nul,
    sem checar erro) e relançava o executável antigo — resultado: duas
    instâncias abertas, ambas na versão velha, e o app nunca fechava.

    Este helper: espera o PID atual encerrar de verdade (timeout
    generoso), move o atual para .bak, move o .new para o lugar (com
    retries), relança o novo e se encerra. Se qualquer passo falhar,
    restaura o .bak, relança a versão anterior e deixa um aviso para
    a próxima abertura. Cada passo vai para o log.
    """
    process_name = Path(current_exe).stem
    lines = [
        "# GS Boost — helper de atualização (gerado automaticamente)",
        "$ErrorActionPreference = 'Continue'",
        f"$Current = {_ps_quote(current_exe)}",
        f"$New = {_ps_quote(new_exe)}",
        f"$Bak = {_ps_quote(str(update_backup_path(current_exe)))}",
        f"$Log = {_ps_quote(log_path)}",
        f"$Flag = {_ps_quote(failure_flag)}",
        f"$TargetPid = {int(pid)}",
        f"$ProcessName = {_ps_quote(process_name)}",
        f"$Version = {_ps_quote(version)}",
        "function Write-UpdateLog($msg) {",
        "  $stamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'",
        "  try { Add-Content -LiteralPath $Log -Encoding UTF8 "
        "-Value \"[$stamp] UPDATE_HELPER :: $msg\" } catch {}",
        "}",
        "function Move-WithRetry($src, $dst) {",
        "  for ($i = 0; $i -lt 240; $i++) {",
        "    try { Move-Item -LiteralPath $src -Destination $dst -Force "
        "-ErrorAction Stop; return $true }",
        "    catch { Start-Sleep -Milliseconds 500 }",
        "  }",
        "  return $false",
        "}",
        "Write-UpdateLog \"inicio: aguardando PID $TargetPid encerrar "
        "(alvo v$Version)\"",
        "$deadline = (Get-Date).AddSeconds(120)",
        "$oldGone = $false",
        "while ((Get-Date) -lt $deadline) {",
        "  $proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue",
        "  if (-not $proc -or $proc.ProcessName -ne $ProcessName) "
        "{ $oldGone = $true; break }",
        "  Start-Sleep -Milliseconds 250",
        "}",
        "if (-not $oldGone) {",
        "  Write-UpdateLog 'timeout: processo antigo nao encerrou; "
        "troca cancelada sem abrir segunda instancia'",
        "  try { Set-Content -LiteralPath $Flag -Encoding UTF8 -Value "
        "('A atualização não foi aplicada porque o GS Boost não fechou "
        "a tempo. Feche o programa e tente atualizar de novo.') } catch {}",
        "  exit 1",
        "}",
        "Write-UpdateLog 'processo antigo encerrado; iniciando troca'",
        "$swapped = $false",
        "try { if (Test-Path -LiteralPath $Bak) "
        "{ Remove-Item -LiteralPath $Bak -Force -ErrorAction Stop } } "
        "catch { Write-UpdateLog \"aviso: nao removeu .bak antigo: $_\" }",
        "if (Move-WithRetry $Current $Bak) {",
        "  Write-UpdateLog 'atual movido para .bak'",
        "  if (Move-WithRetry $New $Current) {",
        "    $swapped = $true",
        "    Write-UpdateLog 'novo executavel no lugar'",
        "  } else {",
        "    Write-UpdateLog 'falha ao mover o novo; restaurando .bak'",
        "    if (Move-WithRetry $Bak $Current) "
        "{ Write-UpdateLog '.bak restaurado' }",
        "  }",
        "} else {",
        "  Write-UpdateLog 'falha ao mover o atual para .bak'",
        "}",
        "if (-not $swapped) {",
        "  try { Set-Content -LiteralPath $Flag -Encoding UTF8 -Value "
        "('A atualização falhou ao trocar o executável e a versão "
        "anterior foi restaurada. Tente de novo; se persistir, baixe o "
        "GSBoost.exe da página de releases.') } catch {}",
        "}",
        "try {",
        "  Start-Process -FilePath $Current -WorkingDirectory "
        "(Split-Path -Parent $Current)",
        "  Write-UpdateLog 'executavel relancado'",
        "} catch {",
        "  Write-UpdateLog \"falha ao relancar: $_\"",
        "}",
        "try { Remove-Item -LiteralPath $PSCommandPath -Force } catch {}",
    ]
    return "\r\n".join(lines) + "\r\n"


def move_with_retry(src: Path, dst: Path, attempts: int = 240,
                    delay: float = 0.5, sleep: Any = time.sleep,
                    log: Any = None) -> bool:
    """Move com retries longos (até ~2 min): cobre o bootloader pai do
    PyInstaller onefile ainda segurando o .exe, o Defender escaneando o
    arquivo novo e a sincronização do OneDrive travando o Desktop."""
    if not Path(src).exists():
        if log is not None:
            log(f"origem inexistente, sem retry: {src}")
        return False
    last_exc: OSError | None = None
    for attempt in range(max(1, attempts)):
        try:
            Path(src).replace(dst)
            if attempt and log is not None:
                log(f"moveu {src} -> {dst} na tentativa {attempt + 1}")
            return True
        except OSError as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                sleep(delay)
    if log is not None:
        log(f"falha ao mover {src} -> {dst} após {attempts} "
            f"tentativas: {last_exc}")
    return False


def update_backup_path(current_exe: Path) -> Path:
    """Backup da versão anterior na pasta de dados, nunca ao lado do
    executável (nada de .bak estranho no Desktop do cliente)."""
    return app_data_dir() / "updates" / (Path(current_exe).name + ".bak")


def perform_update_swap(current_exe: Path, new_exe: Path,
                        log: Any = None, attempts: int = 240,
                        sleep: Any = time.sleep) -> bool:
    """Sequência de troca do executável, executável/testável.

    atual -> backup (pasta de dados), novo -> atual; se o segundo
    passo falhar, restaura o backup."""
    current_exe, new_exe = Path(current_exe), Path(new_exe)
    bak = update_backup_path(current_exe)
    bak.parent.mkdir(parents=True, exist_ok=True)

    def note(message: str) -> None:
        if log is not None:
            log(message)

    try:
        bak.unlink(missing_ok=True)
    except OSError as exc:
        note(f"aviso: não removeu .bak antigo: {exc}")
    if not move_with_retry(current_exe, bak, attempts, sleep=sleep,
                           log=note):
        note("falha ao mover o atual para .bak")
        return False
    note("atual movido para .bak")
    if not move_with_retry(new_exe, current_exe, attempts, sleep=sleep,
                           log=note):
        note("falha ao mover o novo; restaurando .bak")
        if move_with_retry(bak, current_exe, attempts, sleep=sleep,
                           log=note):
            note(".bak restaurado")
        else:
            note("FALHA ao restaurar .bak — executável ficou em "
                 f"{bak}")
        return False
    note("novo executável no lugar")
    return True


# Flags de criação para o aplicador destacado. NUNCA DETACHED_PROCESS
# para PowerShell: sem console nenhum, o Windows PowerShell 5.1 sai com
# código 0 ANTES de ler o -File (foi o bug real da v0.5.4→0.5.5: o
# helper .ps1 nunca executou nem logou, o app fechou e não reabriu).
# CREATE_NO_WINDOW dá um console oculto funcional; CREATE_NEW_PROCESS_
# GROUP separa do grupo do pai; CREATE_BREAKAWAY_FROM_JOB escapa de job
# object do pai (se houver) para não morrer junto com ele.
CREATE_BREAKAWAY_FROM_JOB = 0x01000000


def detached_creationflags(breakaway: bool = True) -> int:
    flags = (getattr(subprocess, "CREATE_NO_WINDOW", CREATE_NO_WINDOW)
             | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP",
                       0x00000200))
    if breakaway:
        flags |= CREATE_BREAKAWAY_FROM_JOB
    return flags


def popen_detached(cmd: list[str], cwd: str | None = None) -> Any:
    """Dispara processo destacado que sobrevive ao fechamento do pai.

    Tenta com BREAKAWAY_FROM_JOB; se o job do pai não permitir
    breakaway (CreateProcess falha), tenta de novo sem ele."""
    kwargs: dict[str, Any] = {
        "close_fds": True,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if cwd:
        kwargs["cwd"] = cwd
    if not IS_WINDOWS:
        kwargs["start_new_session"] = True
        return subprocess.Popen(cmd, **kwargs)
    startupinfo = hidden_subprocess_kwargs().get("startupinfo")
    if startupinfo is not None:
        kwargs["startupinfo"] = startupinfo
    try:
        return subprocess.Popen(
            cmd, creationflags=detached_creationflags(True), **kwargs)
    except OSError:
        return subprocess.Popen(
            cmd, creationflags=detached_creationflags(False), **kwargs)


def pid_alive(pid: int) -> bool:
    """True se o PID ainda existe (Windows via OpenProcess)."""
    if pid <= 0:
        return False
    if IS_WINDOWS:
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
            handle = kernel32.OpenProcess(0x00100000 | 0x1000, False, pid)
            if not handle:
                return False
            try:
                # WAIT_TIMEOUT (0x102) = ainda rodando
                return kernel32.WaitForSingleObject(handle, 0) == 0x102
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def wait_for_pid_exit(pid: int, timeout: float = 120.0,
                      alive: Any = pid_alive,
                      sleep: Any = time.sleep,
                      clock: Any = time.monotonic) -> bool:
    """Espera o PID encerrar de verdade; False se estourar o timeout."""
    deadline = clock() + timeout
    while alive(pid):
        if clock() >= deadline:
            return False
        sleep(0.25)
    return True


def build_apply_update_command(updater_exe: Path, current_exe: Path,
                               new_exe: Path, pid: int,
                               version: str = "") -> list[str]:
    return [str(updater_exe), "--apply-update", str(current_exe),
            str(new_exe), str(int(pid)), str(version)]


def relaunch_exe(exe: Path) -> bool:
    """Relança o executável (novo ou restaurado), destacado."""
    try:
        popen_detached([str(exe)], cwd=str(Path(exe).parent))
        log_update(f"executável relançado: {exe}")
        return True
    except OSError as exc:
        log_update(f"FALHA ao relançar {exe}: {exc!r}")
        return False


def apply_update(current_exe: Path, new_exe: Path, pid: int,
                 version: str = "") -> int:
    """Aplicador da atualização (rodado pelo exe NOVO, --apply-update).

    Sem PowerShell no caminho: espera o app antigo encerrar, troca o
    executável com retries longos (OneDrive/Defender/bootloader),
    relança — inclusive em rollback — e loga cada passo em
    update.log. Retorna 0 se a nova versão ficou no lugar."""
    current_exe, new_exe = Path(current_exe), Path(new_exe)
    log_update(f"aplicador iniciado: aguardando PID {pid} encerrar "
               f"(alvo v{version}, atual={current_exe}, novo={new_exe})")
    if not wait_for_pid_exit(pid):
        log_update("timeout: processo antigo não encerrou; troca "
                   "cancelada sem abrir segunda instância")
        try:
            update_failure_flag().write_text(
                "A atualização não foi aplicada porque o GS Boost não "
                "fechou a tempo. Feche o programa e tente atualizar "
                "de novo.", encoding="utf-8")
        except OSError:
            pass
        return 1
    log_update("processo antigo encerrado; iniciando troca")
    swapped = perform_update_swap(current_exe, new_exe, log=log_update)
    if not swapped:
        try:
            update_failure_flag().write_text(
                "A atualização falhou ao trocar o executável e a "
                "versão anterior foi restaurada. Tente de novo; se "
                "persistir, baixe o GSBoost.exe da página de "
                "releases.", encoding="utf-8")
        except OSError:
            pass
    # relançamento garantido: novo se trocou, anterior se restaurou
    if current_exe.exists():
        relaunch_exe(current_exe)
    else:
        bak = update_backup_path(current_exe)
        log_update(f"executável ausente após a troca; tentando {bak}")
        if bak.exists():
            relaunch_exe(bak)
    log_update(f"aplicador concluído: swapped={swapped}")
    return 0 if swapped else 1


def prune_update_artifacts(updates_dir: Path,
                           keep: Path | None = None) -> int:
    """Apaga aplicadores/downloads de versões antigas em updates/.

    Cada atualização deixava um GSBoost-updater-<versão>.exe (~11 MB)
    para trás; sem poda, a pasta cresce a cada versão. Retorna
    quantos arquivos saíram (o em uso pode estar travado: ignora).
    """
    removed = 0
    try:
        items = list(Path(updates_dir).glob(f"{EXE_NAME}-*.exe*"))
    except OSError:
        return 0
    for item in items:
        if keep is not None and item == Path(keep):
            continue
        try:
            item.unlink()
            removed += 1
        except OSError:
            continue
    return removed


def launch_update_helper(current_exe: Path, new_exe: Path, version: str,
                         pid: int | None = None) -> Path:
    """Dispara o aplicador destacado (sobrevive ao fechamento do app).

    Caminho principal SEM PowerShell: copia o exe novo para
    updates/GSBoost-updater.exe e o roda com --apply-update — ele
    espera este PID fechar, troca o executável e relança. (O helper
    .ps1 anterior nunca executou no Windows real: lançado com
    DETACHED_PROCESS, o PowerShell 5.1 sem console sai antes de ler
    o -File, mesmo com -ExecutionPolicy Bypass.)

    Se copiar/disparar o aplicador falhar, cai para o script
    PowerShell — agora com CREATE_NO_WINDOW (console oculto
    funcional), nunca DETACHED_PROCESS."""
    updates_dir = app_data_dir() / "updates"
    updates_dir.mkdir(parents=True, exist_ok=True)
    target_pid = pid or os.getpid()
    updater = updates_dir / f"{EXE_NAME}-updater-{version}.exe"
    prune_update_artifacts(updates_dir, keep=updater)
    try:
        shutil.copyfile(new_exe, updater)
        popen_detached(build_apply_update_command(
            updater, current_exe, new_exe, target_pid, version))
        log_event("UPDATE_APLICANDO",
                  f"v{version} aplicador={updater} pid={target_pid}")
        log_update(f"aplicador disparado: {updater} "
                   f"(aguardando PID {target_pid})")
        return updater
    except OSError as exc:
        log_update(f"aplicador exe falhou ({exc!r}); usando "
                   "PowerShell como reserva")
    script = updates_dir / "aplicar-atualizacao.ps1"
    script.write_text(
        build_update_helper_script(current_exe, new_exe,
                                   target_pid, update_log_file(),
                                   update_failure_flag(), version),
        encoding="utf-8-sig")  # BOM: PowerShell lê acentos sem garble
    popen_detached(
        ["powershell", "-NoProfile", "-WindowStyle", "Hidden",
         "-ExecutionPolicy", "Bypass", "-File", str(script)])
    log_event("UPDATE_APLICANDO",
              f"v{version} helper={script} pid={target_pid}")
    return script


def prepare_update(url: str | None = None, progress_cb: Any = None,
                   current_exe: Path | None = None,
                   frozen: bool | None = None) -> dict:
    """Baixa a nova versão e confere o SHA256, sem trocar nada ainda.

    No .exe compilado, o download vai para ``GSBoost.exe.new`` ao lado
    do executável atual (mesma pasta = troca por rename, sem copiar
    entre volumes); se a pasta não for gravável, cai para a pasta de
    dados. Retorna dict com status:
    up_to_date | refused | downloaded (script) | ready (troca pronta).
    """
    manifest = fetch_manifest(url)
    version = manifest["version"]
    if not is_newer(version):
        return {"status": "up_to_date", "version": version,
                "message": f"Você já está na versão mais recente ({VERSION})."}
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))
    exe_path = Path(current_exe) if current_exe else Path(sys.executable)
    if IS_WINDOWS and frozen:
        dest = Path(str(exe_path) + ".new")
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            probe = dest.with_suffix(dest.suffix + ".probe")
            probe.write_bytes(b"")
            probe.unlink(missing_ok=True)
        except OSError:
            dest_dir = app_data_dir() / "updates"
            dest_dir.mkdir(parents=True, exist_ok=True)
            dest = dest_dir / f"{EXE_NAME}-{version}.exe.new"
            log_event("UPDATE_AVISO",
                      "pasta do exe sem escrita; download em " + str(dest))
    else:
        dest_dir = app_data_dir() / "updates"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest = dest_dir / f"{EXE_NAME}-{version}.exe"
        prune_update_artifacts(dest_dir, keep=dest)
    request = urllib.request.Request(
        manifest["url"], headers={"User-Agent": f"{APP_NAME}/{VERSION}"})
    downloaded = 0
    with urllib.request.urlopen(request, timeout=120) as response, \
            dest.open("wb") as fh:
        total = int(response.headers.get("Content-Length") or 0) or None
        while True:
            chunk = response.read(1024 * 256)
            if not chunk:
                break
            fh.write(chunk)
            downloaded += len(chunk)
            if progress_cb is not None:
                progress_cb(downloaded, total)
    if sha256_of(dest) != manifest["sha256"]:
        dest.unlink(missing_ok=True)
        log_event("UPDATE_RECUSADO", f"sha256 divergente v{version}")
        return {"status": "refused", "version": version,
                "message": "Download recusado: o SHA256 não confere. "
                           "Nada foi instalado."}
    log_event("UPDATE_BAIXADO", f"v{version} sha256 ok -> {dest}")
    if not (IS_WINDOWS and frozen):
        return {"status": "downloaded", "version": version,
                "new_path": str(dest),
                "message": f"Nova versão {version} baixada e verificada "
                           f"em {dest}. Como você está rodando pelo "
                           "script Python, a troca automática só "
                           "acontece na versão .exe compilada."}
    return {"status": "ready", "version": version,
            "new_path": str(dest), "current_exe": str(exe_path),
            "message": f"Atualização {version} verificada. O app vai "
                       "fechar, trocar o executável (guardando .bak da "
                       "versão atual) e reabrir já atualizado."}


def start_update(url: str | None = None, progress_cb: Any = None) -> dict:
    """Prepara e, se a troca estiver pronta, dispara o helper.

    Quem chama (GUI/CLI) deve encerrar o processo logo em seguida: o
    helper espera este PID fechar para trocar o executável e relançar.
    """
    result = prepare_update(url=url, progress_cb=progress_cb)
    if result["status"] == "ready":
        launch_update_helper(Path(result["current_exe"]),
                             Path(result["new_path"]),
                             result["version"])
        result["status"] = "applying"
    return result


def download_update(url: str | None = None) -> str:
    """Compat. CLI: baixa, confere o SHA256 e agenda a troca do .exe.

    Em modo script (.py) apenas baixa e informa o caminho — não substitui
    nada. No .exe, o helper espera este processo encerrar (o CLI sai
    logo depois) para trocar e relançar."""
    return start_update(url=url)["message"]


# ---------------------------------------------------------------------------
# Instância única: nunca dois GS Boost abertos ao mesmo tempo (o bug do
# update deixava duas janelas na versão antiga). Mutex nomeado no
# Windows, segurado pelo processo inteiro; a segunda abertura foca a
# janela existente e sai. O relançamento pós-update não é bloqueado:
# o helper só relança depois que o PID antigo encerrou (mutex livre).
# ---------------------------------------------------------------------------

SINGLE_INSTANCE_MUTEX = "Local\\GSBoost.SingleInstance"
_single_instance_handle: Any = None


def acquire_single_instance() -> bool:
    """True se esta é a única instância (ou fora do Windows)."""
    global _single_instance_handle
    if not IS_WINDOWS:
        return True
    if _single_instance_handle is not None:
        return True
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.CreateMutexW(None, False, SINGLE_INSTANCE_MUTEX)
        already = kernel32.GetLastError() == 183  # ERROR_ALREADY_EXISTS
        if not handle:
            return True  # sem mutex, melhor abrir do que travar o usuário
        if already:
            kernel32.CloseHandle(handle)
            return False
        _single_instance_handle = handle
        return True
    except Exception:
        return True


def focus_existing_window() -> bool:
    """Traz a janela do GS Boost já aberto para a frente (best-effort)."""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.windll.user32  # type: ignore[attr-defined]
        found: list[int] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def _enum(hwnd, _lparam):
            length = user32.GetWindowTextLengthW(hwnd)
            if length:
                buffer = ctypes.create_unicode_buffer(length + 1)
                user32.GetWindowTextW(hwnd, buffer, length + 1)
                if buffer.value.startswith(APP_NAME):
                    found.append(hwnd)
                    return False
            return True

        user32.EnumWindows(_enum, 0)
        if not found:
            return False
        hwnd = found[0]
        user32.ShowWindow(hwnd, 9)  # SW_RESTORE
        user32.SetForegroundWindow(hwnd)
        return True
    except Exception:
        return False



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
    if tweak.id == "sticky_filter_keys_off":
        # Detecção pelo bit que importa (HOTKEYACTIVE limpo nas três
        # Flags), não por igualdade exata: outros bits podem variar
        # conforme as preferências do usuário nas Configurações.
        return all(accessibility_hotkey_off(reg_read(rv))
                   for rv in tweak.values)
    if tweak.id in ("vrr_on", "gpu_preference_jogo"):
        key, wanted = (("VRROptimizeEnable", "1") if tweak.id == "vrr_on"
                       else ("GpuPreference", "2"))
        return all(semicolon_setting_value(reg_read(rv), key) == wanted
                   for rv in tweak.values)
    if tweak.id == "fullscreen_opt_off":
        return all(layers_has_flag(reg_read(rv), FULLSCREEN_FLAG)
                   for rv in tweak.values)
    return all(_values_equal(reg_read(rv), rv.value) for rv in tweak.values)


def is_ultimate_performance_output(output: str) -> bool:
    text = (output or "").lower()
    if ULTIMATE_PERFORMANCE_GUID in text:
        return True
    # "Alto desempenho" (High performance) NÃO é o Desempenho Máximo:
    # contar como ativo fazia o máxima performance pular o plano.
    # Nome normalizado: a saída do powercfg vem com o á quebrado
    # pela codificação do console (ver _normalize_plan_name).
    normalized = _normalize_plan_name(text)
    return any(name in normalized for name in ULTIMATE_PLAN_NAMES_NORM)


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


def _driver_date_iso(value: Any) -> str | None:
    """Data do driver (WMI '20240912000000.000000-180' ou ISO) -> AAAA-MM-DD."""
    text = str(value or "").strip()
    match = re.match(r"(\d{4})(\d{2})(\d{2})", text)
    if match:
        return "-".join(match.groups())
    match = re.match(r"(\d{4})-(\d{2})-(\d{2})", text)
    return "-".join(match.groups()) if match else None


def build_home_notices(info: dict, today: Any = None) -> list[str]:
    """Avisos gentis da Visão geral, a partir do diagnóstico real.

    Tom de dica, sem alarme: só entra o que foi detectado de verdade
    (sem dado = sem aviso). Lista vazia = PC bem configurado.
    """
    notices: list[str] = []
    ram_speed, ram_nominal = (info.get("ram_velocidade_mhz"),
                              info.get("ram_nominal_mhz"))
    if ram_speed and ram_nominal and ram_speed < ram_nominal - 1:
        notices.append(
            f"Dica: sua RAM está rodando a {ram_speed} MHz de "
            f"{ram_nominal} MHz nominais. Ativar o XMP/DOCP na BIOS "
            "costuma ser um ganho fácil de FPS.")
    hz, hz_max = info.get("monitor_hz"), info.get("monitor_hz_maximo")
    if hz and hz_max and hz < hz_max:
        notices.append(
            f"Dica: seu monitor está em {hz} Hz, mas suporta {hz_max} Hz. "
            "Ajuste em Configurações > Tela > Taxa de atualização.")
    if str(info.get("conexao") or "").startswith("Wi-Fi"):
        notices.append(
            "Dica: você está no Wi-Fi. Para jogar, o cabo de rede tende "
            "a ter menos jitter (variação de ping).")
    driver_date = _driver_date_iso(info.get("gpu_driver_data"))
    if driver_date:
        from datetime import date
        try:
            installed = date.fromisoformat(driver_date)
            reference = today or date.today()
            if (reference - installed).days > 180:
                notices.append(
                    "Dica: seu driver de vídeo é de "
                    f"{installed.strftime('%d/%m/%Y')}. Vale atualizar "
                    "no site/app da fabricante quando der.")
        except ValueError:
            pass
    return notices


def normalize_pc_info(raw: Any, monitor: dict | None = None,
                      conexao: str | None = None) -> dict:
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
    disk = hw.get("disk") if isinstance(hw.get("disk"), dict) else {}
    monitor = monitor or {}

    def _int(value: Any) -> int | None:
        try:
            return int(value) or None
        except (TypeError, ValueError):
            return None

    # Tipo da RAM pelo SMBIOSMemoryType (26=DDR4, 34=DDR5, 24=DDR3);
    # sem código conhecido, fica None (não chuta).
    ram_types = {20: "DDR", 21: "DDR2", 24: "DDR3", 26: "DDR4", 34: "DDR5"}
    ram_type = next((ram_types[_int(s.get("SMBIOSMemoryType"))]
                     for s in sticks
                     if _int(s.get("SMBIOSMemoryType")) in ram_types), None)
    # VRAM: registro (qwMemorySize, 64 bits) é confiável; AdapterRAM do
    # WMI é 32 bits e estoura em placas de 4 GB+ — só vale abaixo disso.
    vram_bytes = _int(hw.get("vram_bytes"))
    if not vram_bytes:
        adapter_ram = _int(gpu.get("AdapterRAM"))
        if adapter_ram and adapter_ram < 3 * 1024 ** 3:  # teto ~4 GB = overflow
            vram_bytes = adapter_ram
    # Tipo do disco do sistema: barramento NVMe manda; senão o MediaType.
    bus = str(disk.get("BusType") or "")
    media = str(disk.get("MediaType") or "")
    if "nvme" in bus.lower():
        disk_type = "NVMe"
    elif media.lower() in ("ssd", "hdd"):
        disk_type = media.upper()
    elif "ssd" in media.lower():
        disk_type = "SSD"
    else:
        disk_type = None
    total_bytes = sum(_int(s.get("Capacity")) or 0 for s in sticks)
    speeds = [_int(s.get("ConfiguredClockSpeed")) for s in sticks]
    nominal = [_int(s.get("Speed")) for s in sticks]
    return {
        "cpu": cpu.get("Name"),
        "cpu_nucleos": _int(cpu.get("NumberOfCores")),
        "cpu_threads": _int(cpu.get("NumberOfLogicalProcessors")),
        "gpu": gpu.get("Name"),
        "gpu_driver": gpu.get("DriverVersion"),
        "gpu_driver_data": _driver_date_iso(gpu.get("DriverDate")),
        "gpu_vram_gb": (round(vram_bytes / (1024 ** 3))
                        if vram_bytes else None),
        "ram_tipo": ram_type,
        "disco_modelo": (disk.get("FriendlyName") or disk.get("Model")
                         or None),
        "disco_tipo": disk_type,
        "disco_total_gb": (round(_int(disk.get("Size")) / (1024 ** 3))
                           if _int(disk.get("Size")) else None),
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
    }


def pc_info() -> dict:
    if not IS_WINDOWS:
        return normalize_pc_info({}, monitor_modes(), "Desconhecida")
    raw = powershell_json(
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 Name,NumberOfCores,NumberOfLogicalProcessors;"
        "$gpu=Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,DriverDate,AdapterRAM;"
        "$ram=Get-CimInstance Win32_PhysicalMemory | Select-Object Capacity,Speed,ConfiguredClockSpeed,SMBIOSMemoryType;"
        "$os=Get-CimInstance Win32_OperatingSystem | Select-Object Caption,BuildNumber;"
        "$board=Get-CimInstance Win32_BaseBoard | Select-Object Manufacturer,Product;"
        "$vram=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e968-e325-11ce-bfc1-08002be10318}\\0*' -Name 'HardwareInformation.qwMemorySize' -ErrorAction SilentlyContinue | ForEach-Object { $_." + "'HardwareInformation.qwMemorySize'" + " } | Measure-Object -Maximum).Maximum;"
        "$part=Get-Partition -DriveLetter $env:SystemDrive.TrimEnd(':') -ErrorAction SilentlyContinue;"
        "$pd=$null; if($part){$pd=Get-PhysicalDisk | Where-Object DeviceId -eq $part.DiskNumber | Select-Object -First 1 FriendlyName,MediaType,BusType,Size};"
        "[pscustomobject]@{cpu=$cpu;gpu=$gpu;ram=$ram;os=$os;board=$board;vram_bytes=$vram;disk=$pd} | ConvertTo-Json -Depth 4")
    info = normalize_pc_info(raw, monitor_modes(), detect_connection())
    gpu_live = query_nvidia_smi()
    if gpu_live.get("mem_total_mb"):
        info["gpu_vram_gb"] = round(gpu_live["mem_total_mb"] / 1024)
    return info


# ---------------------------------------------------------------------------
# Dashboard de hardware: uso ao vivo (CPU/GPU/memória/armazenamento)
# Fontes sem dependências e sem inventar: sem fonte confiável = None ("—").
# ---------------------------------------------------------------------------

def parse_nvidia_smi(text: str) -> dict:
    """CSV do nvidia-smi (util,temp,mem_used,mem_total em MiB).

    Com várias GPUs, fica a de maior VRAM (a dedicada). Campos "[N/A]"
    viram None. Sem linha válida, dict vazio.
    """
    best: dict = {}
    for line in (text or "").splitlines():
        parts = [part.strip() for part in line.split(",")]
        if len(parts) < 4:
            continue
        values: list[float | None] = []
        for part in parts[:4]:
            try:
                values.append(float(part))
            except ValueError:
                values.append(None)
        if values[3] is None and values[0] is None:
            continue
        candidate = {"util_pct": values[0], "temp_c": values[1],
                     "mem_used_mb": values[2], "mem_total_mb": values[3]}
        if (candidate["mem_total_mb"] or 0) >= (best.get("mem_total_mb") or 0):
            best = candidate
    return best


def query_nvidia_smi() -> dict:
    """Uso/temp/VRAM da GPU NVIDIA; {} quando não há nvidia-smi."""
    exe = shutil.which("nvidia-smi")
    if not exe:
        return {}
    out = run([exe, "--query-gpu=utilization.gpu,temperature.gpu,"
               "memory.used,memory.total",
               "--format=csv,noheader,nounits"], timeout=5)
    return parse_nvidia_smi(out)


def cpu_times() -> tuple[int, int] | None:
    """(total, ocioso) acumulados do sistema, para % por delta."""
    if IS_WINDOWS:
        try:
            import ctypes

            class FILETIME(ctypes.Structure):
                _fields_ = [("low", ctypes.c_ulong),
                            ("high", ctypes.c_ulong)]

            idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
            if not ctypes.windll.kernel32.GetSystemTimes(
                    ctypes.byref(idle), ctypes.byref(kernel),
                    ctypes.byref(user)):
                return None

            def value(ft) -> int:
                return (ft.high << 32) | ft.low

            # kernel já inclui o tempo ocioso
            return value(kernel) + value(user), value(idle)
        except Exception:
            return None
    try:  # Linux (dev/testes): /proc/stat
        fields = [int(x) for x in
                  Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        return sum(fields), fields[3] + (fields[4] if len(fields) > 4 else 0)
    except (OSError, ValueError, IndexError):
        return None


def cpu_percent(previous: tuple[int, int] | None,
                current: tuple[int, int] | None) -> float | None:
    """% de CPU entre duas amostras de cpu_times(); None sem delta."""
    if not previous or not current:
        return None
    total_delta = current[0] - previous[0]
    idle_delta = current[1] - previous[1]
    if total_delta <= 0:
        return None
    busy = 1.0 - (idle_delta / total_delta)
    return round(max(0.0, min(1.0, busy)) * 100, 1)


def memory_usage() -> dict:
    """Uso de RAM: {pct, usado_gb, total_gb} (None onde não detecta)."""
    if IS_WINDOWS:
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [("dwLength", ctypes.c_ulong),
                            ("dwMemoryLoad", ctypes.c_ulong),
                            ("ullTotalPhys", ctypes.c_ulonglong),
                            ("ullAvailPhys", ctypes.c_ulonglong),
                            ("ullTotalPageFile", ctypes.c_ulonglong),
                            ("ullAvailPageFile", ctypes.c_ulonglong),
                            ("ullTotalVirtual", ctypes.c_ulonglong),
                            ("ullAvailVirtual", ctypes.c_ulonglong),
                            ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]

            status = MEMORYSTATUSEX()
            status.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(
                    ctypes.byref(status)):
                total = status.ullTotalPhys / (1024 ** 3)
                used = total - status.ullAvailPhys / (1024 ** 3)
                return {"pct": float(status.dwMemoryLoad),
                        "usado_gb": round(used, 1),
                        "total_gb": round(total, 1)}
        except Exception:
            pass
        return {"pct": None, "usado_gb": None, "total_gb": None}
    try:  # Linux (dev/testes)
        data = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            key, _, rest = line.partition(":")
            data[key] = int(rest.split()[0])  # KiB
        total = data["MemTotal"] / (1024 ** 2)
        used = total - data.get("MemAvailable", 0) / (1024 ** 2)
        return {"pct": round(used / total * 100, 1) if total else None,
                "usado_gb": round(used, 1), "total_gb": round(total, 1)}
    except (OSError, ValueError, KeyError, IndexError):
        return {"pct": None, "usado_gb": None, "total_gb": None}


def disk_usage_info(path: str | None = None) -> dict:
    """Uso do disco do sistema: {pct, livre_gb, total_gb}."""
    target = path or (os.environ.get("SystemDrive", "C:") + "\\"
                      if IS_WINDOWS else "/")
    try:
        usage = shutil.disk_usage(target)
    except OSError:
        return {"pct": None, "livre_gb": None, "total_gb": None}
    return {"pct": round(usage.used / usage.total * 100, 1)
            if usage.total else None,
            "livre_gb": round(usage.free / (1024 ** 3)),
            "total_gb": round(usage.total / (1024 ** 3))}


_CPU_SAMPLE: dict[str, Any] = {"previous": None}


_CPU_TEMP_CACHE: dict[str, Any] = {"value": None, "at": 0.0}


def parse_cpu_temperature(raw: Any) -> float | None:
    """Maior temperatura de CPU de sensores LHM/OHM (lista de dicts)."""
    values = []
    rows = raw if isinstance(raw, list) else [raw] if raw else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name", "")).lower()
        sensor_type = str(row.get("SensorType", "")).lower()
        if sensor_type and sensor_type != "temperature":
            continue
        if not any(k in name for k in ("cpu", "core", "package", "tctl",
                                       "tdie", "ryzen", "intel")):
            continue
        try:
            value = float(row.get("Value"))
        except (TypeError, ValueError):
            continue
        if 0 < value < 130:
            values.append(value)
    return max(values) if values else None


def parse_gpu_temperature(raw: Any) -> float | None:
    """Temperatura de GPU (AMD/Intel/NVIDIA) de sensores LHM/OHM."""
    values = []
    rows = raw if isinstance(raw, list) else [raw] if raw else []
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = str(row.get("Name", "")).lower()
        if not any(k in name for k in ("gpu", "radeon", "rx ", "vega",
                                       "arc", "geforce", "rtx", "gtx")):
            continue
        try:
            value = float(row.get("Value"))
        except (TypeError, ValueError):
            continue
        if 0 < value < 130:
            values.append(value)
    return max(values) if values else None


def _lhm_temperature_sensors() -> Any:
    for namespace in ("root\\LibreHardwareMonitor",
                      "root\\OpenHardwareMonitor"):
        output = run(["powershell", "-NoProfile", "-WindowStyle",
                      "Hidden", "-Command",
                      "Get-CimInstance -Namespace " + namespace +
                      " -ClassName Sensor | Where-Object "
                      "{$_.SensorType -eq 'Temperature'} | "
                      "Select-Object Name,SensorType,Value | "
                      "ConvertTo-Json -Compress"], timeout=8)
        try:
            data = json.loads(output)
        except (ValueError, TypeError):
            continue
        if data:
            return data
    return None


_LHM_HANDLE: dict[str, Any] = {"handle": None, "failed": False}


def _embedded_sensor_temps() -> tuple[float | None, float | None]:
    """CPU/GPU via LibreHardwareMonitorLib embutida (pythonnet)."""
    if not IS_WINDOWS or _LHM_HANDLE["failed"]:
        return None, None
    try:
        if _LHM_HANDLE["handle"] is None:
            import clr  # pythonnet
            base = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
            dll = base / "sensores" / "LibreHardwareMonitorLib.dll"
            if not dll.exists():
                dll = Path(__file__).parent / "sensores" / dll.name
            if str(dll.parent) not in sys.path:
                sys.path.append(str(dll.parent))
            clr.AddReference(str(dll))
            from LibreHardwareMonitor import Hardware
            handle = Hardware.Computer()
            handle.IsCpuEnabled = True
            handle.IsGpuEnabled = True
            handle.Open()
            _LHM_HANDLE["handle"] = handle
            _LHM_HANDLE["hardware"] = Hardware
        handle = _LHM_HANDLE["handle"]
        Hardware = _LHM_HANDLE["hardware"]
        cpu = gpu = None
        todos = []
        for hw in handle.Hardware:
            hw.Update()
            todos.append(hw)
            for sub in hw.SubHardware:
                sub.Update()
                todos.append(sub)
        for hw in todos:
            for sensor in hw.Sensors:
                if sensor.SensorType != Hardware.SensorType.Temperature:
                    continue
                if sensor.Value is None:
                    continue
                value = float(sensor.Value)
                if not 0 < value < 130:
                    continue
                if hw.HardwareType == Hardware.HardwareType.Cpu:
                    cpu = max(cpu or 0, value)
                elif "Gpu" in str(hw.HardwareType):
                    gpu = max(gpu or 0, value)
        if cpu is None and not _LHM_HANDLE.get("logged"):
            _LHM_HANDLE["logged"] = True
            nomes = []
            for hw in todos:
                for sensor in hw.Sensors:
                    if sensor.SensorType == Hardware.SensorType.Temperature:
                        nomes.append(f"{hw.HardwareType}:{sensor.Name}="
                                     f"{sensor.Value}")
            log_event("SENSOR", "sem temp CPU; sensores="
                      + ";".join(nomes[:30]))
        return cpu, gpu
    except Exception as exc:
        _LHM_HANDLE["failed"] = True
        log_event("SENSOR", f"embutido falhou: {exc!r}")
        return None, None


def cpu_temperature() -> float | None:
    """Temperatura da CPU via LibreHardwareMonitor/OpenHardwareMonitor.

    HWMonitor não tem API pública; LHM/OHM expõem sensores por WMI
    quando estão rodando. Sem eles, None (mostra "—"). Cache 10s."""
    if not IS_WINDOWS:
        return None
    now = time.time()
    if now - _CPU_TEMP_CACHE["at"] < 10:
        return _CPU_TEMP_CACHE["value"]
    _CPU_TEMP_CACHE["at"] = now
    embedded_cpu, embedded_gpu = _embedded_sensor_temps()
    if embedded_cpu is not None or embedded_gpu is not None:
        _CPU_TEMP_CACHE["value"] = embedded_cpu
        _CPU_TEMP_CACHE["gpu"] = embedded_gpu
        return embedded_cpu
    sensors = _lhm_temperature_sensors()
    value = parse_cpu_temperature(sensors)
    _CPU_TEMP_CACHE["value"] = value
    _CPU_TEMP_CACHE["gpu"] = parse_gpu_temperature(sensors)
    return value


def live_usage() -> dict:
    """Foto do uso ao vivo para os cards do topo do dashboard.

    CPU por delta entre chamadas (primeira chamada: None); GPU só via
    nvidia-smi (AMD/Intel sem fonte simples = None, mostra "—").
    Temperatura de CPU não entra: sem fonte confiável no Windows.
    """
    current = cpu_times()
    cpu_pct = cpu_percent(_CPU_SAMPLE["previous"], current)
    _CPU_SAMPLE["previous"] = current
    gpu = query_nvidia_smi()
    cpu_temp = cpu_temperature()
    return {"cpu_pct": cpu_pct, "cpu_temp_c": cpu_temp,
            "gpu_pct": gpu.get("util_pct"),
            "gpu_temp_c": gpu.get("temp_c")
            if gpu.get("temp_c") is not None
            else _CPU_TEMP_CACHE.get("gpu"),
            "gpu_mem_used_mb": gpu.get("mem_used_mb"),
            "gpu_mem_total_mb": gpu.get("mem_total_mb"),
            "memoria": memory_usage(),
            "disco": disk_usage_info()}


def truncate_text(text: Any, max_chars: int) -> str:
    """Trunca com reticências sem cortar no meio de forma feia."""
    value = str(text or "").strip()
    if len(value) <= max_chars:
        return value
    return value[:max(1, max_chars - 1)].rstrip() + "…"


def usage_tone(pct: float | None) -> str:
    """Tom semântico da barra de uso: ok | warn | accent | muted."""
    if pct is None:
        return "muted"
    if pct >= 90:
        return "accent"
    if pct >= 70:
        return "warn"
    return "ok"


def format_pct(pct: float | None) -> str:
    return "—" if pct is None else f"{pct:.0f}%"


FEEDBACK_STATUSES = ("nao_lida", "lida", "resolvida")


def feedback_path() -> Path:
    return app_data_dir() / "mensagens.json"


def load_feedback() -> list[dict]:
    try:
        data = json.loads(feedback_path().read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_feedback(items: list[dict]) -> None:
    feedback_path().parent.mkdir(parents=True, exist_ok=True)
    feedback_path().write_text(json.dumps(items, ensure_ascii=False,
                                          indent=2), encoding="utf-8")


def add_feedback(nome: str, texto: str) -> dict:
    nome, texto = nome.strip(), texto.strip()
    if not nome or not texto:
        raise ValueError("Informe seu nome e a mensagem.")
    items = load_feedback()
    item = {"id": int(time.time() * 1000), "nome": nome,
            "texto": texto, "status": "nao_lida",
            "prioridade": False,
            "data": time.strftime("%d/%m/%Y %H:%M")}
    items.append(item)
    save_feedback(items)
    return item


def update_feedback(item_id: int, **changes) -> None:
    items = load_feedback()
    for item in items:
        if item.get("id") == item_id:
            item.update(changes)
    save_feedback(items)


def bottleneck_verdict(usage: dict) -> dict:
    """Quem está segurando o PC agora: CPU, GPU, RAM ou disco."""
    memoria = usage.get("memoria") or {}
    disco = usage.get("disco") or {}
    candidatos = [
        ("CPU", usage.get("cpu_pct")),
        ("GPU", usage.get("gpu_pct")),
        ("Memória RAM", memoria.get("pct")),
        ("Armazenamento", disco.get("pct")),
    ]
    validos = [(n, v) for n, v in candidatos if v is not None]
    if not validos:
        return {"gargalo": None,
                "texto": "Gargalo: sem dados de uso ainda."}
    nome, valor = max(validos, key=lambda item: item[1])
    dicas = {
        "CPU": "processador no limite; feche background pesado ou "
               "considere upgrade de CPU.",
        "GPU": "placa de vídeo no limite; reduza qualidade/resolução "
               "ou considere upgrade de GPU.",
        "Memória RAM": "RAM quase cheia; feche programas ou "
                       "considere mais memória.",
        "Armazenamento": "disco quase cheio; libere espaço na "
                         "página Limpeza.",
    }
    if valor < 70:
        return {"gargalo": None,
                "texto": f"Gargalo: nenhum — o mais usado agora é "
                         f"{nome} com {valor:.0f}%. PC respirando."}
    return {"gargalo": nome,
            "texto": f"Gargalo agora: {nome} com {valor:.0f}% — "
                     f"{dicas[nome]}"}


def thermal_verdict(cpu_temp: float | None,
                    gpu_temp: float | None) -> dict:
    """Média térmica CPU+GPU + recomendação prática por peça."""
    temps = [t for t in (cpu_temp, gpu_temp) if t is not None]
    if not temps:
        return {"media": None, "nivel": "sem dados",
                "texto": "Temperatura: sem sensor disponível "
                         "neste PC."}
    media = sum(temps) / len(temps)
    dicas = []
    if cpu_temp is not None:
        if cpu_temp >= 90:
            dicas.append("CPU muito quente: troque a pasta térmica, "
                         "confira o cooler e considere um water "
                         "cooler de 240mm+ ou air cooler torre forte.")
        elif cpu_temp >= 80:
            dicas.append("CPU quente: pasta térmica nova e limpeza "
                         "do cooler devem ajudar; water cooler é "
                         "boa evolução.")
        elif cpu_temp >= 70:
            dicas.append("CPU em faixa de trabalho pesado: normal "
                         "jogando; mantenha o gabinete ventilado.")
    if gpu_temp is not None:
        if gpu_temp >= 88:
            dicas.append("GPU muito quente: troque pasta térmica e "
                         "thermal pads, limpe as ventoinhas e "
                         "melhore o fluxo de ar.")
        elif gpu_temp >= 80:
            dicas.append("GPU quente: limpeza + pasta térmica/pads "
                         "novos costumam baixar vários graus.")
        elif gpu_temp >= 70:
            dicas.append("GPU em faixa normal de jogo pesado.")
    if media < 55:
        nivel = "frio ❄️"
        dicas.append("PC frio e saudável — nada a fazer.")
    elif media < 70:
        nivel = "saudável ✅"
    elif media < 82:
        nivel = "quente 🟡"
    else:
        nivel = "muito quente 🔥"
    if not dicas:
        dicas.append("Temperaturas saudáveis — nada a fazer.")
    return {"media": media, "nivel": nivel,
            "texto": f"Temperatura média do PC: {media:.0f} °C "
                     f"({nivel}) — " + " ".join(dicas)}


def usage_cards(usage: dict) -> list[dict]:
    """Cards de uso ao vivo (topo do dashboard), prontos para desenhar."""
    memoria = usage.get("memoria") or {}
    disco = usage.get("disco") or {}
    gpu_detail = ""
    if usage.get("gpu_temp_c") is not None:
        gpu_detail = f"{usage['gpu_temp_c']:.0f} °C"
    if usage.get("gpu_mem_used_mb") and usage.get("gpu_mem_total_mb"):
        vram = (f"VRAM {usage['gpu_mem_used_mb'] / 1024:.1f} de "
                f"{usage['gpu_mem_total_mb'] / 1024:.0f} GB")
        gpu_detail = f"{gpu_detail} · {vram}" if gpu_detail else vram
    mem_detail = (f"{memoria['usado_gb']:.1f} de {memoria['total_gb']:.0f} GB"
                  if memoria.get("usado_gb") is not None
                  and memoria.get("total_gb") else "")
    disk_detail = (f"{disco['livre_gb']} GB livres de {disco['total_gb']} GB"
                   if disco.get("livre_gb") is not None
                   and disco.get("total_gb") else "")
    return [
        {"id": "cpu", "titulo": "CPU", "pct": usage.get("cpu_pct"),
         "detalhe": (f"{usage['cpu_temp_c']:.0f} °C"
                     if usage.get("cpu_temp_c") is not None else "")},
        {"id": "gpu", "titulo": "GPU", "pct": usage.get("gpu_pct"),
         "detalhe": gpu_detail},
        {"id": "memoria", "titulo": "Memória", "pct": memoria.get("pct"),
         "detalhe": mem_detail},
        {"id": "disco", "titulo": "Armazenamento", "pct": disco.get("pct"),
         "detalhe": disk_detail},
    ]


def hardware_cards(info: dict) -> list[dict]:
    """Grade de cards de hardware a partir do diagnóstico (só leitura).

    Cada card: título, valor principal, detalhe e chips [(texto, tom)].
    Sem dado detectado, valor "—" — nunca inventa especificação.
    """
    def show(value: Any, suffix: str = "") -> str:
        return f"{value}{suffix}" if value not in (None, "") else "—"

    def clean_cpu(name: Any) -> str:
        text = re.sub(r"\s+", " ", str(name or "")).strip()
        text = re.sub(r"\s+\d+-Core Processor$", "", text)
        return text or "—"

    def clean_gpu(name: Any) -> str:
        return re.sub(r"^NVIDIA GeForce\s+", "", str(name or "")).strip() or "—"

    def clean_windows(name: Any) -> str:
        text = re.sub(r"^Microsoft\s+", "", str(name or "")).strip()
        return text or "—"

    nucleos = info.get("cpu_nucleos")
    threads = info.get("cpu_threads")
    cpu_chips = []
    if nucleos:
        cpu_chips.append((f"{nucleos} núcleos", "accent"))
    if threads:
        cpu_chips.append((f"{threads} threads", "muted"))

    gpu_chips = []
    if info.get("gpu_vram_gb"):
        gpu_chips.append((f"{info['gpu_vram_gb']} GB VRAM", "accent"))

    ram_chips = []
    if info.get("ram_tipo"):
        ram_chips.append((info["ram_tipo"], "accent"))
    if info.get("ram_velocidade_mhz"):
        ram_chips.append((f"{info['ram_velocidade_mhz']} MHz", "muted"))

    disk_chips = []
    if info.get("disco_tipo"):
        disk_chips.append((info["disco_tipo"], "accent"))

    hz = info.get("monitor_hz")
    monitor_value = (f"{info['monitor_largura']}×{info['monitor_altura']}"
                     if info.get("monitor_largura") else "—")
    monitor_chips = []
    if hz:
        monitor_chips.append((f"{hz} Hz", "accent"))
        monitor_chips.append((f"{1000 / hz:.2f} ms/quadro", "muted"))

    conexao = str(info.get("conexao") or "")
    rede_chips = []
    if conexao.startswith("Cabo"):
        rede_chips.append(("Ethernet", "ok"))
    elif conexao.startswith("Wi-Fi"):
        rede_chips.append(("Wi-Fi", "warn"))

    return [
        {"id": "cpu", "titulo": "CPU", "valor": clean_cpu(info.get("cpu")),
         "detalhe": "", "chips": cpu_chips},
        {"id": "gpu", "titulo": "GPU", "valor": clean_gpu(info.get("gpu")),
         "detalhe": (f"driver {info['gpu_driver']}"
                     if info.get("gpu_driver") else ""),
         "chips": gpu_chips},
        {"id": "memoria", "titulo": "Memória",
         "valor": show(info.get("ram_total_gb"), " GB"),
         "detalhe": (f"nominal {info['ram_nominal_mhz']} MHz"
                     if info.get("ram_nominal_mhz")
                     and info.get("ram_nominal_mhz")
                     != info.get("ram_velocidade_mhz") else ""),
         "chips": ram_chips},
        {"id": "disco", "titulo": "Armazenamento",
         "valor": show(info.get("disco_modelo")),
         "detalhe": show(info.get("disco_total_gb"), " GB")
         if info.get("disco_total_gb") else "",
         "chips": disk_chips},
        {"id": "sistema", "titulo": "Sistema",
         "valor": clean_windows(info.get("windows")),
         "detalhe": (f"build {info['windows_build']}"
                     if info.get("windows_build") else ""),
         "chips": []},
        {"id": "placa_mae", "titulo": "Placa-mãe",
         "valor": (re.sub(r"\s+(Technology\s+)?Co\.,?\s*Ltd\.?\s*",
                          " ", str(info.get("placa_mae") or "")).strip()
                   or "—"),
         "detalhe": "", "chips": []},
        {"id": "monitor", "titulo": "Monitor", "valor": monitor_value,
         "detalhe": "", "chips": monitor_chips},
        {"id": "rede", "titulo": "Rede",
         "valor": conexao or "—", "detalhe": "", "chips": rede_chips},
    ]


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
        if tweak.id not in CHECKLIST_TWEAK_IDS:
            continue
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


# ---------------------------------------------------------------------------
# Página BIOS: análise SOMENTE LEITURA + guia passo a passo.
# O GS Boost não escreve variáveis UEFI nem altera a BIOS pelo Windows
# (arriscado e fora do escopo): ele lê o que o Windows expõe, mostra
# ✓/✗/? e ensina onde mexer. O único botão de ação é o recurso oficial
# do Windows de reiniciar direto para o setup (shutdown /r /fw).
# ---------------------------------------------------------------------------

BIOS_VENDORS = {
    "gigabyte": {"nome": "Gigabyte", "tecla": "Del"},
    "asus": {"nome": "ASUS", "tecla": "Del ou F2"},
    "msi": {"nome": "MSI", "tecla": "Del"},
    "asrock": {"nome": "ASRock", "tecla": "Del ou F2"},
    "generico": {"nome": "sua placa-mãe", "tecla": "Del ou F2"},
}

# Onde cada ajuste costuma ficar, por fabricante (menu típico).
BIOS_GUIDES: dict[str, dict[str, str]] = {
    "boot_uefi": {
        "gigabyte": "Boot > CSM Support > Disabled (boot só UEFI)",
        "asus": "Boot > CSM (Compatibility Support Module) > Launch CSM > Disabled",
        "msi": "Settings > Advanced > Windows OS Configuration > BIOS UEFI/CSM Mode > UEFI",
        "asrock": "Boot > CSM (Compatibility Support Module) > CSM > Disabled",
        "generico": "menu Boot > CSM/Legacy > Disabled (boot só UEFI)"},
    "secure_boot": {
        "gigabyte": "Boot > Secure Boot > Secure Boot Enable > Enabled",
        "asus": "Boot > Secure Boot > OS Type > Windows UEFI mode",
        "msi": "Settings > Security > Secure Boot > Secure Boot > Enabled",
        "asrock": "Security > Secure Boot > Secure Boot > Enabled",
        "generico": "menu Boot/Security > Secure Boot > Enabled"},
    "tpm": {
        "gigabyte": "Settings > Miscellaneous > AMD CPU fTPM (ou Intel PTT) > Enabled",
        "asus": "Advanced > AMD fTPM configuration (ou PCH-FW Configuration) > Enabled",
        "msi": "Settings > Security > Trusted Computing > Security Device Support > Enable",
        "asrock": "Advanced > CPU Configuration > AMD fTPM switch (ou Intel PTT) > Enabled",
        "generico": "menu Advanced/Security > fTPM/PTT/Trusted Computing > Enabled"},
    "xmp": {
        "gigabyte": "Tweaker > Extreme Memory Profile (X.M.P.) > Profile 1",
        "asus": "Ai Tweaker > Ai Overclock Tuner > D.O.C.P./XMP I",
        "msi": "OC > Extreme Memory Profile (XMP) > Profile 1",
        "asrock": "OC Tweaker > DRAM Configuration > Load XMP Setting > Profile 1",
        "generico": "menu de overclock/memória > XMP/DOCP/EXPO > Profile 1"},
    "virtualizacao": {
        "gigabyte": "Tweaker > Advanced CPU Settings > SVM Mode (AMD) / VT-d (Intel) > Enabled",
        "asus": "Advanced > CPU Configuration > SVM Mode (AMD) / Intel Virtualization Technology > Enabled",
        "msi": "OC > Advanced CPU Configuration > SVM Mode (AMD) / Intel Virtualization Tech > Enabled",
        "asrock": "Advanced > CPU Configuration > SVM Mode (AMD) / Intel Virtualization Technology > Enabled",
        "generico": "menu Advanced > CPU > SVM/Virtualization Technology > Enabled"},
    "rebar": {
        "gigabyte": "Settings > IO Ports > Above 4G Decoding > Enabled e Re-Size BAR Support > Auto/Enabled",
        "asus": "Advanced > PCI Subsystem Settings > Above 4G Decoding e Re-Size BAR Support > Enabled",
        "msi": "Settings > Advanced > PCI Subsystem Settings > Above 4G memory e Re-Size BAR Support > Enabled",
        "asrock": "Advanced > PCI Configuration > Above 4G Decoding e Re-Size BAR Support > Enabled",
        "generico": "menu Advanced > PCI > Above 4G Decoding + Re-Size BAR > Enabled"},
    "above4g": {
        "gigabyte": "Settings > IO Ports > Above 4G Decoding > Enabled",
        "asus": "Advanced > PCI Subsystem Settings > Above 4G Decoding > Enabled",
        "msi": "Settings > Advanced > PCI Subsystem Settings > Above 4G memory/Crypto Currency mining > Enabled",
        "asrock": "Advanced > PCI Configuration > Above 4G Decoding > Enabled",
        "generico": "menu Advanced > PCI > Above 4G Decoding > Enabled"},
    "pbo": {
        "gigabyte": "Tweaker > Advanced CPU Settings > Precision Boost Overdrive > Advanced (AMD)",
        "asus": "Ai Tweaker > Precision Boost Overdrive (AMD)",
        "msi": "OC > Advanced CPU Configuration > AMD Overclocking > Precision Boost Overdrive",
        "asrock": "Advanced > AMD CBS > NBIO Common Options > Precision Boost Overdrive",
        "generico": "menu de overclock > Precision Boost Overdrive (AMD) / limites de energia (Intel)"},
    "bios_versao": {
        "generico": "atualize só pelo site oficial da placa-mãe e só se "
                    "houver motivo (suporte a CPU nova, correção de bug); "
                    "nunca desligue o PC durante a atualização"},
}

BIOS_SAFETY_TIPS = [
    "Antes de mexer, salve um perfil das configurações atuais na BIOS "
    "(Save Profile), para voltar atrás em segundos.",
    "Mude uma coisa por vez e teste; se o PC não der vídeo, limpe a "
    "CMOS conforme o manual da placa.",
    "Não mexa em voltagens sem saber exatamente o que está fazendo — "
    "XMP/DOCP, Secure Boot, TPM e Resizable BAR não exigem voltagem.",
    "O GS Boost não altera a BIOS por você: esta página é leitura e "
    "guia. Quem confirma cada mudança é você, no setup.",
]


def bios_vendor(board: Any) -> str:
    """Fabricante da placa-mãe a partir do nome detectado."""
    text = str(board or "").lower()
    if "gigabyte" in text or "aorus" in text:
        return "gigabyte"
    if "asus" in text or "asustek" in text or "rog" in text:
        return "asus"
    if "micro-star" in text or "msi" in text:
        return "msi"
    if "asrock" in text:
        return "asrock"
    return "generico"


def parse_nvidia_bar1(text: str) -> dict:
    """BAR1 do `nvidia-smi -q`: total/used em MiB (p/ Resizable BAR)."""
    result: dict[str, float | None] = {"bar1_total_mb": None,
                                       "bar1_used_mb": None}
    in_bar1 = False
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("BAR1 Memory Usage"):
            in_bar1 = True
            continue
        if in_bar1:
            match = re.match(r"(Total|Used)\s*:\s*([\d.]+)\s*MiB", stripped)
            if match:
                key = ("bar1_total_mb" if match.group(1) == "Total"
                       else "bar1_used_mb")
                result[key] = float(match.group(2))
            elif stripped and not stripped.startswith(("Total", "Used",
                                                      "Free")):
                break
    return result


def rebar_status(bar1_total_mb: float | None,
                 vram_mb: float | None) -> bool | None:
    """Resizable BAR inferido: BAR1 cobrindo a VRAM = ligado.

    BAR1 pequeno (≤512 MiB, padrão sem ReBAR) = desligado. Sem dado
    confiável (AMD/Intel, sem nvidia-smi) = None ("?").
    """
    if not bar1_total_mb or not vram_mb:
        return None
    if bar1_total_mb >= vram_mb * 0.9:
        return True
    if bar1_total_mb <= 512:
        return False
    return None


def normalize_bios_info(raw: Any) -> dict:
    """Normaliza a leitura da BIOS (PowerShell) — só leitura."""
    data = raw if isinstance(raw, dict) else {}
    bios = data.get("bios") if isinstance(data.get("bios"), dict) else {}
    board = data.get("board") if isinstance(data.get("board"), dict) else {}
    cpu = data.get("cpu") if isinstance(data.get("cpu"), dict) else {}
    tpm = data.get("tpm") if isinstance(data.get("tpm"), dict) else {}
    sticks = data.get("ram") if isinstance(data.get("ram"), list) else (
        [data.get("ram")] if isinstance(data.get("ram"), dict) else [])

    def _int(value: Any) -> int | None:
        try:
            return int(value) or None
        except (TypeError, ValueError):
            return None

    def _bool(value: Any) -> bool | None:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        if isinstance(value, str) and value.lower() in ("true", "false"):
            return value.lower() == "true"
        return None

    speeds = [_int(s.get("ConfiguredClockSpeed"))
              for s in sticks if isinstance(s, dict)]
    nominal = [_int(s.get("Speed")) for s in sticks if isinstance(s, dict)]
    # PEFirmwareType: 1 = BIOS/Legacy, 2 = UEFI (registro do Windows)
    pe_type = _int(data.get("pe_firmware_type"))
    boot_mode = {1: "Legacy/CSM", 2: "UEFI"}.get(pe_type)  # type: ignore[arg-type]
    board_name = " ".join(str(x) for x in
                          (board.get("Manufacturer"), board.get("Product"))
                          if x) or None
    return {
        "bios_versao": bios.get("SMBIOSBIOSVersion"),
        "bios_data": _driver_date_iso(bios.get("ReleaseDate")),
        "bios_fabricante": bios.get("Manufacturer"),
        "placa_mae": board_name,
        "fabricante": bios_vendor(board_name or bios.get("Manufacturer")),
        "boot_mode": boot_mode,
        "secure_boot": _bool(data.get("secure_boot")),
        "tpm_versao": (str(tpm.get("SpecVersion")).split(",")[0].strip()
                       if tpm.get("SpecVersion") else None),
        "tpm_ativado": _bool(tpm.get("IsEnabled_InitialValue")),
        "ram_velocidade_mhz": min([s for s in speeds if s], default=None),
        "ram_nominal_mhz": min([s for s in nominal if s], default=None),
        "virtualizacao": _bool(cpu.get("VirtualizationFirmwareEnabled")),
        "rebar": data.get("rebar") if isinstance(data.get("rebar"), bool)
        else None,
    }


def build_bios_checklist(info: dict) -> list[dict]:
    """Checklist ✓/✗/? da BIOS + guia onde mexer (por fabricante)."""
    vendor = info.get("fabricante") or "generico"
    items: list[dict] = []

    def add(item_id: str, title: str, value: bool | None,
            detail: str = "") -> None:
        guide = ""
        if value is not True:
            guides = BIOS_GUIDES.get(item_id, {})
            guide = guides.get(vendor) or guides.get("generico", "")
        items.append({"id": item_id, "titulo": title,
                      "status": _check_status(value), "detalhe": detail,
                      "guia": guide})

    versao = info.get("bios_versao")
    data = info.get("bios_data")
    add("bios_versao", "Versão da BIOS", True if versao else None,
        " · ".join(str(x) for x in (versao, data) if x)
        or "não detectada pelo Windows")
    add("placa_mae", "Placa-mãe", True if info.get("placa_mae") else None,
        info.get("placa_mae") or "não detectada pelo Windows")

    boot = info.get("boot_mode")
    add("boot_uefi", "Boot em modo UEFI (sem CSM/Legacy)",
        True if boot == "UEFI" else (False if boot else None),
        f"modo atual: {boot}" if boot else "não detectável pelo Windows")

    secure = info.get("secure_boot")
    add("secure_boot", "Secure Boot", secure,
        "ligado" if secure else ("desligado" if secure is False
                                 else "não detectável (exige UEFI)"))

    tpm_version, tpm_on = info.get("tpm_versao"), info.get("tpm_ativado")
    if tpm_version and tpm_version.startswith("2"):
        add("tpm", "TPM 2.0", tpm_on is not False,
            f"versão {tpm_version}" + ("" if tpm_on is not False
                                       else " · desativado"))
    elif tpm_version:
        add("tpm", "TPM 2.0", False, f"versão {tpm_version} (antiga)")
    else:
        add("tpm", "TPM 2.0", None, "não detectado pelo Windows")

    speed, nominal = (info.get("ram_velocidade_mhz"),
                      info.get("ram_nominal_mhz"))
    if speed and nominal:
        add("xmp", "XMP/DOCP/EXPO da memória", speed >= nominal - 1,
            f"RAM a {speed} MHz de {nominal} MHz nominais")
    else:
        add("xmp", "XMP/DOCP/EXPO da memória", None,
            "velocidade da RAM não detectada")

    virt = info.get("virtualizacao")
    add("virtualizacao", "Virtualização (SVM/VT-x)", virt,
        "ligada" if virt else ("desligada" if virt is False
                               else "não detectável pelo Windows"))

    rebar = info.get("rebar")
    add("rebar", "Resizable BAR", rebar,
        "ligado (BAR1 cobre a VRAM)" if rebar
        else ("desligado (BAR1 pequeno)" if rebar is False
              else "não detectável com confiança neste PC"))
    add("above4g", "Above 4G Decoding", None,
        "não detectável pelo Windows — confira no setup "
        "(necessário para o Resizable BAR)")
    add("pbo", "PBO / overclock de CPU", None,
        "não detectável pelo Windows — ajuste manual e opcional; "
        "não mexa em voltagem sem saber")
    return items


def bios_analysis() -> dict:
    """Análise somente leitura da BIOS a partir do Windows."""
    if not IS_WINDOWS:
        info = normalize_bios_info({})
        return {"info": info, "itens": build_bios_checklist(info),
                "avisos": BIOS_SAFETY_TIPS}
    raw = powershell_json(
        "$bios=Get-CimInstance Win32_BIOS | Select-Object -First 1 "
        "SMBIOSBIOSVersion,ReleaseDate,Manufacturer;"
        "$board=Get-CimInstance Win32_BaseBoard | Select-Object "
        "Manufacturer,Product;"
        "$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1 "
        "VirtualizationFirmwareEnabled;"
        "$ram=Get-CimInstance Win32_PhysicalMemory | Select-Object "
        "Speed,ConfiguredClockSpeed;"
        "$tpm=Get-CimInstance -Namespace "
        "'root\\cimv2\\security\\microsofttpm' -ClassName Win32_Tpm "
        "-ErrorAction SilentlyContinue | Select-Object -First 1 "
        "SpecVersion,IsEnabled_InitialValue;"
        "$pe=(Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\"
        "Control' -Name PEFirmwareType -ErrorAction SilentlyContinue)."
        "PEFirmwareType;"
        "$sb=$null; try{$sb=Confirm-SecureBootUEFI -ErrorAction Stop}"
        "catch{$sb=$null};"
        "[pscustomobject]@{bios=$bios;board=$board;cpu=$cpu;ram=$ram;"
        "tpm=$tpm;pe_firmware_type=$pe;secure_boot=$sb} | "
        "ConvertTo-Json -Depth 4")
    info = normalize_bios_info(raw)
    exe = shutil.which("nvidia-smi")
    if exe:
        bar1 = parse_nvidia_bar1(run([exe, "-q"], timeout=10))
        gpu = query_nvidia_smi()
        info["rebar"] = rebar_status(bar1.get("bar1_total_mb"),
                                     gpu.get("mem_total_mb"))
    return {"info": info, "itens": build_bios_checklist(info),
            "avisos": BIOS_SAFETY_TIPS}


def format_bios_report(analysis: dict) -> str:
    """Relatório limpo da análise de BIOS (CLI --bios e log)."""
    info = analysis.get("info") or {}
    vendor = BIOS_VENDORS.get(info.get("fabricante") or "generico",
                              BIOS_VENDORS["generico"])
    symbols = {"ok": "✓", "off": "✗", "unknown": "?"}
    lines = ["Análise de BIOS (somente leitura — nada foi alterado)",
             f"Placa-mãe: {info.get('placa_mae') or '?'} · "
             f"BIOS {info.get('bios_versao') or '?'}"
             + (f" ({info['bios_data']})" if info.get("bios_data") else ""),
             f"Para entrar no setup: reinicie e aperte {vendor['tecla']} "
             "na tela inicial, ou use o botão Reiniciar para a BIOS.",
             ""]
    for item in analysis.get("itens") or []:
        lines.append(f"{symbols[item['status']]} {item['titulo']}"
                     + (f" — {item['detalhe']}" if item["detalhe"] else ""))
        if item.get("guia"):
            lines.append(f"    onde mexer: {item['guia']}")
    lines += ["", "Segurança:"] + [f"- {tip}" for tip in
                                   analysis.get("avisos") or []]
    return "\n".join(lines)


def reboot_to_bios() -> str:
    """Reinicia direto para o setup via recurso oficial do Windows.

    Só funciona em boot UEFI; quem chama confirma com o usuário antes.
    """
    if not IS_WINDOWS:
        return "Reiniciar para a BIOS só está disponível no Windows."
    out = run(["shutdown", "/r", "/fw", "/t", "0"], timeout=15)
    log_event("BIOS_REINICIAR", "shutdown /r /fw /t 0")
    return out.strip() or "Reiniciando para o setup da BIOS…"


# ---------------------------------------------------------------------------
# Inicialização: apps que abrem com o Windows (StartupApproved oficial)
# ---------------------------------------------------------------------------

STARTUP_RUN_KEYS = (
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run",
     r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run",
     r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"),
    ("HKLM", r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
     r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32"),
)


def parse_startup_approved(value: Any) -> bool:
    """StartupApproved: 1º byte 2 = habilitado, 3 = desabilitado.

    Sem registro de aprovação, o app está habilitado (padrão).
    """
    if isinstance(value, (bytes, bytearray)) and value:
        return value[0] != 3
    return True


def startup_approved_bytes(enabled: bool) -> bytes:
    """Valor binário oficial: 02/03 + timestamp FILETIME (8 bytes)."""
    stamp = int((time.time() + 11644473600) * 10_000_000)
    return bytes([2 if enabled else 3]) + b"\x00\x00\x00" + \
        stamp.to_bytes(8, "little")


def startup_entries() -> list[dict]:
    """Apps de inicialização (Run keys + pasta Startup), com estado."""
    if not IS_WINDOWS:
        return []
    entries: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for hive, run_path, approved_path in STARTUP_RUN_KEYS:
        try:
            with winreg.OpenKey(HIVES[hive], run_path) as key:
                index = 0
                while True:
                    try:
                        name, command, _ = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    if (hive, name.lower()) in seen:
                        continue
                    seen.add((hive, name.lower()))
                    approved = reg_read(RegValue(hive, approved_path, name,
                                                 None, "BINARY"))
                    entries.append({
                        "nome": name, "comando": str(command),
                        "origem": f"{hive} Run", "hive": hive,
                        "approved_path": approved_path,
                        "habilitado": parse_startup_approved(approved)})
        except OSError:
            continue
    for folder, hive in (
            (Path(os.environ.get("APPDATA", "")) /
             r"Microsoft\Windows\Start Menu\Programs\Startup", "HKCU"),
            (Path(os.environ.get("ProgramData", "")) /
             r"Microsoft\Windows\Start Menu\Programs\Startup", "HKLM")):
        try:
            items = sorted(folder.iterdir())
        except OSError:
            continue
        for item in items:
            if item.suffix.lower() not in (".lnk", ".url", ".bat", ".exe"):
                continue
            approved_path = (r"Software\Microsoft\Windows\CurrentVersion"
                             r"\Explorer\StartupApproved\StartupFolder")
            approved = reg_read(RegValue(hive, approved_path, item.name,
                                         None, "BINARY"))
            entries.append({
                "nome": item.stem, "comando": str(item),
                "origem": "Pasta Startup", "hive": hive,
                "approved_path": approved_path, "approved_name": item.name,
                "habilitado": parse_startup_approved(approved)})
    return sorted(entries, key=lambda e: e["nome"].lower())


STARTUP_SORT_MODES = ("ativados", "alfabetica")


def sort_startup_entries(entries: list[dict], mode: str) -> list[dict]:
    """Ordena a lista de inicialização: ativados primeiro (alfabético
    dentro de cada grupo) ou só alfabética."""
    if mode == "ativados":
        return sorted(entries,
                      key=lambda e: (not e["habilitado"],
                                     e["nome"].lower()))
    return sorted(entries, key=lambda e: e["nome"].lower())


def set_startup_enabled(entry: dict, enabled: bool) -> str:
    """Liga/desliga um app de inicialização via StartupApproved.

    Não apaga o comando: só marca aprovado/desaprovado, como o
    Gerenciador de Tarefas faz. Original vai para o backup.
    """
    if not IS_WINDOWS:
        return "Inicialização só pode ser alterada no Windows."
    name = entry.get("approved_name") or entry["nome"]
    rv = RegValue(entry["hive"], entry["approved_path"], name, None,
                  "BINARY")
    # guarda o valor REAL anterior (app já desabilitado tem bytes
    # próprios; gravar None faria o reverter religar o app)
    merge_and_save_backup(
        {backup_key(rv): encode_backup_value(reg_read(rv))})
    with winreg.CreateKey(HIVES[rv.hive], rv.path) as key:
        winreg.SetValueEx(key, rv.name, 0, winreg.REG_BINARY,
                          startup_approved_bytes(enabled))
    log_event("INICIALIZACAO_ON" if enabled else "INICIALIZACAO_OFF",
              f"{entry['nome']} ({entry['origem']})")
    return (f"{entry['nome']} {'volta a abrir' if enabled else 'não abre mais'} "
            "com o Windows.")


# ---------------------------------------------------------------------------
# DNS rápido com escolha (reversível, salva o anterior)
# ---------------------------------------------------------------------------

DNS_CHOICES = {"automatico": None, "cloudflare": "1.1.1.1",
               "google": "8.8.8.8"}


def parse_dns_servers(raw: Any) -> dict:
    """Normaliza Get-DnsClientServerAddress para {adaptador: [dns...]}."""
    rows = raw if isinstance(raw, list) else ([raw] if isinstance(raw, dict)
                                               else [])
    result: dict[str, list[str]] = {}
    for row in rows:
        if not isinstance(row, dict) or not row.get("InterfaceAlias"):
            continue
        servers = row.get("ServerAddresses") or []
        if isinstance(servers, str):
            servers = [servers]
        result[str(row["InterfaceAlias"])] = [str(s) for s in servers if s]
    return result


def dns_status() -> dict:
    """DNS atual por adaptador (somente leitura)."""
    if not IS_WINDOWS:
        return {}
    raw = powershell_json(
        "Get-DnsClientServerAddress -AddressFamily IPv4 | "
        "Select-Object InterfaceAlias,ServerAddresses | ConvertTo-Json")
    return parse_dns_servers(raw)


def build_dns_command(adapter: str, choice: str) -> str:
    """Comando PowerShell do DNS escolhido (automático = DHCP)."""
    safe = adapter.replace("'", "''")
    server = DNS_CHOICES.get(choice)
    if server is None:
        return (f"Set-DnsClientServerAddress -InterfaceAlias '{safe}' "
                "-ResetServerAddresses")
    return (f"Set-DnsClientServerAddress -InterfaceAlias '{safe}' "
            f"-ServerAddresses '{server}'")


def build_dns_restore_command(adapter: str, servers: list[str]) -> str:
    """Comando p/ voltar ao DNS anterior (vazio = automático/DHCP)."""
    safe = adapter.replace("'", "''")
    if not servers:
        return (f"Set-DnsClientServerAddress -InterfaceAlias '{safe}' "
                "-ResetServerAddresses")
    quoted = ",".join("'" + str(x).replace("'", "''") + "'"
                       for x in servers)
    return (f"Set-DnsClientServerAddress -InterfaceAlias '{safe}' "
            f"-ServerAddresses {quoted}")


def set_dns(adapter: str, choice: str) -> str:
    """Aplica o DNS escolhido salvando o anterior no backup (admin)."""
    if choice not in DNS_CHOICES:
        return f"Escolha de DNS desconhecida: {choice}"
    if not IS_WINDOWS:
        return "DNS só pode ser alterado no Windows."
    merge_and_save_backup({"dns_anterior": dns_status()})
    out = run(["powershell", "-NoProfile", "-WindowStyle", "Hidden",
               "-Command", build_dns_command(adapter, choice)],
              timeout=30).strip()
    expected = DNS_CHOICES[choice]
    current = dns_status().get(adapter) or []
    if expected and expected not in current:
        log_event("DNS_FALHA", f"{adapter} -> {choice}: {out}")
        return (f"Não consegui aplicar o DNS em '{adapter}' "
                "(pode exigir permissão do Windows). Nada foi "
                "registrado como alterado.")
    if choice == "automatico":
        # usuário escolheu o automático como estado atual: o DNS
        # antigo não volta num "Reverter tudo" futuro
        remove_backup_keys(["dns_anterior"])
    log_event("DNS", f"{adapter} -> {choice}")
    label = {"automatico": "automático (DHCP)", "cloudflare": "1.1.1.1",
             "google": "8.8.8.8"}[choice]
    return out or f"DNS de '{adapter}' agora é {label}. Anterior salvo no backup."


# ---------------------------------------------------------------------------
# Página Limpeza: SCAN -> categorias com checkbox -> LIMPAR.
# Segurança: só áreas conhecidas de cache/temp; nunca documentos,
# downloads ou área de trabalho; temporários só com mais de 24h;
# arquivo em uso é ignorado e contado; sem "limpador de registro"
# (placebo/perigoso — não entra). Prefetch: o Windows recria e limpar
# NÃO acelera, só libera espaço (aviso honesto na categoria).
# ---------------------------------------------------------------------------

def _cleanup_definitions() -> list[dict]:
    local = Path(os.environ.get("LOCALAPPDATA") or r"C:\__gsboost_sem_pasta__")
    program_data = Path(os.environ.get("ProgramData") or r"C:\__gsboost_sem_pasta__")
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    system_drive = Path(os.environ.get("SystemDrive", "C:") + "\\")
    temp_user = Path(os.environ.get("TEMP") or r"C:\__gsboost_sem_pasta__")
    return [
        {"id": "temp_usuario", "titulo": "Temporários do usuário",
         "descricao": "Arquivos temporários com mais de 24h (recentes "
                      "ficam, podem estar em uso).",
         "paths": [temp_user], "min_age_hours": 24, "admin": False},
        {"id": "temp_windows", "titulo": "Temporários do Windows",
         "descricao": "Pasta Temp do sistema, só itens com mais de 24h.",
         "paths": [windir / "Temp"], "min_age_hours": 24, "admin": True},
        {"id": "prefetch", "titulo": "Prefetch",
         "descricao": "O Windows recria estes arquivos e limpar NÃO "
                      "acelera o PC — só libera espaço.",
         "paths": [windir / "Prefetch"], "patterns": ("*.pf",),
         "min_age_hours": 0, "admin": True},
        {"id": "shader_cache", "titulo": "Cache de shaders",
         "descricao": "DirectX/NVIDIA/AMD. Reconstruído pelo jogo/driver; "
                      "limpar pode resolver stutter após trocar de driver "
                      "(a primeira abertura recompila).",
         "paths": [local / "D3DSCache", local / "NVIDIA" / "DXCache",
                   local / "NVIDIA" / "GLCache",
                   program_data / "NVIDIA Corporation" / "NV_Cache",
                   local / "AMD" / "DxCache", local / "AMD" / "GLCache"],
         "min_age_hours": 0, "admin": False},
        {"id": "miniaturas", "titulo": "Cache de miniaturas",
         "descricao": "Miniaturas do Explorer; o Windows recria ao "
                      "abrir as pastas.",
         "paths": [local / "Microsoft" / "Windows" / "Explorer"],
         "patterns": ("thumbcache_*.db", "iconcache_*.db"),
         "min_age_hours": 0, "admin": False},
        {"id": "logs", "titulo": "Logs antigos do Windows",
         "descricao": "Logs de instalação/serviços acumulados.",
         "paths": [windir / "Logs", windir / "Panther"],
         "min_age_hours": 24 * 7, "admin": True},
        {"id": "dumps", "titulo": "Relatórios de erro e dumps",
         "descricao": "Dumps de travamento e relatórios do Windows "
                      "Error Reporting.",
         "paths": [local / "CrashDumps", windir / "Minidump",
                   program_data / "Microsoft" / "Windows" / "WER"],
         "min_age_hours": 0, "admin": False},
        {"id": "windows_update", "titulo": "Cache do Windows Update",
         "descricao": "Downloads de atualizações já instaladas. O "
                      "Windows pode baixar de novo se desinstalar algo.",
         "paths": [windir / "SoftwareDistribution" / "Download"],
         "min_age_hours": 0, "admin": True},
        {"id": "lixeira", "titulo": "Lixeira",
         "descricao": "Esvazia a lixeira. Sem volta.",
         "paths": [system_drive / "$Recycle.Bin"],
         "min_age_hours": 0, "admin": False},
        {"id": "pastas_vazias", "titulo": "Pastas vazias (áreas de temp)",
         "descricao": "Só pastas vazias dentro das áreas temporárias "
                      "escaneadas — nada fora delas.",
         "paths": [temp_user, windir / "Temp"], "empty_dirs_only": True,
         "min_age_hours": 24, "admin": False},
    ]


def _category_files(category: dict, now: float) -> tuple[list[Path], int]:
    """Arquivos elegíveis da categoria + quantos recentes foram pulados."""
    cutoff = now - category.get("min_age_hours", 0) * 3600
    patterns = category.get("patterns")
    files: list[Path] = []
    seen: set[str] = set()
    skipped_recent = 0
    for base in category["paths"]:
        if not str(base) or not base.exists():
            continue
        try:
            candidates = (list(base.rglob("*")) if not patterns else
                          [f for pat in patterns for f in base.glob(pat)])
        except OSError:
            continue
        for item in candidates:
            try:
                # link/junction dentro do cache não leva a limpeza
                # para fora das pastas conhecidas
                if item.is_symlink() or not item.is_file():
                    continue
                marker = str(item).lower()
                if marker in seen:  # caminhos sobrepostos: conta 1x
                    continue
                seen.add(marker)
                if item.stat().st_mtime > cutoff:
                    skipped_recent += 1
                    continue
                files.append(item)
            except OSError:
                continue
    return files, skipped_recent


def _empty_dirs(category: dict, now: float) -> list[Path]:
    cutoff = now - category.get("min_age_hours", 0) * 3600
    result: list[Path] = []
    seen: set[str] = set()
    for base in category["paths"]:
        if not str(base) or not base.exists():
            continue
        try:
            dirs = sorted((d for d in base.rglob("*") if d.is_dir()),
                          key=lambda d: len(d.parts), reverse=True)
        except OSError:
            continue
        for folder in dirs:
            try:
                if folder.is_symlink():
                    continue
                marker = str(folder).lower()
                if marker in seen:
                    continue
                seen.add(marker)
                if not any(folder.iterdir()) and \
                        folder.stat().st_mtime <= cutoff:
                    result.append(folder)
            except OSError:
                continue
    return result


def is_admin() -> bool:
    """True se o processo roda elevado (Windows)."""
    if not IS_WINDOWS:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def cleanup_scan(roots: dict[str, Path] | None = None,
                 now: float | None = None) -> list[dict]:
    """SCAN da página Limpeza: por categoria, arquivos e tamanho.

    Com `roots`, analisa SÓ as categorias informadas (isolamento de
    teste: não varre as pastas reais do sistema sem necessidade).
    """
    reference = now if now is not None else time.time()
    result = []
    for category in _cleanup_definitions():
        if roots is not None:
            if category["id"] not in roots:
                continue
            category = {**category, "paths": [roots[category["id"]]]}
        if category.get("empty_dirs_only"):
            dirs = _empty_dirs(category, reference)
            result.append({**category, "arquivos": len(dirs), "bytes": 0,
                           "mb": 0.0, "recentes_pulados": 0})
            continue
        files, skipped = _category_files(category, reference)
        size = 0
        for item in files:
            try:
                size += item.stat().st_size
            except OSError:
                continue
        result.append({**category, "arquivos": len(files), "bytes": size,
                       "mb": round(size / (1024 * 1024), 1),
                       "recentes_pulados": skipped})
    return result


def cleanup_category_enabled(category: dict, admin: bool) -> bool:
    """Categoria clicável na página Limpeza: tem arquivos e, se exige
    administrador, o app está elevado."""
    return bool(category.get("arquivos")) and \
        (admin or not category.get("admin"))


def cleanup_category_state(category: dict, admin: bool) -> str:
    """Estado visual de uma categoria na página Limpeza.

    - "limpo": 0 arquivos — sem checkbox, selo verde "✓ limpo"
      (checkbox desmarcado impossível de marcar parecia bug);
    - "admin": tem arquivos, mas exige elevação e o app não está
      elevado — checkbox desabilitado com explicação;
    - "marcavel": tem arquivos e pode marcar/desmarcar.
    """
    if not category.get("arquivos"):
        return "limpo"
    if category.get("admin") and not admin:
        return "admin"
    return "marcavel"


def cleanup_initial_selection(scan: list[dict], admin: bool) -> set[str]:
    """Seleção inicial pós-SCAN: tudo que pode ser limpo já marcado."""
    return {c["id"] for c in scan if cleanup_category_enabled(c, admin)}


def cleanup_toggle_selection(selected: set[str], category: dict,
                             admin: bool) -> set[str]:
    """Alterna uma categoria na seleção (sem mutar o conjunto original).

    Categoria desabilitada (sem arquivos ou admin sem elevação) nunca
    entra na seleção — clicar nela não muda nada.
    """
    result = set(selected)
    if not cleanup_category_enabled(category, admin):
        result.discard(category["id"])
        return result
    if category["id"] in result:
        result.discard(category["id"])
    else:
        result.add(category["id"])
    return result


def cleanup_selection_totals(scan: list[dict],
                             selected: set[str]) -> dict:
    """Total do que está marcado: categorias, arquivos e MB."""
    chosen = [c for c in scan if c["id"] in selected]
    return {"categorias": len(chosen),
            "arquivos": sum(c["arquivos"] for c in chosen),
            "mb": round(sum(c["mb"] for c in chosen), 1)}


def cleanup_run(category_ids: set[str],
                roots: dict[str, Path] | None = None,
                now: float | None = None,
                progress=None) -> dict:
    """LIMPAR: apaga só o marcado; em uso/recente é ignorado e contado."""
    reference = now if now is not None else time.time()
    freed = removed = ignored = 0
    categories = [c for c in _cleanup_definitions()
                  if c["id"] in category_ids]
    for index, category in enumerate(categories):
        if roots and category["id"] in roots:
            category = {**category, "paths": [roots[category["id"]]]}
        if progress:
            progress(index, len(categories), category["titulo"])
        if category.get("empty_dirs_only"):
            for folder in _empty_dirs(category, reference):
                try:
                    folder.rmdir()
                    removed += 1
                except OSError:
                    ignored += 1
            continue
        files, skipped_recent = _category_files(category, reference)
        ignored += skipped_recent
        for item in files:
            try:
                size = item.stat().st_size
                item.unlink()
                freed += size
                removed += 1
            except OSError:
                ignored += 1  # em uso / sem permissão: pula sem drama
    report = {"bytes_liberados": freed,
              "mb_liberados": round(freed / (1024 * 1024), 1),
              "arquivos": removed, "ignorados": ignored,
              "categorias": sorted(category_ids)}
    log_event("LIMPEZA", f"categorias={report['categorias']} "
                         f"arquivos={removed} mb={report['mb_liberados']} "
                         f"ignorados={ignored}")
    return report


def format_cleanup_scan(scan: list[dict]) -> str:
    """Relatório do SCAN (CLI --limpeza-scan)."""
    lines = ["Limpeza — resultado da análise (nada foi apagado ainda)"]
    total_mb = 0.0
    for category in scan:
        total_mb += category["mb"]
        admin = " [permissão]" if category.get("admin") else ""
        lines.append(f"- {category['titulo']}{admin}: "
                     f"{category['arquivos']} arquivo(s), "
                     f"{category['mb']:.1f} MB")
    lines.append(f"Total analisado: {total_mb:.1f} MB")
    return "\n".join(lines)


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
            compound, removed = removed_tweak_value(
                tweak_id, reg_read(rv) if IS_WINDOWS else None)
            if compound:
                # valor composto: sai só a nossa parte, o resto fica
                original = removed
                note = "removendo só o ajuste do GS Boost"
            else:
                original = decode_backup_value(
                    backup.get(backup_key(rv)))
                note = "valor original do backup"
            lines.append(f"[DESLIGAR] {tweak.title}: {backup_key(rv)} "
                         f"-> {original!r} ({note})")
            if IS_WINDOWS:
                reg_write(rv, original)  # None = apaga o valor (estado padrão)
        if IS_WINDOWS:
            remove_backup_keys([backup_key(rv) for rv in tweak.values])
        if IS_WINDOWS and tweak_id == "sticky_filter_keys_off":
            refresh_accessibility_settings()
        if not IS_WINDOWS:
            lines.append("Alterações de registro só acontecem no Windows.")
    if tweak.needs_reboot and IS_WINDOWS:
        mark_restart_pending(tweak.id, tweak.title)
    log_event("TOGGLE_ON" if enabled else "TOGGLE_OFF",
              f"{tweak_id} :: {tweak.title}")
    for line in lines:
        log_event("DETALHE", line)
    return lines


def set_power_plan(enabled: bool) -> list[str]:
    if enabled:
        lines = apply_tweaks(set(), dry_run=False, include_power_plan=True)
    else:
        original = load_backup().get("power_scheme_guid") or BALANCED_GUID
        lines = []
        if IS_WINDOWS:
            schemes = parse_power_schemes(run(["powercfg", "/list"]))
            if schemes and str(original).lower() not in {
                    sc["guid"] for sc in schemes}:
                lines.append(f"[DESLIGAR] Plano original {original} não "
                             "existe mais; usando o Equilibrado.")
                original = BALANCED_GUID
            run(["powercfg", "/setactive", str(original)])
            active = parse_active_power_scheme(
                run(["powercfg", "/getactivescheme"]))
            if active and active.lower() == str(original).lower():
                remove_backup_keys(["power_scheme_guid"])
            else:
                lines.append("[FALHA] plano não trocou; backup mantido")
        lines.append(f"[DESLIGAR] Plano de energia -> {original}")
    log_event("TOGGLE_ON" if enabled else "TOGGLE_OFF", "power_plan")
    for line in lines:
        log_event("DETALHE", line)
    return lines


# ---------------------------------------------------------------------------
# Modo máxima performance: premissa do otimizador, sempre ligado.
# Aplicado automaticamente a cada abertura do app (após a ativação):
# se algo tiver sido alterado fora do app (ou desligado num toggle para
# teste), a próxima abertura reaplica o perfil. Consumo de energia não é
# critério aqui — é um otimizador para jogar. Experimentais/placebo de
# registro (HAGS, NetworkThrottlingIndex) NÃO entram no automático:
# continuam manuais, um de cada vez, com benchmark A/B.
# ---------------------------------------------------------------------------

MAX_PERFORMANCE_TWEAK_IDS = (
    "game_mode",                    # Game Mode ligado
    "game_dvr_off",                 # gravação em fundo desligada
    "mouse_accel_off",              # aceleração do mouse desligada
    "usb_selective_suspend_off",    # USB sem suspensão seletiva (admin)
)
# + plano de energia Desempenho Máximo ("power_plan"), tratado à parte.


def max_performance_plan(states: dict[str, bool | None],
                         power_active: bool | None,
                         available_ids: set[str] | None = None) -> dict:
    """O que o perfil precisa aplicar, dado o estado atual detectado."""
    aplicar, ja_ativos, indisponiveis = [], [], []
    for tweak_id in MAX_PERFORMANCE_TWEAK_IDS:
        if available_ids is not None and tweak_id not in available_ids:
            indisponiveis.append(tweak_id)  # ex.: nenhum jogo escolhido
        elif states.get(tweak_id) is True:
            ja_ativos.append(tweak_id)
        else:
            aplicar.append(tweak_id)
    if power_active is True:
        ja_ativos.append("power_plan")
    else:
        aplicar.append("power_plan")
    return {"aplicar": aplicar, "ja_ativos": ja_ativos,
            "indisponiveis": indisponiveis}


def apply_max_performance_profile(
        states: dict[str, bool | None] | None = None,
        power_active: bool | None = None,
        available_ids: set[str] | None = None,
        tweak_applier=None, power_applier=None) -> dict:
    """Garante o perfil de máxima performance (idempotente, com backup
    pelos mesmos caminhos dos toggles). Falha num item (ex.: exige admin)
    vira aviso no resultado/log — nunca trava a abertura do app."""
    if states is None or available_ids is None:
        tweaks = all_tweaks()
        if available_ids is None:
            available_ids = {t.id for t in tweaks}
        if states is None:
            states = {t.id: (tweak_is_active(t) if IS_WINDOWS else None)
                      for t in tweaks}
    if power_active is None:
        power_active = power_plan_is_active() if IS_WINDOWS else None
    plan = max_performance_plan(states, power_active, available_ids)
    result: dict[str, Any] = {**plan, "aplicados": [], "falhas": []}
    if not IS_WINDOWS and tweak_applier is None and power_applier is None:
        result["ativo"] = False
        result["mensagem"] = ("Modo máxima performance: não aplicado "
                              "(só roda no Windows).")
        return result
    tweak_applier = tweak_applier or set_tweak
    power_applier = power_applier or set_power_plan
    if IS_WINDOWS and power_active is True and power_applier is set_power_plan:
        # Plano já ativo: ainda assim limpa cópias duplicadas antigas
        # (reutiliza o ativo, apaga as inativas). Sem isso a limpeza
        # nunca rodava justamente quando o plano estava certo.
        try:
            ensure_ultimate_power_plan()
        except Exception as exc:
            log_event("PLANO_ENERGIA", f"limpeza de duplicados falhou: {exc}")
    for tweak_id in plan["aplicar"]:
        try:
            if tweak_id == "power_plan":
                power_applier(True)
            else:
                tweak_applier(tweak_id, True)
            result["aplicados"].append(tweak_id)
        except Exception as exc:  # ex.: HKLM sem admin — avisa, não trava
            result["falhas"].append({"id": tweak_id, "erro": str(exc)})
    result["ativo"] = not result["falhas"]
    result["mensagem"] = max_performance_status_text(result)
    log_event("MODO_MAXIMA_PERFORMANCE",
              f"aplicados={result['aplicados']} "
              f"ja_ativos={result['ja_ativos']} "
              f"indisponiveis={result['indisponiveis']} "
              f"falhas={result['falhas']}")
    return result


def max_performance_status_text(result: dict) -> str:
    """Status curto para a Visão geral."""
    if result.get("falhas"):
        ids = ", ".join(f["id"] for f in result["falhas"])
        return (f"⚡ Modo máxima performance: ATIVO (parcial — não deu "
                f"para aplicar: {ids}; pode exigir permissão do "
                f"Windows). Reaplicado a cada abertura.")
    return ("⚡ Modo máxima performance: ATIVO — reaplicado a cada "
            "abertura; os toggles servem para teste e voltam ao máximo "
            "ao reabrir o app.")



# ---------------------------------------------------------------------------
# Benchmark: registro de rodadas (FPS médio, 1% low, 0.1% low)
# Entrada manual ou importação de CSV do CapFrameX/PresentMon (sem
# dependências). Histórico local em benchmarks.json. Aviso honesto:
# diferença menor que ~2% pode ser só variação normal entre rodadas —
# o protocolo é 3 rodadas antes e 3 depois, comparando a mediana.
# ---------------------------------------------------------------------------

BENCHMARK_NOISE_PCT = 2.0


def benchmark_file() -> Path:
    return app_data_dir() / "benchmarks.json"


def _parse_float_br(value: Any) -> float | None:
    """Float de texto pt-BR/en-US: '360,5', '1.234,5', '360.5', '12%'."""
    text = str(value or "").strip().replace("%", "").replace(" ", "")
    if not text:
        return None
    if "," in text and "." in text:
        text = text.replace(".", "").replace(",", ".")
    elif "," in text:
        text = text.replace(",", ".")
    try:
        return float(text)
    except ValueError:
        return None


def benchmark_stats(frametimes_ms: list[float]) -> dict:
    """FPS médio e lows a partir dos frametimes (ms) de uma captura.

    1% low = FPS médio dos 1% quadros mais lentos (maiores frametimes);
    idem 0.1%. É a definição usada por CapFrameX/PresentMon.
    """
    times = [t for t in frametimes_ms if 0 < t <= 1000]
    if not times:
        raise ValueError("Nenhum frametime válido no arquivo.")
    slowest = sorted(times, reverse=True)

    def low(fraction: float) -> float:
        count = max(1, int(len(times) * fraction + 0.999999))
        return round(1000 / statistics.fmean(slowest[:count]), 1)

    return {"fps_medio": round(1000 / statistics.fmean(times), 1),
            "low_1": low(0.01), "low_01": low(0.001),
            "quadros": len(times)}


_FRAMETIME_COLUMNS = {"msbetweenpresents", "frametime", "frametimems",
                      "msframetime", "msbetweenframes", "frametimes",
                      "msbetweenpresent"}
_FPS_COLUMNS = {"fps", "framerate", "currentfps", "instantfps"}
_AVG_COLUMNS = {"avgfps", "fpsmedio", "averagefps", "fpsavg", "mediafps"}
_LOW1_COLUMNS = {"1low", "p1low", "onepercentlow", "low1", "1percentlow"}
_LOW01_COLUMNS = {"01low", "p01low", "zeropointonepercentlow", "low01",
                  "01percentlow"}


def parse_benchmark_csv(text: str) -> dict:
    """Lê CSV do CapFrameX/PresentMon (frametimes por quadro) ou um CSV
    de resumo (uma linha com FPS médio/1% low/0.1% low). Sem dependências:
    detecta o separador (, ; ou tab) e aceita decimal com vírgula."""
    import csv as _csv
    import io as _io

    lines = [line for line in (text or "").splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValueError("CSV vazio ou sem linhas de dados.")
    delimiter = max([",", ";", "\t"], key=lambda d: lines[0].count(d))
    reader = _csv.DictReader(_io.StringIO("\n".join(lines)),
                             delimiter=delimiter)
    if not reader.fieldnames:
        raise ValueError("CSV sem cabeçalho reconhecível.")

    def normalize(name: str) -> str:
        return re.sub(r"[^a-z0-9]", "", (name or "").lower())

    columns = {normalize(name): name for name in reader.fieldnames if name}
    rows = list(reader)

    def cell(row: dict, keys: set[str]) -> float | None:
        for key in keys:
            if key in columns:
                value = _parse_float_br(row.get(columns[key]))
                if value is not None:
                    return value
        return None

    # CSV de resumo: uma linha já com as três métricas
    for row in rows:
        avg, low1, low01 = (cell(row, _AVG_COLUMNS), cell(row, _LOW1_COLUMNS),
                            cell(row, _LOW01_COLUMNS))
        if avg and low1:
            return {"fps_medio": round(avg, 1), "low_1": round(low1, 1),
                    "low_01": round(low01, 1) if low01 else None,
                    "quadros": None, "origem": "CSV (resumo)"}

    frametimes: list[float] = []
    for row in rows:
        ms = cell(row, _FRAMETIME_COLUMNS)
        if ms is None:
            fps = cell(row, _FPS_COLUMNS)
            ms = 1000 / fps if fps else None
        if ms:
            frametimes.append(ms)
    if not frametimes:
        raise ValueError("Não achei coluna de frametime/FPS no CSV "
                         "(esperado CapFrameX/PresentMon).")
    stats = benchmark_stats(frametimes)
    stats["origem"] = "CSV (CapFrameX/PresentMon)"
    return stats


def parse_benchmark_entry(rotulo: str, fps: Any, low_1: Any,
                          low_01: Any) -> dict:
    """Valida uma rodada digitada manualmente."""
    values = {"fps_medio": _parse_float_br(fps),
              "low_1": _parse_float_br(low_1),
              "low_01": _parse_float_br(low_01)}
    if not values["fps_medio"] or values["fps_medio"] <= 0:
        raise ValueError("Informe o FPS médio da rodada (ex.: 360).")
    for key in ("low_1", "low_01"):
        if values[key] is not None and not 0 < values[key] <= values["fps_medio"]:
            raise ValueError("1% low / 0.1% low devem ser menores ou "
                             "iguais ao FPS médio.")
    return {"rotulo": (rotulo or "").strip() or "rodada",
            **{k: (round(v, 1) if v is not None else None)
               for k, v in values.items()},
            "quadros": None, "origem": "manual"}


def load_benchmarks() -> list[dict]:
    try:
        data = json.loads(benchmark_file().read_text(encoding="utf-8"))
        if not isinstance(data, list):
            return []
        clean = []
        for r in data:
            if not isinstance(r, dict):
                continue
            fps = r.get("fps_medio")
            if not isinstance(fps, (int, float)) or fps != fps \
                    or fps in (float("inf"), float("-inf")) or fps <= 0:
                continue
            for key in ("low_1", "low_01"):
                value = r.get(key)
                if not isinstance(value, (int, float)) or value != value:
                    r[key] = None
            clean.append(r)
        return clean
    except (ValueError, OSError):
        return []


def save_benchmarks(rounds: list[dict]) -> None:
    benchmark_file().write_text(json.dumps(rounds, indent=2,
                                           ensure_ascii=False),
                                encoding="utf-8")


def add_benchmark_round(round_data: dict) -> list[dict]:
    rounds = load_benchmarks()
    entry = dict(round_data)
    entry.setdefault("criado_em", time.strftime("%Y-%m-%d %H:%M:%S"))
    rounds.append(entry)
    save_benchmarks(rounds)
    log_event("BENCHMARK_ADD",
              f"{entry.get('rotulo')} fps={entry.get('fps_medio')} "
              f"1%low={entry.get('low_1')} 0.1%low={entry.get('low_01')} "
              f"origem={entry.get('origem')}")
    return rounds


def benchmark_variation(before: dict, after: dict) -> dict:
    """Variação % entre duas rodadas + leitura honesta do ruído."""
    result: dict[str, Any] = {}
    for key in ("fps_medio", "low_1", "low_01"):
        a, b = before.get(key), after.get(key)
        result[key] = (round(100 * (b - a) / a, 2)
                       if a and b else None)
    avg = result["fps_medio"]
    if avg is None:
        result["leitura"] = "Sem FPS médio nas duas rodadas para comparar."
    elif abs(avg) < BENCHMARK_NOISE_PCT:
        result["leitura"] = (f"Variação de {avg:+.2f}% no FPS médio: dentro "
                             "do ruído provável (~2%). Rode 3x de cada lado "
                             "e compare a mediana antes de concluir.")
    elif avg > 0:
        result["leitura"] = (f"FPS médio {avg:+.2f}%: acima do ruído "
                             "provável (~2%). Confirme com 3 rodadas de "
                             "cada lado (mediana).")
    else:
        result["leitura"] = (f"FPS médio {avg:+.2f}%: queda acima do ruído "
                             "provável (~2%). Confirme com 3 rodadas de "
                             "cada lado (mediana) e reverta se persistir.")
    return result


def benchmark_chart_layout(rounds: list[dict], max_width: float,
                           max_height: float) -> list[dict]:
    """Barras agrupadas (FPS médio + 1% low por rodada), testável."""
    shown = rounds[-8:]
    if not shown or max_width <= 0 or max_height <= 0:
        return []
    scale = max(max(r.get("fps_medio") or 0, r.get("low_1") or 0)
                for r in shown) or 1
    group_w = max_width / len(shown)
    bar_w = min(34.0, group_w * 0.32)
    bars = []
    for index, round_data in enumerate(shown):
        center = group_w * index + group_w / 2
        for offset, key in ((-bar_w - 2, "fps_medio"), (2, "low_1")):
            value = round_data.get(key) or 0
            height = max_height * value / scale
            bars.append({"rotulo": round_data.get("rotulo", "rodada"),
                         "metrica": key, "valor": value,
                         "x": round(center + offset, 1),
                         "largura": round(bar_w, 1),
                         "altura": round(height, 1),
                         "centro_grupo": round(center, 1)})
    return bars


def format_benchmark_history(rounds: list[dict],
                             compare: tuple[int, int] | None = None) -> str:
    if not rounds:
        return ("Nenhuma rodada registrada ainda.\n"
                "Protocolo: 3 rodadas antes, 3 depois, mesma cena/config.")
    lines = []
    for index, r in enumerate(rounds, 1):
        lines.append(
            f"{index}. {r.get('rotulo', 'rodada')} — "
            f"FPS médio {r.get('fps_medio') or '?'} · "
            f"1% low {r.get('low_1') or '?'} · "
            f"0.1% low {r.get('low_01') or '?'}"
            + (f" · {r['quadros']} quadros" if r.get("quadros") else "")
            + f" ({r.get('origem', 'manual')})")
    a, b = compare if compare else (1, len(rounds))
    if len(rounds) >= 2 and 1 <= a <= len(rounds) and 1 <= b <= len(rounds) \
            and a != b:
        variation = benchmark_variation(rounds[a - 1], rounds[b - 1])
        lines.append("")
        lines.append(f"Variação rodada {a} → {b}: "
                     f"FPS médio {variation['fps_medio']:+.2f}% · "
                     f"1% low {variation['low_1']:+.2f}%"
                     if variation["low_1"] is not None else
                     f"Variação rodada {a} → {b}: "
                     f"FPS médio {variation['fps_medio']:+.2f}%")
        lines.append(variation["leitura"])
    return "\n".join(lines)

# ---------------------------------------------------------------------------
# Licenciamento por key (assinada, validação offline) + temas
#
# Formato: GSB-XXXXXXXX-XXXXXXXX-XXXXXXXX-XXXXXXXX
#   payload (10 bytes): versão | tipo (cliente/admin) | duração em dias
#                       (0 = permanente) | emissão (dias desde epoch) | id
#   assinatura: HMAC-SHA256(payload) truncada em 10 bytes
# Tudo em base32 (sem caracteres ambíguos de digitação além do alfabeto).
#
# LIMITAÇÃO HONESTA: validação 100% offline pode ser contornada por quem
# extrair o segredo de assinatura de dentro do .exe, e "uso único" de
# verdade (impedir a mesma key em vários PCs, revogar, etc.) exige um
# servidor de licenças. A camada LicenseProvider existe para plugar a
# validação online depois (rumo à 1.0) sem reescrever a interface.
# ---------------------------------------------------------------------------

import base64 as _base64
import math as _math

KEY_PREFIX = "GSB"
KEY_DURATIONS = (1, 7, 30, 365)
_DEV_SECRET = "gsboost-segredo-de-desenvolvimento-nao-usar-em-producao"


def app_data_dir() -> Path:
    """Pasta de dados (%LOCALAPPDATA%\\GSBoost).

    Compatibilidade: se a pasta do nome antigo (GabrielBoost) já existir,
    continua usando ela — backup, log e ativação não se perdem na troca
    de nome.
    """
    base = Path(os.environ.get("LOCALAPPDATA") or str(Path.home()))
    legacy = base / LEGACY_APP_NAME
    folder = legacy if legacy.exists() else base / EXE_NAME
    folder.mkdir(parents=True, exist_ok=True)
    return folder


# ---------------------------------------------------------------------------
# Reinicialização pendente: tweaks que só valem após reiniciar NÃO pedem
# reinício a cada mudança. A pendência acumula, aparece como aviso
# discreto na janela e persiste entre aberturas até o PC reiniciar de
# verdade (detectado comparando o horário de boot).
# ---------------------------------------------------------------------------

def restart_pending_file() -> Path:
    return app_data_dir() / "reinicio-pendente.json"


def boot_time_epoch() -> float | None:
    """Horário de boot do sistema (epoch), ou None se não der para ler."""
    if IS_WINDOWS:
        try:
            import ctypes
            uptime_ms = ctypes.windll.kernel32.GetTickCount64()  # type: ignore[attr-defined]
            return time.time() - (uptime_ms / 1000.0)
        except Exception:
            return None
    try:
        for line in Path("/proc/stat").read_text(
                encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("btime "):
                return float(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _load_restart_pending() -> dict | None:
    try:
        data = json.loads(restart_pending_file().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("tweaks") else None


def clear_restart_pending() -> None:
    try:
        restart_pending_file().unlink(missing_ok=True)
    except OSError:
        pass


def restart_pending_state(boot_time: float | None = None) -> dict | None:
    """Pendência atual, ou None. Se o PC já reiniciou desde que ela foi
    registrada (boot mais novo), limpa e retorna None."""
    data = _load_restart_pending()
    if data is None:
        return None
    current_boot = boot_time_epoch() if boot_time is None else boot_time
    stored_boot = data.get("boot_time")
    if (current_boot and isinstance(stored_boot, (int, float))
            and current_boot > stored_boot + 60):
        clear_restart_pending()
        return None
    return data


def mark_restart_pending(tweak_id: str, title: str,
                         boot_time: float | None = None) -> dict:
    """Acumula um ajuste na pendência (sem duplicar). Retorna o estado."""
    data = restart_pending_state(boot_time) or {
        "desde": time.strftime("%Y-%m-%d %H:%M:%S"),
        "boot_time": boot_time_epoch() if boot_time is None else boot_time,
        "tweaks": [],
    }
    if not any(t.get("id") == tweak_id for t in data["tweaks"]):
        data["tweaks"].append({"id": tweak_id, "titulo": title})
    try:
        restart_pending_file().write_text(
            json.dumps(data, ensure_ascii=False, indent=2),
            encoding="utf-8")
    except OSError:
        pass
    log_event("REINICIO_PENDENTE", f"{tweak_id} :: {title}")
    return data


def restart_pending_message(state: dict | None) -> str:
    if not state or not state.get("tweaks"):
        return ""
    titles = [t.get("titulo") or t.get("id") for t in state["tweaks"]]
    shown = "; ".join(titles[:3])
    if len(titles) > 3:
        shown += f" e mais {len(titles) - 3}"
    return (f"⟳ Reinicialização pendente — reinicie o PC para aplicar "
            f"todas as mudanças ({len(titles)} ajuste(s): {shown}). "
            "Pode configurar tudo e reiniciar uma vez no final.")


def secret_file_path() -> Path:
    return Path.home() / ".gsboost-secret"


def configured_secret() -> tuple[str, str] | None:
    """Segredo configurado fora do repositório: env ou arquivo local."""
    env = os.environ.get("GSBOOST_SECRET", "").strip()
    if env:
        return env, "variável de ambiente GSBOOST_SECRET"
    try:
        text = secret_file_path().read_text(encoding="utf-8").strip()
    except OSError:
        text = ""
    if text:
        return text, f"arquivo {secret_file_path()}"
    return None


def signing_secret() -> tuple[str, str]:
    """Segredo de assinatura e sua origem.

    Ordem: GSBOOST_SECRET (env) → ~/.gsboost-secret → módulo gerado no
    build (_gsboost_secret, injetado pelo workflow a partir do secret do
    GitHub) → segredo de DESENVOLVIMENTO (só para dev/testes locais;
    keys geradas com ele NÃO valem no .exe publicado com outro segredo).
    """
    configured = configured_secret()
    if configured:
        return configured
    try:
        import _gsboost_secret  # type: ignore
        value = str(getattr(_gsboost_secret, "SECRET", "")).strip()
        if value:
            return value, "módulo gerado no build"
    except ImportError:
        pass
    return _DEV_SECRET, "segredo de DESENVOLVIMENTO"


def _b32encode(data: bytes) -> str:
    return _base64.b32encode(data).decode("ascii").rstrip("=")


def _b32decode(text: str) -> bytes:
    return _base64.b32decode(text + "=" * (-len(text) % 8))


def _key_signature(payload: bytes, secret: str) -> bytes:
    return hmac.new(secret.encode("utf-8"), payload,
                    hashlib.sha256).digest()[:10]


def generate_key(tipo: str = "cliente", dias: int = 30,
                 secret: str | None = None, now: float | None = None,
                 key_id: bytes | None = None) -> str:
    """Gera uma key assinada. tipo: 'cliente' ou 'admin' (permanente)."""
    if tipo not in ("cliente", "admin"):
        raise ValueError("tipo deve ser 'cliente' ou 'admin'")
    if tipo == "admin":
        dias = 0  # admin é sempre permanente
    elif dias not in KEY_DURATIONS:
        raise ValueError(f"duração deve ser uma de {KEY_DURATIONS} dias")
    secret = secret if secret is not None else signing_secret()[0]
    issued_days = int((now if now is not None else time.time()) // 86400)
    payload = (bytes([1, 1 if tipo == "admin" else 0])
               + int(dias).to_bytes(2, "big")
               + issued_days.to_bytes(3, "big")
               + (key_id or secrets.token_bytes(3)))
    body = _b32encode(payload) + _b32encode(_key_signature(payload, secret))
    groups = "-".join(body[i:i + 8] for i in range(0, len(body), 8))
    return f"{KEY_PREFIX}-{groups}"


def parse_key(key: str, secret: str | None = None) -> dict:
    """Valida formato + assinatura e devolve os dados da key.

    Levanta ValueError com mensagem amigável se inválida/adulterada.
    """
    secret = secret if secret is not None else signing_secret()[0]
    body = re.sub(r"[^A-Za-z2-7]", "", str(key or "")).upper()
    if body.startswith(KEY_PREFIX):
        body = body[len(KEY_PREFIX):]
    if len(body) != 32:
        raise ValueError("Key inválida: confira se copiou a key inteira "
                         f"(formato {KEY_PREFIX}-XXXXXXXX-XXXXXXXX-"
                         "XXXXXXXX-XXXXXXXX).")
    try:
        payload = _b32decode(body[:16])
        signature = _b32decode(body[16:])
    except Exception:
        raise ValueError("Key inválida: caracteres não reconhecidos.")
    if len(payload) != 10 or not hmac.compare_digest(
            signature, _key_signature(payload, secret)):
        raise ValueError("Key inválida ou adulterada (assinatura não confere).")
    version, kind = payload[0], payload[1]
    if version != 1 or kind not in (0, 1):
        raise ValueError("Key inválida: versão/tipo desconhecido.")
    dias = int.from_bytes(payload[2:4], "big")
    return {
        "tipo": "admin" if kind == 1 else "cliente",
        "dias": dias,
        "permanente": dias == 0,
        "emitida_em": int.from_bytes(payload[4:7], "big") * 86400,
        "id": payload[7:10].hex(),
    }


def license_file() -> Path:
    return app_data_dir() / "licenca.json"


def generated_keys_file() -> Path:
    return app_data_dir() / "keys_geradas.json"


class LicenseProvider:
    """Camada de licenciamento. Hoje: offline assinado.

    Para a 1.0, uma implementação online (servidor) pode substituir esta
    classe mantendo validate/activate/status — é lá que "uso único" e
    revogação de verdade acontecem.
    """

    def validate(self, key: str) -> dict:
        return parse_key(key)

    def activate(self, key: str, now: float | None = None) -> dict:
        info = self.validate(key)
        now = time.time() if now is None else now
        key_hash = hashlib.sha256(
            re.sub(r"[^A-Za-z2-7]", "", key).upper()
            .encode("utf-8")).hexdigest()
        try:
            previous = json.loads(
                license_file().read_text(encoding="utf-8"))
        except (ValueError, OSError):
            previous = {}
        if previous.get("key_hash") == key_hash and \
                previous.get("ativada_em") is not None:
            # mesma key de novo NÃO renova a validade: a contagem é
            # da primeira ativação (senão reativar estende para sempre)
            return self.status(now=now)
        record = {
            "key_hash": key_hash,
            "tipo": info["tipo"],
            "dias": info["dias"],
            "permanente": info["permanente"],
            "id": info["id"],
            "emitida_em": info["emitida_em"],
            "ativada_em": now,
            "expira_em": None if info["permanente"]
                         else now + info["dias"] * 86400,
        }
        license_file().write_text(json.dumps(record, indent=2),
                                  encoding="utf-8")
        log_event("LICENCA_ATIVADA",
                  f"tipo={info['tipo']} dias={info['dias']} id={info['id']}")
        return self.status(now=now)

    def status(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        try:
            record = json.loads(license_file().read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return {"ativa": False, "motivo": "sem_ativacao",
                    "mensagem": "Nenhuma key ativada neste PC."}
        expira = record.get("expira_em")
        if expira is not None and now >= float(expira):
            return {"ativa": False, "motivo": "expirada",
                    "tipo": record.get("tipo"), "id": record.get("id"),
                    "expira_em": expira,
                    "mensagem": "Sua key expirou. Ative uma key nova "
                                "para continuar usando o GS Boost."}
        restantes = None if expira is None else max(
            0, _math.ceil((float(expira) - now) / 86400))
        return {"ativa": True, "tipo": record.get("tipo"),
                "permanente": bool(record.get("permanente")),
                "dias": record.get("dias"), "id": record.get("id"),
                "ativada_em": record.get("ativada_em"),
                "expira_em": expira, "dias_restantes": restantes}


LICENSE = LicenseProvider()


def activate_key(key: str, now: float | None = None) -> dict:
    return LICENSE.activate(key, now=now)


def license_status(now: float | None = None) -> dict:
    return LICENSE.status(now=now)


def license_label(status: dict) -> str:
    """Texto curto do status para sidebar/cabeçalho."""
    if not status.get("ativa"):
        return "Sem ativação"
    if status.get("tipo") == "admin" or status.get("permanente"):
        return "Admin · permanente"
    dias = status.get("dias_restantes")
    return f"Cliente · {dias} dia" + ("s restantes" if dias != 1
                                       else " restante")


def visible_pages(status: dict) -> list[str]:
    """Páginas da sidebar: Administrador só para key admin."""
    pages = ["Visão geral", "Benchmark", "Windows", "Inicialização",
             "Limpeza", "Registro", "Mouse",
             "Rede", "BIOS", "Input Lag", "Histórico"]
    if status.get("ativa") and status.get("tipo") == "admin":
        pages.append("Administrador")
    return pages


def nav_item_state(name: str, active_name: str | None,
                   hover_name: str | None) -> tuple[bool, bool]:
    """(ativo, hover) de um item da sidebar.

    Estado único: só a página selecionada está ativa e só o item sob
    o mouse está em hover — nunca vários itens "acesos" ao mesmo
    tempo (bug real da v0.5.3: o Leave do canvas se perdia ao
    redesenhar os itens sob o ponteiro e o hover ficava preso)."""
    return (name == active_name, name == hover_name)


def hover_name_at(rects: dict[str, tuple[int, int, int, int]],
                  x: int, y: int) -> str | None:
    """Item da sidebar sob o ponteiro (x, y absolutos), ou None.

    rects: nome -> (x1, y1, x2, y2). Dirigir o hover pela posição do
    mouse (<Motion>) é confiável mesmo passando rápido entre itens
    ou saindo da sidebar/janela, sem depender só de Enter/Leave."""
    for name, (x1, y1, x2, y2) in rects.items():
        if x1 <= x < x2 and y1 <= y < y2:
            return name
    return None


# Rodinha do mouse: 3 linhas por "notch" (clique da rodinha), como o
# padrão do Windows. No Windows o evento <MouseWheel> traz delta em
# múltiplos de 120 (positivo = para cima); no Linux são os botões
# <Button-4> (cima) e <Button-5> (baixo), sem delta.
WHEEL_LINES_PER_NOTCH = 3


def wheel_scroll_units(delta: int = 0, num: int | None = None,
                       lines: int = WHEEL_LINES_PER_NOTCH) -> float:
    """Unidades de rolagem (yview_scroll) de um evento da rodinha.

    Positivo rola para baixo, negativo para cima. Pode ser fracionário
    (trackpad manda deltas menores que 120) — quem chama acumula o
    resto com wheel_accumulate para não perder rolagem fina."""
    if num == 4:
        return -float(lines)
    if num == 5:
        return float(lines)
    if not delta:
        return 0.0
    return -float(delta) / 120.0 * float(lines)


def wheel_accumulate(remainder: float, delta: int = 0,
                     num: int | None = None,
                     lines: int = WHEEL_LINES_PER_NOTCH
                     ) -> tuple[int, float]:
    """(unidades inteiras para rolar agora, resto fracionário).

    Sem o resto, delta de trackpad (ex.: 40) viraria 0 ou 1 unidade
    aos trancos; acumulando, três eventos de 40 = um notch = 3 linhas."""
    total = float(remainder) + wheel_scroll_units(delta, num, lines)
    units = int(total)  # trunca em direção a zero, resto mantém o sinal
    return units, total - units


def wheel_route(modal_open: bool, over_inner: bool, in_content: bool,
                has_page: bool) -> str | None:
    """Para onde a rodinha rola: "inner" (caixa com rolagem própria
    sob o ponteiro — log/cmd/lista, inclusive dentro de diálogo),
    "page" (página ativa, mouse em qualquer região do conteúdo) ou
    None (diálogo modal aberto sem caixa interna sob o ponteiro: a
    página atrás não rola; mouse fora do conteúdo também não)."""
    if over_inner:
        return "inner"
    if modal_open:
        return None
    if in_content and has_page:
        return "page"
    return None


def prune_dead_toggles(toggles: dict) -> dict:
    """Remove toggles cujo canvas já foi destruído (rebuild de página):
    sincronizar um canvas morto quebrava o clique e a lista só crescia."""
    for tweak_id in list(toggles):
        alive = []
        for instance in toggles[tweak_id]:
            try:
                if instance.canvas.winfo_exists():
                    alive.append(instance)
            except Exception:
                continue
        toggles[tweak_id] = alive
    return toggles


def scrollbar_thumb_geometry(track_height: int, first: float,
                             last: float, min_thumb: int = 36,
                             pad: int = 2) -> tuple[int, int, bool]:
    """(y1, y2, visível) do thumb da scrollbar customizada.

    first/last são as frações do yscrollcommand do Tk. Conteúdo que
    cabe inteiro (fração visível ~1) = thumb invisível (a barra some
    em vez de mostrar um trilho inútil)."""
    height = max(0, int(track_height))
    first = max(0.0, min(1.0, float(first)))
    last = max(first, min(1.0, float(last)))
    usable = max(0, height - pad * 2)
    if usable <= 0 or last - first >= 0.999:
        return pad, max(pad, height - pad), False
    thumb_h = max(min(min_thumb, usable),
                  round(usable * (last - first)))
    travel = usable - thumb_h
    # first vai de 0 até (1 - fração visível); normaliza para o curso
    span = max(1e-9, 1.0 - (last - first))
    y1 = pad + round(travel * min(1.0, first / span))
    return y1, y1 + thumb_h, True


def scrollbar_fraction_for_thumb_top(track_height: int, thumb_height: int,
                                     thumb_top: int,
                                     pad: int = 2) -> float:
    """Fração para yview_moveto dado o topo desejado do thumb
    (arrastar o thumb): 0 no topo do trilho, 1 no fim do curso."""
    travel = max(0, int(track_height) - pad * 2 - int(thumb_height))
    if travel <= 0:
        return 0.0
    return max(0.0, min(1.0, (float(thumb_top) - pad) / travel))


def generated_keys_history() -> list[dict]:
    try:
        data = json.loads(generated_keys_file().read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (ValueError, OSError):
        return []


def generate_and_record_key(tipo: str = "cliente", dias: int = 30,
                            secret: str | None = None,
                            now: float | None = None) -> str:
    """Gera a key e registra no histórico LOCAL do PC do admin.

    O histórico guarda a key completa para o admin poder reenviá-la ao
    cliente (botão "Ver keys geradas"). Fica só neste PC, nunca vai
    para o log. Cuidado: quem tiver acesso ao arquivo tem keys válidas.
    """
    key = generate_key(tipo=tipo, dias=dias, secret=secret, now=now)
    info = parse_key(key, secret=secret)
    history = generated_keys_history()
    history.append({
        "id": info["id"], "tipo": info["tipo"], "dias": info["dias"],
        "permanente": info["permanente"],
        "gerada_em": time.time() if now is None else now,
        "key": key,
    })
    generated_keys_file().write_text(
        json.dumps(history, indent=2), encoding="utf-8")
    log_event("KEY_GERADA",
              f"tipo={info['tipo']} dias={info['dias']} id={info['id']}")
    return key


def _save_generated_keys_history(history: list[dict]) -> None:
    generated_keys_file().write_text(
        json.dumps(history, indent=2, ensure_ascii=False),
        encoding="utf-8")


def delete_generated_key(key_id: str) -> bool:
    """Remove um item do histórico local. True se removeu."""
    history = generated_keys_history()
    kept = list(history)
    for index, item in enumerate(kept):
        if item.get("id") == key_id:
            del kept[index]  # um item só (ids curtos podem colidir)
            break
    else:
        return False
    _save_generated_keys_history(kept)
    log_event("KEY_HISTORICO_EXCLUIR", f"id={key_id}")
    return True


def clear_generated_keys() -> int:
    """Limpa todo o histórico local. Retorna quantos itens saíram."""
    count = len(generated_keys_history())
    _save_generated_keys_history([])
    log_event("KEY_HISTORICO_LIMPAR", f"itens={count}")
    return count


def format_generated_key(item: dict) -> str:
    """Linha do painel 'Ver keys geradas' (tipo, duração, data, key)."""
    validade = ("permanente" if item.get("permanente")
                else f"{item.get('dias')} dia(s)")
    gerada = item.get("gerada_em")
    data = (time.strftime("%d/%m/%Y %H:%M", time.localtime(gerada))
            if isinstance(gerada, (int, float)) else "?")
    key = item.get("key") or "não registrada (gerada em versão antiga)"
    return (f"{item.get('tipo')} · {validade} · gerada em {data}\n{key}")


# ---------------------------------------------------------------------------
# Temas dark / white (preferência salva, padrão dark)
# ---------------------------------------------------------------------------

# Design system (v0.5.2): tokens únicos para dark/white. Bordas neutras
# sutis (nada de contorno vermelho em tudo), vermelho neon só como
# destaque (ativo, primário, foco), espaçamento em grade de 4/8.
THEMES = {
    "dark": {
        "BG": "#08080a", "SIDEBAR": "#0d0d10", "CARD": "#131318",
        "CARD_HOVER": "#17171f", "CARD_EDGE": "#26262e",
        "BORDER": "#26262e", "BORDER_STRONG": "#363642",
        "FG": "#f4f4f6", "MUTED": "#a7a7b3", "FAINT": "#6f6f7c",
        "ACCENT": "#ff2a3c", "ACCENT2": "#ff6b4a",
        "ACCENT_HOVER": "#ff4256", "ACCENT_PRESSED": "#d81f31",
        "ACCENT_SOFT": "#2a1218", "OFF": "#2e2e36",
        "NAV_ACTIVE": "#221016", "NAV_HOVER": "#16161c",
        "OUTPUT_BG": "#0b0b0e", "OUTPUT_FG": "#e8e8ee",
        "BTN_BG": "#1a1a21", "BTN_HOVER": "#22222b",
        "BTN_ACTIVE": "#2a1218",
        "OK": "#3ddc84", "WARN": "#f5a623",
        "INPUT_BG": "#101016", "CHIP_BG": "#1c1c24",
        "SHADOW": "#000000",
    },
    "white": {
        "BG": "#f3f3f6", "SIDEBAR": "#ffffff", "CARD": "#ffffff",
        "CARD_HOVER": "#fbfbfd", "CARD_EDGE": "#e3e3ea",
        "BORDER": "#e3e3ea", "BORDER_STRONG": "#cfcfda",
        "FG": "#17171c", "MUTED": "#5f5f6d", "FAINT": "#9a9aa8",
        "ACCENT": "#e8102a", "ACCENT2": "#ff5a3c",
        "ACCENT_HOVER": "#f4253f", "ACCENT_PRESSED": "#c20d24",
        "ACCENT_SOFT": "#ffe9ec", "OFF": "#d6d6de",
        "NAV_ACTIVE": "#ffe9ec", "NAV_HOVER": "#f3f3f7",
        "OUTPUT_BG": "#fbfbfd", "OUTPUT_FG": "#26262e",
        "BTN_BG": "#ffffff", "BTN_HOVER": "#f3f3f7",
        "BTN_ACTIVE": "#ffe9ec",
        "OK": "#0d9d4c", "WARN": "#d97706",
        "INPUT_BG": "#ffffff", "CHIP_BG": "#f0f0f4",
        "SHADOW": "#d9d9e2",
    },
}

# Grade de espaçamento e raios do design system.
SPACE = {"xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24}
RADIUS = {"sm": 8, "md": 12, "lg": 16, "pill": 999}
CONTENT_MAX_WIDTH = 980  # sem espaço morto em tela larga


def content_width(available: int) -> int:
    """Largura útil do conteúdo: cresce até o teto e centraliza."""
    return max(320, min(int(available), CONTENT_MAX_WIDTH))


def _blend_hex(color_a: str, color_b: str, fraction: float) -> str:
    """Mistura duas cores #rrggbb (0 = a, 1 = b)."""
    fraction = max(0.0, min(1.0, fraction))
    a = [int(color_a[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(color_b[i:i + 2], 16) for i in (1, 3, 5)]
    mixed = [round(x + (y - x) * fraction) for x, y in zip(a, b)]
    return "#" + "".join(f"{value:02x}" for value in mixed)


def evidence_tone(evidence: str) -> str:
    """Tom do chip de evidência: ok | warn | muted."""
    text = (evidence or "").lower()
    if text.startswith("alta"):
        return "ok"
    if text.startswith("média") or text.startswith("media"):
        return "warn"
    return "muted"


# ---- layout do card de tweak (altura dinâmica) ----
# Antes o card tinha altura fixa (90px) e os chips iam sempre em
# y=58: descrição longa quebrava em 2 linhas e o chip de evidência
# sobrepunha a segunda linha (bug real no card do Shift 5x). Agora a
# altura cresce conforme título/descrição medidos na largura real e
# os chips ficam sempre abaixo do texto, com respiro.
CARD_CHIP_HEIGHT = 20
CARD_CHIP_ROW_GAP = 6


def tweak_card_layout(title_height: float, description_height: float,
                      chip_rows: int = 1) -> dict:
    """Posições/altura do card a partir das alturas medidas do texto.

    Com título e descrição de 1 linha reproduz o visual clássico
    (chips em y=58, card de 90px); cada linha extra empurra os chips
    e a altura do card, sem sobrepor nada.
    """
    title_y = 14
    description_y = title_y + max(0, round(title_height)) + 5
    description_bottom = description_y + max(0, round(description_height))
    rows = max(0, int(chip_rows))
    if rows:
        chips_y = max(58, description_bottom + 7)
        chips_bottom = (chips_y + rows * CARD_CHIP_HEIGHT
                        + (rows - 1) * CARD_CHIP_ROW_GAP)
        height = chips_bottom + 12
    else:
        chips_y = description_bottom + 7
        height = description_bottom + 14
    return {"title_y": title_y, "description_y": description_y,
            "description_bottom": description_bottom,
            "chips_y": chips_y, "height": max(90, height)}


def wrapped_line_count(text: str, width_px: float,
                       char_width_px: float = 6.5) -> int:
    """Estimativa de linhas ao quebrar `text` em `width_px` (a GUI usa
    a medição real da fonte; isto serve de referência/teste)."""
    import textwrap

    chars = max(10, int(width_px // char_width_px))
    lines = textwrap.wrap(text or "", width=chars) or [""]
    return len(lines)


def chip_row_count(chip_widths: list[float], available_width: float,
                   gap: int = 6) -> int:
    """Quantas linhas os chips ocupam quebrando em `available_width`."""
    rows = 1
    x = 0.0
    for width in chip_widths:
        if x and x + width > available_width:
            rows += 1
            x = 0.0
        x += width + gap
    return rows if chip_widths else 0


# ---- animação do toggle (estado final garantido) ----
# Antes cada set_state disparava uma cadeia de after() sem cancelar a
# anterior: cliques rápidos (ou sync de outra página) criavam duas
# animações com alvos opostos que se anulavam e a bolinha travava no
# meio, nem ON nem OFF (bug real do Gabriel). Agora há uma animação
# só, com cancelamento, e qualquer redesenho externo assenta a
# bolinha no estado real se não houver animação saudável em curso.
def toggle_target_position(state: bool) -> float:
    return 1.0 if state else 0.0


def toggle_animation_step(position: float,
                          target: float) -> tuple[float, bool]:
    """Um passo da animação; (nova posição, terminou?). Ao terminar a
    posição é exatamente o alvo (0.0 ou 1.0), nunca um meio-termo."""
    position = min(1.0, max(0.0, float(position)))
    target = min(1.0, max(0.0, float(target)))
    new = position + (target - position) * 0.35
    if abs(new - target) < 0.02:
        return target, True
    return new, False


def toggle_redraw_position(position: float, state: bool,
                           animating_target: float | None) -> float:
    """Posição da bolinha num redesenho externo (Configure, refresh,
    troca de página/tema): se há animação em curso rumo ao estado
    real, ela continua e conclui; senão (sem animação, ou animação
    velha rumo ao estado errado) assenta direto no estado real."""
    target = toggle_target_position(state)
    if animating_target is not None and animating_target == target:
        return min(1.0, max(0.0, float(position)))
    return target


def _round_rect(canvas, x1, y1, x2, y2, radius, **kwargs):
    """Retângulo arredondado de verdade (arcos), não polígono suavizado."""
    radius = max(0, min(radius, (x2 - x1) / 2, (y2 - y1) / 2))
    points = [
        x1 + radius, y1, x2 - radius, y1, x2, y1, x2, y1 + radius,
        x2, y2 - radius, x2, y2, x2 - radius, y2, x1 + radius, y2,
        x1, y2, x1, y2 - radius, x1, y1 + radius, x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, **kwargs)


def _chip(canvas, x: int, y: int, text: str, pal: dict,
          tone: str = "muted", tags: str = "chip") -> int:
    """Chip pequeno arredondado (evidência/admin/reiniciar).
    Retorna a largura ocupada."""
    colors = {
        "ok": (pal["OK"], _blend_hex(pal["CARD"], pal["OK"], 0.14)),
        "warn": (pal["WARN"], _blend_hex(pal["CARD"], pal["WARN"], 0.14)),
        "accent": (pal["ACCENT"], pal["ACCENT_SOFT"]),
        "muted": (pal["MUTED"], pal["CHIP_BG"]),
    }
    fg, bg = colors.get(tone, colors["muted"])
    font = ("Segoe UI", 8, "bold")
    width = canvas.create_text(0, -100, text=text, font=font)
    bbox = canvas.bbox(width)
    canvas.delete(width)
    text_w = (bbox[2] - bbox[0]) if bbox else len(text) * 6
    chip_w = text_w + 16
    _round_rect(canvas, x, y, x + chip_w, y + 20, 10,
                fill=bg, outline="", tags=tags)
    canvas.create_text(x + chip_w / 2, y + 10, text=text, fill=fg,
                       font=font, tags=tags)
    return chip_w


class _GsButton:
    """Botão arredondado do design system (primário/secundário/ghost)
    com hover, pressed e disabled claros. Canvas por baixo, API mínima
    compatível com o uso atual: pack() e config(state=...).

    Instâncias se registram para a varredura de hover da janela
    principal poder apagar qualquer hover preso (Leave perdido ao
    redesenhar itens do canvas sob o ponteiro)."""

    _instances: list[Any] = []

    @classmethod
    def clear_stale_hovers(cls, containing: Any) -> None:
        """Apaga o hover de todo botão que não está sob o ponteiro."""
        alive = []
        for ref in cls._instances:
            button = ref()
            if button is None:
                continue
            alive.append(ref)
            if button._hover and button.canvas is not containing:
                button._on_leave()
        cls._instances = alive

    def __init__(self, parent, pal: dict, text: str, command,
                 kind: str = "secondary", bg: str | None = None,
                 font_size: int = 9, padx: int = 16, height: int = 36):
        import tkinter as tk

        self.pal, self.text, self.command = pal, text, command
        self.kind = kind if kind in ("primary", "secondary", "ghost") \
            else "secondary"
        self.font_size = font_size
        self.state = "normal"
        self._hover = False
        self._pressed = False
        font = ("Segoe UI", font_size, "bold")
        probe = tk.Canvas(parent)
        item = probe.create_text(0, 0, text=text, font=font)
        bbox = probe.bbox(item)
        probe.destroy()
        text_w = (bbox[2] - bbox[0]) if bbox else len(text) * 8
        self.width = text_w + padx * 2
        self.height = height
        self.canvas = tk.Canvas(parent, width=self.width, height=height,
                                bg=bg or pal["BG"], highlightthickness=0,
                                cursor="hand2")
        self.canvas.bind("<Enter>", self._on_enter)
        self.canvas.bind("<Leave>", self._on_leave)
        # Motion dentro do botão reafirma o hover (auto-cura se um
        # Enter/Leave se perder no redesenho dos itens do canvas)
        self.canvas.bind("<Motion>", self._on_enter)
        self.canvas.bind("<ButtonPress-1>", self._on_press)
        self.canvas.bind("<ButtonRelease-1>", self._on_release)
        self._draw()
        import weakref
        _GsButton._instances.append(weakref.ref(self))

    def pack(self, **kwargs) -> None:
        self.canvas.pack(**kwargs)

    def resize(self, width: int) -> None:
        self.width = int(width)
        self.canvas.configure(width=self.width)
        self._draw()

    def set_text(self, text: str) -> None:
        import tkinter as tk
        self.text = text
        font = ("Segoe UI", self.font_size, "bold")
        probe = tk.Canvas(self.canvas.master)
        item = probe.create_text(0, 0, text=text, font=font)
        bbox = probe.bbox(item)
        probe.destroy()
        text_w = (bbox[2] - bbox[0]) if bbox else len(text) * 8
        self.width = text_w + 32
        self.canvas.configure(width=self.width)
        self._draw()

    def config(self, **kwargs) -> None:
        if "state" in kwargs:
            self.state = kwargs["state"]
            self.canvas.config(
                cursor="hand2" if self.state == "normal" else "arrow")
            self._draw()

    configure = config

    def _colors(self) -> tuple[str, str, str]:
        pal = self.pal
        if self.state != "normal":
            if self.kind == "primary":
                return (_blend_hex(pal["ACCENT"], pal["BG"], 0.55),
                        "#ffffff", "")
            return (pal["BTN_BG"], pal["FAINT"], pal["BORDER"])
        if self.kind == "primary":
            fill = (pal["ACCENT_PRESSED"] if self._pressed else
                    pal["ACCENT_HOVER"] if self._hover else pal["ACCENT"])
            return fill, "#ffffff", ""
        if self.kind == "ghost":
            fill = (pal["BTN_ACTIVE"] if self._pressed else
                    pal["BTN_HOVER"] if self._hover else pal["BG"])
            return fill, pal["FG"], ""
        fill = (pal["BTN_ACTIVE"] if self._pressed else
                pal["BTN_HOVER"] if self._hover else pal["BTN_BG"])
        return fill, pal["FG"], pal["BORDER"]

    def _draw(self) -> None:
        canvas = self.canvas
        canvas.delete("all")
        fill, fg, outline = self._colors()
        w, h = self.width, self.height
        canvas.create_image(
            w / 2, (h - 2) / 2,
            image=_aa_rounded_rect_image(
                max(2, w - 2), max(2, h - 4), (h - 4) // 2,
                fill, self.pal["BG"], outline))
        canvas.create_text(w / 2, (h - 2) / 2, text=self.text, fill=fg,
                           font=("Segoe UI", self.font_size, "bold"))

    def _on_enter(self, _event=None) -> None:
        if self._hover:
            return
        self._hover = True
        self._draw()

    def _on_leave(self, _event=None) -> None:
        if not self._hover and not self._pressed:
            return
        self._hover = False
        self._pressed = False
        self._draw()

    def _on_press(self, _event=None) -> None:
        if self.state == "normal":
            self._pressed = True
            self._draw()

    def _on_release(self, _event=None) -> None:
        was_pressed = self._pressed
        self._pressed = False
        self._draw()
        if was_pressed and self.state == "normal" and self.command:
            self.command()


class _GsScrollbar:
    """Scrollbar vertical do design system: fina, trilho discreto,
    thumb pill cinza que acende em vermelho neon no hover/arrastar,
    sem setinhas. Some (não desenha nada) quando o conteúdo cabe.

    API compatível com o uso do tk.Scrollbar: set(first, last) como
    yscrollcommand, command=<widget>.yview, pack(). Arrastar o thumb
    rola junto; clique no trilho salta uma página na direção."""

    WIDTH = 12

    def __init__(self, parent, pal: dict, command=None,
                 bg: str | None = None):
        import tkinter as tk

        self.pal = pal
        self.command = command
        self._first, self._last = 0.0, 1.0
        self._hover = False
        self._drag_offset: int | None = None
        self.canvas = tk.Canvas(parent, width=self.WIDTH,
                                bg=bg or pal["BG"],
                                highlightthickness=0)
        self.canvas.bind("<Configure>", lambda _e: self._draw())
        self.canvas.bind("<Enter>", self._on_enter)
        self.canvas.bind("<Leave>", self._on_leave)
        self.canvas.bind("<Motion>", self._on_motion)
        self.canvas.bind("<ButtonPress-1>", self._on_press)
        self.canvas.bind("<B1-Motion>", self._on_drag)
        self.canvas.bind("<ButtonRelease-1>", self._on_release)

    def pack(self, **kwargs) -> None:
        self.canvas.pack(**kwargs)

    def grid(self, **kwargs) -> None:
        self.canvas.grid(**kwargs)

    def set(self, first, last) -> None:
        """yscrollcommand do widget rolável (frações como texto)."""
        try:
            self._first, self._last = float(first), float(last)
        except (TypeError, ValueError):
            return
        self._draw()

    def _thumb(self) -> tuple[int, int, bool]:
        return scrollbar_thumb_geometry(self.canvas.winfo_height(),
                                        self._first, self._last)

    def _draw(self) -> None:
        canvas, pal = self.canvas, self.pal
        canvas.delete("all")
        height = canvas.winfo_height()
        y1, y2, visible = self._thumb()
        if not visible or height < 24:
            return  # conteúdo cabe: barra some, sem trilho inútil
        # trilho discreto/transparente: só um fio central
        _round_rect(canvas, 4, 2, 8, height - 2, 2,
                    fill=_blend_hex(pal["BG"], pal["BORDER"], 0.55),
                    outline="")
        active = self._hover or self._drag_offset is not None
        if active:  # brilho neon discreto atrás do thumb aceso
            _round_rect(canvas, 0, y1 - 2, self.WIDTH, y2 + 2, 6,
                        fill=_blend_hex(pal["ACCENT"], pal["BG"], 0.78),
                        outline="")
        thumb = pal["ACCENT"] if active else _blend_hex(
            pal["FAINT"], pal["BORDER_STRONG"], 0.45)
        _round_rect(canvas, 2, y1, self.WIDTH - 2, y2, 4,
                    fill=thumb, outline="")

    def _over_thumb(self, y: int) -> bool:
        y1, y2, visible = self._thumb()
        return visible and y1 <= y <= y2

    def _on_enter(self, event) -> None:
        self._hover = self._over_thumb(event.y)
        self._draw()

    def _on_motion(self, event) -> None:
        if self._drag_offset is not None:
            return
        hover = self._over_thumb(event.y)
        if hover != self._hover:
            self._hover = hover
            self._draw()

    def _on_leave(self, _event=None) -> None:
        if self._hover and self._drag_offset is None:
            self._hover = False
            self._draw()

    def _on_press(self, event) -> None:
        y1, y2, visible = self._thumb()
        if not visible or not self.command:
            return
        if y1 <= event.y <= y2:  # pegou o thumb: arrastar
            self._drag_offset = event.y - y1
            self._hover = True
            self._draw()
        else:  # clique no trilho: salta uma página na direção
            self.command("scroll", -1 if event.y < y1 else 1, "pages")

    def _on_drag(self, event) -> None:
        if self._drag_offset is None or not self.command:
            return
        y1, y2, _visible = self._thumb()
        fraction = scrollbar_fraction_for_thumb_top(
            self.canvas.winfo_height(), y2 - y1,
            event.y - self._drag_offset)
        self.command("moveto", fraction)

    def _on_release(self, event) -> None:
        self._drag_offset = None
        self._hover = self._over_thumb(event.y)
        self._draw()


class _RoundedEntry:
    """Campo de texto com caixa arredondada e anel de foco no accent.
    Delega get/insert/delete/bind/focus_set/config para o Entry interno."""

    def __init__(self, parent, pal: dict, width: int = 20,
                 justify: str = "left", font=("Segoe UI", 10),
                 bg: str | None = None, height: int = 38):
        import tkinter as tk

        self.pal = pal
        self.height = height
        self._focused = False
        self._state = "normal"
        char_w = 8 if "Consolas" in str(font) else 7
        self.canvas = tk.Canvas(parent, width=width * char_w + 24,
                                height=height, bg=bg or pal["BG"],
                                highlightthickness=0)
        self.entry = tk.Entry(
            self.canvas, bg=pal["INPUT_BG"], fg=pal["FG"],
            insertbackground=pal["ACCENT"], relief="flat",
            justify=justify, font=font, highlightthickness=0,
            disabledbackground=pal["INPUT_BG"],
            disabledforeground=pal["FAINT"],
            readonlybackground=pal["INPUT_BG"])
        self._window = self.canvas.create_window(
            12, height / 2, window=self.entry, anchor="w")
        self.entry.bind("<FocusIn>", self._focus_in)
        self.entry.bind("<FocusOut>", self._focus_out)
        self.canvas.bind("<Configure>", self._draw)
        self._draw()

    def _focus_in(self, _event=None) -> None:
        self._focused = True
        self._draw()

    def _focus_out(self, _event=None) -> None:
        self._focused = False
        self._draw()

    def _draw(self, _event=None) -> None:
        canvas = self.canvas
        w = canvas.winfo_width()
        if w < 40:
            w = int(canvas.cget("width"))
        canvas.delete("box")
        outline = (self.pal["ACCENT"] if self._focused
                   else self.pal["BORDER_STRONG"])
        _round_rect(canvas, 1, 1, w - 1, self.height - 1, 10,
                    fill=self.pal["INPUT_BG"], outline=outline,
                    width=1, tags="box")
        canvas.tag_lower("box")
        canvas.itemconfigure(self._window, width=max(20, w - 24))

    def pack(self, **kwargs) -> None:
        self.canvas.pack(**kwargs)
        self.canvas.after(10, self._draw)

    def config(self, **kwargs) -> None:
        if "state" in kwargs:
            self._state = kwargs["state"]
        self.entry.config(**kwargs)
        self._draw()

    configure = config

    def get(self) -> str:
        return self.entry.get()

    def insert(self, index, text: str) -> None:
        self.entry.insert(index, text)

    def delete(self, first, last=None) -> None:
        self.entry.delete(first, last)

    def bind(self, sequence, func, add=None) -> None:
        self.entry.bind(sequence, func, add=add)

    def focus_set(self) -> None:
        self.entry.focus_set()


def _draw_nav_icon(canvas, name: str, cx: int, cy: int, color: str) -> None:
    """Ícones de linha consistentes da sidebar (sem emoji)."""
    w = 2
    if name == "Visão geral":  # casa
        canvas.create_line(cx - 7, cy + 1, cx, cy - 7, cx + 7, cy + 1,
                           fill=color, width=w, capstyle="round")
        canvas.create_line(cx - 5, cy - 1, cx - 5, cy + 7, cx + 5, cy + 7,
                           cx + 5, cy - 1, fill=color, width=w,
                           capstyle="round", joinstyle="round")
    elif name == "Benchmark":  # barras
        for dx, h in ((-6, 5), (0, 9), (6, 13)):
            canvas.create_line(cx + dx, cy + 7, cx + dx, cy + 7 - h,
                               fill=color, width=3, capstyle="round")
    elif name == "Windows":  # grade de janelas
        for dx, dy in ((-4, -4), (4, -4), (-4, 4), (4, 4)):
            canvas.create_rectangle(cx + dx - 3, cy + dy - 3,
                                    cx + dx + 3, cy + dy + 3,
                                    outline=color, width=w)
    elif name == "Inicialização":  # foguete/power
        canvas.create_arc(cx - 6, cy - 6, cx + 6, cy + 6, start=140,
                          extent=260, style="arc", outline=color, width=w)
        canvas.create_line(cx, cy - 8, cx, cy - 1, fill=color, width=w,
                           capstyle="round")
    elif name == "Limpeza":  # vassoura/escudo simples: círculo + check
        canvas.create_oval(cx - 8, cy - 8, cx + 8, cy + 8,
                           outline=color, width=w)
        canvas.create_line(cx - 4, cy, cx - 1, cy + 3, cx + 4, cy - 3,
                           fill=color, width=w, capstyle="round",
                           joinstyle="round")
    elif name == "Registro":  # sliders
        for dy, knob in ((-5, -2), (0, 3), (5, -4)):
            canvas.create_line(cx - 7, cy + dy, cx + 7, cy + dy,
                               fill=color, width=w, capstyle="round")
            canvas.create_oval(cx + knob - 2.5, cy + dy - 2.5,
                               cx + knob + 2.5, cy + dy + 2.5,
                               fill=color, outline="")
    elif name == "Mouse":
        canvas.create_oval(cx - 5, cy - 8, cx + 5, cy + 8,
                           outline=color, width=w)
        canvas.create_line(cx, cy - 8, cx, cy - 2, fill=color, width=w,
                           capstyle="round")
    elif name == "Rede":  # wifi
        for r in (9, 6, 3):
            canvas.create_arc(cx - r, cy - r + 4, cx + r, cy + r + 4,
                              start=40, extent=100, style="arc",
                              outline=color, width=w)
        canvas.create_oval(cx - 1.5, cy + 5, cx + 1.5, cy + 8,
                           fill=color, outline="")
    elif name == "BIOS":  # placa com chip
        _round_rect(canvas, cx - 8, cy - 8, cx + 8, cy + 8, 3,
                    outline=color, width=w)
        _round_rect(canvas, cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5, 1,
                    outline=color, width=w)
        for d in (-5, 0, 5):
            canvas.create_line(cx + d, cy - 8, cx + d, cy - 5,
                               fill=color, width=w, capstyle="round")
    elif name == "Input Lag":  # relógio/gauge
        canvas.create_oval(cx - 7, cy - 7, cx + 7, cy + 7,
                           outline=color, width=w)
        canvas.create_line(cx, cy, cx, cy - 5, fill=color, width=w,
                           capstyle="round")
        canvas.create_line(cx, cy, cx + 4, cy + 2, fill=color, width=w,
                           capstyle="round")
    elif name == "Histórico":  # lista com relógio
        canvas.create_line(cx - 7, cy - 6, cx + 7, cy - 6, fill=color, width=w, capstyle="round")
        canvas.create_line(cx - 7, cy, cx + 3, cy, fill=color, width=w, capstyle="round")
        canvas.create_line(cx - 7, cy + 6, cx + 3, cy + 6, fill=color, width=w, capstyle="round")
        canvas.create_oval(cx + 2, cy + 1, cx + 9, cy + 8, outline=color, width=w)
        canvas.create_line(cx + 5.5, cy + 4.5, cx + 5.5, cy + 2.5, fill=color, width=w, capstyle="round")
    elif name == "Administrador":  # cadeado
        canvas.create_arc(cx - 5, cy - 9, cx + 5, cy + 3, start=0,
                          extent=180, style="arc", outline=color, width=w)
        _round_rect(canvas, cx - 7, cy - 3, cx + 7, cy + 8, 3,
                    outline=color, width=w)
        canvas.create_oval(cx - 1.5, cy, cx + 1.5, cy + 3,
                           fill=color, outline="")
    else:
        canvas.create_oval(cx - 3, cy - 3, cx + 3, cy + 3,
                           fill=color, outline="")


def _draw_hw_icon(canvas, kind: str, cx: int, cy: int, color: str) -> None:
    """Ícones de linha do dashboard, mesmo traço da sidebar."""
    w = 2
    if kind == "cpu":  # chip com pinos
        _round_rect(canvas, cx - 6, cy - 6, cx + 6, cy + 6, 3,
                    outline=color, width=w)
        _round_rect(canvas, cx - 2.5, cy - 2.5, cx + 2.5, cy + 2.5, 1,
                    outline=color, width=1)
        for d in (-4, 0, 4):
            canvas.create_line(cx + d, cy - 9, cx + d, cy - 6,
                               fill=color, width=w, capstyle="round")
            canvas.create_line(cx + d, cy + 6, cx + d, cy + 9,
                               fill=color, width=w, capstyle="round")
            canvas.create_line(cx - 9, cy + d, cx - 6, cy + d,
                               fill=color, width=w, capstyle="round")
            canvas.create_line(cx + 6, cy + d, cx + 9, cy + d,
                               fill=color, width=w, capstyle="round")
    elif kind == "gpu":  # placa com ventoinha
        _round_rect(canvas, cx - 9, cy - 6, cx + 9, cy + 6, 3,
                    outline=color, width=w)
        canvas.create_oval(cx - 4, cy - 4, cx + 4, cy + 4,
                           outline=color, width=w)
        canvas.create_oval(cx - 1, cy - 1, cx + 1, cy + 1,
                           fill=color, outline="")
        canvas.create_line(cx + 6, cy - 3, cx + 6, cy + 3,
                           fill=color, width=w, capstyle="round")
    elif kind == "memoria":  # pente de RAM
        _round_rect(canvas, cx - 9, cy - 5, cx + 9, cy + 3, 2,
                    outline=color, width=w)
        for d in (-6, -2, 2, 6):
            canvas.create_line(cx + d, cy - 2, cx + d, cy + 1,
                               fill=color, width=w, capstyle="round")
            canvas.create_line(cx + d, cy + 3, cx + d, cy + 7,
                               fill=color, width=w, capstyle="round")
    elif kind == "disco":  # SSD/disco
        _round_rect(canvas, cx - 7, cy - 9, cx + 7, cy + 9, 3,
                    outline=color, width=w)
        canvas.create_oval(cx - 3, cy - 3, cx + 3, cy + 3,
                           outline=color, width=w)
        canvas.create_oval(cx - 1, cy - 1, cx + 1, cy + 1,
                           fill=color, outline="")
        canvas.create_line(cx - 4, cy + 6, cx + 4, cy + 6,
                           fill=color, width=w, capstyle="round")
    elif kind == "sistema":  # janela
        _round_rect(canvas, cx - 8, cy - 7, cx + 8, cy + 7, 3,
                    outline=color, width=w)
        canvas.create_line(cx - 8, cy - 3, cx + 8, cy - 3,
                           fill=color, width=w)
        for d in (-5, -1):
            canvas.create_oval(cx + d - 1, cy - 6, cx + d + 1, cy - 4,
                               fill=color, outline="")
    elif kind == "placa_mae":  # placa com trilhas
        _round_rect(canvas, cx - 8, cy - 8, cx + 8, cy + 8, 3,
                    outline=color, width=w)
        _round_rect(canvas, cx - 5, cy - 5, cx + 1, cy + 1, 2,
                    outline=color, width=1)
        for x, y in ((5, -5), (5, 0), (5, 5), (-5, 5), (0, 5)):
            canvas.create_oval(cx + x - 1.5, cy + y - 1.5,
                               cx + x + 1.5, cy + y + 1.5,
                               fill=color, outline="")
    elif kind == "monitor":
        _round_rect(canvas, cx - 9, cy - 7, cx + 9, cy + 4, 3,
                    outline=color, width=w)
        canvas.create_line(cx, cy + 4, cx, cy + 7,
                           fill=color, width=w, capstyle="round")
        canvas.create_line(cx - 5, cy + 8, cx + 5, cy + 8,
                           fill=color, width=w, capstyle="round")
    elif kind == "rede":  # globo
        canvas.create_oval(cx - 8, cy - 8, cx + 8, cy + 8,
                           outline=color, width=w)
        canvas.create_oval(cx - 3.5, cy - 8, cx + 3.5, cy + 8,
                           outline=color, width=1)
        canvas.create_line(cx - 8, cy, cx + 8, cy, fill=color, width=1)
    else:
        canvas.create_oval(cx - 3, cy - 3, cx + 3, cy + 3,
                           fill=color, outline="")


# ---------------------------------------------------------------------------
# Ícone GS embutido + barra de título própria (v0.5.1)
# O ícone é o mesmo gerado por assets/make_icon.py (monograma GS neon),
# embutido em base64 para o .exe onefile não depender de arquivo externo
# e nunca cair no ícone de pena padrão do Tkinter.
# ---------------------------------------------------------------------------

ICON_PNG_B64 = {
    16: (
        "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAB/0lEQVR42q1TS08TURSeRd+PGfqi"
        "Le106Ew70xb6MBB8xERChAUJIbpy6cIY0VQjGyMoIBT6CFTkD39+56osoHYDizP33nO/853znXtG"
        "8/uDuItp90IQoumBMLLBCAqhKOZoKe7jgZAy2YvPCsVQouWCURjES5wmHwG4ER1PYkk819NYjaew"
        "FJ1BnT4x2Ytv08hgg/cPYwlFJOSazo8b1tXlF6+NH7UO9qotvCu5eDGTxUvae+7F16s9wHfajtdC"
        "K2qoxJqU/YiMEnxmL2BsN9EvN9BnwDHPJ/YiRm4bg/ICBjzvzdfx2qygGTGQoAytSG1S3pHXQb9U"
        "wyjnoJctk2gRYwb9dJq4cjs4y9k4ov9DuogtYxYepUnfNNGyRl2HLjOaLi4JPmf2q2obFyQ5nW/g"
        "lJn7lRaG9O1XmtgmQW0awQWBl5U2epTSTZvYpf/AYUW8G9E+2w2sUHZGenBTwnnewYDl/iLwhBJ2"
        "UkW8TRWwmylhSHljq66wzxiT53PeaqJoHjJQlcsKPhYcfDKr+GaRXBrKSr6S4DGffFYquPmMx3ym"
        "fcrpWh5eJXJ4Y7nosmR5RsksGMFKjMT+d5BkWDocoGWuT+NJrNMvJhjBSoyaRJ8vMHGUpUHJYFit"
        "eZ5NNrtIE4z+d4x9/sAfgkk/ifgFoNYJmH++qQTXRFMIfgPRRmGssX/6pgAAAABJRU5ErkJggg=="
    ),
    24: (
        "iVBORw0KGgoAAAANSUhEUgAAABgAAAAYCAYAAADgdz34AAADmklEQVR42u1VW0jTYRTvQefmpvMy"
        "dbqbu6gtNzdbpa5p6jJnltr9QlkWUdRDRBcKoqKXHqKgC90NKjSphC52wQiiegjLRKILQVAQFdRD"
        "Lz318Ov85hzLHORDL9HD4f9937n8znfO7zv/cYmJSfibMu4/wJgAlCKpCiWyk5KRp1TDrNTAIN8s"
        "2WvkPEn0FK55ZojYmERGs/0NQCdKZ3IqZmqzsDwjF+t1RrTKty5VB7sqBSniSOGaZ60Rm3WZxl9s"
        "bRHbKIAqErxck462TAPaS8rRXeTDw0nVuOUN4GihFwvS9PCq08LCNc+oo81d5xQ88FWj2+PHXrsL"
        "fk1GOF4UQKtQwZWsxRoJftw0Hv2h+RicEsSHxiV4H1qIPn899uvtaMvICwvXPKOONq/L6vCucTGe"
        "1M3BaV8lgnILljkhQTEEwNrNTctBl68Kz4LN6LV50W4cj5MmJ67ku9DrqsDt2tk4YXPjvN2Dfgk0"
        "4KnEHZsHZ8xOHMgrwCFjEfbk2tGqM8Ct1iJNko7ewCo1Yx3veQJ47Q/hotGJ7dmWcF2ZbWdBKa6X"
        "1aLD6sZNRyleBBrweEI5zhqKsCXLjJVyq6XpuZghmbOEzF6VGNODAgHYlmXBwNQQPjYsQpdkvisn"
        "H1vF+ZShEBdl3ymg7RLwWqEPrxoWYtBbhavmYhyQrDeJHUnBHpJNyRJcEcuiYYD+yUF8rm1Br8WN"
        "6+4KPKiaiY81LfhUEcLLmiacs5XgoKEAHQ4vBqRHb6ub8Ka2Gffl5j2BemyRpHgLllwtINEexAN4"
        "NK0R34Jz8SMwC1+mz8MFAWC2G3UmXBYGPZUEXtU0o6+0Cv3Vs9ElwDsMDpTJTTJjmxyvRDuz83Ev"
        "vwRfJ03H96ZluCS9INenpmRgcboemwVsT44VR6TJdywuvKyfhxvSK/aDjy8KEK/JzPS8sGmw2I+3"
        "lY04K4wiTVmG+cK6VbJeK9TeLSDdpgl4LtTtKfFjhZxbYgHi0ZQUJBVJSXL8mM0Vznqb3op9eQ4c"
        "FmqSnrSlD30Zg7EYMwrwJw/tYK4jXP/dFglW14JBKSd1fGC0pQ99GYOxtLHv4E9GxRKpeYPMqLZs"
        "M06Lvqe4DA8nThsaEWJLH/oyhi78DsY47EgEq0qDUnlIc6QEqyXYBt3QkKMtfeg7PIPGPK45HTmG"
        "OQL0SWoYIyOaQlv60FcZ73/AhgxLeJ+owEjdqHYJilF/NMPn/zDASOOxAMTqfwJGQEP61fgHIgAA"
        "AABJRU5ErkJggg=="
    ),
    32: (
        "iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAYAAABzenr0AAAEyUlEQVR42u1WWUycVRTuA8zCzrAM"
        "M+wwwMwAMwMUKDAspWERKDQsVYrtg4kaX9SokSZqXBsTfXBpXF7Qqona1MY2aRqjNjYhGq0PrYmJ"
        "TeuDRKJJE9rEJkUr5PP7/v6DgzMtoTbRBx5O5s6953znO+eec+6/KTHRiv9SNm0Q2CDwvyRgp6Ra"
        "bHBY7cixJiHXFK0zLHYkJ9pgidLXWns6+6e+JJsirDRi2k39hEQLJQ4BO4FctmTUJWdgID0HOzPz"
        "sNvhMkTrralZKLenEsyOhASLIVprT2fR+rdzPUkZy3AaWA3ELCB2En1EbFcRsFHEuDXFgYfc5Tjk"
        "b8QXviZ8F2zH6ZpWzNa24c2KEEYJWEaHilqitfZ0Jh3pymbW14yvA234pLIBB32NeDjfgxZiO6LI"
        "rxBIMiNvS3Xg0ZxifBYK4/LwncC2MWBkD9C70/j9tXccb7grMU6H1UnphmitPZ1F60Zs/+gYxi9D"
        "k3g31Iqh9Fw4GWQMgUyyakrJxDQj/9TbiLm6rVjsmcDltkEsEXC5c4cBvNQ9irO1Ycx4grjL4TZE"
        "a+3pDKaubBZaB/BbzzjmmnpwpmsIr3jr0ZOWbWQ5hoCb0e/KdOHk5i78SdZXyPrL0iBed1fgxbxy"
        "vOTy4HChHz/4tuDi9imc7hvDfp4dKPDiwuCkEelCTTuOF9fgZerK5llnKfblleGx3BI8kF2IQUbv"
        "TUozCjymC0rsKXiQSj+TLQZ2YZGRv0YH/SyeIItnM7OjAttf5MOp7mF83jnAtFfgREkA6L/DsPne"
        "22w4aqZuiDa1vJ7a5HT46bSCdaIg05lpa7w2VBU/TqaL4aFr98c0KupupqyeYJ2s8Elm6ClGNZNf"
        "ZUT4NNfHimqA4d2GzXl/i4GhNEtfxSxbFana0HajOSACT9D4qggIsGMEHxT6MJ1bjBfcHrxf5MeJ"
        "siBOldfjq/I6zBR6sZdnIvlT34RhsxjoxBlPA47yGg5T3qaObCfZkjXMRlpU6mMIeEjgSUa03L59"
        "JQMnmd4j/mbM644jlc1U6/cS9+T87qx87HOW4Zuy0MpZdBdcYr0cDbTiHuoFeB1qQdutIKCIP2SG"
        "Blkj25jy50jix57RuG04z7o6xAIWWdWF6mDdV3CwqBrzVVuAYNe186EpHOFeO+eG+rqDd77XWYID"
        "tPmouNq4gmMltThf2YQldtQi9Y/Xdxgzw2VNjm3DtYpQUT7DDF1kq0Uy8DEJhElA01CgumcVngpQ"
        "olH8Dtt0uXPEsJlr6cP97JJiW0osgbXaUENKLaZWM66BrfcewXtJTFWu1Or9ENmQKbfRVnPkd2LJ"
        "RtjyIV9yvuoK1hpEGi4aMgtmBi6YRbiHk/Be3u3zHDgaTK+aQ0giW2EIS5jClg/5iqmBmxnF92UV"
        "YJrvxmy4H1c4cmGO4qtMuWxkKwxhCVPY8pEZrwhv5jFSXTySU4Sz/ROrOySqC4QhLGEK22U+x3E/"
        "SNb7HJdSdnD9VlU9vg2EcS7YgXN1nSvPsWyFISxhCtt2vUFkfKGwMNbzQaJ+1ozX6J3i3UZex2h9"
        "YQhLmPbEG0zCCIH1fJJZzU8x3anOnaZE6wsj1fwUM/yYPq5LIKIQvY7+v3IeByyexMXZILBB4NYQ"
        "sPwLAn///wvyOtRfOaws7wAAAABJRU5ErkJggg=="
    ),
    48: (
        "iVBORw0KGgoAAAANSUhEUgAAADAAAAAwCAYAAABXAvmHAAAGBUlEQVR42u1Ya2hbZRjejyZp0jZJ"
        "kzRN27Rpmq5pmqTp2rRpel/tXetadWJ11CnihamgDN3wj7c6VARhOoThVBAHglORDS8oqFU2p45J"
        "h2WKCor+2A9F8AIqr+/z9SQ9Jz1NTjJXFM+Pl5yc73svz/dev7PJYDDRf5k26QB0ADoAHYAOQAeg"
        "A/g3AygzFpO3uIRiJXbqK3PQVqtT0FCZkwaZBph6+X0br/uKS8lmNJNRRQ7eYQ17sBc8A5IMyJLL"
        "TclOya2TyS0qMiooKwATE5inbBX0YGUDvVjbQm/VRwW97ovSUV+EXqsL0+HaEO3zNNDl9kpqNJeR"
        "xVC8RhbeYQ17sBc84IUMyErJfYOfj2WRmxcAMHSXOmi/L0S0bV6dpubSz4eDHTRqdZGdTytTFt5h"
        "DXvUeNfKvTr9/ALzjEhyFQDUQghusnLY1HDYwH27XF76ONilCcDXbYO0x+1j0OVUy55zsEIQnvEO"
        "a9iTL4D3w0maYS84TObcOYBT97O7LuawubfSL9z6Z+uQJgAUH6MP/DF62BMQbo+V2AThGe+whj35"
        "AjjSHKdxa4WqZ9cAQLIggQ42xuiPybkVJaPb6a/YEH0b7qXlULegJabTzQn6lL1ztiVJv7TyyW6d"
        "XdnPdCScoGvKqwThOfUee7AXPOCFjCVJJugM02eS3Heb4nTIH6GdrhoKWaxUopJbawA42U04sROR"
        "HsVpLPLp3V3hE2ugy5hmmWbsbrqVw+xlTjoauSLNcyY+THdW1AmebzpHVmXxHiTp7a5awTsryVKT"
        "iyjo50rUZLaK8DFpKaMuk4V28Kl9FRtUAHje2yyEoaxmUthio91s7LnhmTTPh1sGhJEIw1+TkwoA"
        "+6s3U5xzQk2WnEqZcOrFUm4atAKA289GeldOFMRuP1jTJJSqCalkHlSJx/1hejvcTcdaumhvdYCm"
        "bW66iz3wc8fIqqz+aXqU8yHCoFOVBL8Gld+CGhkAzJV7aLm1X+GBp6qbKMEAkEhobAFOdLgWFGVj"
        "kDcAjnC6wVlDFzGgLt4PL5xLjCk88HRNkCY4PFL8Qcsqod6nKphZJeY15ICFrmIAS619CgAH2O1b"
        "2UiUVoQYYvsBDo/7mBAm9zMtcLNDw7ujolbELwDMO6rpRPugAsBHDW1CHnghY4Gb1T6J7nHX007m"
        "AS88ayoEwJUM4FSIK8fgthXqmxZxiwTD6Z5MjCrW0s/JKfH7Zc8EPRGI0iUcQjjph3zNdKpjiH5H"
        "LnSOqfPKaCk5Rrs9fopyCTYXCuB0VOkBALiWT+axqsD6fUBWhT5pHxL7U3PP9fx8iEPnp/ZhTX3g"
        "1UCbODCEk12E0wYD+KFrjG5ib9WbS6mcDUBszzuqaDGS1ATgO+45T7JO5FUnh5PHVCKq0YaEEOh7"
        "LsM38l6MJKgqGE9QBBbqgrScHM8aQoISE/Qbh9xxzp89XNHa2ZMorTmHuUKSGCX2i8a4wgOoPDc7"
        "vWkACAE890vhtJfnIrUkfpb7zeeNHYpR4mioS0zE5ZnDnBqAQsroJAt/huNbDuDHxDjdwgC8EgA0"
        "IjQlHBDiWs4vL6Powi/x2C4HgMPEoYJXE4B8GhmEoCmhOaFJpXjQvDDJetlYeYMqMmRvUtABXWKu"
        "kmTBFtjk0gog31ECSpEjcg9gfLiNmxguRGbp9EtzjA4g6IAuuQdgyw6tAAoZ5tBtMaDJAWCAQxK3"
        "sHdaODRwfUSooTdgxLiUSW2Ygw7okgOALViDbTkB/JPj9Ha7R9xvd7nr6Dl/lN7Z3EGLTMeDnXSS"
        "+dTGaeiALuiEHNgAW2CTzbjBF5okX0fh+vd4MlXrFdn6AHRCN2yALf517toX9EqJ5nUdl8zl+HDe"
        "AKATumEDbIFNxnw/q5zPpR7x6eakw132zba+vAFAJ3SrfYnYkM8qEI6qgiRGGD3CYYXqAhmo868w"
        "n9pnFaxDF3RCt0lWrjPpgn7YggIoR/dsYFBbeL2HTxQy+gU5VT9sYR26oBO6DecLQL5Z7aaUzb3y"
        "PZn8mXvW0634r9IEdQA6AB2ADkAHoAP4HwBYR2AuENkAaJWXC8DfD7q9Cyx7hRYAAAAASUVORK5C"
        "YII="
    ),
    64: (
        "iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAL00lEQVR42u2aeXRVVxXG+wdkhAwQ"
        "EkISyEBCgIQEAgSSkjCEOQTKIGVopcVq61xbq7W2VC3WoWotDm2dKlppq0tErSirVZyqlgpUKBUr"
        "BURr6cJKpVIglO33u+9cuHl5Ce8REpfL98de791379nnO9/Z09n3XdK7d6L9P8slcQLiBMQJiBMQ"
        "JyBOQJyAOAFxAuIExAmIE9CZJEiSJCm9k6xvQpKlJyRbhqRfBMl0wv00SR89z7hEp6ezORLdHIxJ"
        "czp8fe3mSmwvPAe2vm7OpLA5ezmJiYAEBwowAxNTrSi5rw1PSbNRqek2JjXDagIyxsloSWVKug3T"
        "c0OS+lhOYooHLFl6EjqYg3s8w7OMYSw6Rgf0Buca2yfTxgWEa54dqTElwpiblOoRkurIv2ALgEUW"
        "XyBQLHpqWn9bmJFjb+w3yN7SP8+u7Z/vJM+7vkayul+ercjMtfnp2dbQt78HKk+AWGBSB3Nwj2d4"
        "ljGMRQe6rnG6rw3M97asfHu75B1ZBZ5wvVr3l2YOtBlpWR4ZhcKMZUDuBRMAg7BZpcU3C9Q7Ndkn"
        "B5bY1/PLbePgkbbJyfckXH+nYIQ9VDDcvpRXZmsHFntgZ6UNsAotjN1NiQCG37jHMzzLGMaiA13o"
        "3Ojm8Of70ZAK+7HkJ0MqbYtks74/rGc/N6jU3jdgiLdJWEq+SMAlYiLA98dkSZaAjZA5zkkfYO8d"
        "MNg21TTanklz7OjkBWbTFpnVzQ19Onm9dqadnLrQXmxsse31s2zDqDqPtOnalTLpCe1IaNeT3Bz8"
        "xj2e4VnGMBYd6EJncI7wOa1xvvd5Ss/ub2i2LROa7OacQg9zufTiClET4Ps8JpmtxePvmBRm9rW8"
        "Yfb89IVm8688JwAIXk9qOfu9VbJbgO4dVOaZ8BS5T1lymrfb/Z3wnd+4xzM8y5jWDnRGnHPOsjbX"
        "++YstXtkPcvlQtWyAuaJmgB2BMYwHc8kxSL+9XmZ1hNFVXZy9uVRE4AcnbbQflo4yj6TO9TerAU2"
        "icxKuROLRvjOb9zjGZ5ljHWBgBeal9n9ctErFacInlmxEEAKGuT5fIbNlc/fILPHF3+hxR8uq203"
        "2fkIsOlL7FDpeHussNIjERNvkd7JCnRIi4sr3OMZnmVMVwh4ThZwd16pXa6ASOyKyQKI+OwMZv8e"
        "LX5jdb09M26avTJxtll9c8j/AOTk9PiZ1jppnp2UnJAcr5lmrwfu24TQuH9MnGU7xk61hyon2I3S"
        "SxZB+M5v3OMZbw7GuPHoQucJNwdzndKcQQw+pqP1c21P7XTbNKbBbsweYjMVUFlLRiwxAHMhhVzR"
        "L9fuzR9mB+aGmXzVFDtYOs5+W1TtRWKi9Ib84fYtyYMyuwf1+X1F6V/JYv48dKydrGk6O/ZYy0rb"
        "Mf0yW6fd/oAA3ppd6FnX3hmL7ExwjrHT7S+a4zea44eDKzyd6GYOf65vKzOQHb47eMTZ7EOMIkO9"
        "WxY1T5aF/5Na+8SSBQhKdX362buk5FGZZBtgkn+ParTH5af35JZ6WeFq7eIqt5vIVZLr9TtAALa/"
        "urFNUPyTFvuAFvMxpbm75fOkr9fmLm8zR6sIwOVwi5vcHL7+VU5WI4obbwrUHisV9BYo/U2Ra1Gz"
        "ULtkJoSyTtQEkPPxzVu0O78rGdN29yVHKibZN7QAAiNuAstMVumEawBgQeTyx0dOsMPNy+14yxX2"
        "8rwV9rSyyJe1U58QQfdp958srjZrXtGWZJk8OwyRsxWECWS+/lFOqjzJ8KTa+0z3gjYVZGFyqPrE"
        "9FM6qD47JIAASFT+UE6R7RpaEwpIAfnriDrt/lBbLKapD/q7ifyaHRcqVila37eft1Priirs55fK"
        "/xvm2jbVD5tqp9pHRcwa6b9PKe9pSFb+Ds5xtGqyfUUkQSKLIx1nBuaIJBmBcwAmnxzF+SMiAfgM"
        "O7s2p9j2lo1rZwEvVFzqmS6VFjXCAIEDIJbD2MEyO4oP3AiScJPP6nl2/QsyaRZOCYuLkfZ+Xzy6"
        "nQW8Kgv4pqyM1Igezh/50k1qPiep3mb5NUWa2+3Erp4GfQLYpeciEHBYBLAQ6vSJAseBhcPIJO34"
        "VI2jmiMAkYIobAh2mPtduSX2Ybd4dhYf5prUF07AqbFNXpl7h+7j97gBemcEhGtcdYLmBgNmz2aw"
        "+4ldJYD0cacI2Fc2PmIMwDyvU71+mXZ4QUa2F6RImUR1XAfyWDB1+Vf1LLvJGH7jOQhAsA7uHZ69"
        "tO08CoK75RrU/pB9h6wRsj4i4TvEcP1+kcu5YZFwsBlDZSm4YEeHn6gIyHcEEKWfhwB2JyBHKyd5"
        "qeiDWizp5nYt6oEhI21LSbVtKx1rO0trbM+w8ba3vNb2lU+wA/o8oM+dsqbNCnjrCso98yc+AB6y"
        "fj252V6CBH8epc6TFQ32kuLNfo3dJb27pfMZybOSPdK1S5+/HDrGHimqtDvzQhaJNRD5O0p7URPA"
        "iezjMtuDw2rbWQBpkJ35tPwXH96sg8dB1QpnOqkE/e8nlAmoAxiLBQH6aucK5PE/aNePlU+MqRL8"
        "pzLLk1NbvA3D7egLYMV9A4HwohJwXAQ8Kv/8oiI45r1NpzYWZlEQ4BGospUUR4lNzibjECxvljmv"
        "lzvsEAmtTYtjKoWPzFzibQouiC5IIBhnnScm/FcIwMS3qpAiOBLcyOlUnsQSfPoRVZaHpsyP+Syw"
        "p6TGNmjsbSJhmSwBdyhxMSElloZId7qAT8B2pT6Asvu0v3ITU718TzAjiG6tn2kvNi+PiYDXyuts"
        "j+oWmiW4g5+l0J+WkNRzQZCA9XcFL6tsDAlngaAOHafx9dtyCr00Rp+RrhN+i+m+Qbu3RjrXS+dj"
        "JaPtqTIFVi0sGAT/qCB4aPhEOzKi3guWpsLJ1/+y9D/VtMDWSge1CtUhDZceS4OkKQ44mPmrBDSl"
        "tHAL2AkB2ecI8LtCFDzjRQJHZOr8G5zO213a89MgmYP0yEEIXachINiDUGDcoHsUUujLjuU43NVC"
        "CL+GkLvkQpwYIxGwQy5wa4CARNeHoKIjeI1wOmmOTpPOJlf4+EUQc6xUHbFGVoQ7vlLZ0A7nVqVc"
        "DlINbo4eK4WL3DmAHE+T8nQEAih/caFGgctxu+O/E8BfsYagzvyzEiqD8Wt2lo7P/bI2NiUcJ25D"
        "2Q2BlMw9dhgCeLXrJ+AqHGza6NDBh3M+aQ8LYIGpYS9cMs5z8CGy0z5fkjHQ6y38jZgThhPsrKEp"
        "VgK6ehzm6IqJcpQl33O0DbeAnyk+0LrGrDm+YvalshwIDR55fb0EsuBxmDmZGwxgAVM4TrDf4tws"
        "1xHQq1fCOemd0D0NEa7xPZoZNDVaw1yA5gfBi6DJewbcBT/lAEX+XuWaKlcF9GJNwYYIczA3GMAC"
        "puAcYAY7a2Atvpu1IaBXQve1xGhjYea0tYJBEGC0vyCH3SPlIW/NCr0IoUGCHmKHp7dguKdvvaf3"
        "XEuMe8wNBrCAKYgRzGBnDaMDXeGoCOiJpii757e2bpIrPFxVZ9vHN9nhutl2SjrOaAw6fL3HxrRt"
        "ip6O1BTVHGAEK5jBzhqCTdGoCOiJtjgBlCxCnv6UAiptstbOqscoKkGwgRGsYAY7axgUaIpGRUBP"
        "vBipVQrjk6YIPYN9Mxd3Xj6fhwAwPeGaqGAFM9jzw5qiURHQE6/GqBUodDi+0j3eLZ1nukAAmMAG"
        "RrCCOdu9kg82RaMioCdejlI7DEs5F2c2jZtsz0rnv6Y4ncSaMJ2RXo6CASxgAhsYwRrqCiW2a4pG"
        "TYD/QHe9Hk91cYZ8Tt1//YAC73RJTkcXWeQHAb2RXo9zDQawgKnZ8/l0D2tqV1pi4QR0xx8kklyc"
        "oQAC9DTXFPHbZNc54buvM/wPElyDASxg8l+EZIT9CcMvesJ3P2oL6I6/yITrLHY6q/y/v3SgN/w3"
        "MDAOTOiJ9CIk0sJjIqC7/iQVSWdmJzoj/Z5xnj9FXRQCwsno7DqoPFxfZ9fB3zoaH2lMRwvt8t/k"
        "4gTECYgTECcgTkCcgDgBcQLiBMQJ+N8ngJNgtxHQ6yIT0Nn4Cyagk3H/Af5mHeggc6/fAAAAAElF"
        "TkSuQmCC"
    ),
}


def icon_png_bytes(size: int) -> bytes:
    """PNG do ícone GS no tamanho pedido (validado: assinatura + IHDR)."""
    if size not in ICON_PNG_B64:
        raise ValueError(f"tamanho de ícone não embutido: {size}")
    data = base64.b64decode(ICON_PNG_B64[size])
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or data[12:16] != b"IHDR":
        raise ValueError("ícone embutido corrompido (não é PNG)")
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (size, size):
        raise ValueError(f"ícone {size}px veio {width}x{height}")
    return data


def icon_ico_bytes(sizes: tuple[int, ...] = (16, 24, 32, 48, 64)) -> bytes:
    """ICO (entradas PNG) montado dos PNGs embutidos, p/ iconbitmap."""
    images = [(size, icon_png_bytes(size)) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    entries, blobs = b"", b""
    for size, img in images:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0,
                               1, 32, len(img), offset)
        blobs += img
        offset += len(img)
    return header + entries + blobs


def titlebar_buttons(kind: str) -> tuple[str, ...]:
    """Botões da barra própria por janela (splash é transitória)."""
    if kind == "principal":
        return ("minimizar", "maximizar", "fechar")
    if kind == "splash":
        return ("fechar",)
    return ("minimizar", "fechar")  # ativação


def titlebar_spec(theme: str, kind: str) -> dict:
    """Cores/botões da barra de título mesclada com o tema."""
    pal = theme_palette(theme)
    return {"bg": pal["BG"], "fg": pal["FG"], "muted": pal["MUTED"],
            "hover_bg": pal["BTN_BG"], "close_hover_bg": pal["ACCENT"],
            "border": pal["CARD_EDGE"], "buttons": titlebar_buttons(kind),
            "resizable": kind == "principal", "height": 42}


def clamp_window_size(width: int, height: int,
                      min_width: int = 900, min_height: int = 620
                      ) -> tuple[int, int]:
    return max(min_width, int(width)), max(min_height, int(height))


def maximized_geometry(work_area: tuple[int, int, int, int]) -> str:
    """Geometria Tk cobrindo a área útil (sem a barra de tarefas)."""
    left, top, right, bottom = work_area
    return f"{right - left}x{bottom - top}+{left}+{top}"


def drag_geometry(width: int, height: int, start_x: int, start_y: int,
                  dx: int, dy: int) -> str:
    return f"{width}x{height}+{start_x + dx}+{start_y + dy}"


def parse_geometry(geometry: str) -> tuple[int, int, int, int] | None:
    """'1020x720+100+50' -> (1020, 720, 100, 50). None se inválida."""
    try:
        size, x, y = geometry.split("+", 2) if geometry.count("+") >= 2 \
            else (geometry, "0", "0")
        width, height = size.split("x", 1)
        return int(width), int(height), int(x), int(y)
    except (ValueError, AttributeError):
        return None


def geometry_animation_frames(
        start: tuple[int, int, int, int],
        end: tuple[int, int, int, int],
        steps: int = 12) -> list[str]:
    """Quadros de geometria com easing (ease-out cúbico) para
    maximizar/restaurar sem o salto seco que bugava o visual."""
    frames = []
    for i in range(1, steps + 1):
        t = i / steps
        eased = 1 - (1 - t) ** 3
        values = [round(a + (b - a) * eased) for a, b in zip(start, end)]
        frames.append(f"{values[0]}x{values[1]}+{values[2]}+{values[3]}")
    return frames


def preferences_file() -> Path:
    return app_data_dir() / "preferencias.json"


def load_theme() -> str:
    try:
        data = json.loads(preferences_file().read_text(encoding="utf-8"))
        theme = str(data.get("tema", "dark"))
    except (ValueError, OSError):
        theme = "dark"
    return theme if theme in THEMES else "dark"


def save_theme(theme: str) -> str:
    theme = theme if theme in THEMES else "dark"
    update_preferences(lambda data: data.__setitem__("tema", theme))
    return theme


def theme_palette(theme: str) -> dict:
    return THEMES[theme if theme in THEMES else "dark"]


# Link do servidor de Discord onde o cliente solicita a key.
# PLACEHOLDER: troque pelo convite real (ex.: "https://discord.gg/seu-servidor")
# antes de compilar/publicar para os clientes verem o link. Tambem da para
# configurar pelo painel Administrador (salvo em preferencias.json, vale
# neste PC; para distribuir, o caminho e esta constante na build).
DISCORD_INVITE_URL = ""

DISCORD_NOT_CONFIGURED_MSG = ("Link do Discord ainda não configurado. "
                              "Solicite sua key ao suporte do GS Boost.")


def _load_preferences() -> dict:
    try:
        data = json.loads(preferences_file().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (ValueError, OSError):
        return {}


def _save_preferences(data: dict) -> None:
    preferences_file().write_text(json.dumps(data, indent=2),
                                  encoding="utf-8")


_preferences_lock = threading.RLock()


def update_preferences(mutator) -> dict:
    """Lê-altera-salva preferencias.json sob trava: escritas
    simultâneas (tema, jogo, Discord, update dispensado) não
    apagam as chaves uma da outra."""
    with _preferences_lock:
        data = _load_preferences()
        mutator(data)
        _save_preferences(data)
        return data


def validate_discord_url(url: str) -> str:
    """Normaliza/valida o link do Discord. Vazio = sem link (limpa).
    Levanta ValueError para URL invalida."""
    url = (url or "").strip()
    if not url:
        return ""
    if any(ch.isspace() for ch in url):
        raise ValueError("O link não pode conter espaços.")
    from urllib.parse import urlparse
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Informe um link válido começando com "
                         "https:// (ex.: https://discord.gg/seu-servidor).")
    if "." not in parsed.netloc and parsed.hostname != "localhost":
        raise ValueError("Informe um link válido começando com "
                         "https:// (ex.: https://discord.gg/seu-servidor).")
    return url


def get_discord_invite_url() -> str:
    """Link configurado no painel (preferencias) ou a constante da build.
    Retorna "" se nenhum dos dois for um link valido."""
    for candidate in (_load_preferences().get("discord_invite_url", ""),
                      DISCORD_INVITE_URL):
        try:
            url = validate_discord_url(str(candidate or ""))
        except ValueError:
            continue
        if url:
            return url
    return ""


def save_discord_invite_url(url: str) -> str:
    """Salva (ou limpa, com vazio) o link do Discord nas preferencias."""
    normalized = validate_discord_url(url)

    def mutate(data: dict) -> None:
        if normalized:
            data["discord_invite_url"] = normalized
        else:
            data.pop("discord_invite_url", None)

    update_preferences(mutate)
    log_event("DISCORD_LINK", "configurado" if normalized else "limpo")
    return normalized


def discord_request_action(url: str | None = None) -> tuple[str, str]:
    """O que o botao 'Solicite sua key' faz: ("open", url) ou
    ("warn", mensagem) quando nao ha link configurado."""
    link = get_discord_invite_url() if url is None else ""
    if url is not None:
        try:
            link = validate_discord_url(url)
        except ValueError:
            link = ""
    if link:
        return ("open", link)
    return ("warn", DISCORD_NOT_CONFIGURED_MSG)


def open_discord_invite() -> tuple[str, str]:
    """Abre o Discord no navegador, ou devolve o aviso amigavel."""
    action, payload = discord_request_action()
    if action == "open":
        import webbrowser
        webbrowser.open(payload)
        log_event("DISCORD_LINK", "aberto pela tela de ativacao")
    return action, payload

# --- UX de abertura: janela compacta, loading e switch de tema ---

ACTIVATION_WINDOW_SIZE = (420, 545)
SPLASH_WINDOW_SIZE = (420, 404)
ACTIVATION_LOADING_STEPS = ("Validando key...", "Ativando...",
                            "Carregando GS Boost...")
SPLASH_LOADING_STEPS = ("Lendo licença...", "Carregando preferências...",
                        "Preparando interface...")


def theme_switch_position(theme: str) -> float:
    """Posição da bolinha do switch: 0.0 = esquerda (dark/lua),
    1.0 = direita (white/sol)."""
    return 1.0 if theme == "white" else 0.0


def theme_from_switch_position(position: float) -> str:
    return "white" if position >= 0.5 else "dark"


def centered_geometry(width: int, height: int, screen_w: int,
                      screen_h: int) -> str:
    """Geometria Tk 'LxA+X+Y' centralizada na tela."""
    x = max(0, (screen_w - width) // 2)
    y = max(0, (screen_h - height) // 2)
    return f"{width}x{height}+{x}+{y}"


class LoadingSequence:
    """Estados do carregamento (ativação/splash), testável sem GUI."""

    def __init__(self, steps: tuple[str, ...] = ACTIVATION_LOADING_STEPS):
        self.steps = tuple(steps) or ("Carregando...",)
        self.index = 0
        self.running = False
        self.failed = False

    @property
    def text(self) -> str:
        return self.steps[min(self.index, len(self.steps) - 1)]

    @property
    def done(self) -> bool:
        return self.index >= len(self.steps)

    def start(self) -> str:
        self.index, self.running, self.failed = 0, True, False
        return self.text

    def advance(self) -> str:
        if self.running and not self.done:
            self.index += 1
        if self.done:
            self.running = False
        return self.text

    def fail(self) -> None:
        self.running, self.failed = False, True

    def finish(self) -> None:
        self.index = len(self.steps)
        self.running = False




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


def _set_app_user_model_id() -> None:
    """Windows: identidade própria p/ barra de tarefas usar o ícone GS
    do .exe (e não agrupar/herdar o ícone padrão do Tk)."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "GSBoost.App")
    except Exception:
        pass


_GS_IMAGE_REFS: list = []  # PhotoImages da janela atual (GC em outra
# thread derruba o Tcl: "async handler deleted by the wrong thread")


def _clear_image_refs() -> None:
    """Janela fechada: solta as PhotoImages dela. Sem isso, cada
    troca de tema acumulava imagens mortas na lista para sempre."""
    _GS_IMAGE_REFS.clear()


def _apply_window_icon(root) -> None:
    """Ícone GS na janela, Alt+Tab e barra de tarefas (sem pena)."""
    import tkinter as tk

    try:
        images = [tk.PhotoImage(data=ICON_PNG_B64[size])
                  for size in (16, 24, 32, 48, 64)]
        root.iconphoto(True, *images)
        _GS_IMAGE_REFS.extend(images)
    except Exception:
        pass
    if IS_WINDOWS:
        try:
            ico_path = app_data_dir() / "gsboost.ico"
            data = icon_ico_bytes()
            if not ico_path.exists() or ico_path.read_bytes() != data:
                ico_path.write_bytes(data)
            root.iconbitmap(default=str(ico_path))
        except Exception:
            pass


def _windows_appwindow_style(root) -> None:
    """Janela sem moldura continua na barra de tarefas (WS_EX_APPWINDOW
    e sem WS_EX_TOOLWINDOW), com minimizar/restaurar pelo botão dela."""
    if not IS_WINDOWS:
        return
    try:
        import ctypes
        hwnd = ctypes.windll.user32.GetParent(root.winfo_id())
        if not hwnd:
            hwnd = root.winfo_id()
        gwl_exstyle = -20
        ws_ex_appwindow, ws_ex_toolwindow = 0x00040000, 0x00000080
        style = ctypes.windll.user32.GetWindowLongW(hwnd, gwl_exstyle)
        style = (style | ws_ex_appwindow) & ~ws_ex_toolwindow
        ctypes.windll.user32.SetWindowLongW(hwnd, gwl_exstyle, style)
    except Exception:
        pass


def _frameless(root) -> bool:
    """Remove a barra branca nativa. False = fallback p/ moldura nativa
    (com o ícone GS já aplicado). GSBOOST_NATIVE_CHROME=1 força nativa."""
    if os.environ.get("GSBOOST_NATIVE_CHROME") == "1":
        return False
    try:
        root.overrideredirect(True)
        root.update_idletasks()
        _windows_appwindow_style(root)
        return True
    except Exception:
        try:
            root.overrideredirect(False)
        except Exception:
            pass
        return False


def _minimize_window(root) -> None:
    if IS_WINDOWS:
        # ShowWindow(SW_MINIMIZE) usa a animação nativa do Windows;
        # iconify seco em janela sem moldura era o salto agressivo.
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetAncestor(root.winfo_id(), 2)
            if hwnd and ctypes.windll.user32.ShowWindow(hwnd, 6):
                return
        except Exception:
            pass
        try:
            if root.overrideredirect():
                # iconify direto em janela sem moldura não minimiza no
                # Windows: devolve a moldura, minimiza e reaplica ao voltar
                def on_map(_event=None) -> None:
                    if root.state() == "normal":
                        root.unbind("<Map>")
                        root.overrideredirect(True)
                        _windows_appwindow_style(root)
                root.bind("<Map>", on_map)
                root.overrideredirect(False)
        except Exception:
            pass
    root.iconify()


def _work_area(root) -> tuple[int, int, int, int]:
    if IS_WINDOWS:
        try:
            import ctypes

            class RECT(ctypes.Structure):
                _fields_ = [("left", ctypes.c_long), ("top", ctypes.c_long),
                            ("right", ctypes.c_long),
                            ("bottom", ctypes.c_long)]
            rect = RECT()
            if ctypes.windll.user32.SystemParametersInfoW(
                    0x0030, 0, ctypes.byref(rect), 0):  # SPI_GETWORKAREA
                return rect.left, rect.top, rect.right, rect.bottom
        except Exception:
            pass
    return 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()


def _add_resize_handles(root, pal: dict) -> None:
    """Redimensionar arrastando borda direita, inferior e canto."""
    import tkinter as tk

    def start_resize(event, mode: str) -> None:
        root._gs_resize = (mode, event.x_root, event.y_root,
                           root.winfo_width(), root.winfo_height(),
                           root.winfo_x(), root.winfo_y())

    pending: dict[str, Any] = {"geometry": None, "id": None}

    def apply_pending() -> None:
        pending["id"] = None
        if pending["geometry"]:
            root.geometry(pending["geometry"])
            pending["geometry"] = None

    def do_resize(event) -> None:
        # coalesce: aplica no máximo a cada ~16ms, sem redesenhar
        # todos os canvas a cada pixel arrastado
        mode, x0, y0, w0, h0, win_x, win_y = root._gs_resize
        width = w0 + (event.x_root - x0) if "e" in mode else w0
        height = h0 + (event.y_root - y0) if "s" in mode else h0
        width, height = clamp_window_size(width, height)
        pending["geometry"] = f"{width}x{height}+{win_x}+{win_y}"
        if pending["id"] is None:
            pending["id"] = root.after(16, apply_pending)

    handles = []
    for mode, cursor, place in (
            ("e", "size_we", dict(relx=1.0, rely=0, anchor="ne",
                                  width=6, relheight=1.0)),
            ("s", "size_ns", dict(relx=0, rely=1.0, anchor="sw",
                                  relwidth=1.0, height=6)),
            ("se", "size_nw_se", dict(relx=1.0, rely=1.0, anchor="se",
                                      width=16, height=16))):
        try:
            handle = tk.Frame(root, bg=pal["BG"], cursor=cursor)
        except Exception:  # cursor desconhecido na plataforma
            handle = tk.Frame(root, bg=pal["BG"])
        handle.place(**place)
        handle.bind("<ButtonPress-1>",
                    lambda e, m=mode: start_resize(e, m))
        handle.bind("<B1-Motion>", do_resize)
        handles.append(handle)
    root._gs_resize_handles = handles


def _aa_disc_image(size: int, inner: str, outer: str, bg: str):
    """Disco com antialiasing e gradiente, gerado por supersampling.

    O canvas do Tk não suaviza bordas (serrilhado); gerar a imagem
    em 4x e reduzir resolve. Retorna PhotoImage (PPM)."""
    import tkinter as tk

    def rgb(hex_color: str) -> tuple[int, int, int]:
        h = hex_color.lstrip("#")
        return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)

    scale = 4
    big = size * scale
    center = big / 2
    radius = big / 2 - scale
    ci, co, cb = rgb(inner), rgb(outer), rgb(bg)
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            acc = [0, 0, 0]
            for sy in range(scale):
                for sx in range(scale):
                    px = x * scale + sx + 0.5
                    py = y * scale + sy + 0.5
                    dist = ((px - center) ** 2 + (py - center) ** 2) ** 0.5
                    if dist > radius:
                        color = cb
                    else:
                        frac = dist / radius
                        # gradiente radial + brilho no topo
                        glow = max(0.0, 1 - ((px - center) ** 2 +
                                              (py - center * 0.55) ** 2)
                                   ** 0.5 / radius) * 0.18
                        color = tuple(
                            min(255, int(ci[i] + (co[i] - ci[i]) * frac
                                         + 255 * glow))
                            for i in range(3))
                    for i in range(3):
                        acc[i] += color[i]
            n = scale * scale
            row += bytes(acc[i] // n for i in range(3))
        rows.append(bytes(row))
    data = f"P6\n{size} {size}\n255\n".encode() + b"".join(rows)
    return tk.PhotoImage(data=data)


_AA_CACHE: dict = {}


def _hex_rgb(hex_color: str) -> tuple[int, int, int]:
    h = (hex_color or "#000000").lstrip("#").ljust(6, "0")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _aa_image(width: int, height: int, pixel) -> Any:
    """Imagem com antialiasing por supersampling 4x.

    pixel(x, y) recebe coordenadas na escala grande e devolve RGB."""
    import tkinter as tk

    scale = 2
    rows = []
    for y in range(height):
        row = bytearray()
        for x in range(width):
            acc = [0, 0, 0]
            for sy in range(scale):
                for sx in range(scale):
                    color = pixel(x * scale + sx + 0.5,
                                  y * scale + sy + 0.5, scale)
                    for i in range(3):
                        acc[i] += color[i]
            n = scale * scale
            row += bytes(acc[i] // n for i in range(3))
        rows.append(bytes(row))
    data = f"P6\n{width} {height}\n255\n".encode() + b"".join(rows)
    return tk.PhotoImage(data=data)


def _aa_rounded_rect_image(width: int, height: int, radius: int,
                           fill: str, bg: str, outline: str = ""):
    key = ("rr", width, height, radius, fill, bg, outline)
    if key in _AA_CACHE:
        return _AA_CACHE[key]
    cf, cb = _hex_rgb(fill), _hex_rgb(bg)
    co = _hex_rgb(outline) if outline else cf

    def pixel(px, py, scale):
        w, h, r = width * scale, height * scale, radius * scale
        cx = min(max(px, r), w - r)
        cy = min(max(py, r), h - r)
        dist = ((px - cx) ** 2 + (py - cy) ** 2) ** 0.5
        if dist > r:
            return cb
        if outline and dist > r - scale:
            return co
        return cf

    image = _aa_image(width, height, pixel)
    _AA_CACHE[key] = image
    _GS_IMAGE_REFS.append(image)
    return image


def _aa_ring_image(size: int, radius: int, thickness: int,
                   color: str, bg: str, start_deg: float = 0,
                   extent_deg: float = 360):
    """Anel/arco suave (contorno animado do SCAN)."""
    import math

    key = ("ring", size, radius, thickness, color, bg,
           (round(start_deg) // 15 * 15) % 360,
           round(extent_deg / 15) * 15)
    if key in _AA_CACHE:
        return _AA_CACHE[key]
    cc, cb = _hex_rgb(color), _hex_rgb(bg)

    def pixel(px, py, scale):
        center = size * scale / 2
        dx, dy = px - center, py - center
        dist = (dx * dx + dy * dy) ** 0.5
        if abs(dist - radius * scale) > thickness * scale / 2:
            return cb
        if abs(extent_deg) < 359:
            angle = math.degrees(math.atan2(-dy, dx)) % 360
            start = start_deg % 360
            swept = (start - angle) % 360 if extent_deg < 0 else \
                (angle - start) % 360
            if swept > abs(extent_deg):
                return cb
        return cc

    image = _aa_image(size, size, pixel)
    _AA_CACHE[key] = image
    _GS_IMAGE_REFS.append(image)
    return image


def _aa_toggle_image(pos: float, track: str, bg: str, border: str,
                     shadow: str):
    """Toggle inteiro suavizado: trilho pill + bolinha com sombra."""
    width, height = 52, 32
    key = ("toggle", round(pos, 2), track, bg, border, shadow)
    if key in _AA_CACHE:
        return _AA_CACHE[key]
    ct, cb, cbd, cs = (_hex_rgb(track), _hex_rgb(bg),
                       _hex_rgb(border), _hex_rgb(shadow))
    knob_cx = 16 + pos * 20

    def pixel(px, py, scale):
        x, y = px / scale, py / scale
        # bolinha
        if (x - knob_cx) ** 2 + (y - 15) ** 2 <= 9 ** 2:
            return (255, 255, 255)
        if (x - knob_cx) ** 2 + (y - 17) ** 2 <= 9 ** 2:
            return cs
        # trilho
        cx = min(max(x, 16), 36)
        dist = ((x - cx) ** 2 + (y - 16) ** 2) ** 0.5
        if dist <= 13:
            return cbd if dist > 12 else ct
        return cb

    image = _aa_image(width, height, pixel)
    _AA_CACHE[key] = image
    _GS_IMAGE_REFS.append(image)
    return image


def recolor_tree(root, old_pal: dict, new_pal: dict) -> None:
    """Troca o tema sem fechar a janela: remapeia as cores da paleta
    em todos os widgets e itens de canvas já desenhados."""
    mapping = {}
    for key, old in old_pal.items():
        new = new_pal.get(key)
        if isinstance(old, str) and isinstance(new, str) and old != new:
            mapping[old.lower()] = new
    # cores derivadas da barra de título
    for old_spec, new_spec in ((titlebar_spec("dark", "principal"),
                                titlebar_spec("white", "principal")),):
        for key in old_spec:
            if isinstance(old_spec[key], str) and isinstance(
                    new_spec.get(key), str):
                mapping.setdefault(old_spec[key].lower(), new_spec[key])
                mapping.setdefault(new_spec[key].lower(), old_spec[key])

    def mapped(value):
        return mapping.get(str(value).lower()) if value else None

    def walk(widget):
        for option in ("bg", "fg", "activebackground",
                       "activeforeground", "highlightbackground",
                       "insertbackground", "selectbackground",
                       "selectforeground", "disabledforeground",
                       "readonlybackground"):
            try:
                current = widget.cget(option)
            except Exception:
                continue
            new = mapped(current)
            if new:
                try:
                    widget.config(**{option: new})
                except Exception:
                    pass
        if widget.winfo_class() == "Canvas":
            for item in widget.find_all():
                for option in ("fill", "outline"):
                    try:
                        current = widget.itemcget(item, option)
                    except Exception:
                        continue
                    new = mapped(current)
                    if new:
                        try:
                            widget.itemconfig(item, **{option: new})
                        except Exception:
                            pass
        for child in widget.winfo_children():
            walk(child)

    walk(root)


def _make_titlebar(root, theme_name: str, pal: dict, title: str,
                   kind: str, on_close, on_theme_toggle=None,
                   maximized: bool = False,
                   restore_geometry: str | None = None):
    """Barra de título própria no tema: ícone GS + título + (switch de
    tema) + minimizar/maximizar/fechar. Arrastar move a janela."""
    import tkinter as tk

    spec = titlebar_spec(theme_name, kind)
    bar = tk.Frame(root, bg=spec["bg"], height=spec["height"])
    bar.pack(fill="x")
    bar.pack_propagate(False)
    tk.Frame(root, bg=spec["border"], height=1).pack(fill="x")

    icon_img = tk.PhotoImage(data=ICON_PNG_B64[24])
    icon_label = tk.Label(bar, image=icon_img, bg=spec["bg"])
    icon_label.image = icon_img  # type: ignore[attr-defined]
    _GS_IMAGE_REFS.append(icon_img)
    icon_label.pack(side="left", padx=(10, 6))
    title_label = tk.Label(bar, text=title, font=("Segoe UI", 10, "bold"),
                           fg=spec["fg"], bg=spec["bg"])
    title_label.pack(side="left")

    state = {"maximized": maximized,
             "restore_geometry": restore_geometry}
    glyphs = {"minimizar": "─", "maximizar": "▢", "fechar": "✕"}
    buttons: dict[str, tk.Label] = {}

    anim = {"id": None}

    def animate_geometry(target: str) -> None:
        """Maximizar/restaurar animado (~140ms, ease-out): o salto
        seco redesenhava todos os canvas de uma vez e bugava."""
        start = (root.winfo_width(), root.winfo_height(),
                 root.winfo_x(), root.winfo_y())
        end = parse_geometry(target)
        if end is None or start == end:
            root.geometry(target)
            return
        frames = geometry_animation_frames(start, end)
        if anim["id"] is not None:
            try:
                root.after_cancel(anim["id"])
            except Exception:
                pass

        def step(index: int = 0) -> None:
            if index >= len(frames):
                anim["id"] = None
                root.geometry(target)
                return
            root.geometry(frames[index])
            anim["id"] = root.after(12, step, index + 1)

        step()

    def toggle_maximize(_event=None) -> None:
        if state["maximized"]:
            if state["restore_geometry"]:
                root.geometry(state["restore_geometry"])
            state["maximized"] = False
            buttons["maximizar"].config(text="▢")
        else:
            state["restore_geometry"] = root.geometry()
            root.geometry(maximized_geometry(_work_area(root)))
            state["maximized"] = True
            buttons["maximizar"].config(text="❐")

    actions = {"minimizar": lambda: _minimize_window(root),
               "maximizar": toggle_maximize, "fechar": on_close}
    for name in reversed(spec["buttons"]):
        btn = tk.Label(bar, text=glyphs[name], font=("Segoe UI", 11),
                       fg=spec["muted"], bg=spec["bg"], width=5,
                       cursor="hand2")
        btn.pack(side="right", fill="y")
        def hover_on(_e, b=btn, n=name):
            b.config(bg=pal["ACCENT"] if n == "fechar" else pal["BTN_BG"],
                     fg="#ffffff" if n == "fechar" else pal["FG"])

        btn.bind("<Enter>", hover_on)
        btn.bind("<Motion>", hover_on)
        btn.bind("<Leave>", lambda _e, b=btn: b.config(
            bg=pal["BG"], fg=pal["MUTED"]))
        btn.bind("<Button-1>", lambda _e, n=name: actions[n]())
        buttons[name] = btn

    if on_theme_toggle is not None:
        _theme_switch(bar, theme_name, pal, on_theme_toggle,
                      bg=spec["bg"]).pack(side="right", padx=6)

    drag = {"x": 0, "y": 0, "win_x": 0, "win_y": 0}

    def start_drag(event) -> None:
        drag.update(x=event.x_root, y=event.y_root,
                    win_x=root.winfo_x(), win_y=root.winfo_y())

    def do_drag(event) -> None:
        if state["maximized"]:
            return
        root.geometry(drag_geometry(
            root.winfo_width(), root.winfo_height(),
            drag["win_x"], drag["win_y"],
            event.x_root - drag["x"], event.y_root - drag["y"]))

    for widget in (bar, icon_label, title_label):
        widget.bind("<ButtonPress-1>", start_drag)
        widget.bind("<B1-Motion>", do_drag)
        if kind == "principal":
            widget.bind("<Double-Button-1>", toggle_maximize)
    if spec["resizable"]:
        root.after(50, lambda: _add_resize_handles(root, pal))
    root._gs_titlebar = bar
    return bar


def _theme_switch(parent, theme_name: str, pal: dict, on_toggle,
                  bg: str | None = None):
    """Chave deslizante de tema: esquerda lua (dark), direita sol
    (white), no mesmo padrão visual do toggle (v0.5.2)."""
    import tkinter as tk

    bg = bg or pal["BG"]
    canvas = tk.Canvas(parent, width=58, height=30, bg=bg,
                       highlightthickness=0, cursor="hand2")
    pos = {"value": theme_switch_position(theme_name), "busy": False,
           "theme": theme_name}
    label = ("Tema atual: white (claro). Clique para dark."
             if theme_name == "white" else
             "Tema atual: dark (escuro). Clique para white.")

    def draw() -> None:
        canvas.delete("all")
        # trilho pill discreto, borda neutra
        _round_rect(canvas, 4, 5, 54, 25, 10, fill=pal["OFF"],
                    outline=pal["BORDER_STRONG"], width=1)
        # lua (esquerda) e sol (direita) discretos nas pontas
        canvas.create_oval(9, 10, 19, 20, fill=pal["FAINT"], outline="")
        canvas.create_oval(13, 8, 21, 18, fill=pal["OFF"], outline="")
        cx, cy = 45, 15
        for dx, dy in ((0, -7), (0, 7), (-7, 0), (7, 0),
                       (-5, -5), (5, -5), (-5, 5), (5, 5)):
            canvas.create_line(cx + dx * 0.7, cy + dy * 0.7,
                               cx + dx, cy + dy, fill=pal["FAINT"], width=2,
                               capstyle="round")
        canvas.create_oval(cx - 3.5, cy - 3.5, cx + 3.5, cy + 3.5,
                           fill=pal["FAINT"], outline="")
        # bolinha accent com sombra e anel
        x = 15 + pos["value"] * 28
        canvas.create_oval(x - 9, 8, x + 9, 26, fill=pal["SHADOW"],
                           outline="")
        canvas.create_oval(x - 10, 5, x + 10, 25, fill=pal["ACCENT"],
                           outline=_blend_hex(pal["ACCENT"], "#ffffff", 0.35),
                           width=1)
        if pos["value"] < 0.5:  # lua branca sobre a bolinha (dark)
            canvas.create_oval(x - 5, 10, x + 5, 20, fill="#ffffff",
                               outline="")
            canvas.create_oval(x - 1, 8, x + 7, 18, fill=pal["ACCENT"],
                               outline="")
        else:  # sol branco sobre a bolinha (white)
            for dx, dy in ((0, -7), (0, 7), (-7, 0), (7, 0),
                           (-5, -5), (5, -5), (-5, 5), (5, 5)):
                canvas.create_line(x + dx * 0.65, 15 + dy * 0.65,
                                   x + dx, 15 + dy, fill="#ffffff", width=2,
                                   capstyle="round")
            canvas.create_oval(x - 3.5, 11.5, x + 3.5, 18.5,
                               fill="#ffffff", outline="")

    def animate() -> None:
        target = 1.0 - theme_switch_position(pos["theme"])
        pos["value"] += (target - pos["value"]) * 0.35
        if abs(pos["value"] - target) < 0.02:
            pos["value"] = target
            pos["theme"] = "white" if pos["theme"] == "dark" else "dark"
            pos["busy"] = False
            draw()
            canvas.after(60, on_toggle)
            return
        draw()
        canvas.after(16, animate)

    def click(_event=None) -> None:
        if not pos["busy"]:
            pos["busy"] = True
            animate()

    canvas.bind("<Button-1>", click)
    canvas.tooltip_text = label  # type: ignore[attr-defined]
    draw()
    return canvas


class _LoadingIndicator:
    """Spinner neon suave + barra com gradiente/brilho + etapa.

    Movimento com easing (velocidade senoidal, sem saltos), arco com
    gradiente accent->accent2 e pontas arredondadas, barra pill com
    segmento em gradiente e brilho superior. Mesmo visual na splash e
    no loading da ativação, dark e white.
    """

    def __init__(self, parent, pal: dict, bg: str):
        import tkinter as tk

        self.pal, self.bg = pal, bg
        self.frame = tk.Frame(parent, bg=bg)
        self.canvas = tk.Canvas(self.frame, width=56, height=56, bg=bg,
                                highlightthickness=0)
        self.canvas.pack()
        self.bar = tk.Canvas(self.frame, width=280, height=12, bg=bg,
                             highlightthickness=0)
        self.bar.pack(pady=(12, 8))
        self.label = tk.Label(self.frame, text="", font=("Segoe UI", 10),
                              fg=pal["MUTED"], bg=bg)
        self.label.pack()
        self.phase = 0.0        # fase do easing (0..2π)
        self.angle = 90.0
        self.running = False
        self._after_id = None
        self._fade_id = None

    def pack(self, **kw) -> None:
        self.frame.pack(**kw)

    def pack_forget(self) -> None:
        self.frame.pack_forget()

    def set_text(self, text: str) -> None:
        """Troca a etapa com fade suave (some e volta)."""
        if self.label.cget("text") == text:
            return
        if self._fade_id is not None:
            try:
                self.label.after_cancel(self._fade_id)
            except Exception:
                pass

        def fade(step: int = 0) -> None:
            if step <= 4:
                self.label.config(fg=_blend_hex(self.pal["MUTED"],
                                                self.bg, step / 4))
                self._fade_id = self.label.after(28, fade, step + 1)
            elif step == 5:
                self.label.config(text=text)
                self._fade_id = self.label.after(28, fade, step + 1)
            elif step <= 9:
                self.label.config(fg=_blend_hex(
                    self.pal["MUTED"], self.bg, 1 - (step - 5) / 4))
                self._fade_id = self.label.after(28, fade, step + 1)
            else:
                self.label.config(fg=self.pal["MUTED"])
                self._fade_id = None

        fade()

    def start(self, text: str = "") -> None:
        self.label.config(text=text, fg=self.pal["MUTED"])
        if not self.running:
            self.running = True
            self._tick()

    def stop(self) -> None:
        self.running = False
        for after_id in (self._after_id, self._fade_id):
            if after_id is not None:
                try:
                    self.canvas.after_cancel(after_id)
                except Exception:
                    pass
        self._after_id = self._fade_id = None

    def _draw_spinner(self) -> None:
        import math

        pal = self.pal
        c = self.canvas
        c.delete("all")
        # trilho fino + brilho externo discreto
        c.create_oval(8, 8, 48, 48, outline=_blend_hex(pal["OFF"], self.bg,
                                                        0.35), width=5)
        # arco em gradiente: fatias accent -> accent2 com alpha visual
        extent = 130
        slices = 26
        for i in range(slices):
            frac = i / slices
            color = _blend_hex(pal["ACCENT2"], pal["ACCENT"], frac)
            color = _blend_hex(color, self.bg, (1 - frac) * 0.55)
            c.create_arc(8, 8, 48, 48,
                         start=self.angle + extent * frac,
                         extent=extent / slices + 2, style="arc",
                         outline=color, width=5)
        # ponta arredondada (cabeça do arco)
        head = math.radians(self.angle + extent)
        hx, hy = 28 + 20 * math.cos(head), 28 - 20 * math.sin(head)
        c.create_oval(hx - 3.5, hy - 3.5, hx + 3.5, hy + 3.5,
                      fill=pal["ACCENT"], outline="")

    def _draw_bar(self) -> None:
        import math

        pal = self.pal
        bar = self.bar
        bar.delete("all")
        width, height = 280, 12
        # trilho pill com sombra interna discreta
        _round_rect(bar, 1, 2, width - 1, height - 1, 5,
                    fill=pal["OFF"], outline="")
        _round_rect(bar, 1, 1, width - 1, height - 4, 5,
                    fill=_blend_hex(pal["OFF"], self.bg, 0.35), outline="")
        # segmento com easing senoidal (vai e volta sem salto)
        travel = width - 96
        center = 48 + travel * (0.5 - 0.5 * math.cos(self.phase))
        x1, x2 = center - 48, center + 48
        slices = 24
        for i in range(slices):
            frac = i / slices
            sx1 = x1 + (x2 - x1) * frac
            sx2 = x1 + (x2 - x1) * (frac + 1 / slices) + 1
            # gradiente com bordas suaves (fade nas pontas)
            edge = min(1.0, min(frac, 1 - frac) * 4)
            color = _blend_hex(pal["ACCENT"], pal["ACCENT2"], frac)
            color = _blend_hex(color, pal["OFF"], (1 - edge) * 0.8)
            bar.create_rectangle(sx1, 2, sx2, height - 2, fill=color,
                                 outline="")
        # brilho superior do segmento
        _round_rect(bar, x1 + 6, 2, x2 - 6, 5, 2,
                    fill=_blend_hex(pal["ACCENT"], "#ffffff", 0.35),
                    outline="")

    def _tick(self) -> None:
        import math

        if not self.running:
            return
        # velocidade com easing: acelera e desacelera suavemente
        self.phase += 0.055
        self.angle = (self.angle - (7 + 7 * (0.5 + 0.5 *
                                              math.sin(self.phase)))) % 360
        self._draw_spinner()
        self._draw_bar()
        try:
            self._after_id = self.canvas.after(28, self._tick)
        except Exception:
            self.running = False


def _log_tk_exceptions(root) -> None:
    """Erro em callback Tk vai para o log, nunca some no stderr
    invisível do exe windowed (splash preta em 17/12/2026)."""
    def handler(exc_type, exc, tb) -> None:
        log_event("ERRO_GUI", f"{exc_type.__name__}: {exc}")
    try:
        root.report_callback_exception = handler
    except Exception:
        pass


def _compact_root(theme_name: str, title: str,
                  size: tuple[int, int]):
    """Janela compacta centralizada, não redimensionável (login Steam)."""
    import tkinter as tk

    pal = theme_palette(theme_name)
    root = tk.Tk()
    _log_tk_exceptions(root)
    root.title(title)
    root.resizable(False, False)
    root.configure(bg=pal["BG"])
    _apply_window_icon(root)
    root.geometry(centered_geometry(size[0], size[1],
                                    root.winfo_screenwidth(),
                                    root.winfo_screenheight()))
    custom_chrome = _frameless(root)
    return root, pal, custom_chrome


def _logo_block(parent, pal: dict, bg: str, subtitle: str) -> None:
    """Logo GS com anel neon e brilho discreto (splash/ativação)."""
    import tkinter as tk

    logo = tk.Canvas(parent, width=116, height=116, bg=bg,
                     highlightthickness=0)
    logo.pack(pady=(14, 2))
    cx = cy = 58
    # vinheta/brilho: anéis concêntricos cada vez mais suaves
    for radius, frac in ((56, 0.94), (50, 0.90), (45, 0.84)):
        logo.create_oval(cx - radius, cy - radius, cx + radius,
                         cy + radius,
                         fill=_blend_hex(pal["ACCENT"], bg, frac),
                         outline="")
    # anel neon fino em volta da caixa
    logo.create_oval(cx - 41, cy - 41, cx + 41, cy + 41, outline="",
                     fill=_blend_hex(pal["ACCENT"], bg, 0.55))
    _round_rect(logo, cx - 38, cy - 38, cx + 38, cy + 38, 22,
                fill="#0a0a0c",
                outline=_blend_hex(pal["ACCENT"], bg, 0.25), width=1)
    # brilho superior da caixa + GS com sombra neon
    _round_rect(logo, cx - 30, cy - 34, cx + 30, cy - 12, 12,
                fill=_blend_hex("#0a0a0c", "#ffffff", 0.07), outline="")
    logo.create_text(cx + 1, cy + 2, text="GS",
                     font=("Segoe UI", 30, "bold"),
                     fill=_blend_hex(pal["ACCENT"], "#000000", 0.55))
    logo.create_text(cx, cy, text="GS", font=("Segoe UI", 30, "bold"),
                     fill=pal["ACCENT"])
    tk.Label(parent, text=APP_NAME.upper(),
             font=("Segoe UI", 18, "bold"), fg=pal["FG"], bg=bg).pack()
    tk.Label(parent, text=subtitle, font=("Segoe UI", 9),
             fg=pal["MUTED"], bg=bg).pack(pady=(3, 0))


def _activation_window(theme_name: str, lic_status: dict) -> tuple[str, str]:
    """Janela compacta de ativação.

    Retorna (resultado, tema): resultado em {"activated", "theme",
    "closed"}.
    """
    import queue as queue_module
    import tkinter as tk

    root, pal, custom_chrome = _compact_root(
        theme_name, f"{APP_NAME} — Ativação", ACTIVATION_WINDOW_SIZE)
    BG, FG, MUTED = pal["BG"], pal["FG"], pal["MUTED"]
    ACCENT, ACCENT2 = pal["ACCENT"], pal["ACCENT2"]
    result = {"kind": "closed", "theme": theme_name}

    busy = {"ativando": False}

    def switch_theme() -> None:
        if busy["ativando"]:
            return  # não destrói a janela com a validação em curso
        new_theme = "white" if theme_name == "dark" else "dark"
        save_theme(new_theme)
        result.update(kind="theme", theme=new_theme)
        root.destroy()

    if custom_chrome:
        _make_titlebar(root, theme_name, pal, f"{APP_NAME} — Ativação",
                       "ativacao", root.destroy,
                       on_theme_toggle=switch_theme)
    else:  # fallback: moldura nativa + switch no corpo
        top = tk.Frame(root, bg=BG)
        top.pack(fill="x", padx=14, pady=(10, 0))
        _theme_switch(top, theme_name, pal, switch_theme).pack(side="right")
    _logo_block(root, pal, BG, "Ativação por key")

    expired = lic_status.get("motivo") == "expirada"
    if expired:
        tk.Label(root,
                 text="Sua key expirou. Ative uma key nova para continuar.",
                 font=("Segoe UI", 10), fg=MUTED, bg=BG,
                 wraplength=340, justify="center").pack(padx=30,
                                                        pady=(10, 10))

    key_entry = _RoundedEntry(root, pal, width=34, justify="center",
                              font=("Consolas", 11), bg=BG, height=42)
    key_entry.pack(padx=34, pady=(18, 0), fill="x")
    key_entry.focus_set()

    message = tk.Label(root, text="", font=("Segoe UI", 9), fg=ACCENT,
                       bg=BG, wraplength=340, justify="center")
    message.pack(padx=30, pady=(6, 0))

    loading = _LoadingIndicator(root, pal, BG)
    sequence = LoadingSequence()
    results: queue_module.Queue = queue_module.Queue()
    started = {"at": 0.0}

    def set_controls(state: str) -> None:
        key_entry.config(state=state)
        activate_btn.config(state=state)
        request_btn.config(state=state)

    def poll() -> None:
        # avança as etapas do texto enquanto a thread valida
        elapsed = time.time() - started["at"]
        while (not sequence.done
               and elapsed > 0.45 * (sequence.index + 1)
               and sequence.index < len(sequence.steps) - 1):
            sequence.advance()
            loading.set_text(sequence.text)
        try:
            ok, payload = results.get_nowait()
        except queue_module.Empty:
            root.after(50, poll)
            return
        if not ok:
            busy["ativando"] = False
            sequence.fail()
            loading.stop()
            loading.pack_forget()
            set_controls("normal")
            message.config(text=str(payload))
            key_entry.focus_set()
            return
        sequence.finish()
        loading.set_text(ACTIVATION_LOADING_STEPS[-1])
        root.after(450, finish)

    def finish() -> None:
        loading.stop()
        result.update(kind="activated", theme=theme_name)
        root.destroy()

    def do_activate() -> None:
        if busy["ativando"]:
            return  # Enter/clique repetido não dispara outra thread
        key = key_entry.get().strip()
        if not key:
            message.config(text="Cole a sua key para ativar.")
            return
        busy["ativando"] = True
        message.config(text="")
        set_controls("disabled")
        sequence.start()
        loading.pack(pady=(6, 0))
        loading.start(sequence.text)
        started["at"] = time.time()

        def worker() -> None:
            try:
                results.put((True, activate_key(key)))
            except ValueError as exc:
                results.put((False, exc))
            except Exception as exc:  # nunca travar a janelinha
                results.put((False, ValueError(
                    f"Não consegui ativar agora: {exc}")))

        threading.Thread(target=worker, daemon=True).start()
        root.after(50, poll)

    activate_btn = _GsButton(root, pal, "Ativar", do_activate,
                             kind="primary", bg=BG, font_size=11,
                             height=44)
    activate_btn.resize(352)
    activate_btn.pack(pady=(8, 2), padx=34)
    key_entry.bind("<Return>", lambda _e: do_activate())

    def do_request_key() -> None:
        action, payload = open_discord_invite()
        if action == "warn":
            message.config(text=payload)

    request_btn = _GsButton(root, pal, "Solicite sua key", do_request_key,
                            kind="secondary", bg=BG, font_size=10,
                            height=42)
    request_btn.resize(352)
    request_btn.pack(pady=(8, 2), padx=34)
    root.mainloop()
    return result["kind"], result["theme"]


def _splash_window(theme_name: str) -> bool:
    """Splash compacta ao abrir já ativado. False se o usuário fechar."""
    import tkinter as tk

    root, pal, custom_chrome = _compact_root(
        theme_name, APP_NAME, SPLASH_WINDOW_SIZE)
    log_event("ABERTURA", f"splash janela criada tema={theme_name}")
    BG = pal["BG"]
    state = {"closed": False}

    def close_splash() -> None:
        state.update(closed=True)
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", close_splash)
    if custom_chrome:
        _make_titlebar(root, theme_name, pal, APP_NAME, "splash",
                       close_splash)
    _logo_block(root, pal, BG, "Diagnóstico primeiro · otimização transparente")
    loading = _LoadingIndicator(root, pal, BG)
    loading.pack(pady=(18, 0))
    sequence = LoadingSequence(SPLASH_LOADING_STEPS)
    loading.start(sequence.start())
    log_event("ABERTURA", "splash montada, iniciando etapas")

    finished = {"done": False}

    def finish_splash() -> None:
        if finished["done"]:
            return
        finished["done"] = True
        try:
            loading.stop()
        except Exception:
            pass
        try:
            root.destroy()
        except Exception:
            pass

    def step() -> None:
        # lê licença/preferências de verdade entre as etapas (rápido e
        # sem travar: são leituras locais pequenas). Qualquer erro aqui
        # NÃO pode prender o app na splash preta (bug real 17/12/2026):
        # registra e segue para a janela principal.
        try:
            license_status()
            load_theme()
            sequence.advance()
            if sequence.done:
                finish_splash()
                return
            loading.set_text(sequence.text)
        except Exception as exc:
            log_event("ABERTURA", f"splash falhou, seguindo: {exc!r}")
            finish_splash()
            return
        root.after(320, step)

    def watchdog() -> None:
        if not finished["done"]:
            log_event("ABERTURA", "splash demorou demais, forçando "
                                  "abertura da janela principal")
            finish_splash()

    root.after(320, step)
    root.after(4000, watchdog)
    root.mainloop()
    return not state["closed"]


def launch_gui() -> None:
    try:
        import faulthandler
        crash_file = app_data_dir() / "crash.log"
        faulthandler.enable(
            file=crash_file.open("a", encoding="utf-8"))
    except Exception:
        pass
    _set_app_user_model_id()
    if not acquire_single_instance():
        # já tem um GS Boost aberto: foca a janela dele e sai, sem
        # abrir um segundo programa
        focus_existing_window()
        log_event("INSTANCIA_UNICA", "segunda abertura focou a janela "
                                     "existente e saiu")
        return
    theme = load_theme()
    preserved: dict[str, Any] = {}
    try:
        Path(str(Path(sys.executable)) + ".bak").unlink(missing_ok=True)
    except OSError:
        pass
    log_event("ABERTURA", f"iniciando versao={VERSION}")
    while True:
        status = license_status()
        if not status.get("ativa"):
            kind, theme = _activation_window(theme, status)
            _clear_image_refs()
            if kind == "closed":
                return
            if kind == "theme":
                continue
            # ativou: cai para a splash e abre a principal
        # sem splash: ela travava intermitente no Windows real
        # (0.5.8/0.5.9/0.5.12) mesmo com watchdog — abertura direta
        log_event("ABERTURA", "abrindo principal (sem splash)")
        restart_theme, preserved = _launch_gui_once(theme, preserved)
        _clear_image_refs()
        if not restart_theme:
            return
        theme = restart_theme


def _launch_gui_once(theme_name: str,
                     preserved: dict | None = None) -> tuple[str | None, dict]:
    """Uma janela do app. Retorna (tema para reabrir, estado preservado)
    na troca de tema — reabre no mesmo lugar/página, sem splash — ou
    (None, {}) ao fechar de vez."""
    import tkinter as tk
    _AA_CACHE.clear()  # imagens pertencem ao Tk anterior
    from tkinter import messagebox

    pal = dict(theme_palette(theme_name))
    BG, SIDEBAR, CARD, CARD_EDGE = pal["BG"], pal["SIDEBAR"], pal["CARD"], pal["CARD_EDGE"]
    FG, MUTED = pal["FG"], pal["MUTED"]
    ACCENT, ACCENT2, OFF = pal["ACCENT"], pal["ACCENT2"], pal["OFF"]
    NAV_ACTIVE, NAV_HOVER = pal["NAV_ACTIVE"], pal["NAV_HOVER"]
    OUTPUT_BG, OUTPUT_FG = pal["OUTPUT_BG"], pal["OUTPUT_FG"]
    BTN_BG, BTN_ACTIVE, OK = pal["BTN_BG"], pal["BTN_ACTIVE"], pal["OK"]
    INPUT_BG = pal["INPUT_BG"]
    restart: dict[str, Any] = {"theme": None, "preserved": {}}
    preserved = preserved or {}
    nav_state: dict[str, str | None] = {"active": "Visão geral",
                                        "hover": None}
    update_busy = {"busy": False}
    lic_status = license_status()
    log_event("ABERTURA", f"montando janela principal versao={VERSION}")
    # Premissa do otimizador: máxima performance sempre ligada, garantida
    # a cada abertura. Roda em segundo plano: aplicar tweaks/plano pode
    # demorar (comandos externos) e nunca pode segurar a tela preta
    # (bug real 17/12/2026, v0.5.8). O status na Visão geral atualiza
    # quando termina.
    max_perf_holder: dict[str, Any] = {"result": None}
    max_perf_result = {
        "ativo": True,
        "mensagem": ("⚡ Modo máxima performance: aplicando em segundo "
                     "plano… reaplicado a cada abertura."),
    }

    def _apply_max_perf_bg() -> None:
        try:
            max_perf_holder["result"] = apply_max_performance_profile()
        except Exception as exc:  # nunca derruba a abertura
            log_event("ABERTURA", f"maxima performance falhou: {exc}")
            max_perf_holder["result"] = {
                "ativo": False,
                "mensagem": ("⚡ Modo máxima performance: não consegui "
                             f"aplicar agora ({exc})."),
            }

    import threading
    threading.Thread(target=_apply_max_perf_bg, daemon=True).start()
    # Cura o estado "registro certo, sessão errada": se o atalho de
    # acessibilidade já está desligado no registro (ex.: marcado numa
    # versão anterior, sem broadcast), sincroniza a sessão ao abrir.
    if IS_WINDOWS:
        _sticky = next((t for t in STATIC_TWEAKS
                        if t.id == "sticky_filter_keys_off"), None)
        if _sticky is not None and tweak_is_active(_sticky):
            refresh_accessibility_settings()

    root = tk.Tk()
    root.title(f"{APP_NAME} {VERSION}")
    _log_tk_exceptions(root)
    root.geometry(preserved.get("geometry") or "1020x720")
    root.minsize(900, 620)
    root.configure(bg=BG)
    _apply_window_icon(root)
    custom_chrome = _frameless(root)

    def request_close() -> None:
        """Fechar com pendência: um aviso gentil, sem travar o usuário."""
        state = restart_pending_state()
        if state and not messagebox.askyesno(
                APP_NAME,
                restart_pending_message(state) + "\n\n"
                "Fechar o GS Boost mesmo assim? O aviso continua "
                "aparecendo até você reiniciar."):
            return
        root.destroy()

    current_theme = {"name": theme_name}

    def toggle_theme() -> None:
        # qualidade acima de leveza (decisão do diretor): reconstrói
        # a janela inteira no tema novo, mesma página/posição/tamanho,
        # sem splash e sem resíduo de cor
        if update_busy["busy"]:
            messagebox.showinfo(
                APP_NAME, "Aguarde a atualização terminar para "
                          "trocar o tema.")
            return
        new_theme = "white" if current_theme["name"] == "dark" else "dark"
        save_theme(new_theme)
        restart["theme"] = new_theme
        restart["preserved"] = {
            "geometry": root.geometry(),
            "page": nav_state.get("active"),
            "restore_geometry": preserved.get("restore_geometry"),
        }
        root.destroy()

    if custom_chrome:
        _preserved_geo = preserved.get("geometry") or ""
        _max_geo = maximized_geometry(_work_area(root))
        _make_titlebar(
            root, theme_name, pal, f"{APP_NAME} {VERSION}",
            "principal", request_close,
            on_theme_toggle=toggle_theme,
            maximized=bool(_preserved_geo)
            and parse_geometry(_preserved_geo) == parse_geometry(_max_geo),
            restore_geometry=preserved.get("restore_geometry")
            or "1020x720")
    root.protocol("WM_DELETE_WINDOW", request_close)

    outputs: dict[str, tk.Text] = {}
    page_status: dict[str, tk.Label] = {}
    pages: dict[str, tk.Frame] = {}
    nav_buttons: dict[str, tk.Canvas] = {}
    # um tweak pode aparecer em duas páginas (ex.: Game DVR em Windows e
    # Input Lag): várias instâncias de toggle, um estado só, sincronizadas
    toggles: dict[str, list[Any]] = {}
    state_change_callbacks: list[Any] = []

    # ---- cabeçalho ----
    header = tk.Frame(root, bg=BG)
    header.pack(fill="x", padx=20, pady=(16, 6))
    logo_img = tk.PhotoImage(data=ICON_PNG_B64[32])
    logo_label = tk.Label(header, image=logo_img, bg=BG)
    logo_label.image = logo_img  # type: ignore[attr-defined]
    _GS_IMAGE_REFS.append(logo_img)
    logo_label.pack(side="left")
    title_box = tk.Frame(header, bg=BG)
    title_box.pack(side="left", padx=10)
    tk.Label(title_box, text=APP_NAME.upper(), font=("Segoe UI", 17, "bold"),
             fg=FG, bg=BG).pack(anchor="w")
    tk.Label(title_box, text="Diagnóstico primeiro · otimização transparente",
             font=("Segoe UI", 9), fg=MUTED, bg=BG).pack(anchor="w", pady=(1, 0))

    def header_chip(text: str, tone: str):
        chip_canvas = tk.Canvas(header, width=10, height=28, bg=BG,
                                highlightthickness=0)
        width = _chip(chip_canvas, 1, 4, text, pal, tone=tone)
        chip_canvas.configure(width=width + 2)
        chip_canvas.pack(side="right", padx=(6, 0), pady=6)
        chip_canvas._chip_width = width  # type: ignore[attr-defined]
        return chip_canvas

    version_chip = header_chip(f"v{VERSION}", "accent")
    header_chip(license_label(lic_status), "muted")

    def set_version_chip_dot(visible: bool) -> None:
        """Ponto de notificação no chip de versão (update disponível)."""
        version_chip.delete("update-dot")
        if visible:
            x = version_chip._chip_width - 1  # type: ignore[attr-defined]
            version_chip.create_oval(x, 1, x + 9, 10, fill=ACCENT,
                                     outline=BG, width=2,
                                     tags="update-dot")

    if not custom_chrome:  # fallback nativo: switch fica no cabeçalho
        _theme_switch(header, theme_name, pal, toggle_theme).pack(
            side="right", padx=4)
    status = tk.Label(root, text="Pronto.", font=("Segoe UI", 9),
                      fg=MUTED, bg=BG)
    status.pack(side="bottom", anchor="w", padx=20, pady=(2, 10))

    # aviso discreto de reinicialização pendente (sem pop-ups repetidos)
    restart_banner = tk.Label(
        root, text="", font=("Segoe UI", 9, "bold"), fg=pal["WARN"],
        bg=pal["ACCENT_SOFT"], anchor="w", justify="left",
        wraplength=900, padx=14, pady=8)

    def refresh_restart_banner() -> None:
        message = restart_pending_message(restart_pending_state())
        if message:
            restart_banner.config(text=message)
            if not restart_banner.winfo_ismapped():
                restart_banner.pack(fill="x", padx=20, pady=(0, 4),
                                    before=body)
        else:
            restart_banner.pack_forget()

    body = tk.Frame(root, bg=BG)
    body.pack(fill="both", expand=True, padx=16, pady=8)
    refresh_restart_banner()

    # ---- barra lateral ----
    sidebar = tk.Frame(body, bg=SIDEBAR, width=208,
                       highlightthickness=1,
                       highlightbackground=pal["BORDER"])
    sidebar.pack(side="left", fill="y", padx=(0, 16))
    sidebar.pack_propagate(False)
    tk.Label(sidebar, text="MENU", font=("Segoe UI", 8, "bold"),
             fg=pal["FAINT"], bg=SIDEBAR).pack(anchor="w", padx=18,
                                               pady=(16, 8))
    nav_canvas = tk.Canvas(sidebar, bg=SIDEBAR, highlightthickness=0,
                           yscrollincrement=24)
    nav_canvas.pack(fill="both", expand=True)
    nav_inner = tk.Frame(nav_canvas, bg=SIDEBAR)
    nav_window = nav_canvas.create_window((0, 0), window=nav_inner,
                                          anchor="nw", width=208)
    nav_inner.bind("<Configure>", lambda _e: nav_canvas.configure(
        scrollregion=nav_canvas.bbox("all")))

    content = tk.Frame(body, bg=BG)
    content.pack(side="left", fill="both", expand=True)

    def refresh_admin_log() -> None:
        if "admin" in outputs:
            previous_status = status.cget("text")
            show("admin", read_admin_log())
            status.config(text=previous_status)

    def show(key: str, text: str) -> None:
        """Caixa de saída: só Rede, Input Lag e Administrador têm uma."""
        out = outputs.get(key)
        if out is not None:
            out.delete("1.0", "end")
            out.insert("end", text)
        status.config(text=(text.splitlines()[0][:110] if text else "Pronto."))

    def page_message(key: str, text: str) -> None:
        """Feedback curto na própria página (sem painel tipo cmd);
        o detalhe completo fica no log do Administrador."""
        box = page_status.get(key)
        if box is not None:
            box.set_text(text)
        status.config(text=text[:110])

    def add_page_status(frame: tk.Frame, key: str) -> None:
        box = rounded_box(frame, "Pronto.")
        page_status[key] = box

    def toggle_state(tweak_id: str, default: bool = False) -> bool:
        prune_dead_toggles(toggles)
        instances = toggles.get(tweak_id) or []
        return instances[0].state if instances else default

    def sync_toggles(tweak_id: str, value: bool, source=None) -> None:
        prune_dead_toggles(toggles)
        for instance in toggles.get(tweak_id, []):
            if instance is not source:
                instance.set_state(value)

    def notify_state_change() -> None:
        for callback in state_change_callbacks:
            callback()

    def rounded_box(parent: tk.Frame, text: str, fg: str | None = None,
                    bold: bool = False):
        """Caixa de aviso/status arredondada, altura conforme o texto."""
        state = {"text": text}
        canvas = tk.Canvas(parent, height=44, bg=BG, highlightthickness=0)
        canvas.pack(fill="x", padx=4, pady=4)

        def draw(_event=None) -> None:
            canvas.delete("all")
            w = canvas.winfo_width()
            if w < 60:
                return
            font = ("Segoe UI", 9, "bold" if bold else "normal")
            probe = canvas.create_text(16, 0, anchor="nw", text=state["text"],
                                       font=font, width=w - 32)
            bbox = canvas.bbox(probe)
            canvas.delete(probe)
            text_h = (bbox[3] - bbox[1]) if bbox else 16
            height = max(40, text_h + 24)
            if int(canvas.cget("height")) != height:
                canvas.configure(height=height)
            _round_rect(canvas, 1, 1, w - 1, height - 1, RADIUS["md"],
                        fill=CARD, outline=pal["BORDER"], width=1)
            canvas.create_text(16, height / 2, anchor="w",
                               text=state["text"], fill=fg or FG,
                               font=font, width=w - 32)

        canvas.bind("<Configure>", draw)

        class _Box:
            def set_text(self, value: str) -> None:
                state["text"] = value
                draw()

        return _Box()

    def rounded_card(parent: tk.Frame, height: int = 80) -> tk.Canvas:
        """Card compacto: borda neutra sutil, elevação discreta."""
        canvas = tk.Canvas(parent, height=height, bg=BG,
                           highlightthickness=0)
        canvas.pack(fill="x", padx=4, pady=4)
        canvas._card_height = height  # type: ignore[attr-defined]
        canvas._card_active = False  # type: ignore[attr-defined]

        def draw(_event=None) -> None:
            canvas.delete("card")
            w = canvas.winfo_width()
            if w < 60:
                return
            h = canvas._card_height  # type: ignore[attr-defined]
            # sombra discreta + superficie + borda neutra
            _round_rect(canvas, 2, 3, w - 1, h - 1, RADIUS["lg"],
                        fill=pal["SHADOW"], outline="", tags="card")
            _round_rect(canvas, 1, 1, w - 2, h - 3, RADIUS["lg"],
                        fill=CARD, outline=pal["BORDER"], width=1,
                        tags="card")
            if canvas._card_active:  # type: ignore[attr-defined]
                _round_rect(canvas, 1, 14, 5, h - 17, 2, fill=ACCENT,
                            outline="", tags="card")
            canvas.tag_lower("card")

        canvas._draw_card = draw  # type: ignore[attr-defined]
        canvas.bind("<Configure>", draw)
        return canvas

    page_outers: dict[str, tk.Frame] = {}

    def make_page(name: str) -> tk.Frame:
        outer = tk.Frame(content, bg=BG)
        frame = tk.Frame(outer, bg=BG)
        frame.place(x=0, y=0, relheight=1.0, width=760)

        def fit_column(event, f=frame) -> None:
            width = content_width(event.width)
            f.place_configure(x=max(0, (event.width - width) // 2),
                              width=width)

        outer.bind("<Configure>", fit_column)
        pages[name] = frame
        page_outers[name] = outer
        return frame

    # Estado único da sidebar: página ativa + item em hover. O hover é
    # dirigido pela posição do mouse (<Motion>), não só por
    # Enter/Leave — na v0.5.3 o Leave se perdia ao redesenhar os
    # itens do canvas sob o ponteiro e todos os itens por onde o
    # mouse passava ficavam "acesos".
    def refresh_nav() -> None:
        for key, canvas in nav_buttons.items():
            active, hover = nav_item_state(key, nav_state["active"],
                                           nav_state["hover"])
            draw_nav(canvas, key, active=active, hover=hover)

    def set_nav_hover(name: str | None) -> None:
        if nav_state["hover"] != name:
            nav_state["hover"] = name
            refresh_nav()

    def select_page(name: str) -> None:
        for key, outer in page_outers.items():
            outer.pack_forget()
        page_outers[name].pack(fill="both", expand=True)
        nav_state["active"] = name
        refresh_nav()
        status.config(text=name)

    def draw_nav(canvas: tk.Canvas, name: str, active: bool, hover: bool) -> None:
        canvas.delete("all")
        w, h = 176, 42
        # ativo distinto do hover: fundo + barra accent + texto forte;
        # hover é só um realce leve, sem barra
        fill = NAV_ACTIVE if active else (NAV_HOVER if hover else SIDEBAR)
        _round_rect(canvas, 1, 1, w - 1, h - 1, 10, fill=fill,
                    outline=pal["BORDER"] if active else "")
        if active:
            _round_rect(canvas, 6, 12, 9, h - 12, 2, fill=ACCENT, outline="")
        _draw_nav_icon(canvas, name, 30, h // 2,
                       ACCENT if active else (FG if hover else MUTED))
        canvas.create_text(52, h // 2, text=name, anchor="w",
                           fill=FG if (active or hover) else MUTED,
                           font=("Segoe UI", 10,
                                 "bold" if active else "normal"))

    def add_nav(name: str) -> None:
        canvas = tk.Canvas(nav_inner, width=176, height=42, bg=SIDEBAR,
                           highlightthickness=0, cursor="hand2")
        canvas.pack(padx=16, pady=2)
        nav_buttons[name] = canvas
        active, hover = nav_item_state(name, nav_state["active"],
                                       nav_state["hover"])
        draw_nav(canvas, name, active=active, hover=hover)
        canvas.bind("<Button-1>", lambda _e, n=name: select_page(n))
        canvas.bind("<Enter>", lambda _e, n=name: set_nav_hover(n))
        canvas.bind("<Leave>", lambda _e, n=name: (
            set_nav_hover(None) if nav_state["hover"] == n else None))

    def _on_pointer_motion(event) -> None:
        """Varredura de hover: só o item/botão sob o mouse fica aceso,
        mesmo passando rápido entre itens ou saindo da sidebar."""
        try:
            containing = root.winfo_containing(event.x_root, event.y_root)
        except Exception:
            containing = None
        rects = {}
        for key, canvas in nav_buttons.items():
            try:
                x1, y1 = canvas.winfo_rootx(), canvas.winfo_rooty()
                rects[key] = (x1, y1, x1 + canvas.winfo_width(),
                              y1 + canvas.winfo_height())
            except Exception:
                continue
        set_nav_hover(hover_name_at(rects, event.x_root, event.y_root))
        _GsButton.clear_stale_hovers(containing)

    root.bind_all("<Motion>", _on_pointer_motion, add="+")
    sidebar.bind("<Leave>", lambda _e: set_nav_hover(None))

    # ---- rodinha do mouse: roteador único da janela ----
    # Antes cada página fazia canvas.bind_all("<MouseWheel>", ...)
    # sem add="+", então cada página nova SUBSTITUÍA o bind da
    # anterior e só a última página criada rolava com a rodinha —
    # nas outras, só arrastando a barra (bug real do Gabriel).
    # Agora um bind só, roteando: caixa interna sob o ponteiro rola
    # ela; senão a página ativa, com o mouse em qualquer região do
    # conteúdo; diálogo modal aberto não deixa a página atrás rolar.
    page_canvases: dict[str, tk.Canvas] = {}
    inner_scroll_targets: dict[Any, Any] = {}  # widget -> quem rola
    wheel_state = {"remainder": 0.0}

    def _is_descendant(widget, ancestor) -> bool:
        while widget is not None:
            if widget is ancestor:
                return True
            widget = getattr(widget, "master", None)
        return False

    def _on_mouse_wheel(event, forced_inner=None):
        try:
            containing = root.winfo_containing(event.x_root, event.y_root)
        except Exception:
            containing = None
        inner = forced_inner
        if inner is None:
            widget = containing
            while widget is not None:
                if widget in inner_scroll_targets:
                    inner = inner_scroll_targets[widget]
                    break
                widget = getattr(widget, "master", None)
        try:
            modal_open = root.grab_current() is not None
        except Exception:
            modal_open = False
        route = wheel_route(
            modal_open, inner is not None,
            containing is not None and _is_descendant(containing, content),
            nav_state["active"] in page_canvases)
        if route is None:
            return None
        units, wheel_state["remainder"] = wheel_accumulate(
            wheel_state["remainder"],
            delta=getattr(event, "delta", 0) or 0,
            num=getattr(event, "num", None))
        if units:
            target = inner if route == "inner" else \
                page_canvases[nav_state["active"]]
            target.yview_scroll(units, "units")
        return "break"  # já rolou aqui; não deixar o bind de classe repetir

    def register_inner_scrollable(widget, target=None) -> None:
        """Caixa com rolagem própria (log/cmd/lista): a rodinha sobre
        ela rola ela, não a página. O bind no próprio widget roda
        antes do bind de classe do Text e o "break" evita rolagem
        dupla."""
        inner_scroll_targets[widget] = target if target is not None \
            else widget
        widget.bind("<Destroy>",
                    lambda _e, w=widget: inner_scroll_targets.pop(w, None),
                    add="+")
        for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
            widget.bind(sequence,
                        lambda e, w=widget: _on_mouse_wheel(
                            e, forced_inner=inner_scroll_targets[w]),
                        add="+")

    for _sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        root.bind_all(_sequence, _on_mouse_wheel, add="+")

    register_inner_scrollable(nav_canvas)
    register_inner_scrollable(nav_inner, target=nav_canvas)

    def scrollable_page(name: str) -> tk.Frame:
        """Página com rolagem vertical (conteúdo mais alto que a janela)."""
        outer = make_page(name)
        # yscrollincrement: 1 "linha" da rodinha = 24px (o padrão do
        # Canvas é 1/10 da janela, salto grande demais por notch)
        canvas = tk.Canvas(outer, bg=BG, highlightthickness=0,
                           yscrollincrement=24)
        scrollbar = _GsScrollbar(outer, pal, command=canvas.yview, bg=BG)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = tk.Frame(canvas, bg=BG)
        pages[name] = inner  # quem usa pages[name] cai no conteúdo rolável
        page_canvases[name] = canvas
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda _e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        def fit_width(event) -> None:
            width = content_width(event.width - 8)
            canvas.coords(window, max(0, (event.width - width) // 2), 0)
            canvas.itemconfigure(window, width=width)

        canvas.bind("<Configure>", fit_width)
        return inner

    async_inflight: set[str] = set()

    def run_async(fn, done, key: str | None = None) -> None:
        """Roda fn() em thread (UI não trava) e chama done(resultado).

        Com `key`, cliques repetidos enquanto roda são ignorados —
        nada de threads duplicadas disputando a mesma página/DNS."""
        if key is not None:
            if key in async_inflight:
                return
            async_inflight.add(key)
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
            async_inflight.discard(key)
            done(value if ok else f"Erro: {value}")

        threading.Thread(target=worker, daemon=True).start()
        root.after(120, poll)

    def add_output(frame: tk.Frame, key: str, height: int = 9) -> None:
        box = tk.Frame(frame, bg=OUTPUT_BG, highlightthickness=1,
                       highlightbackground=pal["BORDER"])
        box.pack(fill="both", expand=True, padx=4, pady=6)
        out = tk.Text(
            box, height=height, bg=OUTPUT_BG, fg=OUTPUT_FG,
            font=("Consolas", 9), relief="flat", insertbackground=ACCENT,
            padx=12, pady=10, borderwidth=0)
        scrollbar = _GsScrollbar(box, pal, command=out.yview,
                                 bg=OUTPUT_BG)
        out.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        out.pack(side="left", fill="both", expand=True)
        register_inner_scrollable(out)
        register_inner_scrollable(scrollbar.canvas, target=out)
        outputs[key] = out

    def btn(parent: tk.Frame, text: str, command,
            primary: bool = False, ghost: bool = False) -> _GsButton:
        kind = "primary" if primary else ("ghost" if ghost else "secondary")
        button = _GsButton(parent, pal, text, command, kind=kind, bg=BG)
        button.pack(side="left", padx=4)
        return button

    # ---- toggle switch animado (design system v0.5.2) ----
    class Toggle:
        W, H = 46, 26
        enabled = True

        def __init__(self, parent: tk.Canvas, x: int, y: int,
                     initial: bool, on_change) -> None:
            self.canvas, self.x, self.y = parent, x, y
            self.state = bool(initial)
            self.pos = toggle_target_position(self.state)
            self.on_change = on_change
            self.busy = False
            # uma animação por vez: id do after + geração para
            # ignorar callbacks de animações canceladas
            self._after_id = None
            self._anim_target: float | None = None
            self._anim_generation = 0
            self._anim_frames = 0
            self.draw()
            parent.tag_bind("toggle", "<Button-1>", self._click)

        def draw(self) -> None:
            c = self.canvas
            c.delete("toggle")
            x, y, w, h = self.x, self.y, self.W, self.H
            on = self.pos > 0.5
            track = (_blend_hex(pal["OFF"], ACCENT, self.pos)
                     if self.pos not in (0.0, 1.0)
                     else (ACCENT if on else pal["OFF"]))
            c.create_image(
                x + w / 2, y + h / 2,
                image=_aa_toggle_image(
                    self.pos, track, CARD,
                    track if on else pal["BORDER_STRONG"],
                    pal["SHADOW"]),
                tags="toggle")
            c.create_text(x - 10, y + h // 2, anchor="e",
                          text="ON" if self.state else "OFF",
                          fill=ACCENT if self.state else pal["FAINT"],
                          font=("Segoe UI", 8, "bold"), tags="toggle")

        def _cancel_animation(self) -> None:
            self._anim_generation += 1
            if self._after_id is not None:
                try:
                    self.canvas.after_cancel(self._after_id)
                except Exception:
                    pass
                self._after_id = None
            self._anim_target = None

        def _animate(self, target: float, generation: int) -> None:
            if generation != self._anim_generation:
                return  # animação velha, substituída: não mexe em nada
            self._after_id = None
            self._anim_frames += 1
            self.pos, done = toggle_animation_step(self.pos, target)
            # watchdog: mesmo se algo estranho acontecer, assenta no
            # estado final em vez de ficar no meio para sempre
            if done or self._anim_frames > 40:
                self.pos = target
                self._anim_target = None
                self.draw()
                return
            try:
                self.draw()
                self._after_id = self.canvas.after(
                    16, lambda: self._animate(target, generation))
            except Exception:
                # canvas destruído no meio (troca de tema/página):
                # assenta no estado real e encerra a cadeia
                self.pos = target
                self._anim_target = None

        def set_state(self, value: bool, animate: bool = True) -> None:
            self.state = bool(value)
            target = toggle_target_position(self.state)
            # cancela qualquer animação anterior (alvo velho) antes
            # de começar outra: nunca duas cadeias disputando a bolinha
            self._cancel_animation()
            # faixa accent do card acompanha mesmo vindo de outra pagina
            if hasattr(self.canvas, "_draw_card"):
                self.canvas._card_active = self.state  # type: ignore[attr-defined]
                self.canvas._draw_card()  # type: ignore[attr-defined]
            if animate and self.pos != target:
                self._anim_target = target
                self._anim_frames = 0
                self._animate(target, self._anim_generation)
            else:
                self.pos = target
                self.draw()

        def redraw(self) -> None:
            """Redesenho externo (Configure/refresh/on_change): mantém
            animação saudável rumo ao estado real; sem ela, assenta a
            bolinha direto no estado real — nunca no meio."""
            target = toggle_target_position(self.state)
            settled = toggle_redraw_position(self.pos, self.state,
                                             self._anim_target)
            if settled == target and self._anim_target != target:
                self._cancel_animation()
            self.pos = settled
            self.draw()

        def _click(self, _event=None) -> None:
            if self.busy or not self.enabled:
                return
            new_value = not self.state
            self.set_state(new_value)
            self.busy = True
            try:
                ok = self.on_change(new_value)
            except Exception as exc:  # nunca deixar a UI quebrada
                ok = False
                messagebox.showerror(APP_NAME, f"Falha ao alternar: {exc}")
            finally:
                self.busy = False
            if not ok:
                self.set_state(not new_value)

    def _card_content(card: tk.Canvas, title: str, description: str,
                      chips: list[tuple[str, str]]) -> None:
        """Titulo + descricao + chips, redesenhados na largura real.

        Altura dinâmica: título/descrição são medidos com a fonte de
        verdade na largura atual (wrap incluído) e os chips vão
        sempre abaixo do texto — descrição longa não fica mais
        embaixo do chip de evidência."""
        card.delete("content")
        w = card.winfo_width()
        if w < 120:
            return
        text_w = max(240, w - 170)

        def measured_height(text: str, font) -> int:
            probe = card.create_text(20, -200, anchor="nw", text=text,
                                     font=font, width=text_w)
            bbox = card.bbox(probe)
            card.delete(probe)
            return (bbox[3] - bbox[1]) if bbox else 15

        title_h = measured_height(title, ("Segoe UI", 10, "bold"))
        desc_h = measured_height(description, ("Segoe UI", 9))
        # largura de cada chip (mesma conta do _chip) p/ quebrar linha
        chip_widths = []
        for text, _tone in chips:
            probe = card.create_text(0, -200, text=text,
                                     font=("Segoe UI", 8, "bold"))
            bbox = card.bbox(probe)
            card.delete(probe)
            chip_widths.append(((bbox[2] - bbox[0]) if bbox
                                else len(text) * 6) + 16)
        rows = chip_row_count(chip_widths, text_w)
        layout = tweak_card_layout(title_h, desc_h, rows)
        if getattr(card, "_card_height", None) != layout["height"]:
            card._card_height = layout["height"]  # type: ignore[attr-defined]
            card.configure(height=layout["height"])
            if hasattr(card, "_draw_card"):
                card._draw_card()  # type: ignore[attr-defined]
        card.create_text(20, layout["title_y"], anchor="nw", text=title,
                         fill=FG, font=("Segoe UI", 10, "bold"),
                         width=text_w, tags="content")
        card.create_text(20, layout["description_y"], anchor="nw",
                         text=description, fill=MUTED,
                         font=("Segoe UI", 9), width=text_w,
                         tags="content")
        x, y = 20, layout["chips_y"]
        for (text, tone), chip_w in zip(chips, chip_widths):
            if x > 20 and x + chip_w > 20 + text_w:
                x = 20
                y += CARD_CHIP_HEIGHT + CARD_CHIP_ROW_GAP
            x += _chip(card, x, y, text, pal, tone=tone,
                       tags="content") + 6

    def tweak_card(frame: tk.Frame, tweak: Tweak, key: str,
                   description: str | None = None) -> None:
        card = rounded_card(frame, height=90)
        chips = [(f"evidência: {tweak.evidence}",
                  evidence_tone(tweak.evidence))]
        if tweak.needs_admin:
            chips.append(("permissão do Windows", "muted"))
        if tweak.needs_reboot:
            chips.append(("vale após reiniciar", "warn"))
        instance: dict[str, Any] = {}

        def on_change(enabled: bool) -> bool:
            if enabled and tweak.id == "hags" and not messagebox.askyesno(
                    APP_NAME, "O HAGS pode causar travadinhas e até "
                              "fechamento em alguns jogos/drivers. "
                              "Ele vale após reiniciar o PC e dá para "
                              "desligar aqui a qualquer momento. Ligar?"):
                return False
            if enabled and tweak.needs_admin and not messagebox.askyesno(
                    APP_NAME, f"'{tweak.title}' exige permissão do "
                              "Windows (executar como administrador). "
                              "Continuar?"):
                return False
            set_tweak(tweak.id, enabled)
            sync_toggles(tweak.id, enabled, source=instance.get("toggle"))
            card._card_active = enabled  # type: ignore[attr-defined]
            card._draw_card()  # type: ignore[attr-defined]
            _card_content(card, tweak.title,
                          description or tweak.description, chips)
            if "toggle" in instance:
                instance["toggle"].redraw()
            msg = (f"{'Ligado' if enabled else 'Desligado'}: {tweak.title}."
                   + (" Vale após reiniciar o PC — configure tudo e "
                      "reinicie uma vez no final."
                      if tweak.needs_reboot else "")
                   + "")
            page_message(key, msg)
            refresh_restart_banner()
            refresh_admin_log()
            notify_state_change()
            return True

        def place_toggle(_event=None) -> None:
            _card_content(card, tweak.title,
                          description or tweak.description, chips)
            if "toggle" in instance:
                t = instance["toggle"]
                t.x = max(300, card.winfo_width() - 78)
                t.y = max(14, (card._card_height - Toggle.H) // 2)
                t.redraw()
            else:
                existing = toggles.get(tweak.id) or []
                initial = (existing[0].state if existing else
                           tweak_is_active(tweak) if IS_WINDOWS
                           else tweak.default)
                card._card_active = bool(initial)  # type: ignore[attr-defined]
                card._draw_card()  # type: ignore[attr-defined]
                _card_content(card, tweak.title,
                              description or tweak.description, chips)
                toggle = Toggle(
                    card, max(300, card.winfo_width() - 78),
                    max(14, (card._card_height - Toggle.H) // 2),
                    initial, on_change)
                instance["toggle"] = toggle
                toggles.setdefault(tweak.id, []).append(toggle)

        card.bind("<Configure>", place_toggle, add="+")

    def switch_card(frame: tk.Frame, title: str, description: str,
                    chips: list, initial: bool | None, on_change,
                    key: str) -> None:
        """Card com toggle para ajustes fora do sistema de tweaks.

        initial=None = não detectável ("?"): toggle desabilitado.
        """
        card = rounded_card(frame, height=90)
        instance: dict[str, Any] = {}

        def change(enabled: bool) -> bool:
            message = on_change(enabled)
            if message:
                page_message(key, message)
            card._card_active = enabled  # type: ignore[attr-defined]
            card._draw_card()  # type: ignore[attr-defined]
            _card_content(card, title, description, chips)
            if "toggle" in instance:
                instance["toggle"].redraw()
            refresh_admin_log()
            return True

        def place(_event=None) -> None:
            _card_content(card, title, description, chips)
            if "toggle" in instance:
                t = instance["toggle"]
                t.x = max(300, card.winfo_width() - 78)
                t.y = max(14, (card._card_height - Toggle.H) // 2)
                t.redraw()
            else:
                card._card_active = bool(initial)  # type: ignore[attr-defined]
                card._draw_card()  # type: ignore[attr-defined]
                _card_content(card, title, description, chips)
                toggle = Toggle(card, max(300, card.winfo_width() - 78),
                                max(14, (card._card_height - Toggle.H) // 2),
                                bool(initial), change)
                if initial is None:
                    toggle.enabled = False
                instance["toggle"] = toggle

        card.bind("<Configure>", place, add="+")

    def power_card(frame: tk.Frame, key: str,
                   description: str | None = None) -> None:
        card = rounded_card(frame, height=90)
        title = "Plano de energia: Desempenho Máximo"
        desc = (description or
                "Reduz economia de energia da CPU. Pode aumentar "
                "consumo/temperatura em idle.")
        chips = [("evidência: média", "warn")]
        instance: dict[str, Any] = {}

        def power_change(enabled: bool) -> bool:
            set_power_plan(enabled)
            sync_toggles("power_plan", enabled,
                         source=instance.get("toggle"))
            card._card_active = enabled  # type: ignore[attr-defined]
            card._draw_card()  # type: ignore[attr-defined]
            _card_content(card, title, desc, chips)
            if "toggle" in instance:
                instance["toggle"].redraw()
            page_message(key, f"{'Ligado' if enabled else 'Desligado'}: "
                              "plano de energia Desempenho Máximo. "
                              "")
            refresh_admin_log()
            notify_state_change()
            return True

        def place_power(_event=None) -> None:
            _card_content(card, title, desc, chips)
            if "toggle" in instance:
                t = instance["toggle"]
                t.x = max(300, card.winfo_width() - 78)
                t.y = max(14, (card._card_height - Toggle.H) // 2)
                t.redraw()
            else:
                existing = toggles.get("power_plan") or []
                initial = (existing[0].state if existing else
                           power_plan_is_active() if IS_WINDOWS else True)
                card._card_active = bool(initial)  # type: ignore[attr-defined]
                card._draw_card()  # type: ignore[attr-defined]
                _card_content(card, title, desc, chips)
                toggle = Toggle(
                    card, max(300, card.winfo_width() - 78),
                    max(14, (card._card_height - Toggle.H) // 2),
                    initial, power_change)
                instance["toggle"] = toggle
                toggles.setdefault("power_plan", []).append(toggle)

        card.bind("<Configure>", place_power, add="+")

    def category_page(name: str, key: str, intro: str | None = None) -> list[str]:
        frame = scrollable_page(name)
        tk.Label(frame, text=name, font=("Segoe UI", 16, "bold"),
                 fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
        if intro:
            tk.Label(frame, text=intro, font=("Segoe UI", 9), fg=MUTED, bg=BG,
                     wraplength=660, justify="left").pack(anchor="w", padx=6,
                                                          pady=(0, 6))
        ids = []
        for tweak in all_tweaks():
            if TWEAK_CATEGORY.get(tweak.id, "Windows") == name:
                ids.append(tweak.id)
                tweak_card(frame, tweak, key)
        return ids

    def revert_all_feedback(key: str) -> None:
        if not messagebox.askyesno(APP_NAME, "Reverter todas as "
                                             "alterações usando o backup?"):
            return
        restore_all()
        refresh_toggles()
        refresh_restart_banner()
        page_message(key, "Alterações revertidas pelo backup. Na próxima "
                          "abertura o Modo máxima performance reaplica o "
                          "perfil.")
        refresh_admin_log()
        notify_state_change()

    def page_actions(frame: tk.Frame, ids: list[str], key: str,
                     extra=None) -> None:
        """Ações sem painel tipo cmd: feedback curto na própria página."""
        bar = tk.Frame(frame, bg=BG)
        bar.pack(anchor="w", padx=2, pady=6)
        btn(bar, "Reverter tudo (backup)",
            lambda: revert_all_feedback(key))
        if extra:
            extra(bar)
        add_page_status(frame, key)

    def refresh_toggles() -> None:
        prune_dead_toggles(toggles)
        if not IS_WINDOWS:
            return
        for tweak in all_tweaks():
            for instance in toggles.get(tweak.id, []):
                instance.set_state(tweak_is_active(tweak), animate=False)
        for instance in toggles.get("power_plan", []):
            instance.set_state(power_plan_is_active(), animate=False)

    # ---- Visão geral: infos do PC + checklist ✓/✗/? ----
    frame = scrollable_page("Visão geral")
    tk.Label(frame, text="Visão geral", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    # ---- aviso de atualização na tela inicial (cliente e admin) ----
    # Verificação silenciosa ao abrir; havendo versão nova, banner
    # discreto aqui no topo da Visão geral (não fica escondido no
    # Administrador). "Depois" dispensa só aquela versão.
    update_state: dict[str, Any] = update_busy | {"version": "",
                                    "mode": ""}
    update_banner = tk.Frame(frame, bg=pal["ACCENT_SOFT"],
                             highlightthickness=1,
                             highlightbackground=ACCENT)
    update_banner_inner = tk.Frame(update_banner, bg=pal["ACCENT_SOFT"])
    update_banner_inner.pack(fill="x", padx=14, pady=10)
    update_banner_label = tk.Label(
        update_banner_inner, text="", font=("Segoe UI", 10, "bold"),
        fg=FG, bg=pal["ACCENT_SOFT"], anchor="w", justify="left",
        wraplength=430)
    update_banner_label.pack(side="left", fill="x", expand=True)
    update_progress = tk.Canvas(update_banner, height=8,
                                bg=pal["ACCENT_SOFT"],
                                highlightthickness=0)
    update_progress_state = {"fracao": 0.0}

    def draw_update_progress(_event=None) -> None:
        update_progress.delete("all")
        w = update_progress.winfo_width()
        if w < 40:
            return
        _round_rect(update_progress, 1, 1, w - 1, 7, 3, fill=OFF,
                    outline="")
        fill_w = int((w - 2) * max(0.0, min(
            1.0, update_progress_state["fracao"])))
        if fill_w > 8:
            _round_rect(update_progress, 1, 1, 1 + fill_w, 7, 3,
                        fill=ACCENT, outline="")

    update_progress.bind("<Configure>", draw_update_progress)

    def hide_update_banner() -> None:
        update_banner.pack_forget()
        update_progress.pack_forget()

    def show_update_banner(text: str, mode: str) -> None:
        update_state["mode"] = mode
        update_banner_label.config(text=text)
        update_now_button.canvas.pack_forget()
        update_later_button.canvas.pack_forget()
        if mode == "update":
            update_now_button.canvas.pack(side="right", padx=(8, 0))
            update_later_button.canvas.pack(side="right", padx=(8, 0))
        else:  # aviso (ex.: falha da troca anterior): só fechar
            update_later_button.canvas.pack(side="right", padx=(8, 0))
        if not update_banner.winfo_ismapped():
            update_banner.pack(fill="x", padx=6, pady=(2, 8),
                               before=summary_label)

    def close_for_update() -> None:
        """Fecha de verdade para o helper trocar o executável.

        Sem aviso de reinicialização pendente e sem reabrir splash:
        o helper espera este PID encerrar, troca e relança o novo."""
        restart["theme"] = None
        log_event("UPDATE_FECHANDO", "app fechando para a troca")
        root.destroy()

    def do_update_now() -> None:
        if update_state["busy"]:
            return
        update_state["busy"] = update_busy["busy"] = True
        update_now_button.config(state="disabled")
        update_later_button.config(state="disabled")
        update_banner_label.config(
            text=f"Baixando a versão {update_state['version']}…")
        update_progress_state["fracao"] = 0.0
        update_progress.pack(fill="x", padx=14, pady=(0, 10))
        draw_update_progress()
        import queue as queue_module
        events: queue_module.Queue = queue_module.Queue()

        def worker() -> None:
            try:
                result = start_update(
                    progress_cb=lambda done, total: events.put(
                        ("progress", done, total)))
                events.put(("done", result, None))
            except Exception as exc:  # rede/disco: avisar sem quebrar
                events.put(("error", str(exc), None))

        def poll() -> None:
            try:
                while True:
                    kind, value, total = events.get_nowait()
                    if kind == "progress":
                        if total:
                            pct = value * 100 // total
                            update_progress_state["fracao"] = value / total
                            update_banner_label.config(
                                text=f"Baixando a versão "
                                     f"{update_state['version']}… {pct}%")
                        else:
                            update_banner_label.config(
                                text=f"Baixando a versão "
                                     f"{update_state['version']}… "
                                     f"{value // 1024} KB")
                        draw_update_progress()
                    elif kind == "done":
                        finish_update(value)
                        return
                    else:
                        finish_update({"status": "error",
                                       "message": f"Falha na atualização: "
                                                  f"{value}"})
                        return
            except queue_module.Empty:
                pass
            root.after(120, poll)

        def finish_update(result: dict) -> None:
            update_state["busy"] = update_busy["busy"] = False
            update_progress.pack_forget()
            update_banner_label.config(text=result["message"])
            status.config(text=result["message"][:110])
            if result["status"] == "applying":
                # helper já disparado: fechar para ele trocar e relançar
                root.after(700, close_for_update)
                return
            update_later_button.config(state="normal")
            update_state["mode"] = "aviso"

        threading.Thread(target=worker, daemon=True).start()
        root.after(120, poll)

    def dismiss_update_banner() -> None:
        if update_state["busy"]:
            return
        if update_state["mode"] == "update" and update_state["version"]:
            dismiss_update_version(update_state["version"])
            set_version_chip_dot(False)
        hide_update_banner()

    update_now_button = _GsButton(update_banner_inner, pal,
                                  "Atualizar agora", do_update_now,
                                  kind="primary", bg=pal["ACCENT_SOFT"])
    update_later_button = _GsButton(update_banner_inner, pal, "Depois",
                                    dismiss_update_banner, kind="ghost",
                                    bg=pal["ACCENT_SOFT"])

    def check_update_on_open() -> None:
        """Verificação silenciosa ao abrir: erro de rede = só log."""
        if update_state.get("checking"):
            return
        update_state["checking"] = True
        failure = consume_update_failure()
        if failure:
            show_update_banner("⚠ " + failure, mode="aviso")
            status.config(text=failure[:110])

        import queue as queue_module
        found: queue_module.Queue = queue_module.Queue()

        def worker() -> None:
            try:
                manifest = fetch_manifest()
            except Exception as exc:
                log_event("UPDATE_CHECK_FALHOU", str(exc))
                found.put(None)
                return
            decision = update_decision(manifest,
                                       dismissed_version=
                                       dismissed_update_version())
            if not decision["mostrar_banner"]:
                if decision["atualizacao_disponivel"]:
                    log_event("UPDATE_DISPONIVEL_DISPENSADO",
                              f"v{decision['versao_disponivel']}")
                found.put(None)
                return
            log_event("UPDATE_DISPONIVEL",
                      f"v{decision['versao_disponivel']} "
                      f"(atual {VERSION})")
            found.put(decision["versao_disponivel"])

        def poll() -> None:
            try:
                version = found.get_nowait()
            except queue_module.Empty:
                root.after(200, poll)
                return
            update_state["checking"] = False
            if version:
                update_state["version"] = version
                set_version_chip_dot(True)
                if update_state["mode"] != "aviso":
                    show_update_banner(
                        f"✨ Nova versão disponível: {version} "
                        f"(você está na {VERSION})", mode="update")

        threading.Thread(target=worker, daemon=True).start()
        root.after(200, poll)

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
        _round_rect(progress, 1, 2, w - 1, 12, 5, fill=OFF, outline="")
        fill_w = int((w - 2) * max(0.0, min(1.0, progress_state["fracao"])))
        if fill_w > 8:
            _round_rect(progress, 1, 2, 1 + fill_w, 12, 5,
                        fill=ACCENT, outline="")
            _round_rect(progress, 1, 2, 1 + fill_w, 7, 3,
                        fill=_blend_hex(ACCENT, "#ffffff", 0.25), outline="")

    progress.bind("<Configure>", draw_progress)
    max_perf_box = rounded_box(
        frame, max_perf_result["mensagem"],
        fg=OK if max_perf_result.get("ativo") else pal["WARN"],
        bold=True)

    def _poll_max_perf() -> None:
        result = max_perf_holder.get("result")
        if result is None:
            root.after(500, _poll_max_perf)
            return
        try:
            max_perf_box.set_text(result["mensagem"])
        except Exception:
            pass

    root.after(500, _poll_max_perf)
    # ---- dashboard de hardware: uso ao vivo + grade de cards ----
    tone_colors = {"ok": OK, "warn": pal["WARN"], "accent": ACCENT,
                   "muted": MUTED}
    usage_state: dict[str, Any] = {"usage": {}, "inflight": False,
                                   "started": False}
    usage_row = tk.Frame(frame, bg=BG)
    usage_row.pack(fill="x", padx=2, pady=(2, 0))
    hw_grid = tk.Frame(frame, bg=BG)
    hw_grid.pack(fill="x", padx=2, pady=(0, 2))
    for col in range(4):
        usage_row.columnconfigure(col, weight=1, uniform="usage")
        hw_grid.columnconfigure(col, weight=1, uniform="hw")

    def _dash_card(parent, row: int, col: int, height: int):
        canvas = tk.Canvas(parent, height=height, bg=BG,
                           highlightthickness=0)
        canvas.grid(row=row, column=col, sticky="ew", padx=4, pady=4)
        return canvas

    def _card_bg(canvas, w: int, h: int) -> None:
        _round_rect(canvas, 2, 3, w - 1, h - 1, RADIUS["lg"],
                    fill=pal["SHADOW"], outline="")
        _round_rect(canvas, 1, 1, w - 2, h - 3, RADIUS["lg"],
                    fill=CARD, outline=pal["BORDER"], width=1)

    def draw_usage_card(canvas, card: dict) -> None:
        canvas.delete("all")
        w, h = canvas.winfo_width(), 80
        if w < 90:
            return
        _card_bg(canvas, w, h)
        tone = usage_tone(card["pct"])
        color = tone_colors[tone]
        _round_rect(canvas, 12, 12, 40, 40, 8,
                    fill=_blend_hex(CARD, color, 0.16), outline="")
        _draw_hw_icon(canvas, card["id"], 26, 26, color)
        canvas.create_text(48, 26, anchor="w",
                           text=card["titulo"].upper(), fill=MUTED,
                           font=("Segoe UI", 8, "bold"))
        canvas.create_text(w - 14, 26, anchor="e",
                           text=format_pct(card["pct"]), fill=FG,
                           font=("Segoe UI", 15, "bold"))
        if card["detalhe"]:
            is_temp = "°C" in card["detalhe"]
            canvas.create_text(
                14, 50, anchor="w",
                text=truncate_text(card["detalhe"],
                                   max(10, (w - 28) // 6)),
                fill=FG if is_temp else MUTED,
                font=("Segoe UI", 9 if is_temp else 8,
                      "bold" if is_temp else "normal"))
        bar_y = h - 16
        _round_rect(canvas, 14, bar_y, w - 14, bar_y + 6, 3,
                    fill=OFF, outline="")
        if card["pct"]:
            fill_w = max(10, int((w - 28)
                                 * min(100.0, card["pct"]) / 100))
            _round_rect(canvas, 14, bar_y, 14 + fill_w, bar_y + 6, 3,
                        fill=color, outline="")

    usage_canvases = [_dash_card(usage_row, 0, col, 80) for col in range(4)]

    def render_usage() -> None:
        for canvas, card in zip(usage_canvases,
                                usage_cards(usage_state["usage"])):
            draw_usage_card(canvas, card)

    for canvas in usage_canvases:
        canvas.bind("<Configure>", lambda _e: render_usage())

    hw_state: dict[str, Any] = {"cards": hardware_cards({})}
    tooltip: dict[str, Any] = {"win": None}

    def draw_hw_card(canvas, card: dict) -> None:
        canvas.delete("all")
        w, h = canvas.winfo_width(), 106
        if w < 90:
            return
        _card_bg(canvas, w, h)
        _round_rect(canvas, 12, 12, 38, 38, 8,
                    fill=_blend_hex(CARD, ACCENT, 0.14), outline="")
        _draw_hw_icon(canvas, card["id"], 25, 25, ACCENT)
        canvas.create_text(46, 25, anchor="w",
                           text=card["titulo"].upper(), fill=MUTED,
                           font=("Segoe UI", 8, "bold"))
        max_chars = max(8, (w - 28) // 7)
        canvas.create_text(14, 54, anchor="w",
                           text=truncate_text(card["valor"], max_chars),
                           fill=FG, font=("Segoe UI", 10, "bold"))
        if card["detalhe"]:
            canvas.create_text(14, 70, anchor="w",
                               text=truncate_text(card["detalhe"],
                                                  max(10, (w - 28) // 6)),
                               fill=MUTED, font=("Segoe UI", 8))
        chip_x = 14
        for text, tone in card["chips"]:
            if chip_x > w - 60:
                break
            chip_x += _chip(canvas, chip_x, h - 28, text, pal,
                            tone=tone) + 6

    hw_canvases = [_dash_card(hw_grid, row, col, 106)
                   for row in range(2) for col in range(4)]

    def render_hw() -> None:
        for canvas, card in zip(hw_canvases, hw_state["cards"]):
            draw_hw_card(canvas, card)

    def _hide_tooltip(_event=None) -> None:
        if tooltip["win"] is not None:
            tooltip["win"].destroy()
            tooltip["win"] = None

    def _show_tooltip(event, card: dict) -> None:
        _hide_tooltip()
        full = card["valor"]
        if card["detalhe"]:
            full += f" · {card['detalhe']}"
        if len(full) < 26:
            return
        win = tk.Toplevel(root)
        win.overrideredirect(True)
        win.attributes("-topmost", True)
        tk.Label(win, text=full, font=("Segoe UI", 9), fg=FG, bg=CARD,
                 padx=10, pady=6, highlightthickness=1,
                 highlightbackground=pal["BORDER_STRONG"]).pack()
        win.geometry(f"+{event.x_root + 12}+{event.y_root + 14}")
        tooltip["win"] = win

    for index, canvas in enumerate(hw_canvases):
        canvas.bind("<Configure>", lambda _e: render_hw())
        canvas.bind("<Enter>", lambda e, i=index: _show_tooltip(
            e, hw_state["cards"][i]))
        canvas.bind("<Leave>", _hide_tooltip)

    def live_tick() -> None:
        """Uso ao vivo a cada 2s, só com a Visão geral visível."""
        if pages["Visão geral"].winfo_ismapped() \
                and not usage_state["inflight"]:
            usage_state["inflight"] = True

            def done(result) -> None:
                usage_state["inflight"] = False
                if isinstance(result, dict):
                    usage_state["usage"] = result
                    render_usage()
                    thermal_box.set_text(thermal_verdict(
                        result.get("cpu_temp_c"),
                        result.get("gpu_temp_c"))["texto"])
                    bottleneck_box.set_text(
                        bottleneck_verdict(result)["texto"])

            run_async(live_usage, done)
        root.after(2000, live_tick)

    render_usage()
    render_hw()
    thermal_box = rounded_box(frame, thermal_verdict(None, None)["texto"])
    bottleneck_box = rounded_box(frame, bottleneck_verdict({})["texto"])
    tk.Label(frame, text="Checklist de otimização (clique para ir à página)",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(10, 4))
    checklist_box = tk.Frame(frame, bg=BG)
    checklist_box.pack(fill="x", padx=2)
    tk.Label(frame, text="Avisos e recomendações",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(12, 4))
    notices_box = tk.Frame(frame, bg=BG)
    notices_box.pack(fill="x", padx=2)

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

        hw_state["cards"] = hardware_cards(info)
        render_hw()
        for child in checklist_box.winfo_children():
            child.destroy()
        symbols = {"ok": ("✓", OK), "off": ("✗", ACCENT),
                   "unknown": ("?", MUTED)}
        for item in items:
            symbol, color = symbols[item["status"]]
            row = tk.Canvas(checklist_box, height=40, bg=BG,
                            highlightthickness=0, cursor="hand2")
            row.pack(fill="x", padx=4, pady=3)

            def draw_row(_event=None, r=row, it=item, sym=symbol,
                         col=color) -> None:
                r.delete("all")
                w = r.winfo_width()
                if w < 80:
                    return
                _round_rect(r, 1, 1, w - 1, 39, RADIUS["md"], fill=CARD,
                            outline=pal["BORDER"], width=1)
                r.create_oval(12, 9, 34, 31,
                              fill=_blend_hex(CARD, col, 0.16), outline="")
                r.create_text(23, 20, text=sym, fill=col,
                              font=("Segoe UI", 11, "bold"))
                r.create_text(46, 20, anchor="w", text=it["titulo"],
                              fill=FG, font=("Segoe UI", 9, "bold"))
                if it["detalhe"]:
                    r.create_text(w - 16, 20, anchor="e",
                                  text=it["detalhe"], fill=MUTED,
                                  font=("Segoe UI", 8))

            row.bind("<Configure>", draw_row)
            row.bind("<Button-1>",
                     lambda _e, p=item["pagina"]: select_page(p))
        for child in notices_box.winfo_children():
            child.destroy()
        notices = build_home_notices(info)
        if notices:
            for notice in notices:
                rounded_box(notices_box, f"Dica: {notice}")
        else:
            rounded_box(notices_box,
                        "✓  Nenhum aviso — seu PC está bem configurado.",
                        fg=OK)
        log_event("VISAO_GERAL", f"checklist={summary} avisos={len(notices)}")

    def refresh_home() -> None:
        summary_label.config(text="Lendo informações do PC…")
        run_async(home_data, render_home, key="home")
        if not usage_state["started"]:
            usage_state["started"] = True
            live_tick()

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Atualizar informações", refresh_home, primary=True)
    add_page_status(frame, "geral")

    # ---- Benchmark: rodadas, gráfico e variação (diagnóstico) ----
    frame = scrollable_page("Benchmark")
    tk.Label(frame, text="Benchmark", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Descubra se uma otimização funcionou de "
                         "verdade, em 3 passos:\n"
                         "1. Jogue uma partida e anote o FPS médio.\n"
                         "2. Ligue ou desligue UMA otimização no GS Boost.\n"
                         "3. Jogue a mesma partida/cena e anote o FPS de novo.\n"
                         "Preencha os dois números abaixo e clique em "
                         "Comparar. Diferença menor que ~2% pode ser só "
                         "variação normal do jogo.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    # ---- medição durante a partida: jogo + ping ----
    measure: dict[str, Any] = {"running": False, "samples": [],
                               "sent": 0, "game": None, "started": 0.0,
                               "generation": 0}
    measure_label = tk.Label(
        frame, text="Medição durante a partida: clique em Iniciar, "
                    "jogue normalmente e finalize ao voltar. "
                    "Detectamos o jogo e medimos o ping.",
        font=("Segoe UI", 9, "bold"), fg=FG, bg=BG, wraplength=660,
        justify="left")
    measure_label.pack(anchor="w", padx=6, pady=(4, 2))
    measure_bar = tk.Frame(frame, bg=BG)
    measure_bar.pack(anchor="w", padx=2, pady=2)

    def measure_tick(generation: int) -> None:
        if not measure["running"] or generation != measure["generation"]:
            return
        exe = foreground_process_name()
        if exe and game_display_name(exe):
            measure["game"] = game_display_name(exe)
        stats = ping_statistics(measure["samples"], measure["sent"])
        elapsed = int(time.time() - measure["started"])
        measure_label.config(text=(
            f"● Medindo{': ' + measure['game'] if measure['game'] else ''}"
            f" · {elapsed // 60:02d}:{elapsed % 60:02d}"
            + (f" · ping médio {stats['media_ms']:.0f} ms"
               f" · pior {stats['max_ms']:.0f} ms"
               f" · perda {stats['perda_pct']}%"
               if stats.get("respostas") else " · aguardando ping…")))
        root.after(1000, measure_tick, generation)

    def measure_ping_loop(generation: int) -> None:
        while measure["running"] and generation == measure["generation"]:
            output = run(["ping", "-n", "1", "-w", "1000", "1.1.1.1"],
                         timeout=3)
            if generation != measure["generation"]:
                return
            measure["sent"] += 1
            samples = parse_ping_samples(output)
            if samples:
                measure["samples"].append(samples[0])
            time.sleep(2)

    def measure_start() -> None:
        if measure["running"]:
            return
        log_event("MEDICAO_INICIO", "medição iniciada")
        measure["generation"] += 1
        generation = measure["generation"]
        measure.update(running=True, samples=[], sent=0, game=None,
                       started=time.time())
        threading.Thread(target=measure_ping_loop, args=(generation,),
                         daemon=True).start()
        measure_tick(generation)

    def measure_stop() -> None:
        if not measure["running"]:
            return
        measure["running"] = False
        log_event("MEDICAO_INICIO", "medição iniciada")
        measure["generation"] += 1
        stats = ping_statistics(measure["samples"], measure["sent"])
        verdict = measurement_verdict(
            stats, measure["game"], time.time() - measure["started"])
        measure_label.config(text=verdict)
        log_event("MEDICAO", verdict)
        refresh_admin_log()

    btn(measure_bar, "▶ Iniciar medição", measure_start, primary=True)
    btn(measure_bar, "■ Finalizar", measure_stop)

    bench_rounds: dict[str, list[dict]] = {"rounds": load_benchmarks()}
    bench_compare: dict[str, tuple[int, int] | None] = {"pair": None}

    form = tk.Frame(frame, bg=BG)
    form.pack(anchor="w", padx=2, pady=4)
    bench_entries: dict[str, _RoundedEntry] = {}
    for label, key, width in (("FPS antes:", "fps_antes", 8),
                              ("FPS depois:", "fps_depois", 8),
                              ("1% low antes (opcional):", "low1_antes", 8),
                              ("1% low depois (opcional):", "low1_depois", 8)):
        tk.Label(form, text=label, font=("Segoe UI", 9, "bold"), fg=FG,
                 bg=BG).pack(side="left", padx=4)
        entry = _RoundedEntry(form, pal, width=width, bg=BG)
        entry.pack(side="left", padx=2)
        bench_entries[key] = entry

    bench_chart = tk.Canvas(frame, height=264, bg=BG, highlightthickness=0)
    bench_chart.pack(fill="x", padx=4, pady=6)
    bench_summary = tk.Label(frame, text="", font=("Segoe UI", 10, "bold"),
                             fg=FG, bg=BG, wraplength=660, justify="left")
    bench_summary.pack(anchor="w", padx=6, pady=(0, 4))

    def draw_benchmark_chart(_event=None) -> None:
        bench_chart.delete("all")
        w = bench_chart.winfo_width()
        if w < 200:
            return
        _round_rect(bench_chart, 1, 1, w - 1, 263, RADIUS["lg"],
                    fill=CARD, outline=pal["BORDER"], width=1)
        bench_chart.create_text(18, 16, anchor="nw",
                                text="Rodadas: FPS médio x 1% low",
                                fill=FG, font=("Segoe UI", 11, "bold"))
        _round_rect(bench_chart, 18, 40, 32, 54, 4, fill=ACCENT, outline="")
        bench_chart.create_text(40, 47, anchor="w", text="FPS médio",
                                fill=MUTED, font=("Segoe UI", 8))
        _round_rect(bench_chart, 130, 40, 144, 54, 4, fill=pal["WARN"],
                    outline="")
        bench_chart.create_text(152, 47, anchor="w", text="1% low",
                                fill=MUTED, font=("Segoe UI", 8))
        rounds = bench_rounds["rounds"]
        if not rounds:
            bench_chart.create_text(18, 110, anchor="nw", fill=MUTED,
                                    font=("Segoe UI", 10),
                                    text="Nenhuma comparação ainda — preencha o FPS "
                                         "antes e depois acima.")
            return
        baseline, max_height = 218, 140
        bars = benchmark_chart_layout(rounds, w - 56, max_height)
        for bar in bars:
            x = 28 + bar["x"]
            color = ACCENT if bar["metrica"] == "fps_medio" else pal["WARN"]
            _round_rect(bench_chart, x, baseline - bar["altura"],
                        x + bar["largura"], baseline, 5,
                        fill=color, outline="")
            if bar["valor"]:
                bench_chart.create_text(
                    x + bar["largura"] / 2, baseline - bar["altura"] - 8,
                    text=f"{bar['valor']:.0f}", fill=FG,
                    font=("Segoe UI", 8, "bold"))
        bench_chart.create_line(28, baseline, w - 28, baseline,
                                fill=pal["BORDER_STRONG"])
        seen_groups: set[float] = set()
        for bar in bars:
            if bar["centro_grupo"] in seen_groups:
                continue
            seen_groups.add(bar["centro_grupo"])
            bench_chart.create_text(
                28 + bar["centro_grupo"], baseline + 14,
                text=str(bar["rotulo"])[:16], fill=MUTED,
                font=("Segoe UI", 8))

    def refresh_benchmark(message: str | None = None) -> None:
        rounds = bench_rounds["rounds"]
        draw_benchmark_chart()
        if len(rounds) >= 2:
            pair = bench_compare["pair"] or (1, len(rounds))
            variation = benchmark_variation(rounds[pair[0] - 1],
                                            rounds[pair[1] - 1])
            bench_summary.config(text=variation["leitura"])
        else:
            bench_summary.config(
                text="Preencha o FPS antes e depois para ver a variação.")
        previous_status = status.cget("text")
        show("benchmark", format_benchmark_history(
            rounds, bench_compare["pair"]))
        status.config(text=message or previous_status)

    def bench_add(round_data: dict) -> None:
        bench_rounds["rounds"] = add_benchmark_round(round_data)
        total = len(bench_rounds["rounds"])
        bench_compare["pair"] = (total - 1, total) if total >= 2 else None
        refresh_benchmark(
            f"Rodada '{round_data['rotulo']}' registrada.")
        refresh_admin_log()

    def bench_add_manual() -> None:
        """Antes x depois guiado: registra as duas rodadas e compara."""
        try:
            antes = parse_benchmark_entry(
                "antes", bench_entries["fps_antes"].get(),
                bench_entries["low1_antes"].get(), "")
            depois = parse_benchmark_entry(
                "depois", bench_entries["fps_depois"].get(),
                bench_entries["low1_depois"].get(), "")
        except ValueError as exc:
            messagebox.showwarning(
                APP_NAME, "Preencha o FPS antes e o FPS depois "
                          f"(só números). {exc}")
            return
        add_benchmark_round(antes)
        bench_add(depois)

    def bench_import_csv() -> None:
        from tkinter import filedialog
        path = filedialog.askopenfilename(
            title="Importar CSV do CapFrameX/PresentMon",
            filetypes=[("CSV", "*.csv"), ("Todos", "*.*")])
        if not path:
            return
        try:
            text = Path(path).read_text(encoding="utf-8-sig",
                                        errors="ignore")
            stats = parse_benchmark_csv(text)
        except (OSError, ValueError) as exc:
            messagebox.showwarning(APP_NAME, f"Não consegui importar: {exc}")
            return
        label = Path(path).stem
        bench_add({"rotulo": label, **stats})

    def bench_remove_last() -> None:
        if not bench_rounds["rounds"]:
            return
        removed = bench_rounds["rounds"].pop()
        save_benchmarks(bench_rounds["rounds"])
        bench_compare["pair"] = None
        log_event("BENCHMARK_REMOVE", str(removed.get("rotulo")))
        refresh_benchmark(f"Rodada '{removed.get('rotulo')}' removida.")
        refresh_admin_log()

    def bench_clear() -> None:
        if not bench_rounds["rounds"]:
            return
        if not messagebox.askyesno(APP_NAME, "Limpar todo o histórico de "
                                             "benchmark?"):
            return
        bench_rounds["rounds"] = []
        save_benchmarks([])
        bench_compare["pair"] = None
        log_event("BENCHMARK_CLEAR", "historico limpo")
        refresh_benchmark("Histórico de benchmark limpo.")
        refresh_admin_log()

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=4)
    btn(bar, "Comparar antes x depois", bench_add_manual, primary=True)
    btn(bar, "Importar CSV (avançado)", bench_import_csv)
    btn(bar, "Remover última rodada", bench_remove_last)
    btn(bar, "Limpar histórico", bench_clear)
    add_output(frame, "benchmark", height=10)
    bench_chart.bind("<Configure>", draw_benchmark_chart)
    root.after(400, refresh_benchmark)

    # ---- Windows (+ plano de energia como toggle) ----
    ids_windows = category_page("Windows", "windows")
    frame = pages["Windows"]
    power_card(frame, "windows")

    def cleanup_preview() -> None:
        text = cleanup_temp(dry_run=True)
        log_event("LIMPEZA_PREVIA", text)
        page_message("windows", text.splitlines()[0] +
                     "")
        refresh_admin_log()

    page_actions(frame, ids_windows, "windows", extra=lambda bar: btn(
        bar, "Limpeza de temporários (prévia)", cleanup_preview))

    # ---- Inicialização: apps que abrem com o Windows ----
    frame = scrollable_page("Inicialização")
    header = tk.Frame(frame, bg=BG)
    header.pack(fill="x", padx=6, pady=(4, 2))
    header_text = tk.Frame(header, bg=BG)
    header_text.pack(side="left", fill="x", expand=True)
    tk.Label(header_text, text="Inicialização",
             font=("Segoe UI", 16, "bold"), fg=FG, bg=BG).pack(anchor="w")
    tk.Label(header_text, text="Programas que abrem junto com o Windows. "
                         "Desligar aqui não desinstala nada: usa a chave "
                         "oficial StartupApproved, igual ao Gerenciador "
                         "de Tarefas, e dá para religar quando quiser. "
                         "Menos coisa abrindo = boot e login mais leves.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=760,
             justify="left").pack(anchor="w", pady=(0, 8))
    startup_state: dict[str, Any] = {
        "entries": [],
        "sort": (_load_preferences().get("inicializacao_ordem")
                 if _load_preferences().get("inicializacao_ordem")
                 in STARTUP_SORT_MODES else "ativados"),
    }
    sort_bar = tk.Frame(header, bg=BG)
    sort_bar.pack(side="right", anchor="ne", padx=(8, 0))

    def sort_label() -> str:
        return ("⇅ Ativados primeiro"
                if startup_state["sort"] == "ativados"
                else "⇅ Ordem alfabética")

    def toggle_startup_sort() -> None:
        startup_state["sort"] = (
            "alfabetica" if startup_state["sort"] == "ativados"
            else "ativados")
        update_preferences(
            lambda prefs: prefs.__setitem__(
                "inicializacao_ordem", startup_state["sort"]))
        sort_btn.set_text(sort_label())
        render_startup(startup_state["entries"])

    sort_btn = btn(sort_bar, sort_label(), toggle_startup_sort)
    startup_box = tk.Frame(frame, bg=BG)
    startup_box.pack(fill="x", padx=2)

    def _startup_toggle(entry, enabled) -> str:
        message = set_startup_enabled(entry, enabled)
        entry["habilitado"] = enabled
        root.after(50, lambda: render_startup(startup_state["entries"]))
        return message

    def render_startup(entries) -> None:
        if isinstance(entries, str):
            page_message("inicializacao", entries)
            return
        startup_state["entries"] = list(entries)
        entries = sort_startup_entries(entries, startup_state["sort"])
        for child in startup_box.winfo_children():
            child.destroy()
        if not entries:
            rounded_box(startup_box, "Nenhum app de inicialização "
                                     "detectado (ou leitura só no Windows).")
        for entry in entries:
            switch_card(
                startup_box, entry["nome"],
                truncate_text(entry["comando"], 110),
                [(entry["origem"], "muted"),
                 ("abre com o Windows" if entry["habilitado"]
                  else "desligado",
                  "warn" if entry["habilitado"] else "ok")],
                entry["habilitado"],
                lambda enabled, e=entry: _startup_toggle(e, enabled),
                "inicializacao")
        page_message("inicializacao",
                     f"{len(entries)} app(s) de inicialização. "
                     "")

    def refresh_startup() -> None:
        page_message("inicializacao", "Lendo apps de inicialização…")
        run_async(startup_entries, render_startup, key="startup")

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Atualizar lista", refresh_startup, primary=True)
    add_page_status(frame, "inicializacao")
    root.after(600, refresh_startup)

    # ---- Limpeza: SCAN circular -> categorias -> LIMPAR ----
    frame = scrollable_page("Limpeza")
    tk.Label(frame, text="Limpeza", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Análise segura de caches e temporários: nada é "
                         "apagado sem você marcar e confirmar. Nunca "
                         "toca em documentos, downloads ou área de "
                         "trabalho — e sem 'limpador de registro', que "
                         "é placebo perigoso.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=900,
             justify="left").pack(anchor="w", padx=6, pady=(0, 4))
    clean_state: dict[str, Any] = {"mode": "idle", "scan": [],
                                   "selected": set(), "angle": 0,
                                   "progress": 0.0, "label": "",
                                   "admin": False, "draw_rows": {}}
    circle = tk.Canvas(frame, width=224, height=224, bg=BG,
                       highlightthickness=0, cursor="hand2")
    circle.pack(anchor="center", pady=8)
    clean_summary = tk.Label(frame, text="Clique em SCAN para analisar.",
                             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG)
    clean_summary.pack(anchor="center", pady=(0, 6))
    clean_toolbar = tk.Frame(frame, bg=BG)
    clean_toolbar.pack(anchor="center", pady=(0, 4))
    clean_box = tk.Frame(frame, bg=BG)
    clean_box.pack(fill="x", padx=2)

    def draw_circle() -> None:
        circle.delete("all")
        cx = cy = 112
        mode = clean_state["mode"]
        nothing_selected = mode == "results" and \
            not clean_state["selected"]
        # anel externo + arco de progresso/varredura
        circle.create_image(cx, cy, image=_aa_ring_image(
            224, 104, 2, pal["BORDER_STRONG"], BG))
        if mode in ("scanning", "cleaning"):
            start = clean_state["angle"] % 360
            extent = -300 if mode == "scanning" else \
                -max(8, 360 * clean_state["progress"])
            circle.create_image(cx, cy, image=_aa_ring_image(
                224, 104, 6, ACCENT, BG, start, extent))
        elif mode in ("results", "done"):
            circle.create_image(cx, cy, image=_aa_ring_image(
                224, 104, 6,
                OK if mode == "done" else
                (pal["BORDER_STRONG"] if nothing_selected else ACCENT),
                BG))
        disc_key = (nothing_selected, pal["BG"], pal["CARD"],
                    pal["ACCENT"])
        if clean_state.get("disc_key") != disc_key:
            clean_state["disc_key"] = disc_key
            clean_state["disc"] = _aa_disc_image(
                176,
                CARD if nothing_selected else
                _blend_hex(CARD, ACCENT, 0.06),
                CARD if nothing_selected else
                _blend_hex(CARD, ACCENT, 0.22),
                BG)
            _GS_IMAGE_REFS.append(clean_state["disc"])
        circle.create_image(cx, cy, image=clean_state["disc"])
        labels = {"idle": ("SCAN", "analisar o PC"),
                  "scanning": ("…", "analisando"),
                  "results": ("LIMPAR", "nada marcado"
                              if nothing_selected else "só o marcado"),
                  "cleaning": ("…", clean_state["label"] or "limpando"),
                  "done": ("SCAN", "analisar de novo")}
        main, sub = labels[mode]
        circle.config(cursor="arrow" if nothing_selected else "hand2")
        circle.create_text(cx, cy - 12, text=main,
                           fill=MUTED if nothing_selected else FG,
                           font=("Segoe UI", 26, "bold"))
        circle.create_text(cx, cy + 22, text=sub, fill=MUTED,
                           font=("Segoe UI", 9))

    def animate_circle() -> None:
        if clean_state["mode"] in ("scanning", "cleaning"):
            clean_state["angle"] += 18
            draw_circle()
            root.after(90, animate_circle)

    def update_clean_summary() -> None:
        scan = clean_state["scan"]
        totals = cleanup_selection_totals(scan, clean_state["selected"])
        total_mb = sum(c["mb"] for c in scan)
        total_files = sum(c["arquivos"] for c in scan)
        clean_summary.config(
            text=f"Selecionado: {totals['mb']:.1f} MB em "
                 f"{totals['arquivos']} arquivo(s) "
                 f"({totals['categorias']} categoria(s)) · "
                 f"total analisado: {total_mb:.1f} MB em "
                 f"{total_files} arquivo(s)")
        draw_circle()

    def set_clean_selection(selected: set) -> None:
        clean_state["selected"] = set(selected)
        for redraw in clean_state["draw_rows"].values():
            redraw()
        update_clean_summary()

    def render_clean_results(scan) -> None:
        clean_state["mode"] = "results"
        clean_state["scan"] = scan
        admin = is_admin()
        clean_state["admin"] = admin
        clean_state["selected"] = cleanup_initial_selection(scan, admin)
        clean_state["draw_rows"] = {}
        for child in clean_toolbar.winfo_children():
            child.destroy()
        btn(clean_toolbar, "Marcar tudo", lambda: set_clean_selection(
            cleanup_initial_selection(clean_state["scan"],
                                      clean_state["admin"])),
            ghost=True)
        btn(clean_toolbar, "Desmarcar tudo",
            lambda: set_clean_selection(set()), ghost=True)
        for child in clean_box.winfo_children():
            child.destroy()
        for category in scan:
            enabled = cleanup_category_enabled(category, admin)
            row = tk.Canvas(clean_box, height=58, bg=BG,
                            highlightthickness=0,
                            cursor="hand2" if enabled else "arrow")
            row.pack(fill="x", padx=4, pady=3)

            # Cada linha registra o PRÓPRIO redraw em draw_rows[id].
            # (Na v0.5.3 o clique chamava draw_row() pelo nome, que no
            # fim do loop apontava para a ÚLTIMA linha: a seleção
            # mudava, mas só a última categoria redesenhava e as
            # outras pareciam travadas marcadas.)
            def draw_row(_event=None, r=row, c=category,
                         en=enabled) -> None:
                r.delete("all")
                w = r.winfo_width()
                if w < 160:
                    return
                selected = c["id"] in clean_state["selected"]
                state = cleanup_category_state(c, clean_state["admin"])
                empty = state == "limpo"
                # Categoria vazia: card apagado e SEM checkbox (um
                # checkbox desmarcado impossível de marcar parecia
                # bug) — no lugar, selo verde "✓ limpo".
                _round_rect(r, 1, 1, w - 1, 57, RADIUS["md"],
                            fill=_blend_hex(CARD, BG, 0.55) if empty
                            else CARD,
                            outline=ACCENT if selected
                            else pal["BORDER"], width=1)
                text_x = 48
                if empty:
                    chip_w = _chip(r, 14, 19, "✓ limpo", pal, tone="ok")
                    text_x = 14 + chip_w + 12
                else:
                    _round_rect(r, 14, 18, 36, 40, 6,
                                fill=ACCENT if selected
                                else pal["CHIP_BG"],
                                outline="" if selected
                                else pal["BORDER_STRONG"], width=1)
                    if selected:
                        r.create_line(19, 29, 23, 34, 31, 23,
                                      fill="#ffffff", width=3,
                                      capstyle="round",
                                      joinstyle="round")
                r.create_text(text_x, 16, anchor="w", text=c["titulo"],
                              fill=FG if en else MUTED,
                              font=("Segoe UI", 10, "bold"))
                description = c["descricao"]
                if empty:
                    description = "Nada encontrado — já está limpo."
                elif state == "admin":
                    description = ("Requer permissão do Windows — abra o "
                                   "GS Boost como administrador para "
                                   "incluir esta categoria.")
                r.create_text(text_x, 36, anchor="w",
                              text=truncate_text(
                                  description,
                                  max(24, (w - 260 - text_x) // 6)),
                              fill=MUTED, font=("Segoe UI", 8))
                size_text = (f"{c['arquivos']} arquivo(s) · "
                             f"{c['mb']:.1f} MB")
                r.create_text(w - 16, 20, anchor="e", text=size_text,
                              fill=FG if c["arquivos"] else MUTED,
                              font=("Segoe UI", 10, "bold"))
                if c.get("admin") and not empty:
                    _chip(r, w - 76, 34, "permissão", pal, tone="warn")

            def toggle_row(_event=None, c=category) -> None:
                if not cleanup_category_enabled(
                        c, clean_state["admin"]):
                    if c.get("admin") and c["arquivos"]:
                        page_message(
                            "limpeza", "Esta categoria requer permissão do "
                                       "Windows: abra o GS Boost como "
                                       "administrador para marcá-la.")
                    return
                clean_state["selected"] = cleanup_toggle_selection(
                    clean_state["selected"], c, clean_state["admin"])
                clean_state["draw_rows"][c["id"]]()
                update_clean_summary()

            clean_state["draw_rows"][category["id"]] = draw_row
            row.bind("<Configure>", draw_row)
            row.bind("<Button-1>", toggle_row)
        if not admin and any(c.get("admin") and c["arquivos"]
                             for c in scan):
            rounded_box(clean_box, "Categorias com chip permissão ficam "
                                   "desmarcadas: abra o GS Boost com "
                                   "permissão do Windows (botão direito "
                                   "> Executar como administrador) para "
                                   "incluí-las.")
        update_clean_summary()
        page_message("limpeza", "Análise concluída — nada foi apagado "
                                "ainda. Clique numa categoria para "
                                "marcar ou desmarcar.")

    def do_scan() -> None:
        clean_state["mode"] = "scanning"
        clean_summary.config(text="Analisando caches e temporários…")
        draw_circle()
        animate_circle()
        run_async(cleanup_scan, lambda scan: (
            render_clean_results(scan) if isinstance(scan, list)
            else page_message("limpeza", str(scan))))

    def do_clean() -> None:
        selected = set(clean_state["selected"])
        if not selected:
            page_message("limpeza", "Nada marcado para limpar.")
            return
        total_mb = cleanup_selection_totals(
            clean_state["scan"], selected)["mb"]
        if not messagebox.askyesno(
                APP_NAME, f"Limpar as categorias marcadas "
                          f"({total_mb:.1f} MB analisados)?\n\n"
                          "Arquivos em uso ou recentes são ignorados "
                          "automaticamente."):
            return
        clean_state["mode"] = "cleaning"
        clean_state["progress"] = 0.0
        draw_circle()
        animate_circle()

        def work():
            def progress(index, total, title):
                clean_state["progress"] = index / max(1, total)
                clean_state["label"] = title
            return cleanup_run(selected, progress=progress)

        def done(report) -> None:
            clean_state["mode"] = "done"
            if isinstance(report, dict):
                clean_summary.config(
                    text=f"✓ {report['mb_liberados']:.1f} MB liberados · "
                         f"{report['arquivos']} arquivo(s) · "
                         f"{report['ignorados']} ignorado(s) "
                         "(em uso/recentes)")
                page_message("limpeza", "Limpeza concluída.")
            else:
                page_message("limpeza", str(report))
            draw_circle()
            refresh_admin_log()

        run_async(work, done)

    def circle_click(_event=None) -> None:
        if clean_state["mode"] in ("idle", "done"):
            do_scan()
        elif clean_state["mode"] == "results":
            do_clean()

    circle.bind("<Button-1>", circle_click)
    draw_circle()
    add_page_status(frame, "limpeza")
    page_message("limpeza", "SCAN só analisa. LIMPAR apaga apenas as "
                            "categorias marcadas.")

    # ---- Registro / Mouse ----
    ids_reg = category_page(
        "Registro", "registro",
        "Experimentos de registro: um de cada vez, com benchmark antes/depois. "
        "Todos reversíveis pelo próprio toggle.")
    page_actions(pages["Registro"], ids_reg, "registro")

    ids_mouse = category_page(
        "Mouse", "mouse",
        "Polling rate: 1000 Hz (ou mais, se estável) no software do mouse. "
        "DPI/sensibilidade é preferência pessoal — o app não mexe nisso.")
    page_actions(pages["Mouse"], ids_mouse, "mouse")

    # ---- Rede: diagnóstico, ping/jitter/perda, MTU + tweak de rede ----
    frame = scrollable_page("Rede")
    tk.Label(frame, text="Rede", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Diagnóstico da internet somente leitura: conexão, "
                         "latência, jitter, perda de pacotes e MTU. "
                         "Cabo tende a ter menos jitter que Wi-Fi. "
                         "Nenhum teste altera sua rede.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    net_label = tk.Label(frame, text="Clique em 'Diagnóstico de rede' para ler "
                                     "adaptador, IP, gateway e DNS.",
                         font=("Segoe UI", 10), fg=FG, bg=BG, justify="left")
    net_label.pack(anchor="w", padx=10, pady=4)
    target_box = tk.Frame(frame, bg=BG)
    target_box.pack(anchor="w", padx=2, pady=4)
    tk.Label(target_box, text="Alvo do ping/MTU:", font=("Segoe UI", 9, "bold"),
             fg=FG, bg=BG).pack(side="left", padx=4)
    target_entry = _RoundedEntry(target_box, pal, width=22, bg=BG)
    target_entry.insert(0, "1.1.1.1")
    target_entry.pack(side="left", padx=4)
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
        run_async(network_info, done, key="rede_info")

    # --- testes ao vivo: cada disparo aparece na caixinha na hora ---
    net_test: dict[str, Any] = {"cancel": None, "buttons": []}

    def net_append(line: str) -> None:
        out = outputs.get("rede")
        if out is not None:
            out.insert("end", line + "\n")
            out.see("end")  # rolagem automatica

    def net_set_running(running: bool) -> None:
        for button in net_test["buttons"]:
            button.config(state="disabled" if running else "normal")
        cancel_btn.config(state="normal" if running else "disabled")

    def run_net_stream(header: str, worker, done) -> None:
        """worker(emit, cancel_event) roda em thread; emit(linha) mostra
        na caixinha em tempo real via fila + after (thread-safe)."""
        import queue as queue_module
        if net_test["cancel"] is not None:
            return  # ja tem teste rodando
        cancel_event = threading.Event()
        net_test["cancel"] = cancel_event
        events: queue_module.Queue = queue_module.Queue()
        show("rede", header)
        net_set_running(True)

        def emit(line: str) -> None:
            events.put(("line", line))

        def run_worker() -> None:
            try:
                events.put(("done", worker(emit, cancel_event)))
            except Exception as exc:
                events.put(("done", f"Erro: {exc}"))

        def poll() -> None:
            try:
                while True:
                    kind, payload = events.get_nowait()
                    if kind == "line":
                        net_append(payload)
                        status.config(text=payload[:110])
                    else:
                        net_test["cancel"] = None
                        net_set_running(False)
                        done(payload)
                        return
            except queue_module.Empty:
                pass
            root.after(80, poll)

        threading.Thread(target=run_worker, daemon=True).start()
        root.after(80, poll)

    def do_ping(host: str) -> None:
        status.config(text=f"Pingando {host}: amostra 0/20…")

        def worker(emit, cancel_event):
            def on_event(line, index, total):
                emit(line)
            return ping_test_stream(host, 20, on_event=on_event,
                                    cancel_event=cancel_event)

        def done(stats) -> None:
            if isinstance(stats, str):
                net_append(stats)
                status.config(text=stats[:110])
                return
            log_event("REDE_PING", str(stats))
            net_append("")
            net_append("— Resumo —")
            for line in format_ping(stats).splitlines():
                net_append(line)
            status.config(text=format_ping(stats).splitlines()[0][:110])
            refresh_admin_log()

        run_net_stream(f"Disparando ping para {host} (20 amostras)…",
                       worker, done)

    def do_mtu() -> None:
        host = target_entry.get().strip() or "1.1.1.1"
        status.config(text=f"Medindo MTU até {host} (só diagnóstico)…")

        def worker(emit, cancel_event):
            return mtu_test(host, on_event=emit,
                            cancel_event=cancel_event)

        def done(result) -> None:
            if isinstance(result, str):
                net_append(result)
                status.config(text=result[:110])
                return
            log_event("REDE_MTU", str(result))
            net_append("")
            net_append("— Resumo —")
            for line in result.get("interpretacao", []):
                net_append(line)
            status.config(text=(result.get("interpretacao") or ["MTU"])[0][:110])
            refresh_admin_log()

        run_net_stream(f"Testando MTU até {host} "
                       "(cada tamanho aparece abaixo)…", worker, done)

    def do_cancel_net() -> None:
        if net_test["cancel"] is not None:
            net_test["cancel"].set()
            status.config(text="Cancelando teste…")
            cancel_btn.config(state="disabled")

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    net_test["buttons"] = [
        btn(bar, "Diagnóstico de rede", do_network_info, primary=True),
        btn(bar, "Ping no alvo (20x)",
            lambda: do_ping(target_entry.get().strip() or "1.1.1.1")),
        btn(bar, "Ping 1.1.1.1", lambda: do_ping("1.1.1.1")),
        btn(bar, "Ping 8.8.8.8", lambda: do_ping("8.8.8.8")),
        btn(bar, "Teste de MTU (diagnóstico)", do_mtu),
    ]
    cancel_btn = btn(bar, "Cancelar teste", do_cancel_net, ghost=True)
    cancel_btn.config(state="disabled")
    add_output(frame, "rede", height=13)
    show("rede", "Os disparos do ping e os tamanhos do MTU aparecem "
                 "aqui em tempo real.")
    tk.Label(frame, text="DNS rápido (reversível, salva o anterior)",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(10, 2))
    tk.Label(frame, text="Trocar o DNS pode deixar a resolução de nomes "
                         "mais rápida/estável. Exige permissão do Windows. "
                         "Automático volta para o DNS do provedor (DHCP).",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=900,
             justify="left").pack(anchor="w", padx=6, pady=(0, 4))
    dns_label = tk.Label(frame, text="DNS atual: clique em um botão ou "
                                     "rode o diagnóstico de rede.",
                         font=("Segoe UI", 9), fg=FG, bg=BG)
    dns_label.pack(anchor="w", padx=10, pady=2)

    def do_dns(choice: str) -> None:
        def work():
            status = dns_status()
            adapter = next((name for name in status
                            if "ethernet" in name.lower()), None) or \
                next(iter(status), None)
            if not adapter:
                return "Nenhum adaptador detectado para trocar o DNS."
            return set_dns(adapter, choice)

        if not messagebox.askyesno(
                APP_NAME, "Alterar o DNS exige permissão do Windows "
                          "(executar como administrador). Continuar?"):
            return
        page_message("rede", "Aplicando DNS…")
        run_async(work, lambda msg: (page_message("rede", str(msg)),
                                     refresh_admin_log()), key="dns")

    dns_bar = tk.Frame(frame, bg=BG)
    dns_bar.pack(anchor="w", padx=2, pady=4)
    btn(dns_bar, "DNS automático", lambda: do_dns("automatico"))
    btn(dns_bar, "DNS 1.1.1.1 (Cloudflare)", lambda: do_dns("cloudflare"))
    btn(dns_bar, "DNS 8.8.8.8 (Google)", lambda: do_dns("google"))

    tk.Label(frame, text="Modificações de rede (experimentais)",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(8, 2))
    ids_rede = []
    for tweak in all_tweaks():
        if TWEAK_CATEGORY.get(tweak.id) == "Rede":
            ids_rede.append(tweak.id)
            tweak_card(frame, tweak, "rede")
    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Reverter tudo (backup)",
        lambda: revert_all_feedback("rede"))
    add_page_status(frame, "rede")

    # ---- BIOS: análise somente leitura + guia (nada é alterado) ----
    frame = scrollable_page("BIOS")
    tk.Label(frame, text="BIOS", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Análise somente leitura e guia passo a passo. "
                         "O GS Boost não altera a BIOS pelo Windows — "
                         "quem confirma cada mudança é você, no setup.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=900,
             justify="left").pack(anchor="w", padx=6, pady=(0, 8))

    bios_state: dict[str, Any] = {"analysis": None}
    hero = tk.Canvas(frame, height=132, bg=BG, highlightthickness=0)
    hero.pack(fill="x", padx=4, pady=4)
    bios_bar = tk.Frame(frame, bg=BG)
    bios_bar.pack(anchor="w", padx=2, pady=6)
    bios_results = tk.Frame(frame, bg=BG)
    bios_results.pack(fill="x", padx=2)

    def draw_hero(_event=None) -> None:
        hero.delete("all")
        w = hero.winfo_width()
        if w < 200:
            return
        _round_rect(hero, 2, 3, w - 1, 131, RADIUS["lg"],
                    fill=pal["SHADOW"], outline="")
        _round_rect(hero, 1, 1, w - 2, 129, RADIUS["lg"],
                    fill=_blend_hex(CARD, ACCENT, 0.10),
                    outline=_blend_hex(pal["BORDER"], ACCENT, 0.45), width=1)
        _round_rect(hero, 20, 24, 68, 72, 14,
                    fill=_blend_hex(CARD, ACCENT, 0.22), outline="")
        _draw_hw_icon(hero, "placa_mae", 44, 48, ACCENT)
        hero.create_text(86, 34, anchor="w", text="⚡ Análise de BIOS",
                         fill=FG, font=("Segoe UI", 15, "bold"))
        hero.create_text(86, 58, anchor="w",
                         text="Otimize a fundo seu sistema e sua BIOS",
                         fill=MUTED, font=("Segoe UI", 10))
        _chip(hero, 86, 76, "✓ Processo seguro e controlado", pal,
              tone="ok")
        _chip(hero, 86 + 196, 76, "somente leitura", pal, tone="muted")
        info = (bios_state["analysis"] or {}).get("info") or {}
        if info.get("placa_mae"):
            hero.create_text(w - 20, 34, anchor="e",
                             text=truncate_text(re.sub(
                                 r"\s+(Technology\s+)?Co\.,?\s*Ltd\.?\s*",
                                 " ", info["placa_mae"]).strip(), 42),
                             fill=FG, font=("Segoe UI", 9, "bold"))
            hero.create_text(w - 20, 54, anchor="e",
                             text=f"BIOS {info.get('bios_versao') or '?'}"
                                  + (f" · {info['bios_data']}"
                                     if info.get("bios_data") else ""),
                             fill=MUTED, font=("Segoe UI", 9))

    hero.bind("<Configure>", draw_hero)

    reboot_btn_holder: dict[str, Any] = {}

    def render_bios(analysis) -> None:
        if isinstance(analysis, str):
            page_message("bios", analysis)
            return
        bios_state["analysis"] = analysis
        draw_hero()
        for child in bios_results.winfo_children():
            child.destroy()
        symbols = {"ok": ("✓", OK), "off": ("✗", ACCENT),
                   "unknown": ("?", MUTED)}
        for item in analysis["itens"]:
            symbol, color = symbols[item["status"]]
            height = 64 if item.get("guia") else 44
            row = tk.Canvas(bios_results, height=height, bg=BG,
                            highlightthickness=0)
            row.pack(fill="x", padx=4, pady=3)

            def draw_row(_event=None, r=row, it=item, sym=symbol,
                         col=color, h=height) -> None:
                r.delete("all")
                w = r.winfo_width()
                if w < 120:
                    return
                _round_rect(r, 1, 1, w - 1, h - 1, RADIUS["md"], fill=CARD,
                            outline=pal["BORDER"], width=1)
                r.create_oval(12, 11, 34, 33,
                              fill=_blend_hex(CARD, col, 0.16), outline="")
                r.create_text(23, 22, text=sym, fill=col,
                              font=("Segoe UI", 11, "bold"))
                r.create_text(46, 16, anchor="w", text=it["titulo"],
                              fill=FG, font=("Segoe UI", 9, "bold"))
                if it["detalhe"]:
                    r.create_text(46, 32, anchor="w",
                                  text=truncate_text(
                                      it["detalhe"], max(20, (w - 70) // 6)),
                                  fill=MUTED, font=("Segoe UI", 8))
                if it.get("guia"):
                    r.create_text(46, 50, anchor="w",
                                  text="onde mexer: " + truncate_text(
                                      it["guia"], max(20, (w - 130) // 6)),
                                  fill=pal["WARN"], font=("Segoe UI", 8))

            row.bind("<Configure>", draw_row)
        tk.Label(bios_results, text="Segurança antes de mexer",
                 font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                     anchor="w", padx=6, pady=(12, 4))
        for tip in analysis["avisos"]:
            rounded_box(bios_results, f"💡 {tip}")
        # botão de reiniciar: só com UEFI confirmado (recurso oficial)
        info = analysis["info"]
        button = reboot_btn_holder.get("btn")
        if button is not None:
            if info.get("boot_mode") == "UEFI":
                button.config(state="normal")
                page_message("bios", "Análise concluída. Boot UEFI "
                                     "detectado: o botão reinicia direto "
                                     "para o setup da BIOS.")
            else:
                button.config(state="disabled")
                page_message("bios", "Análise concluída. Reiniciar para a "
                                     "BIOS exige boot UEFI"
                                     + (f" (modo atual: {info['boot_mode']})"
                                        if info.get("boot_mode") else
                                        " (modo de boot não detectado)")
                                     + " — entre no setup pela tecla "
                                       "indicada ao ligar o PC.")
        log_event("BIOS_ANALISE",
                  " ".join(f"{i['id']}={i['status']}"
                           for i in analysis["itens"]))

    def do_bios_analysis() -> None:
        page_message("bios", "Analisando a BIOS (somente leitura)…")
        run_async(bios_analysis, render_bios, key="bios")

    def do_reboot_bios() -> None:
        if messagebox.askyesno(
                APP_NAME,
                "Reiniciar agora direto para o setup da BIOS?\n\n"
                "Salve seu trabalho antes: o PC reinicia imediatamente. "
                "É o recurso oficial do Windows (shutdown /r /fw) — "
                "nenhuma configuração é alterada pelo GS Boost."):
            page_message("bios", reboot_to_bios())

    btn(bios_bar, "⚡ Iniciar análise", do_bios_analysis, primary=True)
    reboot_btn_holder["btn"] = btn(bios_bar, "Reiniciar para a BIOS",
                                   do_reboot_bios)
    reboot_btn_holder["btn"].config(state="disabled")
    add_page_status(frame, "bios")
    page_message("bios", "Clique em Iniciar análise. O botão Reiniciar "
                         "para a BIOS libera se o boot for UEFI.")

    # ---- Input Lag: funções + gráfico de estimativa + relatório limpo ----
    frame = scrollable_page("Input Lag")
    tk.Label(frame, text="Input Lag", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Funções para diminuir a latência e a estimativa "
                         "da cadeia mouse → jogo → monitor. Medição real "
                         "de clique até o pixel exige hardware (ex.: LDAT); "
                         "o gráfico é uma estimativa, não uma medição. "
                         "Rede (ping/jitter) fica na página Rede.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))

    lag_monitor = monitor_modes()
    lag_defaults = {t.id: t.default for t in all_tweaks()}
    lag_defaults["power_plan"] = True

    def lag_states() -> dict[str, bool | None]:
        states: dict[str, bool | None] = {}
        for tweak_id in (*INPUT_LAG_TWEAK_IDS, "power_plan"):
            if toggles.get(tweak_id):
                states[tweak_id] = toggle_state(tweak_id)
            elif tweak_id in lag_defaults:
                states[tweak_id] = lag_defaults[tweak_id]
            else:
                states[tweak_id] = None  # ex.: nenhum jogo escolhido
        return states

    controls = tk.Frame(frame, bg=BG)
    controls.pack(anchor="w", padx=2, pady=4)
    tk.Label(controls, text="Seu FPS médio no jogo:",
             font=("Segoe UI", 9, "bold"), fg=FG, bg=BG).pack(
                 side="left", padx=4)
    fps_entry = _RoundedEntry(controls, pal, width=8, bg=BG)
    fps_entry.pack(side="left", padx=4)
    tk.Label(controls, text="(vazio = usa o Hz do monitor)",
             font=("Segoe UI", 8), fg=MUTED, bg=BG).pack(side="left", padx=2)
    tk.Label(controls, text="Polling do mouse (Hz):",
             font=("Segoe UI", 9, "bold"), fg=FG, bg=BG).pack(
                 side="left", padx=8)
    polling_entry = _RoundedEntry(controls, pal, width=8, bg=BG)
    polling_entry.insert(0, "1000")
    polling_entry.pack(side="left", padx=4)

    chart = tk.Canvas(frame, height=252, bg=BG, highlightthickness=0)
    chart.pack(fill="x", padx=4, pady=6)
    lag_summary = tk.Label(frame, text="", font=("Segoe UI", 10, "bold"),
                           fg=FG, bg=BG, wraplength=660, justify="left")
    lag_summary.pack(anchor="w", padx=6, pady=(0, 4))
    lag_estimate: dict[str, Any] = {"data": None}

    def draw_latency_chart(_event=None) -> None:
        chart.delete("all")
        w = chart.winfo_width()
        if w < 200:
            return
        _round_rect(chart, 1, 1, w - 1, 251, RADIUS["lg"], fill=CARD,
                    outline=pal["BORDER"], width=1)
        data = lag_estimate["data"]
        chart.create_text(18, 16, anchor="nw",
                          text="Estimativa de latência por etapa",
                          fill=FG, font=("Segoe UI", 11, "bold"))
        chart.create_text(18, 38, anchor="nw",
                          text="estimativa — medição real exige hardware "
                               "(LDAT)",
                          fill=ACCENT2, font=("Segoe UI", 8, "bold"))
        if not data or not data["estimativa"].get("disponivel"):
            chart.create_text(18, 90, anchor="nw", fill=MUTED,
                              font=("Segoe UI", 10),
                              text="Hz do monitor não detectado — sem "
                                   "estimativa neste PC.")
            return
        estimate = data["estimativa"]
        bar_x, bar_w = 168, max(120, w - 168 - 110)
        layout = latency_chart_layout(estimate, bar_w)
        colors = {"mouse": ACCENT2, "jogo": ACCENT,
                  "monitor": pal["WARN"], "margem": pal["FAINT"]}
        rows = (("Atual", layout["atual"], estimate["total_atual_ms"], 78),
                ("Com recomendações", layout["recomendado"],
                 estimate["total_recomendado_ms"], 130))
        for label, segments, total, y in rows:
            chart.create_text(18, y + 17, anchor="w", text=label, fill=FG,
                              font=("Segoe UI", 9, "bold"))
            for segment in segments:
                if segment["largura"] <= 0:
                    continue
                _round_rect(chart, bar_x + segment["x"] + 1, y,
                            bar_x + segment["x"] + segment["largura"] - 1,
                            y + 34, 6,
                            fill=colors.get(segment["id"], MUTED),
                            outline="")
            chart.create_text(bar_x + bar_w + 12, y + 17, anchor="w",
                              text=f"~{format_ms(total)}", fill=FG,
                              font=("Segoe UI", 10, "bold"))
        legend_y = 192
        for index, etapa in enumerate(estimate["etapas"]):
            x = 18 + (index % 2) * 360
            y = legend_y + (index // 2) * 24
            _round_rect(chart, x, y, x + 14, y + 14, 4,
                        fill=colors.get(etapa["id"], MUTED), outline="")
            chart.create_text(
                x + 22, y + 7, anchor="w", fill=MUTED,
                font=("Segoe UI", 8),
                text=f"{etapa['rotulo']}: {format_ms(etapa['atual_ms'])}")

    def refresh_input_lag(log: bool = False) -> None:
        fps_text = fps_entry.get().strip()
        fps = (_clamp_number(fps_text, 0, 30, 1000)
               if fps_text else None)
        polling = _clamp_number(polling_entry.get(), 1000, 125, 8000)
        data = input_lag_data(fps=fps, polling_hz=polling,
                              states=lag_states(), monitor=lag_monitor)
        lag_estimate["data"] = data
        estimate = data["estimativa"]
        if estimate.get("disponivel"):
            lag_summary.config(text=(
                f"Estimativa atual ~{format_ms(estimate['total_atual_ms'])}"
                f"  ·  com recomendações "
                f"~{format_ms(estimate['total_recomendado_ms'])}"
                f"  ·  diferença ~{format_ms(estimate['diferenca_ms'])}"))
        else:
            lag_summary.config(text="Sem estimativa: Hz do monitor não "
                                    "detectado.")
        draw_latency_chart()
        previous_status = status.cget("text")
        show("lag", data["relatorio"])
        status.config(text=previous_status)  # não rouba o feedback da página
        if log:
            log_event("INPUT_LAG",
                      f"atual={estimate.get('total_atual_ms')}ms "
                      f"recomendado={estimate.get('total_recomendado_ms')}ms "
                      f"hz={data.get('monitor_hz')} fps={fps} "
                      f"polling={polling}")
            refresh_admin_log()

    btn(controls, "Atualizar estimativa",
        lambda: refresh_input_lag(log=True), primary=True)
    fps_entry.bind("<Return>", lambda _e: refresh_input_lag())
    polling_entry.bind("<Return>", lambda _e: refresh_input_lag())
    chart.bind("<Configure>", draw_latency_chart)

    tk.Label(frame, text="Funções para diminuir o input lag",
             font=("Segoe UI", 11, "bold"), fg=FG, bg=BG).pack(
                 anchor="w", padx=6, pady=(8, 2))
    tk.Label(frame, text="São as mesmas funções das outras páginas — "
                         "ligar aqui reflete lá e vice-versa.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG).pack(
                 anchor="w", padx=6, pady=(0, 4))
    tweaks_by_id = {t.id: t for t in all_tweaks()}
    for tweak_id in INPUT_LAG_TWEAK_IDS:
        tweak = tweaks_by_id.get(tweak_id)
        if tweak is None:
            continue
        tweak_card(frame, tweak, "lag",
                   description=INPUT_LAG_EFFECTS[tweak_id])
    power_card(frame, "lag", description=INPUT_LAG_EFFECTS["power_plan"])
    add_page_status(frame, "lag")

    tk.Label(frame, text="Relatório", font=("Segoe UI", 11, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(10, 2))
    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=4)
    btn(bar, "Atualizar relatório", lambda: refresh_input_lag(log=True),
        primary=True)
    add_output(frame, "lag", height=16)
    state_change_callbacks.append(refresh_input_lag)
    root.after(350, refresh_input_lag)

    # ---- Histórico: alterações em linguagem simples (usuário final) ----
    frame = scrollable_page("Histórico")
    tk.Label(frame, text="Histórico", font=("Segoe UI", 16, "bold"),
             fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
    tk.Label(frame, text="Tudo que o GS Boost alterou neste PC, do mais "
                         "recente para o mais antigo. Se algo não agradar, "
                         "é só desligar o toggle correspondente ou usar "
                         "\u201cReverter tudo\u201d numa das páginas.",
             font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
             justify="left").pack(anchor="w", padx=6, pady=(0, 6))
    add_output(frame, "historico", height=22)

    def refresh_history() -> None:
        lines = user_history_lines(read_admin_log(max_lines=1000))
        show("historico", "\n".join(lines) if lines else
             "Nenhuma alteração registrada ainda. Ligue uma otimização "
             "e ela aparece aqui.")

    bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
    btn(bar, "Atualizar histórico", refresh_history, primary=True)
    root.after(700, refresh_history)

    # ---- Administrador (só com key admin; clientes nem veem a página) ----
    if lic_status.get("tipo") == "admin":
        frame = scrollable_page("Administrador")
        tk.Label(frame, text="Administrador", font=("Segoe UI", 16, "bold"),
                 fg=FG, bg=BG).pack(anchor="w", padx=6, pady=(4, 2))
        tk.Label(frame, text="Log de comandos executados, ponto de "
                             "restauração, reversão completa, atualizações "
                             "e geração de keys.",
                 font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
                 justify="left").pack(anchor="w", padx=6, pady=(0, 6))
        bar = tk.Frame(frame, bg=BG); bar.pack(anchor="w", padx=2, pady=6)
        btn(bar, "Atualizar log", refresh_admin_log)
        btn(bar, "Criar ponto de restauração", lambda: (
            log_event("RESTORE_POINT", "Checkpoint-Computer"),
            show("admin", create_restore_point() + "\n\n" + read_admin_log())))
        btn(bar, "Reverter tudo (backup)", lambda: (
            messagebox.askyesno(APP_NAME, "Reverter todas as alterações usando o backup?")
            and (show("admin", "\n".join(restore_all()) + "\n\n" + read_admin_log()),
                 refresh_toggles())))
        def admin_check_update() -> None:
            show("admin", "Verificando atualização…")
            run_async(_safe_update_check,
                      lambda text: show("admin", text))
            check_update_on_open()  # banner/dot acompanham o resultado

        def admin_install_update() -> None:
            if not messagebox.askyesno(
                    APP_NAME, "Baixar a nova versão, conferir o "
                              "SHA256 e atualizar? O app fecha, troca o "
                              "executável e reabre já atualizado."):
                return

            def found(manifest) -> None:
                if isinstance(manifest, str):  # erro do run_async
                    show("admin", manifest)
                    return
                decision = update_decision(manifest)
                if not decision["atualizacao_disponivel"]:
                    show("admin", f"Você já está na versão mais "
                                  f"recente ({VERSION}).")
                    return
                update_state["version"] = decision["versao_disponivel"]
                set_version_chip_dot(True)
                select_page("Visão geral")
                show_update_banner(
                    f"✨ Nova versão disponível: "
                    f"{decision['versao_disponivel']} "
                    f"(você está na {VERSION})", mode="update")
                do_update_now()

            run_async(fetch_manifest, found)

        btn(bar, "Verificar atualização", admin_check_update)
        btn(bar, "Baixar e instalar atualização", admin_install_update,
            primary=True)

        # gerador de keys
        tk.Label(frame, text="🔑 Gerar key de cliente",
                 font=("Segoe UI", 12, "bold"), fg=FG, bg=BG).pack(
                     anchor="w", padx=6, pady=(12, 2))
        tk.Label(frame, text="A validade começa quando o cliente ativa "
                             "a key, não na geração — pode gerar hoje e "
                             "enviar depois.",
                 font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
                 justify="left").pack(anchor="w", padx=6, pady=(0, 4))
        key_out = _RoundedEntry(frame, pal, width=52, bg=BG,
                                font=("Consolas", 11), height=42)
        key_out.pack(anchor="w", padx=6)
        key_bar = tk.Frame(frame, bg=BG)
        key_bar.pack(anchor="w", padx=2, pady=6)

        def show_history() -> None:
            """Painel com as keys geradas neste PC (copiar/excluir)."""
            dialog = tk.Toplevel(root)
            dialog.title("Keys geradas neste PC")
            dialog.geometry(
                f"760x520+{root.winfo_rootx() + 180}"
                f"+{root.winfo_rooty() + 110}")
            dialog.minsize(620, 380)
            dialog.configure(bg=BG)
            _apply_window_icon(dialog)
            tk.Label(dialog, text="Keys geradas neste PC",
                     font=("Segoe UI", 14, "bold"), fg=FG, bg=BG).pack(
                         anchor="w", padx=18, pady=(14, 2))
            tk.Label(dialog, text="A validade começa quando o cliente "
                                  "ativa. Este histórico fica só neste "
                                  "PC e contém keys válidas — trate o "
                                  "arquivo como segredo.",
                     font=("Segoe UI", 9), fg=MUTED, bg=BG,
                     wraplength=700, justify="left").pack(
                         anchor="w", padx=18, pady=(0, 8))
            list_canvas = tk.Canvas(dialog, bg=BG, highlightthickness=0,
                                    yscrollincrement=24)
            list_scroll = _GsScrollbar(dialog, pal,
                                       command=list_canvas.yview, bg=BG)
            list_canvas.configure(yscrollcommand=list_scroll.set)
            # lista dentro do diálogo modal: a rodinha sobre ela rola
            # a lista (a página atrás continua sem rolar)
            register_inner_scrollable(list_canvas)
            register_inner_scrollable(list_scroll.canvas,
                                      target=list_canvas)
            list_scroll.pack(side="right", fill="y", pady=8)
            list_canvas.pack(fill="both", expand=True, padx=(14, 4),
                             pady=4)
            list_frame = tk.Frame(list_canvas, bg=BG)
            list_window = list_canvas.create_window(
                (0, 0), window=list_frame, anchor="nw")
            list_frame.bind("<Configure>", lambda _e: list_canvas.configure(
                scrollregion=list_canvas.bbox("all")))
            list_canvas.bind("<Configure>", lambda e: list_canvas.itemconfigure(
                list_window, width=e.width))

            def render_keys() -> None:
                for child in list_frame.winfo_children():
                    child.destroy()
                history = list(reversed(generated_keys_history()))
                if not history:
                    tk.Label(list_frame, text="Nenhuma key gerada ainda.",
                             font=("Segoe UI", 10), fg=MUTED,
                             bg=BG).pack(anchor="w", padx=8, pady=8)
                    return
                for item in history:
                    row = tk.Frame(list_frame, bg=CARD,
                                   highlightthickness=1,
                                   highlightbackground=pal["BORDER"])
                    row.pack(fill="x", padx=4, pady=4)
                    tk.Label(row, text=format_generated_key(item),
                             font=("Consolas", 9), fg=FG, bg=CARD,
                             justify="left", anchor="w").pack(
                                 side="left", padx=12, pady=8)
                    actions = tk.Frame(row, bg=CARD)
                    actions.pack(side="right", padx=8, pady=8)
                    if item.get("key"):
                        _GsButton(actions, pal, "Copiar",
                                  lambda k=item["key"]: (
                                      root.clipboard_clear(),
                                      root.clipboard_append(k),
                                      status.config(
                                          text="Key copiada.")),
                                  kind="secondary", bg=CARD,
                                  height=32).pack(side="left", padx=3)
                    _GsButton(actions, pal, "Excluir",
                              lambda i=item.get("id"): (
                                  delete_generated_key(i), render_keys()),
                              kind="ghost", bg=CARD,
                              height=32).pack(side="left", padx=3)

            render_keys()
            footer = tk.Frame(dialog, bg=BG)
            footer.pack(fill="x", padx=14, pady=10)

            def clear_all() -> None:
                if messagebox.askyesno(
                        APP_NAME, "Limpar todo o histórico de keys "
                                  "geradas? As keys continuam válidas; "
                                  "só some o registro local.",
                        parent=dialog):
                    clear_generated_keys()
                    render_keys()

            _GsButton(footer, pal, "Limpar tudo", clear_all,
                      kind="ghost", bg=BG).pack(side="left", padx=4)
            _GsButton(footer, pal, "Fechar", dialog.destroy,
                      kind="primary", bg=BG).pack(side="right", padx=4)
            dialog.transient(root)
            dialog.grab_set()

        def do_generate(tipo: str, dias: int) -> None:
            if tipo == "admin" and not messagebox.askyesno(
                    APP_NAME, "Gerar uma key ADMIN permanente? Quem tiver "
                              "essa key vê o painel de Administrador."):
                return
            key = generate_and_record_key(tipo=tipo, dias=dias)
            key_out.delete(0, "end")
            key_out.insert(0, key)
            status.config(text="Key gerada. A validade começa quando o "
                               "cliente ativar.")

        for dias in KEY_DURATIONS:
            btn(key_bar, f"{dias} dia" + ("s" if dias > 1 else ""),
                lambda d=dias: do_generate("cliente", d))
        btn(key_bar, "Key admin", lambda: do_generate("admin", 0))
        btn(key_bar, "Copiar key", lambda: (
            root.clipboard_clear(), root.clipboard_append(key_out.get()),
            status.config(text="Key copiada.")))
        btn(key_bar, "Ver keys geradas", show_history)

        # link do Discord do botao "Solicite sua key" (tela de ativacao)
        tk.Label(frame, text="💬 Link do Discord para solicitar key",
                 font=("Segoe UI", 12, "bold"), fg=FG, bg=BG).pack(
                     anchor="w", padx=6, pady=(12, 2))
        tk.Label(frame, text="Abre no navegador pelo botão \"Solicite sua "
                             "key\" da tela de ativação. Salvo neste PC; "
                             "para os clientes verem, defina também a "
                             "constante DISCORD_INVITE_URL antes de "
                             "compilar/publicar.",
                 font=("Segoe UI", 9), fg=MUTED, bg=BG, wraplength=660,
                 justify="left").pack(anchor="w", padx=6, pady=(0, 4))
        discord_bar = tk.Frame(frame, bg=BG)
        discord_bar.pack(anchor="w", padx=2, pady=2)
        discord_entry = _RoundedEntry(discord_bar, pal, width=52, bg=BG,
                                      font=("Consolas", 11), height=42)
        discord_entry.insert(0, get_discord_invite_url())
        discord_entry.pack(side="left", padx=4)

        def do_save_discord() -> None:
            try:
                saved = save_discord_invite_url(discord_entry.get())
            except ValueError as exc:
                messagebox.showwarning(APP_NAME, str(exc))
                return
            discord_entry.delete(0, "end")
            discord_entry.insert(0, saved)
            status.config(text="Link do Discord salvo." if saved else
                          "Link do Discord limpo (botão mostra aviso).")

        btn(discord_bar, "Salvar link", do_save_discord)
    # ---- Mensagens (só admin) ----
    if True:
        tk.Label(frame, text="Mensagens",
                 font=("Segoe UI", 16, "bold"), fg=FG, bg=BG).pack(
                     anchor="w", padx=6, pady=(14, 4))
        inbox_filter = {"aba": "todas"}
        tabs_bar = tk.Frame(frame, bg=BG)
        tabs_bar.pack(anchor="w", padx=2, pady=4)
        for aba, rotulo in (("todas", "TODAS"),
                            ("prioridade", "⭐ Prioridade"),
                            ("nao_lida", "Não lido"),
                            ("lida", "Lido"),
                            ("resolvida", "Resolvido")):
            btn(tabs_bar, rotulo,
                lambda a=aba: (inbox_filter.update(aba=a),
                               refresh_inbox()))
        btn(tabs_bar, "Atualizar mensagens",
            lambda: refresh_inbox())
        inbox_box = tk.Frame(frame, bg=BG)
        inbox_box.pack(fill="x", padx=2)

        def refresh_inbox() -> None:
            for child in inbox_box.winfo_children():
                child.destroy()
            aba = inbox_filter["aba"]
            items = [i for i in load_feedback()
                     if aba == "todas"
                     or (i.get("prioridade") if aba == "prioridade"
                         else i.get("status") == aba)]
            items = sorted(items,
                           key=lambda i: (not i.get("prioridade"),
                                          i.get("status") == "resolvida",
                                          -i.get("id", 0)))
            if not items:
                tk.Label(inbox_box, text="Nenhuma mensagem.",
                         font=("Segoe UI", 9), fg=MUTED, bg=BG).pack(
                             anchor="w", padx=6)
                return
            labels = {"nao_lida": "🔴 não lida", "lida": "lida",
                      "resolvida": "✅ resolvida"}
            for item in items:
                card_bg = ("#3a3208" if item.get("prioridade") else
                           "#0d3318" if item.get("status") == "resolvida"
                           else CARD)
                card = tk.Frame(inbox_box, bg=card_bg)
                card.pack(fill="x", pady=3, padx=2)
                tk.Label(
                    card,
                    text=(f"{'⭐ ' if item.get('prioridade') else ''}"
                          f"{item.get('nome')} · {item.get('data')} · "
                          f"{labels.get(item.get('status'), '')}\n"
                          f"{item.get('texto')}"),
                    font=("Segoe UI", 9),
                    fg=MUTED if item.get("status") == "lida" else FG,
                    bg=card_bg,
                    justify="left", wraplength=760).pack(
                        anchor="w", padx=10, pady=6)
                bar = tk.Frame(card, bg=card_bg)
                bar.pack(anchor="w", padx=8, pady=(0, 8))
                btn(bar, "Não lido",
                    lambda i=item: (update_feedback(i["id"],
                                                    status="nao_lida"),
                                    refresh_inbox()))
                btn(bar, "Marcar lida",
                    lambda i=item: (update_feedback(i["id"],
                                                    status="lida"),
                                    refresh_inbox()))
                btn(bar, "Resolvido",
                    lambda i=item: (update_feedback(i["id"],
                                                    status="resolvida"),
                                    refresh_inbox()))
                btn(bar, "⭐ Prioridade",
                    lambda i=item: (update_feedback(
                        i["id"],
                        prioridade=not i.get("prioridade")),
                        refresh_inbox()))

        refresh_inbox()

        refresh_admin_log()

    for name in visible_pages(lic_status):
        add_nav(name)

    def open_feedback() -> None:
        win = tk.Toplevel(root)
        win.title("Fale conosco")
        win.configure(bg=BG)
        win.geometry("460x420")
        win.transient(root)
        top = tk.Frame(win, bg=BG); top.pack(fill="x", padx=16, pady=10)
        tk.Label(top, text="Fale conosco", font=("Segoe UI", 14, "bold"),
                 fg=FG, bg=BG).pack(side="left")
        btn(top, "✕", win.destroy)
        tk.Label(win, text="Seu nome", font=("Segoe UI", 9), fg=MUTED,
                 bg=BG).pack(anchor="w", padx=16)
        nome = tk.Entry(win, font=("Segoe UI", 10), bg=CARD, fg=FG,
                        insertbackground=FG, relief="flat")
        nome.pack(fill="x", padx=16, pady=4, ipady=6)
        tk.Label(win, text="Sugestão ou problema", font=("Segoe UI", 9),
                 fg=MUTED, bg=BG).pack(anchor="w", padx=16, pady=(8, 0))
        texto = tk.Text(win, height=8, font=("Segoe UI", 10), bg=CARD,
                        fg=FG, insertbackground=FG, relief="flat")
        texto.pack(fill="both", expand=True, padx=16, pady=4)
        bar = tk.Frame(win, bg=BG); bar.pack(fill="x", padx=16, pady=12)

        def enviar() -> None:
            try:
                add_feedback(nome.get(), texto.get("1.0", "end"))
            except ValueError as exc:
                messagebox.showwarning(APP_NAME, str(exc), parent=win)
                return
            win.destroy()
            messagebox.showinfo(APP_NAME, "Mensagem enviada. Obrigado!")

        btn(bar, "ENVIAR", enviar, primary=True)
        btn(bar, "Cancelar", win.destroy)

    feedback_btn = _GsButton(sidebar, pal, "✉  Fale conosco",
                             open_feedback, kind="secondary",
                             bg=SIDEBAR)
    feedback_btn.pack(side="bottom", padx=16, pady=(0, 10))
    tk.Frame(sidebar, bg=pal["BORDER"], height=1).pack(
        side="bottom", fill="x", padx=16)
    tk.Label(sidebar, text="Sem tocar nos processos\ndos jogos · sem desativar\nantivírus",
             font=("Segoe UI", 8), fg=pal["FAINT"], bg=SIDEBAR,
             justify="left").pack(side="bottom", anchor="w", padx=18, pady=14)

    select_page(preserved.get("page")
                if preserved.get("page") in pages else "Visão geral")
    root.after(300, refresh_home)
    root.after(900, check_update_on_open)

    def periodic_update_check() -> None:
        # update "em tempo real" sem servidor: pergunta ao GitHub a
        # cada 1 min com o app aberto; banner aparece sozinho
        if not update_busy["busy"]:
            check_update_on_open()
        root.after(60 * 1000, periodic_update_check)

    root.after(60 * 1000, periodic_update_check)
    log_event("APP_ABERTO",
              f"versao={VERSION} licenca={license_label(lic_status)}")
    root.mainloop()
    return restart["theme"], restart["preserved"]



# ---------------------------------------------------------------------------
# Saída de comandos CLI no .exe --windowed (v0.5.1)
# O executável publicado é windowed: não tem stdout (nem com "> arquivo",
# o arquivo sai em branco). Comandos como --gerar-key-admin então mostram
# o resultado numa caixa de diálogo copiável; no console (python ...),
# imprimem normalmente.
# ---------------------------------------------------------------------------

def cli_output_mode(stdout: Any = None, frozen: bool | None = None) -> str:
    """'dialog' quando não há stdout confiável (exe windowed), senão
    'console'."""
    if frozen is None:
        frozen = bool(getattr(sys, "frozen", False))
    if frozen:
        return "dialog"
    stream = sys.stdout if stdout is None else stdout
    if stream is None or getattr(stream, "closed", False):
        return "dialog"
    if not hasattr(stream, "write"):
        return "dialog"
    return "console"


def extract_copyable(text: str) -> str:
    """Trecho que o botão Copiar leva: a key/segredo, se houver um no
    texto; senão o texto inteiro."""
    match = re.search(r"GSB(?:-[A-Z2-7]{4,}){3,}", text or "")
    if match:
        return match.group(0)
    match = re.search(r"\b[0-9a-f]{64}\b", text or "")
    if match:
        return match.group(0)
    return (text or "").strip()


def _cli_output_dialog(text: str, title: str) -> str:
    """Caixa com o resultado selecionável + botão Copiar (tema do app)."""
    import tkinter as tk

    theme_name = load_theme()
    pal = theme_palette(theme_name)
    root = tk.Tk()
    root.title(title)
    root.configure(bg=pal["BG"])
    _apply_window_icon(root)
    root.geometry(centered_geometry(540, 380, root.winfo_screenwidth(),
                                    root.winfo_screenheight()))
    if _frameless(root):
        _make_titlebar(root, theme_name, pal, title, "ativacao",
                       root.destroy)
    copyable = extract_copyable(text)
    tk.Label(root, text=title, font=("Segoe UI", 13, "bold"),
             fg=pal["FG"], bg=pal["BG"]).pack(pady=(14, 4))
    if copyable and copyable != text.strip():
        entry = _RoundedEntry(root, pal, width=52, justify="center",
                              font=("Consolas", 11), bg=pal["BG"],
                              height=42)
        entry.insert(0, copyable)
        entry.config(state="readonly")
        entry.pack(fill="x", padx=24, pady=(4, 8))
    box_frame = tk.Frame(root, bg=pal["OUTPUT_BG"], highlightthickness=1,
                         highlightbackground=pal["BORDER"])
    box_frame.pack(fill="both", expand=True, padx=24, pady=(0, 8))
    box = tk.Text(box_frame, height=8, wrap="word", bg=pal["OUTPUT_BG"],
                  fg=pal["OUTPUT_FG"], relief="flat", borderwidth=0,
                  font=("Consolas", 10), padx=12, pady=10)
    box.insert("1.0", text)
    box.config(state="disabled")  # selecionável, não editável
    box_scroll = _GsScrollbar(box_frame, pal, command=box.yview,
                              bg=pal["OUTPUT_BG"])
    box.configure(yscrollcommand=box_scroll.set)
    box_scroll.pack(side="right", fill="y")
    box.pack(side="left", fill="both", expand=True)
    # rodinha sobre a caixa (Linux usa Button-4/5)
    for sequence, units in (("<Button-4>", -3), ("<Button-5>", 3)):
        box.bind(sequence,
                 lambda _e, u=units: box.yview_scroll(u, "units"))
    status = tk.Label(root, text="", font=("Segoe UI", 9),
                      fg=pal["MUTED"], bg=pal["BG"])
    status.pack()
    bar = tk.Frame(root, bg=pal["BG"])
    bar.pack(pady=(2, 14))

    def do_copy() -> None:
        root.clipboard_clear()
        root.clipboard_append(copyable)
        root.update()  # garante a área de transferência no Windows
        status.config(text="Copiado. Cole onde precisar (Ctrl+V).")

    _GsButton(bar, pal, "Copiar", do_copy, kind="primary", bg=pal["BG"],
              font_size=11, padx=26, height=42).pack(side="left", padx=6)
    _GsButton(bar, pal, "Fechar", root.destroy, kind="secondary",
              bg=pal["BG"], font_size=11, padx=26, height=42).pack(
                  side="left", padx=6)
    root.mainloop()
    return "dialog"


def emit_cli_output(text: str, title: str = APP_NAME) -> str:
    """Mostra a saída do comando: print no console, diálogo no exe
    windowed, arquivo como último recurso. Retorna o meio usado."""
    text = (text or "").rstrip("\n")
    if cli_output_mode() == "console":
        try:
            print(text, flush=True)
            return "console"
        except Exception:
            pass
    try:
        return _cli_output_dialog(text, title)
    except Exception:
        path = app_data_dir() / "gsboost-saida.txt"
        path.write_text(text + "\n", encoding="utf-8")
        return f"arquivo:{path}"


class _CliParser(argparse.ArgumentParser):
    """argparse sem imprimir/exit direto: erro vira saída tratável
    (no exe windowed, stderr também não existe)."""

    def error(self, message: str) -> None:  # type: ignore[override]
        raise ValueError(message)


def main() -> int:
    parser = _CliParser(add_help=False,
                        description=f"{APP_NAME} {VERSION}")
    parser.add_argument("--help", "-h", action="store_true",
                        help="mostra esta ajuda")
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
    parser.add_argument("--apply-update", nargs=4,
                        metavar=("ATUAL", "NOVO", "PID", "VERSAO"),
                        help="uso interno do atualizador: espera o PID "
                             "fechar, troca o executável e relança")
    parser.add_argument("--overview", action="store_true",
                        help="conexão atual e Hz do monitor (só informação)")
    parser.add_argument("--admin-log", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--input-lag", action="store_true",
                        help="relatório limpo de input lag (estimativa + recomendações)")
    parser.add_argument("--rede", action="store_true",
                        help="diagnóstico de rede + ping (somente leitura)")
    parser.add_argument("--mtu", action="store_true",
                        help="mede o MTU do caminho (diagnóstico, não altera nada)")
    parser.add_argument("--limpeza-scan", action="store_true",
                        help="análise da página Limpeza (não apaga nada)")
    parser.add_argument("--bios", action="store_true",
                        help="análise somente leitura da BIOS + guia")
    parser.add_argument("--checklist", action="store_true",
                        help="infos do PC + checklist de otimização (✓/✗/?)")
    parser.add_argument("--ativar", metavar="KEY",
                        help="ativa o app neste PC com a key informada")
    parser.add_argument("--licenca", action="store_true",
                        help="mostra o status da licença ativada")
    parser.add_argument("--gerar-segredo", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--gerar-key-admin", action="store_true",
                        help=argparse.SUPPRESS)
    parser.add_argument("--gerar-key", type=int, metavar="DIAS",
                        choices=list(KEY_DURATIONS),
                        help=argparse.SUPPRESS)
    try:
        args = parser.parse_args()
    except ValueError as exc:
        emit_cli_output(f"Erro: {exc}\n\n{parser.format_help()}",
                        f"{APP_NAME} — comando inválido")
        return 2
    out: list[str] = []
    title = APP_NAME

    if args.apply_update:
        # aplicador: sem GUI, sem diálogo, sem mutex de instância
        # única — só troca, relança e loga em update.log
        atual, novo, pid, versao = args.apply_update
        try:
            return apply_update(Path(atual), Path(novo), int(pid),
                                versao)
        except Exception as exc:  # nunca morrer sem deixar rastro
            log_update(f"aplicador quebrou: {exc!r}")
            return 1
    elif args.help:
        out.append(parser.format_help())
    elif args.version:
        out.append(f"{APP_NAME} {VERSION}")
    elif args.ativar:
        try:
            status = activate_key(args.ativar.strip())
        except ValueError as exc:
            out.append(f"Erro: {exc}")
            emit_cli_output("\n".join(out), f"{APP_NAME} — ativação")
            return 1
        out.append(f"Ativado: {license_label(status)}")
    elif args.licenca:
        status = license_status()
        out.append(json.dumps({**status, "rotulo": license_label(status)},
                         indent=2, ensure_ascii=False))
    elif args.gerar_segredo:
        title = f"{APP_NAME} — segredo de assinatura"
        path = secret_file_path()
        if path.exists() and path.read_text(encoding="utf-8").strip():
            out.append(f"Segredo já existe em {path} (não vou sobrescrever).")
        else:
            value = secrets.token_hex(32)
            path.write_text(value + "\n", encoding="utf-8")
            try:
                path.chmod(0o600)
            except OSError:
                pass
            out.append(f"Segredo criado em {path}:\n{value}\n"
                  "Guarde bem: cadastre o MESMO valor como secret "
                  "GSBOOST_SIGNING_SECRET no GitHub (Settings → Secrets "
                  "and variables → Actions) e nunca commite esse valor.")
    elif args.gerar_key_admin or args.gerar_key:
        title = f"{APP_NAME} — key gerada"
        configured = configured_secret()
        if not configured:
            out.append("Erro: nenhum segredo configurado. Rode --gerar-segredo "
                  "primeiro (ou defina GSBOOST_SECRET). Sem isso a key "
                  "seria gerada com o segredo de desenvolvimento e não "
                  "valeria no .exe publicado.")
            emit_cli_output("\n".join(out), f"{APP_NAME} — gerar key")
            return 1
        secret, origin = configured
        if args.gerar_key_admin:
            out.append(generate_and_record_key(tipo="admin", secret=secret))
        else:
            out.append(generate_and_record_key(tipo="cliente",
                                          dias=args.gerar_key,
                                          secret=secret))
        out.append(f"(segredo lido de: {origin})")
    elif args.check_update:
        out.append(_safe_update_check())
    elif args.update:
        out.append(_safe_update_install())
    elif args.scan:
        out.append(json.dumps(scan_system(), indent=2, ensure_ascii=False))
    elif args.apply_safe:
        ids = {t.id for t in all_tweaks() if t.default}
        out.append("\n".join(apply_tweaks(ids, dry_run=args.dry_run)))
    elif args.restore:
        out.append("\n".join(restore_all(dry_run=args.dry_run)))
    elif args.overview:
        out.append(json.dumps(overview_info(), indent=2, ensure_ascii=False))
    elif args.admin_log:
        out.append(read_admin_log())
    elif args.input_lag:
        out.append(input_lag_report()["relatorio"])
    elif args.rede:
        out.append(json.dumps({"rede": network_info(),
                          "ping_1_1_1_1": ping_test("1.1.1.1", 20)},
                         indent=2, ensure_ascii=False))
    elif args.mtu:
        out.append(json.dumps(mtu_test(), indent=2, ensure_ascii=False))
    elif args.limpeza_scan:
        out.append(format_cleanup_scan(cleanup_scan()))
    elif args.bios:
        out.append(format_bios_report(bios_analysis()))
    elif args.checklist:
        info, items = home_data()
        out.append(json.dumps({"pc": info, "resumo": checklist_summary(items),
                          "checklist": items}, indent=2, ensure_ascii=False))
    elif args.cleanup_preview:
        out.append(cleanup_temp(dry_run=True))
    elif IS_WINDOWS:
        launch_gui()
        return 0
    else:
        out.append(parser.format_help())
        out.append("Interface gráfica disponível apenas no Windows.")
    if out:
        emit_cli_output("\n".join(out), title)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
