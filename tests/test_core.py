import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gabriel_boost import (  # noqa: E402
    autoexec_content,
    cs2_candidates,
    merge_backup,
    parse_active_power_scheme,
    parse_libraryfolders,
)


def test_parse_power_scheme_pt():
    out = "GUID do Esquema de Energia: 381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)"
    assert parse_active_power_scheme(out) == "381b4222-f694-41f0-9685-ff5bb260df2e"


def test_parse_power_scheme_empty():
    assert parse_active_power_scheme("") is None


def test_parse_libraryfolders():
    vdf = '"libraryfolders" { "0" { "path" "C:\\\\Program Files (x86)\\\\Steam" } ' \
          '"1" { "path" "D:\\\\SteamLibrary" } }'
    assert parse_libraryfolders(vdf) == [
        "C:\\Program Files (x86)\\Steam", "D:\\SteamLibrary"]


def test_cs2_candidates_dedup():
    cands = cs2_candidates("C:\\Steam", ["C:\\Steam", "D:\\Lib"])
    assert len(cands) == 2
    assert str(cands[0]).endswith("cs2.exe")


def test_merge_backup_preserves_original():
    merged = merge_backup({"a": 1}, {"a": 99, "b": 2})
    assert merged == {"a": 1, "b": 2}


def test_autoexec_has_fps_max():
    assert 'fps_max "0"' in autoexec_content()


def test_parse_ping_times_pt():
    from gabriel_boost import parse_ping_times
    out = "Resposta de 1.1.1.1: bytes=32 tempo=12ms TTL=55\nResposta: tempo<1ms"
    assert parse_ping_times(out) == [12, 1]


def test_input_lag_recommendations_60hz():
    from gabriel_boost import input_lag_recommendations
    recs = input_lag_recommendations(60, "1", 1)
    assert any("60 Hz" in r for r in recs)
    assert any("Aceleração" in r for r in recs)


def test_classify_connection_wifi():
    from gabriel_boost import classify_connection
    adapters = [{"Name": "Wi-Fi", "InterfaceDescription": "Intel Wireless-AC",
                 "Status": "Up", "MediaType": "802.11"}]
    assert classify_connection(adapters) == "Wi-Fi"


def test_classify_connection_cabo():
    from gabriel_boost import classify_connection
    adapters = [{"Name": "Ethernet", "InterfaceDescription": "Realtek PCIe GbE",
                 "Status": "Up", "MediaType": "802.3"},
                {"Name": "Wi-Fi", "InterfaceDescription": "Intel Wireless",
                 "Status": "Disconnected", "MediaType": "802.11"}]
    assert classify_connection(adapters) == "Cabo (Ethernet)"


def test_todas_categorias_conhecidas():
    from gabriel_boost import STATIC_TWEAKS, TWEAK_CATEGORY
    for tweak in STATIC_TWEAKS:
        assert TWEAK_CATEGORY[tweak.id] in {"Windows", "Registro", "Mouse", "CS2"}


def test_is_newer():
    from gabriel_boost import is_newer
    assert is_newer("0.4.0", "0.3.9")
    assert is_newer("1.0", "0.9.9")
    assert not is_newer("0.3.0", "0.3.0")
    assert not is_newer("0.2.9", "0.3.0")


def test_validate_manifest_exige_sha256():
    import pytest
    from gabriel_boost import validate_manifest
    ok = validate_manifest({"version": "0.4.0", "url": "https://x/y.exe",
                            "sha256": "a" * 64})
    assert ok["version"] == "0.4.0"
    with pytest.raises(ValueError):
        validate_manifest({"version": "0.4.0", "url": "https://x/y.exe",
                           "sha256": "curto"})
    with pytest.raises(ValueError):
        validate_manifest({"version": "0.4.0", "url": "http://x/y.exe",
                           "sha256": "a" * 64})
