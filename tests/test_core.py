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
        assert TWEAK_CATEGORY[tweak.id] in {"Windows", "Registro", "Mouse", "CS2", "Rede"}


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


def test_version_0_5_0():
    from gabriel_boost import VERSION, is_newer
    assert VERSION == "0.5.0"
    assert is_newer(VERSION, "0.4.1")


SECRET_TESTE = "segredo-de-teste"


def test_key_cliente_duracoes_e_formato():
    import re
    import gabriel_boost as gb
    for dias in gb.KEY_DURATIONS:
        key = gb.generate_key("cliente", dias, secret=SECRET_TESTE,
                              now=1_700_000_000)
        assert re.fullmatch(r"GSB(-[A-Z2-7]{8}){4}", key)
        info = gb.parse_key(key, secret=SECRET_TESTE)
        assert info["tipo"] == "cliente"
        assert info["dias"] == dias
        assert not info["permanente"]
    # aceita colar com espaços/minúsculas
    key = gb.generate_key("cliente", 30, secret=SECRET_TESTE)
    assert gb.parse_key(" " + key.lower() + " ",
                        secret=SECRET_TESTE)["dias"] == 30


def test_key_admin_permanente():
    import gabriel_boost as gb
    key = gb.generate_key("admin", secret=SECRET_TESTE, now=1_700_000_000)
    info = gb.parse_key(key, secret=SECRET_TESTE)
    assert info["tipo"] == "admin"
    assert info["permanente"] and info["dias"] == 0


def test_key_adulterada_e_segredo_errado_rejeitados():
    import pytest
    import gabriel_boost as gb
    key = gb.generate_key("cliente", 7, secret=SECRET_TESTE)
    adulterada = key[:-1] + ("A" if key[-1] != "A" else "B")
    with pytest.raises(ValueError):
        gb.parse_key(adulterada, secret=SECRET_TESTE)
    with pytest.raises(ValueError):
        gb.parse_key(key, secret="outro-segredo")
    with pytest.raises(ValueError):
        gb.parse_key("GSB-XXXX", secret=SECRET_TESTE)
    with pytest.raises(ValueError):
        gb.generate_key("cliente", 15, secret=SECRET_TESTE)


def test_ativacao_persistida_e_expiracao(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("GSBOOST_SECRET", SECRET_TESTE)
    assert not gb.license_status()["ativa"]
    key = gb.generate_key("cliente", 7, secret=SECRET_TESTE,
                          now=1_700_000_000)
    status = gb.activate_key(key, now=1_700_000_000)
    assert status["ativa"] and status["dias_restantes"] == 7
    # persistida: nova leitura continua ativa, sem pedir key de novo
    status = gb.license_status(now=1_700_000_000 + 3 * 86400)
    assert status["ativa"] and status["dias_restantes"] == 4
    assert "4 dias" in gb.license_label(status)
    # expirada volta a pedir key nova
    status = gb.license_status(now=1_700_000_000 + 8 * 86400)
    assert not status["ativa"] and status["motivo"] == "expirada"
    # arquivo de ativação não guarda a key em texto puro
    assert key not in gb.license_file().read_text(encoding="utf-8")


def test_admin_visibilidade_e_historico(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("GSBOOST_SECRET", SECRET_TESTE)
    cliente = {"ativa": True, "tipo": "cliente"}
    admin = {"ativa": True, "tipo": "admin", "permanente": True}
    assert "Administrador" not in gb.visible_pages(cliente)
    assert "Administrador" in gb.visible_pages(admin)
    assert "Administrador" not in gb.visible_pages({"ativa": False})
    key = gb.generate_and_record_key("cliente", 30, secret=SECRET_TESTE)
    history = gb.generated_keys_history()
    assert history and history[-1]["dias"] == 30
    assert key not in str(history)  # histórico não expõe a key


def test_tema_dark_white_persistencia(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert gb.load_theme() == "dark"  # padrão
    assert gb.save_theme("white") == "white"
    assert gb.load_theme() == "white"
    assert gb.theme_palette("white")["BG"] != gb.theme_palette("dark")["BG"]
    # destaque vermelho neon nos dois temas
    assert int(gb.theme_palette("white")["ACCENT"][1:3], 16) > 200
    assert gb.save_theme("roxo") == "dark"  # inválido cai no padrão


def test_hidden_subprocess_kwargs():
    import gabriel_boost as gb
    kwargs = gb.hidden_subprocess_kwargs()
    if gb.IS_WINDOWS:
        assert kwargs["creationflags"] & gb.CREATE_NO_WINDOW
        assert "startupinfo" in kwargs
    else:
        assert kwargs == {}


def test_is_ultimate_performance_output():
    from gabriel_boost import is_ultimate_performance_output
    assert is_ultimate_performance_output(
        "GUID: e9a42b02-d5df-448d-aa00-03f14749eb61 (Desempenho Máximo)")
    assert is_ultimate_performance_output("Plano (Ultimate Performance)")
    assert not is_ultimate_performance_output(
        "GUID: 381b4222-f694-41f0-9685-ff5bb260df2e (Equilibrado)")


def test_set_tweak_desconhecido_e_toggle_log(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert "desconhecido" in gb.set_tweak("nao_existe", True)[0]
    lines = gb.set_tweak("game_mode", False)  # fora do Windows: só log/linhas
    assert any("DESLIGAR" in line for line in lines)
    assert "TOGGLE_OFF" in gb.read_admin_log()


def test_rebrand_gs_boost_e_compat_dados(tmp_path, monkeypatch):
    import gabriel_boost as gb
    assert gb.APP_NAME == "GS Boost"
    assert gb.EXE_NAME == "GSBoost"
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    # instalação nova usa GSBoost
    assert gb.app_data_dir().name == "GSBoost"
    # com a pasta antiga existente, ela é reaproveitada (backup/log/ativação)
    (tmp_path / "GabrielBoost").mkdir()
    assert gb.app_data_dir().name == "GabrielBoost"
    assert gb.backup_file().parent.name == "GabrielBoost"


# --- Rede: ping/jitter/perda, MTU, diagnóstico (sem rede real) ---

PING_PT = """Disparando 1.1.1.1 com 32 bytes de dados:
Resposta de 1.1.1.1: bytes=32 tempo=10ms TTL=55
Resposta de 1.1.1.1: bytes=32 tempo=14ms TTL=55
Esgotado o tempo limite do pedido.
Resposta de 1.1.1.1: bytes=32 tempo<1ms TTL=55
Resposta de 1.1.1.1: bytes=32 tempo=12ms TTL=55
"""

PING_EN = """Pinging 8.8.8.8 with 32 bytes of data:
Reply from 8.8.8.8: bytes=32 time=20ms TTL=115
Reply from 8.8.8.8: bytes=32 time=22ms TTL=115
Request timed out.
Reply from 8.8.8.8: bytes=32 time<1ms TTL=115
"""


def test_parse_ping_samples_pt_e_en():
    from gabriel_boost import parse_ping_samples
    assert parse_ping_samples(PING_PT) == [10, 14, 0.5, 12]
    assert parse_ping_samples(PING_EN) == [20, 22, 0.5]
    assert parse_ping_samples("sem respostas") == []


def test_ping_statistics_jitter_e_perda():
    from gabriel_boost import ping_statistics, summarize_ping_output
    stats = summarize_ping_output(PING_PT, sent=5)
    assert stats["respostas"] == 4
    assert stats["perda_pct"] == 20.0
    assert stats["min_ms"] == 0.5 and stats["max_ms"] == 14
    # jitter = média das variações entre respostas seguidas: (4+13.5+11.5)/3
    assert stats["jitter_ms"] == round((4 + 13.5 + 11.5) / 3, 1)
    vazio = ping_statistics([], sent=20)
    assert vazio["respostas"] == 0 and vazio["perda_pct"] == 100.0


def test_interpret_ping():
    from gabriel_boost import interpret_ping, ping_statistics
    ruim = interpret_ping(ping_statistics([10, 40, 12, 45], sent=5))
    assert any("Perda" in n for n in ruim)
    assert any("Jitter" in n and "alto" in n for n in ruim)
    bom = interpret_ping(ping_statistics([10, 11, 10, 11], sent=4))
    assert any("Sem perda" in n for n in bom)
    assert any("estável" in n for n in bom)
    assert "Sem respostas" in interpret_ping(ping_statistics([], 20))[0]


def test_ping_test_com_runner_simulado():
    from gabriel_boost import ping_test
    seen = {}

    def fake_runner(cmd, timeout=30):
        seen["cmd"] = cmd
        return PING_EN

    stats = ping_test("8.8.8.8", 4, runner=fake_runner)
    assert seen["cmd"][0] == "ping" and "8.8.8.8" in seen["cmd"]
    assert stats["host"] == "8.8.8.8" and stats["respostas"] == 3
    assert stats["interpretacao"]


def test_mtu_probe_succeeded_pt_en():
    from gabriel_boost import mtu_probe_succeeded
    assert mtu_probe_succeeded("Resposta de 1.1.1.1: bytes=1472 tempo=9ms TTL=55")
    assert not mtu_probe_succeeded(
        "O pacote precisa ser fragmentado, mas a DF está definida.")
    assert not mtu_probe_succeeded(
        "Packet needs to be fragmented but DF set.")
    assert not mtu_probe_succeeded("Esgotado o tempo limite do pedido.")


def test_find_max_payload_busca_binaria():
    from gabriel_boost import find_max_payload
    # caminho com MTU 1492 -> payload máximo 1464
    assert find_max_payload(lambda p: p <= 1464) == 1464
    assert find_max_payload(lambda p: True) == 1472
    assert find_max_payload(lambda p: False) is None


def test_mtu_test_recomendado_eh_payload_mais_28():
    from gabriel_boost import mtu_test

    def fake_runner(cmd, timeout=10):
        payload = int(cmd[cmd.index("-l") + 1]) if "-l" in cmd \
            else int(cmd[cmd.index("-s") + 1])
        if payload <= 1464:
            return f"Resposta de 1.1.1.1: bytes={payload} tempo=9ms TTL=55"
        return "O pacote precisa ser fragmentado, mas a DF está definida."

    result = mtu_test("1.1.1.1", runner=fake_runner)
    assert result["ok"] and result["payload_max"] == 1464
    assert result["mtu_recomendado"] == 1492
    assert any("PPPoE" in n for n in result["interpretacao"])


def test_normalize_network_info():
    from gabriel_boost import normalize_network_info
    raw = {"InterfaceAlias": "Ethernet", "IPv4Address": ["192.168.1.50"],
           "IPv4DefaultGateway": ["192.168.1.1"],
           "DNSServer": ["1.1.1.1", "8.8.8.8"]}
    adapters = [{"Name": "Ethernet", "InterfaceDescription": "Realtek GbE",
                 "Status": "Up", "MediaType": "802.3", "LinkSpeed": "1 Gbps"}]
    info = normalize_network_info(raw, adapters)
    assert info["conexao"] == "Cabo (Ethernet)"
    assert info["ip_local"] == "192.168.1.50"
    assert info["gateway"] == "192.168.1.1"
    assert info["dns"] == ["1.1.1.1", "8.8.8.8"]
    assert info["velocidade_link"] == "1 Gbps"
    assert normalize_network_info(None, None)["conexao"] == "Desconhecida"


def test_tweak_de_rede_na_pagina_rede():
    from gabriel_boost import TWEAK_CATEGORY
    assert TWEAK_CATEGORY["network_throttling_off"] == "Rede"


# --- Página inicial: infos do PC + checklist ✓/✗/? ---

def test_normalize_pc_info():
    from gabriel_boost import normalize_pc_info
    raw = {"cpu": {"Name": "Ryzen 7 5700X", "NumberOfCores": 8,
                   "NumberOfLogicalProcessors": 16},
           "gpu": [{"Name": "RTX 4060 Ti", "DriverVersion": "560.94"}],
           "ram": [{"Capacity": 16 * 1024 ** 3, "Speed": 3200,
                    "ConfiguredClockSpeed": 3200},
                   {"Capacity": 16 * 1024 ** 3, "Speed": 3200,
                    "ConfiguredClockSpeed": 3200}],
           "os": {"Caption": "Windows 11 Pro", "BuildNumber": "26100"},
           "board": {"Manufacturer": "ASUS", "Product": "B550M"}}
    info = normalize_pc_info(raw, {"largura": 1920, "altura": 1080,
                                   "hz_atual": 240, "hz_maximo": 240},
                             "Cabo (Ethernet)", True)
    assert info["cpu"] == "Ryzen 7 5700X" and info["gpu"] == "RTX 4060 Ti"
    assert info["ram_total_gb"] == 32
    assert info["ram_velocidade_mhz"] == 3200
    assert info["placa_mae"] == "ASUS B550M"
    assert info["monitor_hz"] == 240 and info["cs2_encontrado"]


def test_build_checklist_ok_off_unknown():
    from gabriel_boost import build_checklist, checklist_summary
    info = {"ram_velocidade_mhz": 2133, "ram_nominal_mhz": 3200,
            "monitor_hz": 240, "monitor_hz_maximo": 240,
            "conexao": "Wi-Fi"}
    items = build_checklist({"game_mode": True, "game_dvr_off": False},
                            True, info)
    by_id = {i["id"]: i for i in items}
    assert by_id["game_mode"]["status"] == "ok"        # ✓
    assert by_id["game_dvr_off"]["status"] == "off"    # ✗
    assert by_id["mouse_accel_off"]["status"] == "unknown"  # ? sem chute
    assert by_id["power_plan"]["status"] == "ok"
    assert by_id["ram_xmp"]["status"] == "off"         # 2133 < 3200: XMP off
    assert by_id["monitor_hz_max"]["status"] == "ok"
    assert by_id["conexao_cabo"]["status"] == "off"    # Wi-Fi
    assert by_id["network_throttling_off"]["pagina"] == "Rede"
    summary = checklist_summary(items)
    assert summary["ativas"] == 3
    assert summary["total"] == 6  # ? ficam fora da conta
    assert summary["desconhecidas"] == len(items) - 6


def test_build_checklist_sem_dados_eh_unknown():
    from gabriel_boost import build_checklist, checklist_summary
    items = build_checklist({}, None, {})
    assert all(i["status"] == "unknown" for i in items)
    assert checklist_summary(items)["total"] == 0


# --- UX de abertura: janela compacta, loading, switch de tema ---

def test_janelas_compactas_e_centralizadas():
    import gabriel_boost as gb
    assert gb.ACTIVATION_WINDOW_SIZE == (420, 470)
    assert gb.SPLASH_WINDOW_SIZE[0] == 420
    assert gb.centered_geometry(420, 470, 1920, 1080) == "420x470+750+305"
    # tela menor que a janela: nunca posição negativa
    assert gb.centered_geometry(420, 470, 320, 400) == "420x470+0+0"


def test_loading_sequence_ativacao():
    import gabriel_boost as gb
    seq = gb.LoadingSequence()
    assert seq.start() == "Validando key..."
    assert seq.running and not seq.done
    assert seq.advance() == "Ativando..."
    assert seq.advance() == "Carregando GS Boost..."
    seq.advance()
    assert seq.done and not seq.running
    # erro para o loading sem concluir (janela continua aberta)
    seq2 = gb.LoadingSequence()
    seq2.start()
    seq2.fail()
    assert seq2.failed and not seq2.running and not seq2.done
    # splash tem etapas próprias
    splash = gb.LoadingSequence(gb.SPLASH_LOADING_STEPS)
    assert "licença" in splash.start()


def test_theme_switch_posicao_por_tema():
    import gabriel_boost as gb
    assert gb.theme_switch_position("dark") == 0.0    # esquerda: lua
    assert gb.theme_switch_position("white") == 1.0   # direita: sol
    assert gb.theme_switch_position("roxo") == 0.0    # inválido -> dark
    assert gb.theme_from_switch_position(0.0) == "dark"
    assert gb.theme_from_switch_position(1.0) == "white"
    assert gb.theme_from_switch_position(0.49) == "dark"


# --- Botao "Solicite sua key" (link do Discord configuravel) ---

def test_discord_url_validacao():
    import pytest
    import gabriel_boost as gb
    assert gb.validate_discord_url("") == ""
    assert gb.validate_discord_url("  https://discord.gg/gsboost  ") == \
        "https://discord.gg/gsboost"
    assert gb.validate_discord_url("http://discord.com/invite/abc") == \
        "http://discord.com/invite/abc"
    for invalida in ("discord.gg/gsboost", "ftp://discord.gg/x",
                     "https://", "https://sem ponto", "javascript:alert(1)"):
        with pytest.raises(ValueError):
            gb.validate_discord_url(invalida)


def test_discord_link_persistencia_e_sem_link(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(gb, "DISCORD_INVITE_URL", "")
    # sem link configurado: aviso amigavel, nao abre nada quebrado
    assert gb.get_discord_invite_url() == ""
    action, payload = gb.discord_request_action()
    assert action == "warn" and "ainda não configurado" in payload
    # salva pelo painel admin -> persiste e o botao passa a abrir
    assert gb.save_discord_invite_url("https://discord.gg/gsboost") == \
        "https://discord.gg/gsboost"
    assert gb.get_discord_invite_url() == "https://discord.gg/gsboost"
    assert gb.discord_request_action() == \
        ("open", "https://discord.gg/gsboost")
    # salvar nao apaga o tema (e vice-versa)
    gb.save_theme("white")
    assert gb.get_discord_invite_url() == "https://discord.gg/gsboost"
    assert gb.load_theme() == "white"
    # limpar volta ao aviso
    assert gb.save_discord_invite_url("") == ""
    assert gb.discord_request_action()[0] == "warn"
    # constante da build vale quando nao ha link salvo
    monkeypatch.setattr(gb, "DISCORD_INVITE_URL",
                        "https://discord.gg/da-build")
    assert gb.get_discord_invite_url() == "https://discord.gg/da-build"
    # link salvo invalido no arquivo e ignorado (cai na constante/aviso)
    gb._save_preferences({"discord_invite_url": "nao-e-url"})
    assert gb.get_discord_invite_url() == "https://discord.gg/da-build"
