import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from gabriel_boost import (  # noqa: E402
    merge_backup,
    parse_active_power_scheme,
)


def test_parse_power_scheme_pt():
    out = "GUID do Esquema de Energia: 381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)"
    assert parse_active_power_scheme(out) == "381b4222-f694-41f0-9685-ff5bb260df2e"


def test_parse_power_scheme_empty():
    assert parse_active_power_scheme("") is None


# v0.5.7 — plano de energia sem duplicar a cada abertura
# Bug real (17/12/2026): cada abertura do app criava uma cópia nova
# do Desempenho Máximo; a lista do Gabriel tinha ~17 planos iguais.

_LISTA_PLANOS = """Esquemas de Energia Existentes (* Ativo)
----------------------------------------
GUID do Esquema de Energia: 381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado)
GUID do Esquema de Energia: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (Alto desempenho)
GUID do Esquema de Energia: aaaaaaaa-1111-2222-3333-444444444444  (Desempenho Máximo)
GUID do Esquema de Energia: bbbbbbbb-1111-2222-3333-444444444444  (Desempenho Máximo) *
GUID do Esquema de Energia: cccccccc-1111-2222-3333-444444444444  (Desempenho Máximo)
"""


def test_parse_power_schemes_pt():
    from gabriel_boost import parse_power_schemes, ultimate_power_schemes
    schemes = parse_power_schemes(_LISTA_PLANOS)
    assert [s["nome"] for s in schemes] == [
        "Equilibrado", "Alto desempenho", "Desempenho Máximo",
        "Desempenho Máximo", "Desempenho Máximo"]
    assert [s["ativo"] for s in schemes] == [False, False, False, True, False]
    # Alto desempenho não entra na conta dos duplicados
    assert len(ultimate_power_schemes(schemes)) == 3


def test_ensure_ultimate_reusa_ativo_e_apaga_duplicados():
    from gabriel_boost import ensure_ultimate_power_plan
    calls = []

    def fake_runner(cmd):
        calls.append(cmd)
        return _LISTA_PLANOS if cmd == ["powercfg", "/list"] else ""

    guid, removed = ensure_ultimate_power_plan(runner=fake_runner)
    assert guid == "bbbbbbbb-1111-2222-3333-444444444444"
    assert removed == 2
    assert not any("-duplicatescheme" in c for c in calls)
    assert ["powercfg", "/setactive", guid] in calls
    assert ["powercfg", "/delete",
            "aaaaaaaa-1111-2222-3333-444444444444"] in calls
    assert ["powercfg", "/delete",
            "cccccccc-1111-2222-3333-444444444444"] in calls


def test_plano_nome_quebrado_pela_codificacao_do_console():
    # Bug real 17/12/2026: powercfg escreve em cp850, Python lê
    # cp1252 e "Desempenho Máximo" chega como "Desempenho M\xa0ximo".
    # A v0.5.7 não reconhecia plano nenhum e criava outra cópia.
    from gabriel_boost import (ensure_ultimate_power_plan,
                               is_ultimate_performance_output)
    quebrado = _LISTA_PLANOS.replace("Máximo", "M\xa0ximo")
    assert is_ultimate_performance_output(
        "GUID do Esquema de Energia: bbbbbbbb-1111-2222-3333-"
        "444444444444  (Desempenho M\xa0ximo)")
    calls = []

    def fake_runner(cmd):
        calls.append(cmd)
        return quebrado if cmd == ["powercfg", "/list"] else ""

    guid, removed = ensure_ultimate_power_plan(runner=fake_runner)
    assert guid == "bbbbbbbb-1111-2222-3333-444444444444"
    assert removed == 2
    assert not any("-duplicatescheme" in c for c in calls)


def test_sort_startup_entries_ativados_e_alfabetica():
    from gabriel_boost import sort_startup_entries
    entries = [
        {"nome": "Spotify", "habilitado": False},
        {"nome": "Discord", "habilitado": True},
        {"nome": "Steam", "habilitado": True},
        {"nome": "Adobe", "habilitado": False},
    ]
    assert [e["nome"] for e in sort_startup_entries(entries, "ativados")] == \
        ["Discord", "Steam", "Adobe", "Spotify"]
    assert [e["nome"] for e in sort_startup_entries(entries, "alfabetica")] == \
        ["Adobe", "Discord", "Spotify", "Steam"]


def test_ensure_ultimate_cria_so_quando_nao_existe():
    from gabriel_boost import ensure_ultimate_power_plan
    calls = []
    novo = "dddddddd-1111-2222-3333-444444444444"

    def fake_runner(cmd):
        calls.append(cmd)
        if cmd == ["powercfg", "/list"]:
            return ("GUID do Esquema de Energia: "
                    "381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado) *\n")
        if "-duplicatescheme" in cmd:
            return f"GUID do Esquema de Energia: {novo}  (Desempenho Máximo)"
        return ""

    guid, removed = ensure_ultimate_power_plan(runner=fake_runner)
    assert (guid, removed) == (novo, 0)
    assert sum("-duplicatescheme" in c for c in calls) == 1
    assert ["powercfg", "/setactive", novo] in calls


def test_merge_backup_preserves_original():
    merged = merge_backup({"a": 1}, {"a": 99, "b": 2})
    assert merged == {"a": 1, "b": 2}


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
        assert TWEAK_CATEGORY[tweak.id] in {"Windows", "Registro", "Mouse", "Jogos", "Rede"}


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
    # histórico LOCAL do admin guarda a key completa p/ reenviar ao cliente
    assert history[-1]["key"] == key
    # mas a key nunca vai para o log
    assert key not in gb.read_admin_log()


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
                             "Cabo (Ethernet)")
    assert info["cpu"] == "Ryzen 7 5700X" and info["gpu"] == "RTX 4060 Ti"
    assert info["ram_total_gb"] == 32
    assert info["ram_velocidade_mhz"] == 3200
    assert info["placa_mae"] == "ASUS B550M"
    assert info["monitor_hz"] == 240 and info["conexao"] == "Cabo (Ethernet)"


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
    assert "network_throttling_off" not in by_id  # checklist só principais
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
    assert gb.ACTIVATION_WINDOW_SIZE == (420, 545)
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


# --- Input Lag: estimativa honesta, gráfico e relatório limpo ---

def test_latency_estimate_etapas_e_totais():
    import gabriel_boost as gb
    states = {"game_dvr_off": False, "mouse_accel_off": False,
              "fullscreen_opt_off": True, "usb_selective_suspend_off": True,
              "power_plan": True}
    est = gb.latency_estimate(240, 240, fps=360, polling_hz=1000,
                              states=states)
    assert est["disponivel"]
    etapas = {e["id"]: e for e in est["etapas"]}
    assert etapas["mouse"]["atual_ms"] == 0.5        # meio intervalo 1000 Hz
    assert etapas["jogo"]["atual_ms"] == round(1.5 * 1000 / 360, 2)
    assert etapas["monitor"]["atual_ms"] == round(500 / 240, 2)
    # só o Game DVR pendente conta margem; aceleração do mouse não é ms
    assert etapas["margem"]["atual_ms"] == gb.INPUT_LAG_MARGIN_MS["game_dvr_off"]
    assert etapas["margem"]["recomendado_ms"] == 0.0
    assert est["total_atual_ms"] > est["total_recomendado_ms"]
    assert est["diferenca_ms"] == round(
        est["total_atual_ms"] - est["total_recomendado_ms"], 2)
    assert "LDAT" in est["aviso"]  # estimativa, não medição


def test_latency_estimate_hz_maximo_e_polling_baixo():
    import gabriel_boost as gb
    est = gb.latency_estimate(60, 240, fps=300, polling_hz=125, states={})
    etapas = {e["id"]: e for e in est["etapas"]}
    assert etapas["monitor"]["atual_ms"] == round(500 / 60, 2)
    assert etapas["monitor"]["recomendado_ms"] == round(500 / 240, 2)
    assert etapas["mouse"]["atual_ms"] == 4.0        # 500/125
    assert etapas["mouse"]["recomendado_ms"] == 0.5  # recomenda 1000 Hz
    # tudo pendente: margem soma os itens com ms (sem mouse_accel)
    assert etapas["margem"]["atual_ms"] == round(
        sum(gb.INPUT_LAG_MARGIN_MS.values()), 2)
    # sem Hz detectado: sem estimativa, sem chute
    sem_hz = gb.latency_estimate(None)
    assert not sem_hz["disponivel"] and sem_hz["total_atual_ms"] is None


def test_latency_chart_layout_proporcional():
    import gabriel_boost as gb
    est = gb.latency_estimate(240, 240, fps=360, polling_hz=1000,
                              states={"game_dvr_off": True,
                                      "fullscreen_opt_off": True,
                                      "usb_selective_suspend_off": True,
                                      "power_plan": True})
    layout = gb.latency_chart_layout(est, 600)
    atual = layout["atual"]
    assert [s["id"] for s in atual] == ["mouse", "jogo", "monitor", "margem"]
    assert atual[0]["x"] == 0.0
    assert abs(sum(s["largura"] for s in atual) - 600) < 1.0
    # segmentos encostam um no outro, sem buraco
    for a, b in zip(atual, atual[1:]):
        assert abs(a["x"] + a["largura"] - b["x"]) < 0.2
    assert gb.latency_chart_layout({"disponivel": False}, 600)["atual"] == []


def test_relatorio_input_lag_limpo():
    import gabriel_boost as gb
    data = gb.input_lag_data(
        fps=360, polling_hz=1000,
        states={"game_dvr_off": True, "mouse_accel_off": False,
                "fullscreen_opt_off": None,
                "usb_selective_suspend_off": False, "power_plan": True},
        monitor={"hz_atual": 240, "hz_maximo": 240})
    texto = data["relatorio"]
    assert "240 Hz" in texto and "4,17 ms" in texto
    assert "Estimativa atual" in texto and "LDAT" in texto
    assert "✓  Game DVR" in texto
    assert "✗  Aceleração do mouse" in texto
    assert "?  Otimizações de tela cheia" in texto
    assert texto.count("•") <= 3  # no máximo 3 recomendações
    assert "Reflex" in texto
    # relatório curto, sem JSON/textão técnico
    assert "{" not in texto and len(texto.splitlines()) <= 20
    assert len(data["recomendacoes"]) <= 3


def test_input_lag_funcoes_sao_tweaks_existentes():
    import gabriel_boost as gb
    ids = {t.id for t in gb.STATIC_TWEAKS}
    # dinâmico (fullscreen) depende do jogo escolhido; os demais já existem
    assert {"game_dvr_off", "mouse_accel_off",
            "usb_selective_suspend_off"} <= ids
    assert set(gb.INPUT_LAG_TWEAK_IDS) == {
        "game_dvr_off", "mouse_accel_off", "fullscreen_opt_off",
        "usb_selective_suspend_off"}
    # categorias originais preservadas (toggle sincronizado entre páginas)
    assert gb.TWEAK_CATEGORY["game_dvr_off"] == "Windows"
    assert gb.TWEAK_CATEGORY["mouse_accel_off"] == "Mouse"


# --- Modo máxima performance: sempre ligado, reaplicado ao abrir ---

def test_perfil_maxima_performance_composicao():
    import gabriel_boost as gb
    assert set(gb.MAX_PERFORMANCE_TWEAK_IDS) == {
        "game_mode", "game_dvr_off", "mouse_accel_off",
        "gpu_preference_jogo", "fullscreen_opt_off",
        "usb_selective_suspend_off"}
    # experimentais/placebo de registro NÃO entram no automático
    assert "hags" not in gb.MAX_PERFORMANCE_TWEAK_IDS
    assert "network_throttling_off" not in gb.MAX_PERFORMANCE_TWEAK_IDS
    plan = gb.max_performance_plan(
        {"game_mode": True, "game_dvr_off": False},
        power_active=False,
        available_ids={"game_mode", "game_dvr_off", "mouse_accel_off",
                       "usb_selective_suspend_off"})
    assert plan["ja_ativos"] == ["game_mode"]
    assert "game_dvr_off" in plan["aplicar"]
    assert "power_plan" in plan["aplicar"]  # Desempenho Máximo sempre
    # nenhum jogo escolhido: itens dele ficam indisponíveis, sem travar
    assert set(plan["indisponiveis"]) == {"gpu_preference_jogo",
                                          "fullscreen_opt_off"}


def test_perfil_reaplicado_a_cada_abertura(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    states = {tid: False for tid in gb.MAX_PERFORMANCE_TWEAK_IDS}
    power = {"active": False}

    def fake_tweak(tweak_id, enabled):
        states[tweak_id] = enabled
        return []

    def fake_power(enabled):
        power["active"] = enabled
        return []

    def abrir():
        return gb.apply_max_performance_profile(
            states=dict(states), power_active=power["active"],
            available_ids=set(gb.MAX_PERFORMANCE_TWEAK_IDS),
            tweak_applier=fake_tweak, power_applier=fake_power)

    primeira = abrir()
    assert primeira["ativo"] and len(primeira["aplicados"]) == 7
    assert "ATIVO" in primeira["mensagem"]
    # segunda abertura sem mudança: nada reaplicado (idempotente)
    assert abrir()["aplicados"] == []
    # usuário desligou num toggle para teste / mudou fora do app:
    states["game_dvr_off"] = False
    power["active"] = False
    terceira = abrir()
    assert set(terceira["aplicados"]) == {"game_dvr_off", "power_plan"}
    assert states["game_dvr_off"] and power["active"]
    assert "MODO_MAXIMA_PERFORMANCE" in gb.read_admin_log()


def test_perfil_falha_admin_avisa_sem_travar(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))

    def sem_admin(tweak_id, enabled):
        if tweak_id == "usb_selective_suspend_off":
            raise PermissionError("Acesso negado (HKLM)")
        return []

    result = gb.apply_max_performance_profile(
        states={}, power_active=True,
        available_ids=set(gb.MAX_PERFORMANCE_TWEAK_IDS),
        tweak_applier=sem_admin, power_applier=lambda enabled: [])
    assert not result["ativo"]  # parcial
    assert [f["id"] for f in result["falhas"]] == [
        "usb_selective_suspend_off"]
    assert "parcial" in result["mensagem"]
    assert "administrador" in result["mensagem"]
    # os demais itens foram aplicados mesmo com a falha
    assert "game_mode" in result["aplicados"]


# --- Benchmark: CSV CapFrameX/PresentMon, estatísticas e variação ---

def test_benchmark_stats_lows():
    import gabriel_boost as gb
    # 990 quadros a 2,5 ms (400 FPS) + 10 quadros a 10 ms (100 FPS)
    stats = gb.benchmark_stats([2.5] * 990 + [10.0] * 10)
    assert stats["quadros"] == 1000
    assert stats["low_1"] == 100.0    # 1% mais lentos = os 10 de 10 ms
    assert stats["low_01"] == 100.0
    assert 380 < stats["fps_medio"] < 400


def test_parse_benchmark_csv_presentmon_e_capframex():
    import gabriel_boost as gb
    presentmon = "Application,MsBetweenPresents\n" + "\n".join(
        ["jogo.exe,2.5"] * 990 + ["jogo.exe,10.0"] * 10)
    stats = gb.parse_benchmark_csv(presentmon)
    assert stats["low_1"] == 100.0 and stats["quadros"] == 1000
    # CapFrameX com ponto e vírgula e decimal com vírgula
    capframex = "TimeInSeconds;MsBetweenPresents\n" + "\n".join(
        f"{i / 360:.3f};2,78" for i in range(360))
    stats = gb.parse_benchmark_csv(capframex)
    assert abs(stats["fps_medio"] - 359.7) < 1
    # CSV de resumo já com as métricas
    resumo = gb.parse_benchmark_csv(
        "Avg FPS;1% Low;0.1% Low\n360,5;120,3;80,1")
    assert resumo == {"fps_medio": 360.5, "low_1": 120.3,
                      "low_01": 80.1, "quadros": None,
                      "origem": "CSV (resumo)"}
    import pytest
    with pytest.raises(ValueError):
        gb.parse_benchmark_csv("coluna,qualquer\n1,2")


def test_benchmark_entrada_manual_e_historico(tmp_path, monkeypatch):
    import pytest
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    rodada = gb.parse_benchmark_entry("antes", "360", "120,5", "80")
    assert rodada["fps_medio"] == 360.0 and rodada["low_1"] == 120.5
    with pytest.raises(ValueError):
        gb.parse_benchmark_entry("x", "", "1", "1")
    with pytest.raises(ValueError):
        gb.parse_benchmark_entry("x", "100", "200", "50")  # low > média
    gb.add_benchmark_round(rodada)
    gb.add_benchmark_round(gb.parse_benchmark_entry("depois", 370, 125, 84))
    rounds = gb.load_benchmarks()
    assert [r["rotulo"] for r in rounds] == ["antes", "depois"]
    assert "BENCHMARK_ADD" in gb.read_admin_log()
    texto = gb.format_benchmark_history(rounds)
    assert "1. antes" in texto and "Variação rodada 1 → 2" in texto


def test_benchmark_variacao_e_ruido():
    import gabriel_boost as gb
    antes = {"fps_medio": 360.0, "low_1": 120.0, "low_01": 80.0}
    ruido = gb.benchmark_variation(antes, {"fps_medio": 365.0,
                                           "low_1": 121.0, "low_01": 81.0})
    assert ruido["fps_medio"] == round(100 * 5 / 360, 2)  # +1,39%
    assert "ruído" in ruido["leitura"]
    ganho = gb.benchmark_variation(antes, {"fps_medio": 390.0,
                                           "low_1": 132.0, "low_01": 88.0})
    assert ganho["fps_medio"] > 2 and "acima do ruído" in ganho["leitura"]
    layout = gb.benchmark_chart_layout(
        [{"rotulo": "antes", **antes},
         {"rotulo": "depois", "fps_medio": 390.0, "low_1": 132.0}],
        max_width=600, max_height=140)
    assert len(layout) == 4  # média + 1% low por rodada
    assert max(b["altura"] for b in layout) == 140  # maior barra = teto
    assert gb.benchmark_chart_layout([], 600, 140) == []


def test_benchmark_na_sidebar_apos_visao_geral():
    import gabriel_boost as gb
    pages = gb.visible_pages({"ativa": True, "tipo": "cliente"})
    assert pages[:2] == ["Visão geral", "Benchmark"]
    assert "Administrador" not in pages


def test_avisos_visao_geral_gentis():
    from datetime import date
    import gabriel_boost as gb
    info = {"ram_velocidade_mhz": 2133, "ram_nominal_mhz": 3200,
            "monitor_hz": 60, "monitor_hz_maximo": 240,
            "conexao": "Wi-Fi",
            "gpu_driver_data": "20240115000000.000000-180"}
    notices = gb.build_home_notices(info, today=date(2026, 12, 15))
    assert len(notices) == 4
    assert all(n.startswith("Dica:") for n in notices)  # sem tom alarmante
    assert any("XMP/DOCP" in n for n in notices)
    assert any("240 Hz" in n for n in notices)
    assert any("cabo" in n for n in notices)
    assert any("driver de vídeo" in n for n in notices)
    # tudo certo (driver recente): nenhum aviso
    ok_info = {"ram_velocidade_mhz": 3200, "ram_nominal_mhz": 3200,
               "monitor_hz": 240, "monitor_hz_maximo": 240,
               "conexao": "Cabo (Ethernet)",
               "gpu_driver_data": "2026-11-01"}
    assert gb.build_home_notices(ok_info, today=date(2026, 12, 15)) == []
    # sem dados detectados: sem chute, sem aviso
    assert gb.build_home_notices({}) == []
    assert gb._driver_date_iso("20240912000000.000000-180") == "2024-09-12"
    assert gb._driver_date_iso(None) is None


def test_icone_gs_embutido_valido():
    import struct
    import gabriel_boost as gb
    for size in (16, 24, 32, 48, 64):
        data = gb.icon_png_bytes(size)
        assert data.startswith(b"\x89PNG\r\n\x1a\n")
        assert struct.unpack(">II", data[16:24]) == (size, size)
    try:
        gb.icon_png_bytes(999)
        raise AssertionError("tamanho não embutido deveria falhar")
    except ValueError:
        pass
    ico = gb.icon_ico_bytes()
    reserved, kind, count = struct.unpack("<HHH", ico[:6])
    assert (reserved, kind, count) == (0, 1, 5)
    for i in range(count):  # cada entrada aponta p/ um PNG válido
        entry = ico[6 + 16 * i:6 + 16 * (i + 1)]
        img_size, offset = struct.unpack("<II", entry[8:16])
        assert ico[offset:offset + 8] == b"\x89PNG\r\n\x1a\n"
        assert offset + img_size <= len(ico)


def test_barra_titulo_propria_temas_e_botoes():
    import gabriel_boost as gb
    dark = gb.titlebar_spec("dark", "principal")
    white = gb.titlebar_spec("white", "principal")
    assert dark["bg"] == gb.theme_palette("dark")["BG"] != white["bg"]
    assert dark["buttons"] == ("minimizar", "maximizar", "fechar")
    assert dark["resizable"] is True
    assert gb.titlebar_buttons("ativacao") == ("minimizar", "fechar")
    assert gb.titlebar_buttons("splash") == ("fechar",)
    assert gb.titlebar_spec("dark", "ativacao")["resizable"] is False
    # geometria: maximizar cobre a área útil, arrastar desloca, resize clampa
    assert gb.maximized_geometry((0, 0, 1920, 1040)) == "1920x1040+0+0"
    assert gb.drag_geometry(420, 470, 100, 80, 15, -5) == "420x470+115+75"
    assert gb.clamp_window_size(500, 400) == (900, 620)
    assert gb.clamp_window_size(1200, 800) == (1200, 800)


def test_saida_cli_windowed_vira_dialogo():
    import io
    import gabriel_boost as gb
    # exe compilado (--windowed): sem stdout, mesmo com redirect
    assert gb.cli_output_mode(stdout=io.StringIO(), frozen=True) == "dialog"
    assert gb.cli_output_mode(stdout=None, frozen=False) in ("console", "dialog")
    assert gb.cli_output_mode(stdout=io.StringIO(), frozen=False) == "console"
    fechado = io.StringIO(); fechado.close()
    assert gb.cli_output_mode(stdout=fechado, frozen=False) == "dialog"
    assert gb.cli_output_mode(stdout=object(), frozen=False) == "dialog"


def test_extract_copyable_key_e_segredo():
    import gabriel_boost as gb
    key = gb.generate_key(tipo="admin", secret="segredo-de-teste")
    assert gb.extract_copyable(f"{key}\n(segredo lido de: arquivo)") == key
    segredo = "a" * 64
    assert gb.extract_copyable(f"Segredo criado:\n{segredo}\nGuarde") == segredo
    assert gb.extract_copyable("GS Boost 0.5.4") == "GS Boost 0.5.4"


def test_main_gerar_key_admin_emite_saida(monkeypatch, tmp_path):
    import gabriel_boost as gb
    capturado = {}
    monkeypatch.setattr(gb, "emit_cli_output",
                        lambda text, title=gb.APP_NAME:
                        capturado.update(text=text, title=title))
    monkeypatch.setenv("GSBOOST_SECRET", "segredo-de-teste")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr("sys.argv", ["GSBoost.exe", "--gerar-key-admin"])
    assert gb.main() == 0
    key = gb.extract_copyable(capturado["text"])
    assert key.startswith("GSB-")
    assert gb.parse_key(key, secret="segredo-de-teste")["tipo"] == "admin"
    # comando inválido: erro vira saída tratável, código 2
    monkeypatch.setattr("sys.argv", ["GSBoost.exe", "--nao-existe"])
    assert gb.main() == 2
    assert "Erro:" in capturado["text"]


def test_design_system_tokens_e_helpers():
    import gabriel_boost as gb
    for theme in ("dark", "white"):
        pal = gb.theme_palette(theme)
        for token in ("BORDER", "BORDER_STRONG", "FAINT", "ACCENT_HOVER",
                      "ACCENT_PRESSED", "ACCENT_SOFT", "BTN_HOVER",
                      "WARN", "CHIP_BG", "SHADOW", "CARD_HOVER"):
            assert token in pal, (theme, token)
        # borda neutra: nao e o accent nem contorno vermelho
        assert pal["BORDER"] != pal["ACCENT"]
    assert gb._blend_hex("#000000", "#ffffff", 0.0) == "#000000"
    assert gb._blend_hex("#000000", "#ffffff", 1.0) == "#ffffff"
    assert gb._blend_hex("#000000", "#ffffff", 0.5) == "#808080"
    assert gb.evidence_tone("alta (consistência de mira)") == "ok"
    assert gb.evidence_tone("média") == "warn"
    assert gb.evidence_tone("experimental (placebo provável)") == "muted"
    # largura de conteudo com teto (sem espaco morto em tela larga)
    assert gb.content_width(4000) == gb.CONTENT_MAX_WIDTH
    assert gb.content_width(800) == 800
    assert gb.content_width(100) == 320


# --- Rede ao vivo: streaming de ping/MTU (v0.5.2) ---

def test_parse_ping_line_pt_en_timeout_erro():
    import gabriel_boost as gb
    r = gb.parse_ping_line("Resposta de 1.1.1.1: bytes=32 tempo=11ms TTL=55")
    assert r["tipo"] == "resposta" and r["ms"] == 11
    r = gb.parse_ping_line("Reply from 8.8.8.8: bytes=32 time<1ms TTL=117")
    assert r["tipo"] == "resposta" and r["ms"] == 0.5
    assert gb.parse_ping_line(
        "Esgotado o tempo limite do pedido.")["tipo"] == "timeout"
    assert gb.parse_ping_line("Request timed out.")["tipo"] == "timeout"
    assert gb.parse_ping_line(
        "Resposta de 192.168.0.1: Host de destino inacessível."
    )["tipo"] == "erro"
    assert gb.parse_ping_line("Disparando 1.1.1.1 com 32 bytes:") is None
    assert gb.parse_ping_line("") is None
    assert gb.format_ping_sample(3, 20, "1.1.1.1",
                                 {"tipo": "resposta", "ms": 11.0}
                                 ) == "[3/20] Resposta de 1.1.1.1: tempo=11ms"
    assert "timeout" in gb.format_ping_sample(
        4, 20, "1.1.1.1", {"tipo": "timeout", "ms": None})


class _FakePingProc:
    """Processo falso: entrega linhas pre-definidas, registra kill."""

    def __init__(self, lines, hang=False):
        import threading as _t
        self._lines = list(lines)
        self._hang = hang
        self.killed = False
        self._release = _t.Event()
        self.stdout = self._iter()

    def _iter(self):
        for line in self._lines:
            yield line
        if self._hang:
            self._release.wait(30)

    def poll(self):
        return None if self._hang and not self.killed else 0

    def kill(self):
        self.killed = True
        self._release.set()

    def wait(self, timeout=None):
        return 0


def test_ping_stream_emite_cada_amostra_e_resume():
    import gabriel_boost as gb
    lines = [
        "Disparando 1.1.1.1 com 32 bytes de dados:\n",
        "Resposta de 1.1.1.1: bytes=32 tempo=11ms TTL=55\n",
        "Resposta de 1.1.1.1: bytes=32 tempo=13ms TTL=55\n",
        "Esgotado o tempo limite do pedido.\n",
        "Resposta de 1.1.1.1: bytes=32 tempo=12ms TTL=55\n",
    ]
    seen = []
    stats = gb.ping_test_stream(
        "1.1.1.1", count=4,
        on_event=lambda line, i, total: seen.append((line, i, total)),
        process_factory=lambda cmd: _FakePingProc(lines))
    assert [i for _l, i, _t in seen] == [1, 2, 3, 4]
    assert seen[0][0] == "[1/4] Resposta de 1.1.1.1: tempo=11ms"
    assert "timeout" in seen[2][0]
    assert stats["respostas"] == 3 and stats["enviados"] == 4
    assert stats["perda_pct"] == 25.0 and stats["media_ms"] == 12.0
    assert stats["cancelado"] is False


def test_ping_stream_cancelamento_mata_processo():
    import threading
    import gabriel_boost as gb
    cancel = threading.Event()
    proc = _FakePingProc(
        ["Resposta de 1.1.1.1: bytes=32 tempo=11ms TTL=55\n"], hang=True)

    def on_event(line, index, total):
        cancel.set()  # cancela apos a primeira amostra

    stats = gb.ping_test_stream(
        "1.1.1.1", count=20, on_event=on_event, cancel_event=cancel,
        process_factory=lambda cmd: proc, timeout_per_sample=5)
    assert stats["cancelado"] is True
    assert proc.killed is True
    assert stats["respostas"] == 1


def test_ping_stream_timeout_total_nao_trava():
    import time
    import gabriel_boost as gb
    proc = _FakePingProc([], hang=True)  # processo mudo
    started = time.monotonic()
    stats = gb.ping_test_stream(
        "1.1.1.1", count=20,
        process_factory=lambda cmd: proc,
        timeout_per_sample=0.4, total_timeout=2)
    assert time.monotonic() - started < 5
    assert stats["timeout"] is True and proc.killed is True
    assert stats["respostas"] == 0


def test_mtu_stream_emite_cada_tamanho_e_cancela():
    import threading
    import gabriel_boost as gb

    def runner(cmd, timeout=30):
        payload = int(cmd[cmd.index("-l") + 1]) if "-l" in cmd \
            else int(cmd[cmd.index("-s") + 1])
        if payload <= 1400:
            return "Resposta de 1.1.1.1: bytes=32 tempo=11ms TTL=55"
        return "O pacote precisa ser fragmentado, mas a DF está definida."

    seen = []
    result = gb.mtu_test("1.1.1.1", runner=runner, on_event=seen.append)
    assert result["ok"] is True and result["payload_max"] == 1400
    assert result["mtu_recomendado"] == 1428
    assert seen and all("payload" in line for line in seen)
    assert any("fragmentar" in line for line in seen)
    assert any("passou" in line for line in seen)

    cancel = threading.Event()
    cancel.set()
    result = gb.mtu_test("1.1.1.1", runner=runner, cancel_event=cancel)
    assert result["ok"] is False and result["cancelado"] is True


def test_jogo_escolhido_tweaks_dinamicos(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    # isolamento: no Windows real, dynamic_tweaks() também inclui o
    # Nagle das interfaces da máquina — aqui controlamos as GUIDs para
    # o teste não depender do ambiente (foi a falha do CI na v0.5.2)
    monkeypatch.setattr(gb, "network_interface_guids", lambda: [])
    # sem jogo escolhido: nenhum tweak por aplicativo
    assert gb.selected_game_exe() is None
    assert gb.dynamic_tweaks() == []
    exe = tmp_path / "MeuJogo.exe"
    exe.write_bytes(b"MZ")
    gb.save_selected_game_exe(str(exe))
    assert gb.selected_game_exe() == exe
    tweaks = {t.id: t for t in gb.dynamic_tweaks()}
    assert set(tweaks) == {"gpu_preference_jogo", "fullscreen_opt_off"}
    assert "MeuJogo.exe" in tweaks["gpu_preference_jogo"].title
    assert gb.TWEAK_CATEGORY["gpu_preference_jogo"] == "Jogos"
    assert gb.TWEAK_CATEGORY["fullscreen_opt_off"] == "Jogos"
    # arquivo apagado: volta a nao ter jogo (sem travar)
    exe.unlink()
    assert gb.selected_game_exe() is None
    assert gb.dynamic_tweaks() == []
    # pagina Jogos existe; nenhuma pagina especifica de jogo
    pages = gb.visible_pages({"ativa": True, "tipo": "admin"})
    assert "Jogos" in pages
    # com interfaces de rede (Windows real), o Nagle entra nos dinâmicos
    # mesmo sem jogo escolhido — comportamento esperado, não bug
    monkeypatch.setattr(gb, "network_interface_guids",
                        lambda: ["{AAAA-1111}"])
    assert [t.id for t in gb.dynamic_tweaks()] == ["nagle_off"]


def test_reinicializacao_pendente_acumula_e_limpa_apos_boot(
        tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    boot = 1_700_000_000.0
    assert gb.restart_pending_state(boot_time=boot) is None
    gb.mark_restart_pending("hags", "HAGS", boot_time=boot)
    gb.mark_restart_pending("usb_selective_suspend_off", "USB",
                            boot_time=boot)
    gb.mark_restart_pending("hags", "HAGS", boot_time=boot)  # sem duplicar
    state = gb.restart_pending_state(boot_time=boot)
    assert [t["id"] for t in state["tweaks"]] == [
        "hags", "usb_selective_suspend_off"]
    message = gb.restart_pending_message(state)
    assert "Reinicialização pendente" in message and "2 ajuste(s)" in message
    # mesmo boot: pendencia persiste entre aberturas
    assert gb.restart_pending_state(boot_time=boot + 30) is not None
    # boot novo (reiniciou): limpa sozinha
    assert gb.restart_pending_state(boot_time=boot + 3600) is None
    assert gb.restart_pending_state(boot_time=boot + 3600) is None
    assert gb.restart_pending_message(None) == ""
    # tweaks que exigem reinicio estao marcados como tal
    reboot_ids = {t.id for t in gb.STATIC_TWEAKS if t.needs_reboot}
    assert reboot_ids == {"hags", "usb_selective_suspend_off",
                          "network_throttling_off", "fast_startup_off",
                          "power_throttling_off", "mpo_off"}


def test_validade_comeca_na_ativacao_nao_na_geracao(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("GSBOOST_SECRET", SECRET_TESTE)
    gerada_em = 1_700_000_000
    key = gb.generate_key("cliente", 30, secret=SECRET_TESTE,
                          now=gerada_em)
    # cliente ativa 30 dias depois de gerada: periodo inteiro a partir
    # da ativacao, nao da geracao
    ativada_em = gerada_em + 30 * 86400
    status = gb.activate_key(key, now=ativada_em)
    assert status["ativa"] and status["dias_restantes"] == 30
    assert status["expira_em"] == ativada_em + 30 * 86400
    status = gb.license_status(now=ativada_em + 29 * 86400)
    assert status["ativa"] and status["dias_restantes"] == 1


def test_historico_keys_excluir_limpar_e_antigas(tmp_path, monkeypatch):
    import json as _json
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("GSBOOST_SECRET", SECRET_TESTE)
    k1 = gb.generate_and_record_key("cliente", 7, secret=SECRET_TESTE)
    k2 = gb.generate_and_record_key("admin", 0, secret=SECRET_TESTE)
    history = gb.generated_keys_history()
    assert [h["key"] for h in history] == [k1, k2]
    linha = gb.format_generated_key(history[0])
    assert "cliente" in linha and "7 dia(s)" in linha and k1 in linha
    # item antigo sem a key registrada
    antiga = {"id": "abc", "tipo": "cliente", "dias": 30,
              "permanente": False, "gerada_em": 1_700_000_000}
    assert "não registrada" in gb.format_generated_key(antiga)
    # excluir um item, depois limpar tudo
    assert gb.delete_generated_key(history[0]["id"]) is True
    assert gb.delete_generated_key("inexistente") is False
    assert [h["key"] for h in gb.generated_keys_history()] == [k2]
    assert gb.clear_generated_keys() == 1
    assert gb.generated_keys_history() == []
    # keys nunca aparecem no log
    assert k1 not in gb.read_admin_log()
    assert k2 not in gb.read_admin_log()


# --- dashboard de hardware (uso ao vivo + cards) ---

def test_parse_nvidia_smi_e_fallbacks():
    from gabriel_boost import parse_nvidia_smi
    gpu = parse_nvidia_smi("12, 47, 1024, 8188\n")
    assert gpu == {"util_pct": 12.0, "temp_c": 47.0,
                   "mem_used_mb": 1024.0, "mem_total_mb": 8188.0}
    # várias GPUs: fica a dedicada (maior VRAM)
    assert parse_nvidia_smi("5, 40, 100, 2048\n30, 60, 3000, 8188")[
        "util_pct"] == 30.0
    # [N/A] vira None, lixo vira {}
    assert parse_nvidia_smi("[N/A], [N/A], 512, 4096")["util_pct"] is None
    assert parse_nvidia_smi("") == {}
    assert parse_nvidia_smi("(erro: nao achou)") == {}


def test_cpu_percent_por_delta():
    from gabriel_boost import cpu_percent
    assert cpu_percent((1000, 400), (2000, 700)) == 70.0
    assert cpu_percent((1000, 1000), (2000, 2000)) == 0.0
    assert cpu_percent(None, (2000, 700)) is None
    assert cpu_percent((1000, 400), (1000, 400)) is None


def test_dashboard_normaliza_hardware_sem_inventar():
    from gabriel_boost import normalize_pc_info
    raw = {
        "cpu": {"Name": "AMD Ryzen 7 5700X 8-Core Processor",
                "NumberOfCores": 8, "NumberOfLogicalProcessors": 16},
        # AdapterRAM no teto de 4 GB = overflow, não pode virar "4 GB"
        "gpu": {"Name": "NVIDIA GeForce RTX 4060 Ti",
                "DriverVersion": "32.0.16.1088", "AdapterRAM": 4293918720},
        "ram": [{"Capacity": 17179869184, "Speed": 3200,
                 "ConfiguredClockSpeed": 3200, "SMBIOSMemoryType": 26}] * 2,
        "os": {"Caption": "Microsoft Windows 11 Pro", "BuildNumber": "26300"},
        "board": {"Manufacturer": "Gigabyte Technology Co., Ltd.",
                  "Product": "B550M AORUS ELITE"},
        "disk": {"FriendlyName": "KINGSTON SNV3S1000G", "MediaType": "SSD",
                 "BusType": "NVMe", "Size": 1000204886016},
    }
    info = normalize_pc_info(raw, {"largura": 1920, "altura": 1080,
                                   "hz_atual": 360, "hz_maximo": 360},
                             "Cabo (Ethernet)")
    assert info["gpu_vram_gb"] is None
    assert info["ram_tipo"] == "DDR4" and info["ram_total_gb"] == 32
    assert info["disco_tipo"] == "NVMe" and info["disco_total_gb"] == 932
    # registro qwMemorySize (64 bits) é confiável
    raw["vram_bytes"] = 8589934592
    assert normalize_pc_info(raw)["gpu_vram_gb"] == 8
    # sem disco/tipo detectado: None, nunca chute
    vazio = normalize_pc_info({})
    assert vazio["disco_tipo"] is None and vazio["ram_tipo"] is None


def test_hardware_cards_e_uso():
    from gabriel_boost import hardware_cards, usage_cards, truncate_text
    info = {"cpu": "AMD Ryzen 7 5700X 8-Core Processor", "cpu_nucleos": 8,
            "cpu_threads": 16, "gpu": "NVIDIA GeForce RTX 4060 Ti",
            "gpu_driver": "32.0.16.1088", "gpu_vram_gb": 8,
            "ram_total_gb": 32, "ram_tipo": "DDR4",
            "ram_velocidade_mhz": 3200, "ram_nominal_mhz": 3200,
            "disco_modelo": "KINGSTON SNV3S1000G", "disco_tipo": "NVMe",
            "disco_total_gb": 932, "windows": "Microsoft Windows 11 Pro",
            "windows_build": "26300",
            "placa_mae": "Gigabyte Technology Co., Ltd. B550M AORUS ELITE",
            "monitor_largura": 1920, "monitor_altura": 1080,
            "monitor_hz": 360, "conexao": "Cabo (Ethernet)"}
    cards = {c["id"]: c for c in hardware_cards(info)}
    assert cards["cpu"]["valor"] == "AMD Ryzen 7 5700X"
    assert ("8 núcleos", "accent") in cards["cpu"]["chips"]
    assert cards["gpu"]["valor"] == "RTX 4060 Ti"
    assert ("8 GB VRAM", "accent") in cards["gpu"]["chips"]
    assert ("DDR4", "accent") in cards["memoria"]["chips"]
    assert ("NVMe", "accent") in cards["disco"]["chips"]
    assert cards["sistema"]["valor"] == "Windows 11 Pro"
    assert ("360 Hz", "accent") in cards["monitor"]["chips"]
    # sem dado: "—"
    assert all(c["valor"] == "—" for c in hardware_cards({}))
    uso = usage_cards({"cpu_pct": 12, "gpu_pct": None,
                       "memoria": {"pct": 55, "usado_gb": 17.6,
                                   "total_gb": 32},
                       "disco": {"pct": 47, "livre_gb": 493,
                                 "total_gb": 932}})
    assert [c["titulo"] for c in uso] == [
        "CPU", "GPU", "Memória", "Armazenamento"]
    assert uso[1]["pct"] is None  # sem nvidia-smi: "—", não inventa
    assert uso[2]["detalhe"] == "17.6 de 32 GB"
    assert truncate_text("KINGSTON SNV3S1000G", 10) == "KINGSTON…"
    assert truncate_text("RTX 4060 Ti", 20) == "RTX 4060 Ti"


def test_bios_vendor_e_guias():
    from gabriel_boost import bios_vendor, build_bios_checklist
    assert bios_vendor("Gigabyte Technology Co., Ltd. B550M") == "gigabyte"
    assert bios_vendor("ASUSTeK COMPUTER INC. ROG STRIX") == "asus"
    assert bios_vendor("Micro-Star International MAG B550") == "msi"
    assert bios_vendor("ASRock B550M") == "asrock"
    assert bios_vendor("Placa qualquer") == "generico"
    # guia do XMP muda com o fabricante
    base = {"ram_velocidade_mhz": 2133, "ram_nominal_mhz": 3200}
    giga = {i["id"]: i for i in build_bios_checklist(
        {**base, "fabricante": "gigabyte"})}
    asus = {i["id"]: i for i in build_bios_checklist(
        {**base, "fabricante": "asus"})}
    assert giga["xmp"]["status"] == "off"
    assert "Extreme Memory Profile" in giga["xmp"]["guia"]
    assert "D.O.C.P" in asus["xmp"]["guia"]


def test_bios_checklist_inferencias():
    from gabriel_boost import build_bios_checklist, normalize_bios_info
    raw = {"bios": {"SMBIOSBIOSVersion": "F18",
                    "ReleaseDate": "20250312000000.000000-180"},
           "board": {"Manufacturer": "Gigabyte Technology Co., Ltd.",
                     "Product": "B550M AORUS ELITE"},
           "cpu": {"VirtualizationFirmwareEnabled": False},
           "ram": [{"Speed": 3200, "ConfiguredClockSpeed": 3200}],
           "tpm": {"SpecVersion": "2.0, 0, 1.38",
                   "IsEnabled_InitialValue": True},
           "pe_firmware_type": 1, "secure_boot": None, "rebar": None}
    info = normalize_bios_info(raw)
    assert info["boot_mode"] == "Legacy/CSM" and info["bios_data"] == "2025-03-12"
    itens = {i["id"]: i for i in build_bios_checklist(info)}
    assert itens["boot_uefi"]["status"] == "off"
    assert "CSM Support" in itens["boot_uefi"]["guia"]
    assert itens["secure_boot"]["status"] == "unknown"
    assert itens["tpm"]["status"] == "ok"
    assert itens["xmp"]["status"] == "ok" and itens["xmp"]["guia"] == ""
    assert itens["virtualizacao"]["status"] == "off"
    assert itens["rebar"]["status"] == "unknown"
    assert itens["above4g"]["status"] == "unknown"
    assert itens["pbo"]["status"] == "unknown"
    # sem nenhum dado: tudo "?" ou info, nunca inventa ✓
    vazio = {i["id"]: i for i in build_bios_checklist(normalize_bios_info({}))}
    assert vazio["boot_uefi"]["status"] == "unknown"
    assert vazio["tpm"]["status"] == "unknown"


def test_rebar_parse_e_inferencia():
    from gabriel_boost import parse_nvidia_bar1, rebar_status
    texto = ("    BAR1 Memory Usage\n        Total : 8192 MiB\n"
             "        Used : 12 MiB\n        Free : 8180 MiB\n"
             "    FB Memory Usage\n        Total : 8192 MiB")
    assert parse_nvidia_bar1(texto)["bar1_total_mb"] == 8192.0
    assert parse_nvidia_bar1("")["bar1_total_mb"] is None
    assert rebar_status(8192, 8188) is True
    assert rebar_status(256, 8188) is False
    assert rebar_status(1024, 8188) is None
    assert rebar_status(None, 8188) is None


def test_novos_tweaks_registro_e_categorias():
    from gabriel_boost import STATIC_TWEAKS, TWEAK_CATEGORY
    ids = {t.id for t in STATIC_TWEAKS}
    for esperado in ("visual_fx_performance", "transparency_off",
                     "animations_off", "background_apps_off",
                     "delivery_optimization_off", "notifications_off",
                     "widgets_off", "copilot_off", "web_search_off",
                     "telemetry_min", "fast_startup_off",
                     "keyboard_repeat_fast", "sticky_filter_keys_off",
                     "power_throttling_off", "mpo_off", "vrr_on"):
        assert esperado in ids and esperado in TWEAK_CATEGORY
    # automático continua conservador: nada de estética/experimental novo
    from gabriel_boost import MAX_PERFORMANCE_TWEAK_IDS
    assert not (set(MAX_PERFORMANCE_TWEAK_IDS) & {
        "visual_fx_performance", "transparency_off", "animations_off",
        "telemetry_min", "mpo_off", "power_throttling_off"})


def test_inicializacao_startup_approved():
    from gabriel_boost import parse_startup_approved, startup_approved_bytes
    assert parse_startup_approved(None) is True
    assert parse_startup_approved(bytes([2, 0, 0, 0])) is True
    assert parse_startup_approved(bytes([3, 0, 0, 0])) is False
    assert startup_approved_bytes(True)[0] == 2
    assert startup_approved_bytes(False)[0] == 3
    assert len(startup_approved_bytes(True)) == 12


def test_dns_parse_e_comando():
    from gabriel_boost import build_dns_command, parse_dns_servers
    assert parse_dns_servers(
        [{"InterfaceAlias": "Ethernet", "ServerAddresses": ["1.1.1.1"]},
         {"InterfaceAlias": "Wi-Fi", "ServerAddresses": "8.8.8.8"}]) == {
        "Ethernet": ["1.1.1.1"], "Wi-Fi": ["8.8.8.8"]}
    assert "1.1.1.1" in build_dns_command("Ethernet", "cloudflare")
    assert "ResetServerAddresses" in build_dns_command("Ethernet",
                                                       "automatico")


def test_nagle_por_interface():
    from gabriel_boost import nagle_tweak
    tweak = nagle_tweak(["{AAAA}", "{BBBB}"])
    assert tweak.id == "nagle_off" and len(tweak.values) == 4
    assert tweak.needs_admin and tweak.needs_reboot
    assert "placebo" in tweak.evidence
    assert nagle_tweak([]) is None


def test_limpeza_scan_filtros_e_limpar(tmp_path):
    import os, time
    from gabriel_boost import cleanup_run, cleanup_scan, format_cleanup_scan
    temp = tmp_path / "temp"
    temp.mkdir()
    old = temp / "velho.tmp"
    old.write_bytes(b"x" * 2048)
    recent = temp / "recente.tmp"
    recent.write_bytes(b"y" * 1024)
    empty = temp / "vazia"
    empty.mkdir()
    now = time.time()
    os.utime(old, (now - 48 * 3600, now - 48 * 3600))
    os.utime(empty, (now - 48 * 3600, now - 48 * 3600))
    roots = {"temp_usuario": temp, "pastas_vazias": temp}
    scan = {c["id"]: c for c in cleanup_scan(roots, now=now)}
    # com roots, só as categorias pedidas (não varre o sistema real)
    assert set(scan) == {"temp_usuario", "pastas_vazias"}
    # recente (<24h) fica fora do scan e conta como pulado
    assert scan["temp_usuario"]["arquivos"] == 1
    assert scan["temp_usuario"]["bytes"] == 2048
    assert scan["temp_usuario"]["recentes_pulados"] == 1
    assert scan["pastas_vazias"]["arquivos"] == 1
    assert "Total analisado" in format_cleanup_scan(list(scan.values()))
    report = cleanup_run({"temp_usuario", "pastas_vazias"}, roots, now=now)
    assert report["arquivos"] == 2  # velho.tmp + pasta vazia
    assert report["mb_liberados"] == 0.0
    assert report["ignorados"] == 1  # o recente
    assert not old.exists() and recent.exists() and not empty.exists()


def test_limpeza_selecao_checkbox():
    from gabriel_boost import (cleanup_category_enabled,
                               cleanup_initial_selection,
                               cleanup_selection_totals,
                               cleanup_toggle_selection)
    scan = [
        {"id": "temp", "arquivos": 10, "mb": 100.0},
        {"id": "prefetch", "arquivos": 5, "mb": 20.0, "admin": True},
        {"id": "vazia", "arquivos": 0, "mb": 0.0},
        {"id": "lixeira", "arquivos": 3, "mb": 7.5},
    ]
    # sem elevação: admin e vazia fora da seleção inicial e desabilitadas
    selected = cleanup_initial_selection(scan, admin=False)
    assert selected == {"temp", "lixeira"}
    assert not cleanup_category_enabled(scan[1], admin=False)
    assert cleanup_category_enabled(scan[1], admin=True)
    assert not cleanup_category_enabled(scan[2], admin=True)
    # desmarcar e remarcar pelo clique (sem mutar o conjunto anterior)
    off = cleanup_toggle_selection(selected, scan[0], admin=False)
    assert off == {"lixeira"} and selected == {"temp", "lixeira"}
    assert cleanup_toggle_selection(off, scan[0], admin=False) == selected
    # categoria admin sem elevação nunca entra, mesmo clicando
    assert cleanup_toggle_selection(off, scan[1], admin=False) == off
    assert cleanup_toggle_selection(off, scan[2], admin=True) == off
    # com elevação, admin entra na seleção inicial
    assert cleanup_initial_selection(scan, admin=True) == {
        "temp", "prefetch", "lixeira"}
    # total acompanha só o marcado; nada marcado = LIMPAR sem alvo
    assert cleanup_selection_totals(scan, selected) == {
        "categorias": 2, "arquivos": 13, "mb": 107.5}
    assert cleanup_selection_totals(scan, set()) == {
        "categorias": 0, "arquivos": 0, "mb": 0.0}


def test_lol_config_com_backup(tmp_path):
    from gabriel_boost import (detect_lol_install, lol_setting_state,
                               set_lol_setting)
    config = tmp_path / "Config"
    config.mkdir()
    (config / "game.cfg").write_text("[General]\nWaitForVSync=1\n"
                                     "ShadowQuality=2\n", encoding="utf-8")
    (config / "LeagueClientSettings.yaml").write_text(
        "install:\n  LowSpecMode: false\n", encoding="utf-8")
    assert detect_lol_install([str(tmp_path)]) == tmp_path
    assert lol_setting_state(tmp_path, "lol_vsync_off") is False
    assert lol_setting_state(tmp_path, "lol_low_spec") is False
    # chave ausente = "?" e não edita
    assert lol_setting_state(tmp_path, "lol_close_client") is None
    assert "não encontrada" in set_lol_setting(tmp_path,
                                               "lol_close_client", True)
    msg = set_lol_setting(tmp_path, "lol_vsync_off", True)
    assert "Backup" in msg
    assert "WaitForVSync=0" in (config / "game.cfg").read_text(
        encoding="utf-8")
    assert (config / "game.cfg.bak").exists()
    assert lol_setting_state(tmp_path, "lol_vsync_off") is True


# ---------------------------------------------------------------------------
# v0.5.4 — atualizador robusto + banner de update na tela inicial
# Bug real (0.5.1 -> 0.5.3): o .bat antigo esperava 2s, copiava por
# cima do exe em uso (falha silenciosa) e relançava o exe antigo:
# duas instâncias abertas, ambas na versão velha.
# ---------------------------------------------------------------------------

def test_version_0_5_11():
    from gabriel_boost import VERSION, is_newer
    assert VERSION == "0.5.11"
    assert is_newer(VERSION, "0.5.10")


def test_limpeza_categoria_vazia_e_limpo_sem_checkbox():
    # v0.5.5: categoria com 0 arquivos não é "desmarcada travada" —
    # é "limpo" (selo verde, sem checkbox); Marcar tudo (= seleção
    # inicial) só marca categorias com conteúdo.
    from gabriel_boost import (cleanup_category_state,
                               cleanup_initial_selection,
                               cleanup_toggle_selection)
    scan = [
        {"id": "temp", "arquivos": 0, "mb": 0.0},
        {"id": "prefetch", "arquivos": 0, "mb": 0.0, "admin": True},
        {"id": "shaders", "arquivos": 17, "mb": 18.7},
        {"id": "logs", "arquivos": 59, "mb": 1.2, "admin": True},
    ]
    # vazia é "limpo" mesmo sendo admin e sem elevação
    assert cleanup_category_state(scan[0], admin=False) == "limpo"
    assert cleanup_category_state(scan[1], admin=False) == "limpo"
    assert cleanup_category_state(scan[1], admin=True) == "limpo"
    assert cleanup_category_state(scan[2], admin=False) == "marcavel"
    assert cleanup_category_state(scan[3], admin=False) == "admin"
    assert cleanup_category_state(scan[3], admin=True) == "marcavel"
    # Marcar tudo nunca inclui vazia; clicar numa vazia não muda nada
    assert cleanup_initial_selection(scan, admin=True) == {
        "shaders", "logs"}
    assert cleanup_initial_selection(scan, admin=False) == {"shaders"}
    assert cleanup_toggle_selection({"shaders"}, scan[0],
                                    admin=True) == {"shaders"}


def test_update_decision_banner_e_dispensar():
    from gabriel_boost import update_decision
    manifest = {"version": "0.5.4"}
    decision = update_decision(manifest, current="0.5.3")
    assert decision["atualizacao_disponivel"] is True
    assert decision["mostrar_banner"] is True
    # "Depois" dispensa só aquela versão
    dismissed = update_decision(manifest, current="0.5.3",
                                dismissed_version="0.5.4")
    assert dismissed["dispensada"] is True
    assert dismissed["mostrar_banner"] is False
    # versão seguinte volta a avisar
    nxt = update_decision({"version": "0.5.5"}, current="0.5.3",
                          dismissed_version="0.5.4")
    assert nxt["mostrar_banner"] is True
    # já atualizado / manifesto vazio: sem banner
    assert update_decision(manifest, current="0.5.4")["mostrar_banner"] is False
    assert update_decision({}, current="0.5.3")["mostrar_banner"] is False


def test_dismiss_update_version_persiste(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "preferences_file",
                        lambda: tmp_path / "preferencias.json")
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    assert gb.dismissed_update_version() == ""
    gb.dismiss_update_version("0.5.4")
    assert gb.dismissed_update_version() == "0.5.4"


def test_helper_script_espera_pid_e_cita_caminhos_com_espacos(tmp_path):
    from gabriel_boost import build_update_helper_script
    current = tmp_path / "Pasta Com Espaços" / "GSBoost.exe"
    new = tmp_path / "Pasta Com Espaços" / "GSBoost.exe.new"
    script = build_update_helper_script(
        current, new, pid=4242, log_path=tmp_path / "admin.log",
        failure_flag=tmp_path / "update-falhou.txt", version="0.5.4")
    # caminhos entre aspas simples do PowerShell, espaços seguros
    assert f"'{current}'" in script
    assert f"'{new}'" in script
    assert f"'{current}.bak'" in script
    # espera o PID encerrar (não um timeout cego de 2s)
    assert "Get-Process -Id $TargetPid" in script
    assert "$TargetPid = 4242" in script
    assert "AddSeconds(120)" in script
    # troca com retry, rollback e relançamento, tudo com log
    assert "Move-WithRetry $Current $Bak" in script
    assert "Move-WithRetry $New $Current" in script
    assert "Move-WithRetry $Bak $Current" in script  # restaura
    assert "Start-Process -FilePath $Current" in script
    assert "UPDATE_HELPER" in script
    # se o antigo não fechar, cancela sem abrir segunda instância
    assert "troca cancelada sem abrir segunda instancia" in script
    # aspas simples no caminho são escapadas dobrando
    tricky = build_update_helper_script(
        tmp_path / "d'Artagnan" / "GSBoost.exe", new, 1,
        tmp_path / "l.log", tmp_path / "f.txt")
    assert "d''Artagnan" in tricky


def test_perform_update_swap_simulado_em_tmp(tmp_path):
    from gabriel_boost import perform_update_swap
    current = tmp_path / "GSBoost.exe"
    new = tmp_path / "GSBoost.exe.new"
    current.write_bytes(b"versao-antiga")
    new.write_bytes(b"versao-nova")
    logs = []
    assert perform_update_swap(current, new, log=logs.append) is True
    assert current.read_bytes() == b"versao-nova"
    assert (tmp_path / "GSBoost.exe.bak").read_bytes() == b"versao-antiga"
    assert not new.exists()
    assert logs  # cada passo registrado


def test_perform_update_swap_restaura_bak_em_falha(tmp_path):
    from gabriel_boost import perform_update_swap
    current = tmp_path / "GSBoost.exe"
    missing_new = tmp_path / "GSBoost.exe.new"  # não existe: troca falha
    current.write_bytes(b"versao-antiga")
    assert perform_update_swap(current, missing_new) is False
    # versão anterior restaurada no lugar, nada perdido
    assert current.read_bytes() == b"versao-antiga"


def test_prepare_update_baixa_ao_lado_do_exe_e_confere_sha(
        tmp_path, monkeypatch):
    import hashlib
    import gabriel_boost as gb

    payload = b"exe-novo-de-teste"
    manifest = {"version": "9.9.9", "url": "https://x/GSBoost.exe",
                "sha256": hashlib.sha256(payload).hexdigest(),
                "notes": ""}
    monkeypatch.setattr(gb, "fetch_manifest", lambda url=None: manifest)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(gb, "IS_WINDOWS", True)

    class FakeResponse:
        headers = {"Content-Length": str(len(payload))}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _size):
            chunk, self._rest = getattr(self, "_rest", payload), b""
            return chunk

    monkeypatch.setattr(gb.urllib.request, "urlopen",
                        lambda req, timeout=0: FakeResponse())
    exe = tmp_path / "Pasta Com Espaços" / "GSBoost.exe"
    exe.parent.mkdir()
    exe.write_bytes(b"antigo")
    progress = []
    result = gb.prepare_update(
        progress_cb=lambda done, total: progress.append((done, total)),
        current_exe=exe, frozen=True)
    assert result["status"] == "ready"
    # baixou como GSBoost.exe.new ao lado do executável atual
    assert result["new_path"] == str(exe) + ".new"
    assert (tmp_path / "Pasta Com Espaços"
            / "GSBoost.exe.new").read_bytes() == payload
    assert progress and progress[-1] == (len(payload), len(payload))
    # exe atual intacto até o helper trocar
    assert exe.read_bytes() == b"antigo"


def test_prepare_update_recusa_sha_divergente(tmp_path, monkeypatch):
    import gabriel_boost as gb
    manifest = {"version": "9.9.9", "url": "https://x/GSBoost.exe",
                "sha256": "a" * 64, "notes": ""}
    monkeypatch.setattr(gb, "fetch_manifest", lambda url=None: manifest)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(gb, "IS_WINDOWS", True)

    class FakeResponse:
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def read(self, _size):
            chunk, self._rest = getattr(self, "_rest", b"outra-coisa"), b""
            return chunk

    monkeypatch.setattr(gb.urllib.request, "urlopen",
                        lambda req, timeout=0: FakeResponse())
    exe = tmp_path / "GSBoost.exe"
    exe.write_bytes(b"antigo")
    result = gb.prepare_update(current_exe=exe, frozen=True)
    assert result["status"] == "refused"
    assert not (tmp_path / "GSBoost.exe.new").exists()
    assert exe.read_bytes() == b"antigo"


def test_start_update_dispara_helper_e_status_applying(tmp_path,
                                                      monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "prepare_update", lambda **kw: {
        "status": "ready", "version": "0.5.4",
        "new_path": str(tmp_path / "GSBoost.exe.new"),
        "current_exe": str(tmp_path / "GSBoost.exe"),
        "message": "pronto"})
    launched = {}
    monkeypatch.setattr(
        gb, "launch_update_helper",
        lambda cur, new, version: launched.update(
            cur=str(cur), new=str(new), version=version))
    result = gb.start_update()
    assert result["status"] == "applying"
    assert launched["version"] == "0.5.4"
    assert launched["new"].endswith("GSBoost.exe.new")


def test_update_failure_flag_consumida_uma_vez(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "app_data_dir", lambda: tmp_path)
    assert gb.consume_update_failure() == ""
    gb.update_failure_flag().write_text("falhou assim", encoding="utf-8")
    assert gb.consume_update_failure() == "falhou assim"
    assert gb.consume_update_failure() == ""  # não repete o aviso


def test_aplicador_sem_powershell_e_sem_detached_process(tmp_path,
                                                          monkeypatch):
    # Bug real v0.5.4→0.5.5: helper .ps1 lançado com DETACHED_PROCESS
    # nunca executou (PowerShell 5.1 sem console sai antes do -File).
    # Agora o aplicador é o exe novo com --apply-update.
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "app_data_dir", lambda: tmp_path)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    launched = {}
    monkeypatch.setattr(gb, "popen_detached",
                        lambda cmd, cwd=None: launched.update(cmd=cmd))
    current = tmp_path / "Desktop" / "GSBoost.exe"
    current.parent.mkdir()
    current.write_bytes(b"antigo")
    new = tmp_path / "Desktop" / "GSBoost.exe.new"
    new.write_bytes(b"novo")
    updater = gb.launch_update_helper(current, new, "0.5.6", pid=4242)
    # copiou o exe novo como aplicador e disparou --apply-update
    assert updater.name == "GSBoost-updater-0.5.6.exe"
    assert updater.read_bytes() == b"novo"
    assert launched["cmd"] == [str(updater), "--apply-update",
                                str(current), str(new), "4242", "0.5.6"]
    # flags destacadas NUNCA incluem DETACHED_PROCESS (0x8)
    assert gb.detached_creationflags(True) & 0x00000008 == 0
    assert gb.detached_creationflags(False) & 0x00000008 == 0
    assert gb.detached_creationflags(True) & gb.CREATE_BREAKAWAY_FROM_JOB


def test_apply_update_troca_e_relanca(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "app_data_dir", lambda: tmp_path)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(gb, "wait_for_pid_exit", lambda pid: True)
    relaunched = []
    monkeypatch.setattr(gb, "relaunch_exe",
                        lambda exe: relaunched.append(str(exe)) or True)
    current = tmp_path / "GSBoost.exe"
    new = tmp_path / "GSBoost.exe.new"
    current.write_bytes(b"antigo")
    new.write_bytes(b"novo")
    assert gb.apply_update(current, new, pid=123, version="0.5.6") == 0
    assert current.read_bytes() == b"novo"
    assert relaunched == [str(current)]
    # cada passo no update.log
    log = (tmp_path / "update.log").read_text(encoding="utf-8")
    assert "aplicador iniciado" in log
    assert "novo executável no lugar" in log
    assert "swapped=True" in log


def test_apply_update_rollback_relanca_anterior_e_avisa(tmp_path,
                                                         monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setattr(gb, "app_data_dir", lambda: tmp_path)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(gb, "wait_for_pid_exit", lambda pid: True)
    relaunched = []
    monkeypatch.setattr(gb, "relaunch_exe",
                        lambda exe: relaunched.append(str(exe)) or True)
    current = tmp_path / "GSBoost.exe"
    current.write_bytes(b"antigo")
    missing_new = tmp_path / "GSBoost.exe.new"
    # swap com retries curtos no teste
    monkeypatch.setattr(gb, "perform_update_swap",
                        lambda c, n, log=None: False)
    assert gb.apply_update(current, missing_new, pid=123) == 1
    assert relaunched == [str(current)]  # relança mesmo em rollback
    assert gb.consume_update_failure()  # aviso para a próxima abertura


def test_move_with_retry_cobre_arquivo_travado(tmp_path):
    import gabriel_boost as gb
    src = tmp_path / "a.exe"
    dst = tmp_path / "b.exe"
    src.write_bytes(b"x")
    calls = {"n": 0}
    real_replace = type(src).replace

    def flaky_replace(self, target):
        calls["n"] += 1
        if calls["n"] < 3:
            raise PermissionError("travado pelo OneDrive")
        return real_replace(self, target)

    import pathlib
    orig = pathlib.Path.replace
    pathlib.Path.replace = flaky_replace
    try:
        assert gb.move_with_retry(src, dst, attempts=5,
                                  sleep=lambda s: None) is True
    finally:
        pathlib.Path.replace = orig
    assert dst.read_bytes() == b"x"
    assert calls["n"] == 3


def test_wait_for_pid_exit_timeout_e_sucesso():
    import gabriel_boost as gb
    states = iter([True, True, False])
    assert gb.wait_for_pid_exit(
        1, timeout=10, alive=lambda pid: next(states),
        sleep=lambda s: None, clock=lambda: 0.0) is True
    ticks = iter([0.0, 0.0, 5.0, 11.0])
    assert gb.wait_for_pid_exit(
        1, timeout=10, alive=lambda pid: True,
        sleep=lambda s: None, clock=lambda: next(ticks)) is False


def test_single_instance_fora_do_windows_libera():
    import gabriel_boost as gb
    if not gb.IS_WINDOWS:
        assert gb.acquire_single_instance() is True
        assert gb.focus_existing_window() is False


def test_nav_item_state_um_ativo_um_hover():
    from gabriel_boost import nav_item_state
    # só a página selecionada ativa, só o item sob o mouse em hover
    assert nav_item_state("Rede", "Visão geral", "Rede") == (False, True)
    assert nav_item_state("Visão geral", "Visão geral", "Rede") == (True, False)
    assert nav_item_state("BIOS", "Visão geral", "Rede") == (False, False)
    # mouse fora da sidebar: nenhum hover, ativo continua distinto
    assert nav_item_state("Visão geral", "Visão geral", None) == (True, False)
    assert nav_item_state("Rede", "Visão geral", None) == (False, False)
    # hover sobre o próprio ativo: ativo continua ativo
    assert nav_item_state("Rede", "Rede", "Rede") == (True, True)


def test_hover_name_at_posicao_do_mouse():
    from gabriel_boost import hover_name_at
    rects = {"Visão geral": (10, 100, 186, 142),
             "Benchmark": (10, 146, 186, 188),
             "Windows": (10, 192, 186, 234)}
    assert hover_name_at(rects, 50, 120) == "Visão geral"
    assert hover_name_at(rects, 50, 160) == "Benchmark"
    # passando rápido: entre itens (vão) e fora da sidebar = sem hover
    assert hover_name_at(rects, 50, 144) is None
    assert hover_name_at(rects, 300, 160) is None
    assert hover_name_at(rects, 50, 500) is None
    assert hover_name_at({}, 50, 120) is None


def test_wheel_scroll_units_windows_e_linux():
    from gabriel_boost import wheel_scroll_units
    # Windows: delta múltiplo de 120, positivo = para cima, 3 linhas/notch
    assert wheel_scroll_units(delta=120) == -3
    assert wheel_scroll_units(delta=-120) == 3
    assert wheel_scroll_units(delta=240) == -6
    assert wheel_scroll_units(delta=0) == 0
    # Linux: Button-4 sobe, Button-5 desce
    assert wheel_scroll_units(num=4) == -3
    assert wheel_scroll_units(num=5) == 3
    # trackpad: delta menor que um notch vira fração, não zero seco
    assert wheel_scroll_units(delta=40) == -1.0


def test_wheel_accumulate_trackpad_sem_perder_rolagem():
    from gabriel_boost import wheel_accumulate
    remainder, total = 0.0, 0
    for _ in range(3):  # 3 eventos de 40 = 1 notch = 3 linhas
        units, remainder = wheel_accumulate(remainder, delta=-40)
        total += units
    assert total == 3
    assert remainder == 0.0
    # delta bem fino acumula até virar linha inteira
    units, remainder = wheel_accumulate(0.0, delta=-20)
    assert units == 0 and remainder == 0.5
    units, remainder = wheel_accumulate(remainder, delta=-20)
    assert units == 1 and remainder == 0.0
    # inverter a direção consome o resto, sem salto
    units, remainder = wheel_accumulate(0.5, delta=120)
    assert units == -2 and remainder == -0.5
    # Linux já vem em notch inteiro
    assert wheel_accumulate(0.0, num=5) == (3, 0.0)
    assert wheel_accumulate(0.0, num=4) == (-3, 0.0)


def test_wheel_route_caixa_interna_pagina_e_modal():
    from gabriel_boost import wheel_route
    # caixa interna (log/cmd/lista) sob o ponteiro sempre ganha
    assert wheel_route(False, True, True, True) == "inner"
    # inclusive dentro de diálogo modal (lista de keys)
    assert wheel_route(True, True, False, True) == "inner"
    # mouse em qualquer região do conteúdo rola a página ativa
    assert wheel_route(False, False, True, True) == "page"
    # modal aberto: a página atrás NÃO rola
    assert wheel_route(True, False, True, True) is None
    # fora do conteúdo (sidebar/cabeçalho) não rola a página
    assert wheel_route(False, False, False, True) is None
    # página sem rolagem própria (Administrador) não rola
    assert wheel_route(False, False, True, False) is None


def test_scrollbar_thumb_geometry_e_arrastar():
    from gabriel_boost import (scrollbar_fraction_for_thumb_top,
                               scrollbar_thumb_geometry)
    # conteúdo cabe inteiro: barra some
    assert scrollbar_thumb_geometry(600, 0.0, 1.0)[2] is False
    assert scrollbar_thumb_geometry(600, 0.0, 0.9995)[2] is False
    # metade visível: thumb ~metade do trilho, no topo / no fim
    y1, y2, visible = scrollbar_thumb_geometry(600, 0.0, 0.5)
    assert visible and y1 == 2 and 290 < y2 - y1 < 310
    y1b, y2b, _ = scrollbar_thumb_geometry(600, 0.5, 1.0)
    assert y2b == 598 and y1b > y1
    # conteúdo enorme: thumb respeita o tamanho mínimo
    y1c, y2c, visible = scrollbar_thumb_geometry(600, 0.0, 0.01)
    assert visible and y2c - y1c == 36
    # arrastar: topo do trilho = 0, fim do curso = 1, meio ~0.5
    assert scrollbar_fraction_for_thumb_top(600, 298, 2) == 0.0
    assert scrollbar_fraction_for_thumb_top(600, 298, 300) == 1.0
    assert 0.49 < scrollbar_fraction_for_thumb_top(600, 298, 151) < 0.51
    # fora dos limites trava nas pontas
    assert scrollbar_fraction_for_thumb_top(600, 298, -50) == 0.0
    assert scrollbar_fraction_for_thumb_top(600, 298, 9999) == 1.0


def test_acessibilidade_flags_e_bits_do_atalho():
    from gabriel_boost import (STATIC_TWEAKS, accessibility_hotkey_off)
    tweak = next(t for t in STATIC_TWEAKS
                 if t.id == "sticky_filter_keys_off")
    # valores gravados: padrão do Windows (510/126/62) sem o bit
    # HOTKEYACTIVE (0x4), como REG_SZ
    assert [(rv.path.rsplit("\\", 1)[-1], rv.value, rv.reg_type)
            for rv in tweak.values] == [
        ("StickyKeys", "506", "SZ"),
        ("Keyboard Response", "122", "SZ"),
        ("ToggleKeys", "58", "SZ"),
    ]
    # detecção pelo bit, não por igualdade exata
    assert accessibility_hotkey_off("506") is True
    assert accessibility_hotkey_off("510") is False   # padrão: atalho ligado
    assert accessibility_hotkey_off(498) is True      # outros bits variando
    assert accessibility_hotkey_off("511") is False   # função+atalho ligados
    assert accessibility_hotkey_off(None) is False    # ausente = padrão ligado
    assert accessibility_hotkey_off("lixo") is False


def test_acessibilidade_plano_spi_broadcast():
    from gabriel_boost import (SPI_SETFILTERKEYS, SPI_SETSTICKYKEYS,
                               SPI_SETTOGGLEKEYS, accessibility_spi_plan)
    sticky = r"Control Panel\Accessibility\StickyKeys"
    kb = r"Control Panel\Accessibility\Keyboard Response"
    toggle = r"Control Panel\Accessibility\ToggleKeys"
    plan = accessibility_spi_plan(
        {sticky: "506", kb: "122", toggle: "58"},
        {"DelayBeforeAcceptance": "1000", "AutoRepeatDelay": "500",
         "AutoRepeatRate": "250", "BounceTime": "0"})
    assert plan == [
        (SPI_SETSTICKYKEYS, (506,)),
        (SPI_SETFILTERKEYS, (122, 1000, 500, 250, 0)),
        (SPI_SETTOGGLEKEYS, (58,)),
    ]
    # reversão apagando os valores: volta ao padrão do Windows (atalho on)
    plan_padrao = accessibility_spi_plan({}, {})
    assert plan_padrao[0] == (SPI_SETSTICKYKEYS, (510,))
    assert plan_padrao[1][1][0] == 126
    assert plan_padrao[2] == (SPI_SETTOGGLEKEYS, (62,))


def test_card_tweak_altura_dinamica_sem_sobrepor_chips():
    from gabriel_boost import tweak_card_layout, wrapped_line_count
    # 1 linha de título (~17px) + 1 de descrição (~15px): visual clássico
    um = tweak_card_layout(17, 15, chip_rows=1)
    assert um["chips_y"] == 58 and um["height"] == 90
    # descrição em 2 linhas (bug do Shift 5x): chips descem, card cresce
    dois = tweak_card_layout(17, 30, chip_rows=1)
    assert dois["chips_y"] >= dois["description_bottom"] + 7
    assert dois["height"] == dois["chips_y"] + 20 + 12
    assert dois["height"] > um["height"]
    # 3 linhas e título em 2 linhas: continua sem sobrepor
    tres = tweak_card_layout(34, 45, chip_rows=1)
    assert tres["description_y"] > um["description_y"]
    assert tres["chips_y"] >= tres["description_bottom"] + 7
    assert tres["height"] > dois["height"]
    # chips quebrando em 2 linhas também aumentam o card
    chips2 = tweak_card_layout(17, 15, chip_rows=2)
    assert chips2["height"] == um["height"] + 20 + 6
    # a descrição real do Shift 5x quebra em 2+ linhas nas larguras do app
    from gabriel_boost import STATIC_TWEAKS
    sticky = next(t for t in STATIC_TWEAKS
                  if t.id == "sticky_filter_keys_off")
    assert wrapped_line_count(sticky.description, 810) >= 2
    assert wrapped_line_count(sticky.description, 490) >= 2
    assert wrapped_line_count("curta", 810) == 1


def test_card_tweak_chips_quebram_linha():
    from gabriel_boost import chip_row_count
    assert chip_row_count([], 500) == 0
    assert chip_row_count([200, 60, 140], 500) == 1
    assert chip_row_count([200, 60, 140], 300) == 2
    assert chip_row_count([600], 300) == 1  # chip maior que a linha: 1 linha


def test_toggle_animacao_sempre_termina_no_estado_final():
    from gabriel_boost import (toggle_animation_step,
                               toggle_redraw_position,
                               toggle_target_position)
    assert toggle_target_position(True) == 1.0
    assert toggle_target_position(False) == 0.0
    # animando de qualquer posição, termina exatamente no alvo
    for start in (0.0, 0.35, 0.5, 0.9, 1.0):
        for target in (0.0, 1.0):
            pos, done, frames = start, False, 0
            while not done and frames < 40:
                pos, done = toggle_animation_step(pos, target)
                frames += 1
            assert done and pos == target
    # redesenho sem animação: assenta no estado real (cura o meio)
    assert toggle_redraw_position(0.5, True, None) == 1.0
    assert toggle_redraw_position(0.5, False, None) == 0.0
    # redesenho com animação velha rumo ao estado errado: assenta
    assert toggle_redraw_position(0.5, True, 0.0) == 1.0
    # redesenho com animação saudável rumo ao estado real: mantém
    assert toggle_redraw_position(0.5, True, 1.0) == 0.5
    assert toggle_redraw_position(0.5, False, 0.0) == 0.5


# ---------------------------------------------------------------------------
# Auditoria v0.5.7 — bugs de acumulação/duplicação parecidos com o do
# plano de energia (aplicar várias vezes não pode acumular lixo)
# ---------------------------------------------------------------------------

def test_log_com_teto_e_leitura_do_rabo(tmp_path, monkeypatch):
    import gabriel_boost as gb
    log = tmp_path / "admin.log"
    for i in range(200):
        gb._append_log_capped(log, f"linha {i} " + "x" * 40 + "\n",
                              max_bytes=1000)
    assert log.stat().st_size <= 1000
    text = log.read_text(encoding="utf-8")
    assert "linha 199" in text and "linha 0 " not in text
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    gb.log_file().write_text("velha\n" * 5000 + "ultima\n",
                             encoding="utf-8")
    assert gb.read_admin_log(max_lines=1) == "ultima"


def test_valores_compostos_preservam_vizinhos():
    import gabriel_boost as gb
    atual = "GpuPreference=1;AutoHDREnable=1;GpuPreference=0;"
    assert gb.merge_semicolon_setting(atual, "GpuPreference", "2") == \
        "GpuPreference=2;AutoHDREnable=1;"
    assert gb.remove_semicolon_setting(atual, "GpuPreference") == \
        "AutoHDREnable=1;"
    assert gb.remove_semicolon_setting("VRROptimizeEnable=1;",
                                       "VRROptimizeEnable") is None
    layers = "~ RUNASADMIN"
    merged = gb.merge_layers_flag(layers, gb.FULLSCREEN_FLAG)
    assert merged == "~ RUNASADMIN DISABLEDXMAXIMIZEDWINDOWEDMODE"
    assert gb.merge_layers_flag(merged, gb.FULLSCREEN_FLAG) == merged
    assert gb.remove_layers_flag(merged, gb.FULLSCREEN_FLAG) == \
        "~ RUNASADMIN"
    assert gb.remove_layers_flag("~ DISABLEDXMAXIMIZEDWINDOWEDMODE",
                                 gb.FULLSCREEN_FLAG) is None
    # sticky: limpa só o bit do atalho, preserva os outros
    rv = gb.RegValue("HKCU", r"Control Panel\Accessibility\StickyKeys",
                     "Flags", "506", "SZ")
    assert gb.effective_tweak_value(
        "sticky_filter_keys_off", rv, str(510 | 0x20)) == str(506 | 0x20)


def test_alto_desempenho_nao_e_desempenho_maximo():
    import gabriel_boost as gb
    assert not gb.is_ultimate_performance_output(
        "GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c (Alto desempenho)")
    assert gb.is_ultimate_performance_output(
        "GUID: aaaa (Desempenho Máximo)")


def _fake_reg(monkeypatch, gb, store):
    monkeypatch.setattr(gb, "IS_WINDOWS", True)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(
        gb, "reg_read",
        lambda rv: store.get(gb.backup_key(rv)))
    monkeypatch.setattr(
        gb, "reg_write",
        lambda rv, value: store.__setitem__(gb.backup_key(rv), value))


def test_apply_ja_aplicado_nao_grava_nem_registra_original(
        tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    tweak = next(t for t in gb.STATIC_TWEAKS if t.id == "vrr_on")
    store = {gb.backup_key(tweak.values[0]):
             "AutoHDREnable=1;VRROptimizeEnable=1;"}
    _fake_reg(monkeypatch, gb, store)
    monkeypatch.setattr(gb, "all_tweaks", lambda: [tweak])
    lines = gb.apply_tweaks({"vrr_on"}, include_power_plan=False)
    assert lines == []  # nada mudou, nada gravado
    assert gb.load_backup() == {}
    # desligar remove só o VRR, preserva o vizinho
    gb.set_tweak("vrr_on", False)
    assert store[gb.backup_key(tweak.values[0])] == "AutoHDREnable=1;"


def test_restore_cobre_dinamico_dns_startup_e_plano_sumido(
        tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    store, commands = {}, []
    _fake_reg(monkeypatch, gb, store)
    monkeypatch.setattr(gb, "all_tweaks", lambda: [])

    def fake_run(cmd, timeout=30):
        commands.append(cmd)
        if cmd == ["powercfg", "/list"]:
            return ("GUID do Esquema de Energia: "
                    "381b4222-f694-41f0-9685-ff5bb260df2e  (Equilibrado) *")
        return ""

    monkeypatch.setattr(gb, "run", fake_run)
    aprovado = bytes([3, 0, 0, 0]) + (123456789).to_bytes(8, "little")
    gb.save_backup({
        "criado_em": "2026-12-17 00:00:00",
        # jogo antigo que não está mais nos tweaks dinâmicos
        r"HKCU\Software\Microsoft\DirectX\UserGpuPreferences\C:\Old.exe":
            None,
        "dns_anterior": {"Ethernet": ["192.168.0.1"], "Wi-Fi": []},
        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer"
        r"\StartupApproved\Run\AppX":
            gb.encode_backup_value(aprovado),
        "power_scheme_guid": "aaaaaaaa-1111-2222-3333-444444444444",
    })
    lines = gb.restore_all()
    assert any("não existe mais" in line for line in lines)
    assert ["powercfg", "/setactive", gb.BALANCED_GUID] in commands
    assert store[r"HKCU\Software\Microsoft\Windows\CurrentVersion"
                 r"\Explorer\StartupApproved\Run\AppX"] == aprovado
    ps = [c[-1] for c in commands if c[0] == "powershell"]
    assert any("-ServerAddresses '192.168.0.1'" in c for c in ps)
    assert any("-ResetServerAddresses" in c for c in ps)
    # revertido sai do backup (só sobra o criado_em)
    assert set(gb.load_backup()) == {"criado_em"}


def test_startup_backup_guarda_bytes_reais(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    aprovado = bytes([3, 0, 0, 0]) + (999).to_bytes(8, "little")
    store = {}
    _fake_reg(monkeypatch, gb, store)
    monkeypatch.setattr(gb, "reg_read", lambda rv: aprovado)
    escritos = {}

    class FakeWinreg:
        REG_BINARY = 3

        @staticmethod
        def CreateKey(hive, path):
            import contextlib
            return contextlib.nullcontext(object())

        @staticmethod
        def SetValueEx(key, name, reserved, reg_type, value):
            escritos[name] = value

    monkeypatch.setattr(gb, "winreg", FakeWinreg)
    entry = {"nome": "AppX", "origem": "HKCU Run", "hive": "HKCU",
             "approved_path": r"Software\Microsoft\Windows"
                              r"\CurrentVersion\Explorer"
                              r"\StartupApproved\Run"}
    gb.set_startup_enabled(entry, True)
    backup = gb.load_backup()
    (valor,) = [v for k, v in backup.items() if k != "criado_em"]
    assert gb.decode_backup_value(valor) == aprovado
    assert escritos["AppX"][0] == 2


def test_dns_automatico_limpa_backup_anterior(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(gb, "IS_WINDOWS", True)
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    monkeypatch.setattr(gb, "dns_status",
                        lambda: {"Ethernet": ["1.1.1.1"]})
    monkeypatch.setattr(gb, "run", lambda cmd, timeout=30: "")
    gb.save_backup({"dns_anterior": {"Ethernet": ["192.168.0.1"]}})
    gb.set_dns("Ethernet", "automatico")
    assert "dns_anterior" not in gb.load_backup()
    assert gb.build_dns_restore_command("Eth'ernet", ["8.8.8.8"]) == \
        ("Set-DnsClientServerAddress -InterfaceAlias 'Eth''ernet' "
         "-ServerAddresses '8.8.8.8'")


def test_trocar_de_jogo_limpa_ajustes_do_anterior(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    store = {}
    _fake_reg(monkeypatch, gb, store)
    antigo, novo = r"C:\Jogos\Antigo.exe", r"C:\Jogos\Novo.exe"
    gpu_key = ("HKCU\\Software\\Microsoft\\DirectX\\UserGpuPreferences\\"
               + antigo)
    layers_key = ("HKCU\\Software\\Microsoft\\Windows NT\\CurrentVersion"
                  "\\AppCompatFlags\\Layers\\" + antigo)
    store[gpu_key] = "GpuPreference=2;AutoHDREnable=1;"
    store[layers_key] = "~ RUNASADMIN DISABLEDXMAXIMIZEDWINDOWEDMODE"
    gb.save_selected_game_exe(antigo)
    gb.save_selected_game_exe(novo)
    assert store[gpu_key] == "AutoHDREnable=1;"
    assert store[layers_key] == "~ RUNASADMIN"


def test_nagle_sem_guid_repetido():
    import gabriel_boost as gb
    tweak = gb.nagle_tweak(["{AAAA}", "{AAAA}", "{BBBB}"])
    assert len(tweak.values) == 4


def test_limpeza_sem_duplicar_nem_seguir_link(tmp_path):
    import os, time
    import gabriel_boost as gb
    temp = tmp_path / "temp"
    temp.mkdir()
    fora = tmp_path / "fora.txt"
    fora.write_bytes(b"x" * 10)
    velho = temp / "velho.tmp"
    velho.write_bytes(b"y" * 10)
    link = temp / "link.tmp"
    try:
        link.symlink_to(fora)
    except OSError:
        link = None
    agora = time.time()
    for f in (fora, velho):
        os.utime(f, (agora - 90000, agora - 90000))
    category = {"id": "temp_usuario", "paths": [temp, temp],
                "min_age_hours": 24}
    files, _skipped = gb._category_files(category, agora)
    assert files == [velho]  # duplicado conta 1x, link fica fora


def test_lol_preserva_bytes_e_chave_duplicada(tmp_path):
    import gabriel_boost as gb
    config = tmp_path / "Config"
    config.mkdir()
    (config / "game.cfg").write_bytes(
        b"[General]\nWaitForVSync=1\nNome=Jos\xe9\nWaitForVSync=1\n")
    gb.set_lol_setting(tmp_path, "lol_vsync_off", True)
    data = (config / "game.cfg").read_bytes()
    assert b"Jos\xe9" in data
    assert data.count(b"WaitForVSync=0") == 2
    assert b"WaitForVSync=1" not in data


def test_mesma_key_nao_renova_validade(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setenv("GSBOOST_SECRET", SECRET_TESTE)
    key = gb.generate_key("cliente", 7, secret=SECRET_TESTE,
                          now=1_700_000_000)
    gb.activate_key(key, now=1_700_000_000)
    # reativar a mesma key 3 dias depois não volta para 7 dias
    status = gb.activate_key(key, now=1_700_000_000 + 3 * 86400)
    assert status["dias_restantes"] == 4
    # key nova, sim, começa a contagem dela
    outra = gb.generate_key("cliente", 7, secret=SECRET_TESTE,
                            now=1_700_000_000)
    status = gb.activate_key(outra, now=1_700_000_000 + 3 * 86400)
    assert status["dias_restantes"] == 7


def test_excluir_key_remove_um_item_so(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(gb, "log_event", lambda *a, **k: None)
    gb._save_generated_keys_history(
        [{"id": "abc", "key": "K1"}, {"id": "abc", "key": "K2"}])
    assert gb.delete_generated_key("abc") is True
    assert [i["key"] for i in gb.generated_keys_history()] == ["K2"]


def test_poda_de_artefatos_do_atualizador(tmp_path):
    import gabriel_boost as gb
    for nome in ("GSBoost-updater-0.5.5.exe", "GSBoost-updater-0.5.6.exe",
                 "GSBoost-0.5.5.exe", "outro.txt"):
        (tmp_path / nome).write_bytes(b"x")
    keep = tmp_path / "GSBoost-updater-0.5.6.exe"
    assert gb.prune_update_artifacts(tmp_path, keep=keep) == 2
    assert keep.exists() and (tmp_path / "outro.txt").exists()


def test_poda_de_toggles_destruidos():
    import gabriel_boost as gb

    class FakeCanvas:
        def __init__(self, alive):
            self._alive = alive

        def winfo_exists(self):
            return self._alive

    class FakeToggle:
        def __init__(self, alive):
            self.canvas = FakeCanvas(alive)

    vivo, morto = FakeToggle(True), FakeToggle(False)
    toggles = {"fullscreen_opt_off": [morto, vivo]}
    gb.prune_dead_toggles(toggles)
    assert toggles["fullscreen_opt_off"] == [vivo]


def test_preferencias_update_preserva_chaves(tmp_path, monkeypatch):
    import gabriel_boost as gb
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    gb.update_preferences(lambda d: d.__setitem__("tema", "white"))
    gb.update_preferences(lambda d: d.__setitem__("jogo_exe", "C:\\x.exe"))
    prefs = gb._load_preferences()
    assert prefs == {"tema": "white", "jogo_exe": "C:\\x.exe"}
    gb._GS_IMAGE_REFS.append(object())
    gb._clear_image_refs()
    assert gb._GS_IMAGE_REFS == []
