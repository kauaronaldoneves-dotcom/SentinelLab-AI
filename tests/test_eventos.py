from datetime import datetime, timedelta, timezone

from sentinel import (
    analisar_atividade_usuario,
    analisar_falhas_por_usuario,
    carregar_eventos,
    detectar_falhas_em_intervalo,
)


def criar_evento(minuto, usuario, status="FAILED"):
    instante = datetime(2026, 12, 5, 10, tzinfo=timezone.utc) + timedelta(
        minutes=minuto
    )
    return {
        "timestamp": instante,
        "hora": instante.strftime("%H:%M"),
        "usuario": usuario,
        "status": status,
        "ip_origem": "203.0.113.8",
        "host": "auth-server",
        "tipo_evento": "AUTHENTICATION",
    }


def test_carrega_formatos_antigo_e_enriquecido(tmp_path):
    caminho = tmp_path / "eventos.log"
    caminho.write_text(
        "09:15|maria|FAILED\n"
        "2026-12-05T10:00:00Z|joao|SUCCESS|198.51.100.10|host-1|LOGIN\n",
        encoding="utf-8",
    )

    eventos = carregar_eventos(caminho)

    assert len(eventos) == 2
    assert eventos[0]["usuario"] == "maria"
    assert eventos[0]["ip_origem"] is None
    assert eventos[1]["ip_origem"] == "198.51.100.10"
    assert eventos[1]["tipo_evento"] == "LOGIN"


def test_descarta_linhas_invalidas_sem_interromper_leitura(tmp_path, capsys):
    caminho = tmp_path / "eventos.log"
    caminho.write_text(
        "\n"
        "linha-invalida\n"
        "data-invalida|ana|FAILED|203.0.113.1|host|LOGIN\n"
        "2026-12-05T10:00:00Z|ana|FAILED|ip-invalido|host|LOGIN\n"
        "2026-12-05T10:00:00Z|ana|UNKNOWN|203.0.113.1|host|LOGIN\n"
        "2026-12-05T10:00:00Z||FAILED|203.0.113.1|host|LOGIN\n"
        "09:15|maria|FAILED\n",
        encoding="utf-8",
    )

    eventos = carregar_eventos(caminho)

    assert len(eventos) == 1
    assert eventos[0]["usuario"] == "maria"
    mensagens = capsys.readouterr().out
    assert "Linha 2 ignorada" in mensagens
    assert "IP invalido" in mensagens
    assert "status invalido" in mensagens
    assert "campo vazio" in mensagens


def test_analisa_falhas_e_atividade_por_usuario():
    eventos = [
        criar_evento(0, "maria", "FAILED"),
        criar_evento(1, "maria", "SUCCESS"),
        criar_evento(2, "joao", "FAILED"),
    ]

    assert analisar_falhas_por_usuario(eventos) == {"maria": 1, "joao": 1}
    assert analisar_atividade_usuario(eventos) == {
        "maria": {"SUCCESS": 1, "FAILED": 1},
        "joao": {"SUCCESS": 0, "FAILED": 1},
    }


def test_detecta_tres_falhas_dentro_da_janela():
    eventos = [criar_evento(0, "maria"), criar_evento(2, "maria"), criar_evento(5, "maria")]

    alertas = detectar_falhas_em_intervalo(eventos)

    assert alertas["AUTH-001:maria"]["tentativas"] == 3
    assert alertas["AUTH-001:maria"]["data"] == "2026-12-05"


def test_nao_detecta_falhas_fora_da_janela():
    eventos = [criar_evento(0, "maria"), criar_evento(6, "maria"), criar_evento(12, "maria")]

    assert detectar_falhas_em_intervalo(eventos) == {}