
from sentinel import (
    analisar_eventos,
    classificar_evento,
    detectar_falhas_em_intervalo,
    detectar_tentativas_distribuidas_por_ip,
)


def criar_evento(minuto, usuario, ip="203.0.113.8", status="FAILED"):
    from datetime import datetime, timedelta, timezone

    instante = datetime(2026, 12, 5, 10, tzinfo=timezone.utc) + timedelta(
        minutes=minuto
    )
    return {
        "timestamp": instante,
        "hora": instante.strftime("%H:%M"),
        "usuario": usuario,
        "status": status,
        "ip_origem": ip,
        "host": "auth-server",
        "tipo_evento": "AUTHENTICATION",
    }


def test_classifica_sem_alerta_abaixo_de_cinco():
    assert classificar_evento(4) == "SEM ALERTA"


def test_classifica_atencao_no_limite_de_cinco():
    assert classificar_evento(5) == "ATENCAO"


def test_classifica_alta_prioridade_no_limite_de_dez():
    assert classificar_evento(10) == "ALTA PRIORIDADE"


def test_conta_falhas_de_autenticacao():
    eventos = [
        criar_evento(0, "maria", status="FAILED"),
        criar_evento(1, "maria", status="SUCCESS"),
        criar_evento(2, "joao", status="FAILED"),
    ]

    assert analisar_eventos(eventos) == 2


def test_detecta_tres_falhas_da_mesma_conta_em_cinco_minutos():
    eventos = [criar_evento(0, "maria"), criar_evento(2, "maria"), criar_evento(5, "maria")]

    alertas = detectar_falhas_em_intervalo(eventos)

    alerta = alertas["AUTH-001:maria"]
    assert alerta["tentativas"] == 3
    assert alerta["severidade"] == "MEDIA"


def test_nao_detecta_falhas_individuais_espacadas():
    eventos = [criar_evento(0, "maria"), criar_evento(6, "maria"), criar_evento(12, "maria")]

    assert detectar_falhas_em_intervalo(eventos) == {}


def test_detecta_falhas_distribuidas_quando_atinge_limites():
    eventos = [
        criar_evento(0, "ana"),
        criar_evento(1, "bia"),
        criar_evento(2, "caio"),
        criar_evento(3, "ana"),
        criar_evento(4, "bia"),
    ]

    alertas = detectar_tentativas_distribuidas_por_ip(eventos)

    alerta = alertas["AUTH-002:203.0.113.8"]
    assert alerta["tentativas"] == 5
    assert alerta["usuarios"] == ["ana", "bia", "caio"]


def test_nao_detecta_falhas_distribuidas_abaixo_dos_limites():
    eventos = [criar_evento(0, "ana"), criar_evento(1, "bia"), criar_evento(2, "caio")]

    assert detectar_tentativas_distribuidas_por_ip(eventos) == {}