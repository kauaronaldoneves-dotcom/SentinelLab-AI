from datetime import datetime, timedelta, timezone

from sentinel import (
    calcular_contexto_temporal,
    classificar_ip,
    construir_mapeamento_mitre,
    detectar_falhas_em_intervalo,
    detectar_tentativas_distribuidas_por_ip,
)


def criar_evento(minuto, usuario="admin", ip="203.0.113.8", status="FAILED"):
    instante = datetime(2026, 12, 5, 10, tzinfo=timezone.utc) + timedelta(minutes=minuto)
    return {
        "timestamp": instante,
        "hora": instante.strftime("%H:%M"),
        "usuario": usuario,
        "status": status,
        "ip_origem": ip,
        "host": "auth-server",
        "tipo_evento": "AUTHENTICATION",
    }


def test_classifica_enderecos_ip_reais_por_familia():
    assert classificar_ip("8.8.8.8") == "PUBLICO"
    assert classificar_ip("10.0.0.8") == "PRIVADO"
    assert classificar_ip("127.0.0.1") == "LOOPBACK"
    assert classificar_ip("0.0.0.0") == "NAO ESPECIFICADO"
    assert classificar_ip("169.254.10.20") == "LINK-LOCAL"
    assert classificar_ip("203.0.113.8") == "RESERVADO"
    assert classificar_ip("224.0.0.1") == "MULTICAST"
    assert classificar_ip(None) == "AUSENTE"
    assert classificar_ip("texto-invalido") == "INVALIDO"


def test_calcula_contexto_temporal_e_taxa_sem_divisao_por_zero():
    instantes = [
        datetime(2026, 12, 5, 10, minuto, tzinfo=timezone.utc)
        for minuto in (0, 1, 3)
    ]

    contexto = calcular_contexto_temporal(instantes)

    assert contexto["primeira_tentativa"] == "2026-12-05T10:00:00+00:00"
    assert contexto["ultima_tentativa"] == "2026-12-05T10:03:00+00:00"
    assert contexto["duracao_segundos"] == 180
    assert contexto["duracao_texto"] == "3m"
    assert contexto["intervalo_medio_segundos"] == 90.0
    assert contexto["eventos_relacionados"] == 3
    assert contexto["taxa_eventos_por_minuto"] == 1.0

    instante_unico = [datetime(2026, 12, 5, 10, 0, tzinfo=timezone.utc)]
    contexto_unico = calcular_contexto_temporal(instante_unico)
    assert contexto_unico["taxa_eventos_por_minuto"] == 0.0
    assert contexto_unico["intervalo_medio_segundos"] is None


def test_alerta_individual_recebe_enriquecimento_mitre_e_ip():
    eventos = [
        criar_evento(0),
        criar_evento(1),
        criar_evento(2),
        criar_evento(3),
        criar_evento(4),
    ]

    alerta = detectar_falhas_em_intervalo(eventos)["AUTH-001:admin"]

    assert alerta["primeira_tentativa"] == "2026-12-05T10:00:00+00:00"
    assert alerta["ultima_tentativa"] == "2026-12-05T10:04:00+00:00"
    assert alerta["duracao_segundos"] == 240
    assert alerta["duracao_texto"] == "4m"
    assert alerta["intervalo_medio_segundos"] == 60.0
    assert alerta["eventos_relacionados"] == 5
    assert alerta["taxa_eventos_por_minuto"] == 1.25
    assert alerta["classificacao_ip"] == "RESERVADO"
    assert alerta["mitre_tecnica"] == "T1110"
    assert alerta["mitre_subtecnica"] == "T1110.001"


def test_alerta_distribuido_recebe_mapeamento_password_spraying():
    eventos = [
        criar_evento(0, "ana", "198.51.100.77"),
        criar_evento(1, "bia", "198.51.100.77"),
        criar_evento(2, "caio", "198.51.100.77"),
        criar_evento(3, "dan", "198.51.100.77"),
        criar_evento(4, "eva", "198.51.100.77"),
    ]

    alerta = detectar_tentativas_distribuidas_por_ip(eventos)["AUTH-002:198.51.100.77"]

    assert alerta["tentativas"] == 5
    assert alerta["eventos_relacionados"] == 5
    assert alerta["classificacao_ip"] == "RESERVADO"
    assert alerta["metadados_ip"]["versao"] == 4
    assert alerta["mitre_subtecnica"] == "T1110.003"
    assert "Password Spraying" in alerta["mitre_justificativa"]
    assert alerta["mitre_confianca"] == "MEDIA"


def test_subtecnica_nao_e_atribuida_sem_distribuicao_evidenciada():
    mapeamento = construir_mapeamento_mitre("AUTH-002", {
        "usuarios": ["ana", "bia", "caio"],
        "tentativas": 5,
        "duracao_segundos": 600,
        "contagens_usuario": {"ana": 3, "bia": 1, "caio": 1},
    })

    assert mapeamento["mitre_tecnica"] == "T1110"
    assert mapeamento["mitre_subtecnica"] is None
    assert mapeamento["mitre_confianca"] == "BAIXA"
