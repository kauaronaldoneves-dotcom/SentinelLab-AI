import json
from types import SimpleNamespace

import ai_analyst


def _configurar_groq(monkeypatch, content="Resposta SOC", erro=None):
    monkeypatch.setenv("GROQ_API_KEY", "chave-de-teste")
    chamadas = []

    def create(**argumentos):
        chamadas.append(argumentos)
        if erro:
            raise RuntimeError(erro)
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(content=content)
                )
            ] if content is not INVALID_RESPONSE else []
        )

    cliente = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    monkeypatch.setattr(ai_analyst, "Groq", lambda api_key: cliente)
    return chamadas


INVALID_RESPONSE = object()


def _contexto_da_chamada(chamada):
    conteudo = chamada["messages"][1]["content"]
    inicio = conteudo.index("<sentinellab_context>") + len("<sentinellab_context>")
    fim = conteudo.index("</sentinellab_context>")
    return json.loads(conteudo[inicio:fim])


def test_retorna_orientacao_quando_chave_esta_ausente(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    resultado = ai_analyst.analisar_alerta_com_ia({"id": "AUTH-001"})

    assert "GROQ_API_KEY" in resultado
    assert "GROQ_API_KEY=..." in resultado
    assert ".env" in resultado


def test_envia_alerta_ao_modelo_e_retorna_parecer(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "chave-de-teste")
    chamada = {}

    def gerar_conteudo(**argumentos):
        chamada.update(argumentos)
        mensagem = SimpleNamespace(
            content="## Resumo do Incidente\nAtividade suspeita."
        )
        return SimpleNamespace(choices=[SimpleNamespace(message=mensagem)])

    cliente = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=gerar_conteudo)
    ))
    monkeypatch.setattr(
        ai_analyst,
        "Groq",
        lambda api_key: cliente,
    )

    resultado = ai_analyst.analisar_alerta_com_ia({"id": "AUTH-001", "tentativas": 3})

    assert "Atividade suspeita" in resultado
    assert chamada["model"] == "llama-3.3-70b-versatile"
    assert "AUTH-001" in chamada["messages"][1]["content"]
    assert "## Avaliação de Falso Positivo" in chamada["messages"][0]["content"]
    assert "## Ações Imediatas de Contenção" in chamada["messages"][0]["content"]


def test_trata_erro_da_api_sem_propagar_excecao(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "chave-de-teste")

    def falhar_requisicao(**argumentos):
        raise RuntimeError("falha simulada de requisicao")

    cliente = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=falhar_requisicao)
    ))
    monkeypatch.setattr(ai_analyst, "Groq", lambda api_key: cliente)

    resultado = ai_analyst.analisar_alerta_com_ia({"id": "AUTH-002"})

    assert "Falha na API Groq" in resultado
    assert "falha simulada de requisicao" in resultado
    assert "llama-3.3-70b-versatile" in resultado
    assert "llama-3.1-8b-instant" in resultado
    assert "openai/gpt-oss-20b" in resultado


def test_usa_modelo_fallback_quando_principal_falha(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "chave-de-teste")
    modelos_usados = []

    def gerar_conteudo(**argumentos):
        modelos_usados.append(argumentos["model"])
        if argumentos["model"] != ai_analyst.AVAILABLE_FALLBACK_MODEL_NAME:
            raise RuntimeError("modelo indisponivel")
        return SimpleNamespace(choices=[SimpleNamespace(
            message=SimpleNamespace(content="Parecer produzido pelo fallback")
        )])

    cliente = SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=gerar_conteudo)
    ))
    monkeypatch.setattr(ai_analyst, "Groq", lambda api_key: cliente)

    resultado = ai_analyst.analisar_alerta_com_ia({"id": "AUTH-001"})

    assert resultado == "Parecer produzido pelo fallback"
    assert modelos_usados == [
        "llama-3.3-70b-versatile",
        "llama-3.1-8b-instant",
        "openai/gpt-oss-20b",
    ]


def test_remove_chave_de_erro_de_inicializacao(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "segredo-de-teste")

    def falhar_inicializacao(api_key):
        raise RuntimeError(f"erro contendo credencial {api_key}")

    monkeypatch.setattr(ai_analyst, "Groq", falhar_inicializacao)

    resultado = ai_analyst.analisar_alerta_com_ia({"id": "AUTH-001"})

    assert "erro contendo credencial" in resultado
    assert "segredo-de-teste" not in resultado
    assert "[CHAVE REDIGIDA]" in resultado


def test_correlacao_reune_somente_eventos_deterministicamente_associados():
    alerta = {
        "id": "AUTH-001",
        "usuario": "admin",
        "ip_origem": "203.0.113.8",
        "inicio": "2026-12-05T10:00:00+00:00",
        "fim": "2026-12-05T10:04:00+00:00",
    }
    eventos = [
        {"timestamp": "2026-12-05T10:01:00+00:00", "usuario": "admin", "ip_origem": "203.0.113.8", "status": "FAILED", "tipo_evento": "AUTHENTICATION"},
        {"timestamp": "2026-12-05T10:02:00+00:00", "usuario": "maria", "ip_origem": "198.51.100.20", "status": "SUCCESS", "tipo_evento": "AUTHENTICATION"},
        {"timestamp": "2026-12-05T11:00:00+00:00", "usuario": "admin", "ip_origem": "198.51.100.20", "status": "FAILED", "tipo_evento": "AUTHENTICATION"},
    ]

    correlacao = ai_analyst.correlacionar_eventos(alerta, eventos)

    assert len(correlacao["eventos"]) == 2
    assert correlacao["eventos"][0]["usuario"] == "admin"
    assert "mesmo_usuario" in correlacao["eventos"][1]["criterios_correlacao"]
    assert "proximidade_temporal" not in correlacao["eventos"][1]["criterios_correlacao"]
    assert correlacao["eventos"][1]["tipo_relacionamento"] == "EVIDENCIA_DIRETA"


def test_prepara_contexto_investigativo_com_entidades_do_alerta():
    alerta = {"id": "AUTH-001", "usuario": "admin", "tentativas": 3}
    eventos = [
        {"timestamp": "2026-12-05T10:00:00+00:00", "usuario": "admin", "ip_origem": "203.0.113.8", "status": "FAILED", "tipo_evento": "AUTHENTICATION"}
    ]

    contexto = ai_analyst.preparar_contexto_investigativo(alerta, eventos)

    assert "alerta" in contexto
    assert "correlacao" in contexto
    assert "nota_integridade" in contexto
    assert contexto["correlacao"]["entidades"]["usuarios"] == ["admin"]


def test_chat_envia_mensagem_do_usuario_ao_modelo(monkeypatch):
    chamadas = _configurar_groq(monkeypatch, "Análise fundamentada.")

    resposta = ai_analyst.conversar_com_analista_ia(
        "Quais alertas são prioritários?",
        [],
        None,
        [],
        [],
    )

    assert resposta == "Análise fundamentada."
    assert chamadas[0]["model"] == ai_analyst.MODEL_NAME
    assert chamadas[0]["messages"][-1] == {
        "role": "user",
        "content": "Quais alertas são prioritários?",
    }


def test_chat_inclui_alertas_disponiveis_e_resumo_geral(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    alertas = [
        {
            "id": "AUTH-001",
            "severidade": "ALTA",
            "usuario": "admin",
            "ip_origem": "192.0.2.10",
            "classificacao_ip": "RESERVADO",
            "taxa_eventos_por_minuto": 2.5,
            "mitre_tecnica": "T1110",
            "mitre_justificativa": "Falhas repetidas.",
        }
    ]

    ai_analyst.conversar_com_analista_ia("Resuma.", [], None, alertas, [])

    contexto = _contexto_da_chamada(chamadas[0])
    assert contexto["alertas_disponiveis"][0]["id"] == "AUTH-001"
    assert contexto["resumo_geral"]["distribuicao_severidade"] == {"ALTA": 1}
    assert contexto["resumo_geral"]["distribuicao_regras"] == {"AUTH-001": 1}
    assert contexto["resumo_geral"]["usuarios_envolvidos"] == ["admin"]
    assert contexto["resumo_geral"]["origens_identificadas"] == ["192.0.2.10"]


def test_chat_inclui_incidente_selecionado(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    alerta = {
        "id": "AUTH-002",
        "primeira_tentativa": "2026-12-05T10:00:00+00:00",
        "ultima_tentativa": "2026-12-05T10:04:00+00:00",
        "duracao_texto": "4m",
        "eventos_relacionados": 5,
    }

    ai_analyst.conversar_com_analista_ia("Investigue.", [], alerta, [alerta], [])

    assert _contexto_da_chamada(chamadas[0])["alerta_selecionado"] == alerta


def test_chat_inclui_eventos_contextuais(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    evento = {
        "timestamp": "2026-12-05T10:00:00+00:00",
        "usuario": "admin",
        "ip_origem": "192.0.2.10",
        "status": "FAILED",
        "tipo_relacionamento": "EVIDENCIA_DIRETA",
    }

    ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [evento])

    assert _contexto_da_chamada(chamadas[0])["eventos_contexto"] == [evento]


def test_chat_considera_historico_e_limita_a_mensagens_recentes(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    historico = [
        {"role": "user", "content": "conversa antiga"},
        {"role": "assistant", "content": "resposta antiga"},
        {"role": "user", "content": "última pergunta anterior"},
        {"role": "assistant", "content": "última resposta anterior"},
    ]

    ai_analyst.conversar_com_analista_ia("Nova pergunta", historico, None, [], [])

    mensagens = chamadas[0]["messages"]
    assert mensagens[-3:-1] == historico[-2:]
    assert mensagens[-1]["content"] == "Nova pergunta"


def test_chat_funciona_sem_alerta_selecionado(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    alerta_geral = {"id": "AUTH-001", "severidade": "MEDIA"}

    ai_analyst.conversar_com_analista_ia(
        "Qual é o panorama?",
        [],
        None,
        [alerta_geral],
        [],
    )

    contexto = _contexto_da_chamada(chamadas[0])
    assert contexto["alerta_selecionado"] == {}
    assert contexto["alertas_disponiveis_total"] == 1


def test_chat_rejeita_mensagem_vazia_sem_chamar_api(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)

    resposta = ai_analyst.conversar_com_analista_ia("  \n", [], None, [], [])

    assert "Digite uma pergunta" in resposta
    assert chamadas == []


def test_chat_informa_chave_ausente_sem_chamar_api(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    chamada = []
    monkeypatch.setattr(ai_analyst, "Groq", lambda api_key: chamada.append(api_key))

    resposta = ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [])

    assert "GROQ_API_KEY" in resposta
    assert chamada == []


def test_chat_trata_resposta_invalida(monkeypatch):
    chamadas = _configurar_groq(monkeypatch, INVALID_RESPONSE)

    resposta = ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [])

    assert "não pôde ser concluída" in resposta
    assert len(chamadas) == 3


def test_chat_trata_falha_da_api_sem_expor_detalhes(monkeypatch):
    chamadas = _configurar_groq(monkeypatch, erro="segredo e erro interno")

    resposta = ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [])

    assert "não pôde ser concluída" in resposta
    assert "erro interno" not in resposta
    assert "chave-de-teste" not in resposta
    assert len(chamadas) == 3


def test_chat_identifica_limite_da_api_sem_expor_detalhes(monkeypatch):
    class ErroLimite(Exception):
        status_code = 429

    chamadas = []

    def create(**argumentos):
        chamadas.append(argumentos)
        raise ErroLimite("quota interna")

    monkeypatch.setenv("GROQ_API_KEY", "chave-de-teste")
    cliente = SimpleNamespace(
        chat=SimpleNamespace(completions=SimpleNamespace(create=create))
    )
    monkeypatch.setattr(ai_analyst, "Groq", lambda api_key: cliente)

    resposta = ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [])

    assert "limite de solicitações" in resposta
    assert "quota interna" not in resposta
    assert "chave-de-teste" not in resposta
    assert len(chamadas) == 3


def test_chat_nao_expoe_chave_se_inicializacao_falhar(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "chave-super-secreta")
    monkeypatch.setattr(
        ai_analyst,
        "Groq",
        lambda api_key: (_ for _ in ()).throw(RuntimeError(api_key)),
    )

    resposta = ai_analyst.conversar_com_analista_ia("Investigue.", [], None, [], [])

    assert "chave-super-secreta" not in resposta
    assert "não foi possível inicializar" in resposta.lower()


def test_chat_limita_o_tamanho_do_contexto(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)
    monkeypatch.setattr(ai_analyst, "CHAT_CONTEXT_MAX_CHARS", 1800)
    alertas = [
        {"id": f"AUTH-{indice}", "severidade": "ALTA", "descricao": "X" * 500}
        for indice in range(20)
    ]
    eventos = [
        {
            "timestamp": f"2026-12-05T10:{indice % 60:02d}:00+00:00",
            "usuario": "admin",
            "status": "FAILED",
            "ip_origem": "192.0.2.1",
            "host": "H" * 300,
        }
        for indice in range(40)
    ]

    ai_analyst.conversar_com_analista_ia(
        "Panorama", [], alertas[0], alertas, eventos
    )

    mensagem_contexto = chamadas[0]["messages"][1]["content"]
    conteudo = mensagem_contexto.split(
        "<sentinellab_context>", 1
    )[1].split("</sentinellab_context>", 1)[0]
    assert len(conteudo) <= 1800
    assert len(_contexto_da_chamada(chamadas[0])["alertas_disponiveis"]) < len(alertas)


def test_chat_faz_apenas_uma_chamada_no_sucesso_sem_atualizacao(monkeypatch):
    chamadas = _configurar_groq(monkeypatch, "Resposta única.")
    resultado = ai_analyst.conversar_com_analista_ia(
        "Pergunta única", [], None, [], []
    )
    assert resultado == "Resposta única."
    assert len(chamadas) == 1


def test_prompt_chat_orienta_comandos_defensivos_sem_execucao(monkeypatch):
    chamadas = _configurar_groq(monkeypatch)

    ai_analyst.conversar_com_analista_ia(
        "Gere comandos Linux de contenção.",
        [],
        None,
        [],
        [],
    )

    system_prompt = " ".join(chamadas[0]["messages"][0]["content"].lower().split())
    assert "nunca execute comandos" in system_prompt
    assert "privilégios" in system_prompt
    assert "reversão" in system_prompt