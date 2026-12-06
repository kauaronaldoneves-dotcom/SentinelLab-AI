import json
import os
from pathlib import Path
import tempfile

import pandas as pd
import streamlit as st

from ai_analyst import (
    analisar_alerta_com_ia,
    correlacionar_eventos,
    conversar_com_analista_ia,
)
from sentinel import (
    analisar_eventos,
    carregar_eventos,
    detectar_falhas_em_intervalo,
    detectar_tentativas_distribuidas_por_ip,
    salvar_alertas,
)


BASE_DIR = Path(__file__).resolve().parent
EVENTOS_PATH = BASE_DIR / "eventos.log"
ALERTAS_PATH = BASE_DIR / "alertas.json"
MAX_UPLOAD_BYTES = 10 * 1024 * 1024
EXEMPLO_ATAQUE = """2026-12-05T10:00:00Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:00:15Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:00:30Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:00:45Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:01:00Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:01:15Z|admin|FAILED|192.0.2.55|srv-auth-demo|AUTHENTICATION
2026-12-05T10:02:00Z|admin|SUCCESS|198.51.100.10|ws-admin-demo|AUTHENTICATION
2026-12-05T10:03:00Z|ana|FAILED|203.0.113.70|srv-auth-demo|AUTHENTICATION
2026-12-05T10:04:00Z|carlos.silva|FAILED|203.0.113.70|srv-auth-demo|AUTHENTICATION
2026-12-05T10:05:00Z|maria|FAILED|203.0.113.70|srv-auth-demo|AUTHENTICATION
"""

st.set_page_config(
    page_title="SentinelLab AI | SOC Assistant",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    .stApp { background: #0a1117; color: #e8eef2; }
    [data-testid="stSidebar"] {
        background: #101a21;
        border-right: 1px solid #293943;
    }
    .block-container { max-width: 1600px; padding-top: 1.4rem; padding-bottom: 2rem; }
    [data-testid="stMetric"] {
        background: #111d25;
        border: 1px solid #2a3b45;
        border-top: 2px solid #45c7ad;
        border-radius: 6px;
        padding: 0.8rem 1rem;
    }
    [data-testid="stMetricLabel"] { color: #a7b7c0; }
    [data-testid="stMetricValue"] { color: #f1f5f7; }
    [data-testid="stDataFrame"] { border: 1px solid #293943; border-radius: 5px; }
    .status-strip {
        display: flex; flex-wrap: wrap; gap: .55rem; margin: .6rem 0 1.25rem;
    }
    .status-chip {
        display: inline-flex; gap: .45rem; align-items: center;
        border: 1px solid #2a3b45; border-radius: 5px;
        padding: .32rem .62rem; color: #cad5db; background: #111d25;
        font-size: .82rem;
    }
    .status-dot { width: .48rem; height: .48rem; border-radius: 50%; display: inline-block; }
    .dot-ok { background: #45c7ad; box-shadow: 0 0 8px #45c7ad66; }
    .dot-off { background: #e0a84c; }
    .section-note { color: #9eafb8; font-size: .9rem; }
    .incident-panel {
        padding: 1rem; border: 1px solid #2a3b45; border-radius: 6px;
        background: #111d25; height: 100%;
    }
    .stButton > button { border-radius: 5px; min-height: 2.55rem; }
    hr { border-color: #293943; }
    </style>
    """,
    unsafe_allow_html=True,
)


def carregar_historico_alertas():
    try:
        with ALERTAS_PATH.open("r", encoding="utf-8") as arquivo:
            historico = json.load(arquivo)
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return []

    if not isinstance(historico, list):
        return []
    return [registro for registro in historico if isinstance(registro, dict)]


def processar_conteudo_logs(conteudo: str):
    temporario = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            suffix=".log",
            prefix=".sentinel-ingest-",
            dir=BASE_DIR,
            delete=False,
        ) as arquivo:
            temporario = Path(arquivo.name)
            arquivo.write(conteudo)

        eventos = carregar_eventos(temporario)
        if not eventos:
            raise ValueError("Nenhum evento válido foi encontrado no conteúdo.")

        alertas = detectar_falhas_em_intervalo(eventos)
        alertas.update(detectar_tentativas_distribuidas_por_ip(eventos))
        novos_alertas = salvar_alertas(alertas, ALERTAS_PATH)
        st.session_state["ultima_total_falhas"] = analisar_eventos(eventos)
        st.session_state["ultima_total_eventos"] = len(eventos)
        st.session_state["eventos_processados"] = [
            {
                **evento,
                "timestamp": (
                    evento["timestamp"].isoformat(timespec="seconds")
                    if hasattr(evento["timestamp"], "isoformat")
                    else str(evento["timestamp"])
                ),
            }
            for evento in eventos
        ]
        return len(eventos), len(alertas), novos_alertas
    finally:
        if temporario is not None:
            temporario.unlink(missing_ok=True)


def processar_arquivo_enviado(arquivo_enviado):
    conteudo = arquivo_enviado.getvalue()
    if len(conteudo) > MAX_UPLOAD_BYTES:
        raise ValueError("O arquivo excede o limite de 10 MB.")
    try:
        texto = conteudo.decode("utf-8-sig")
    except UnicodeDecodeError as erro:
        raise ValueError("O arquivo precisa estar codificado em UTF-8.") from erro
    return processar_conteudo_logs(texto)


def executar_analise_padrao():
    if not EVENTOS_PATH.exists():
        raise FileNotFoundError("O arquivo eventos.log não foi encontrado.")
    return processar_conteudo_logs(EVENTOS_PATH.read_text(encoding="utf-8-sig"))


def limpar_historico_alertas():
    temporario = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            prefix=f".{ALERTAS_PATH.name}.",
            suffix=".tmp",
            dir=ALERTAS_PATH.parent,
            delete=False,
        ) as arquivo:
            temporario = Path(arquivo.name)
            json.dump([], arquivo)
            arquivo.write("\n")
            arquivo.flush()
            os.fsync(arquivo.fileno())
        os.replace(temporario, ALERTAS_PATH)
    finally:
        if temporario is not None:
            temporario.unlink(missing_ok=True)

    st.session_state["ultima_total_falhas"] = 0
    st.session_state["ultima_total_eventos"] = 0
    st.session_state.pop("resultado_ia", None)
    st.session_state.pop("chave_alerta_ia", None)
    st.session_state["eventos_processados"] = []


def formatar_alerta(alerta):
    alvo = alerta.get("usuario") or alerta.get("ip_origem") or "Alvo não informado"
    data = alerta.get("data", "data desconhecida")
    return f"{alerta.get('id', 'ALERTA')} · {alerta.get('severidade', 'N/D')} · {alvo} · {data}"


def para_tabela(alertas):
    colunas = [
        "data", "id", "severidade", "usuario", "ip_origem", "classificacao_ip",
        "usuarios", "tentativas", "eventos_relacionados", "primeira_tentativa",
        "ultima_tentativa", "duracao_texto", "taxa_eventos_por_minuto",
        "mitre_tecnica", "mitre_subtecnica", "mitre_confianca",
        "mitre_justificativa", "inicio", "fim", "descricao",
    ]
    linhas = []
    for alerta in alertas:
        linha = {}
        for coluna in colunas:
            valor = alerta.get(coluna, "")
            if isinstance(valor, list):
                valor = ", ".join(str(item) for item in valor)
            linha[coluna] = valor
        linhas.append(linha)
    tabela = pd.DataFrame(linhas, columns=colunas)
    for coluna in (
        "tentativas",
        "eventos_relacionados",
        "taxa_eventos_por_minuto",
    ):
        tabela[coluna] = pd.to_numeric(tabela[coluna], errors="coerce")
    return tabela


def desenhar_status(label, ativo):
    classe = "dot-ok" if ativo else "dot-off"
    estado = "Operacional" if ativo else "Não configurada"
    return (
        f'<span class="status-chip"><span class="status-dot {classe}"></span>'
        f"{label}: {estado}</span>"
    )


def obter_usuarios(alerta):
    usuarios = []
    if alerta.get("usuario"):
        usuarios.append(str(alerta["usuario"]))
    usuarios.extend(str(usuario) for usuario in alerta.get("usuarios", []) if usuario)
    return usuarios


def gerar_relatorio_markdown(alerta, parecer):
    metadados = json.dumps(alerta, ensure_ascii=False, indent=2, default=str)
    return (
        f"# Parecer Técnico SentinelLab AI\n\n"
        f"Gerado em: {pd.Timestamp.now(tz='UTC').isoformat()}\n\n"
        f"## Dados do alerta\n\n```json\n{metadados}\n```\n\n"
        f"## Análise assistida por IA\n\n{parecer}\n"
    )


# Sidebar: ingestão, simulação e ações de demonstração.
with st.sidebar:
    st.markdown("## Central de Ingestão")
    st.caption("Carregue dados reais autorizados ou use a simulação sintética.")

    arquivo_enviado = st.file_uploader(
        "Opção 1 · Upload de logs",
        type=["log", "txt"],
        help="UTF-8; aceita os formatos documentados pelo motor SentinelLab.",
    )
    if arquivo_enviado:
        if st.button("Processar Arquivo Enviado", width="stretch", key="processar_upload"):
            try:
                resultado = processar_arquivo_enviado(arquivo_enviado)
                st.success(
                    f"{resultado[0]} eventos · {resultado[1]} alertas · "
                    f"{resultado[2]} novos"
                )
            except (OSError, UnicodeDecodeError, ValueError) as erro:
                st.error(f"Falha na ingestão: {erro}")

    st.markdown("---")
    st.markdown("### Opção 2 · Logs manuais")
    if st.button("Carregar Exemplo de Ataque", width="stretch"):
        st.session_state["logs_manuais"] = EXEMPLO_ATAQUE

    logs_manuais = st.text_area(
        "Entrada de eventos",
        key="logs_manuais",
        height=185,
        placeholder="Cole aqui eventos no formato timestamp|usuario|status|ip|host|tipo_evento",
        label_visibility="collapsed",
    )
    if st.button("Processar Logs Manuais", type="primary", width="stretch"):
        try:
            resultado = processar_conteudo_logs(logs_manuais)
            st.success(
                f"{resultado[0]} eventos · {resultado[1]} alertas · "
                f"{resultado[2]} novos"
            )
        except (OSError, UnicodeDecodeError, ValueError) as erro:
            st.error(f"Falha na ingestão: {erro}")

    st.markdown("---")
    st.markdown("### Opção 3 · Base padrão")
    if st.button("Executar Análise no eventos.log Padrão", width="stretch"):
        try:
            resultado = executar_analise_padrao()
            st.success(
                f"{resultado[0]} eventos · {resultado[1]} alertas · "
                f"{resultado[2]} novos"
            )
        except (OSError, UnicodeDecodeError, ValueError) as erro:
            st.error(f"Falha na análise: {erro}")

    st.markdown("---")
    if st.button("Limpar Histórico de Alertas", width="stretch"):
        st.session_state["confirmar_limpeza"] = True

    if st.session_state.get("confirmar_limpeza"):
        st.warning("Confirma remover todos os alertas salvos?")
        confirmar_col, cancelar_col = st.columns(2)
        if confirmar_col.button("Confirmar", key="confirmar_limpeza_sim"):
            try:
                limpar_historico_alertas()
                st.session_state["confirmar_limpeza"] = False
                st.success("Histórico de alertas limpo.")
                st.rerun()
            except OSError as erro:
                st.error(f"Não foi possível limpar o histórico: {erro}")
        if cancelar_col.button("Cancelar", key="confirmar_limpeza_nao"):
            st.session_state["confirmar_limpeza"] = False
            st.rerun()


alertas = carregar_historico_alertas()
if "eventos_processados" not in st.session_state and EVENTOS_PATH.exists():
    try:
        eventos_iniciais = carregar_eventos(EVENTOS_PATH)
        st.session_state["eventos_processados"] = [
            {
                **evento,
                "timestamp": evento["timestamp"].isoformat(timespec="seconds"),
            }
            for evento in eventos_iniciais
        ]
    except (OSError, UnicodeDecodeError):
        st.session_state["eventos_processados"] = []

severidades_altas = {"ALTA", "CRITICA", "CRÍTICA", "HIGH", "CRITICAL"}
quantidade_altos = sum(
    str(alerta.get("severidade", "")).upper() in severidades_altas
    for alerta in alertas
)
usuarios_afetados = sorted({usuario for alerta in alertas for usuario in obter_usuarios(alerta)})
total_falhas = int(st.session_state.get("ultima_total_falhas", 0))
if "ultima_total_falhas" in st.session_state:
    total_falhas = int(st.session_state["ultima_total_falhas"])
elif EVENTOS_PATH.exists():
    try:
        total_falhas = analisar_eventos(carregar_eventos(EVENTOS_PATH))
    except (OSError, UnicodeDecodeError):
        total_falhas = 0
else:
    total_falhas = 0

st.title("🛡️ SentinelLab AI — Mini-SIEM & SOC Assistant")
st.caption("Correlação de eventos de autenticação, gestão de alertas e triagem assistida para operações SOC.")
chave_groq = os.getenv("GROQ_API_KEY", "").strip()
groq_configurada = bool(
    chave_groq
    and chave_groq != "cole_sua_chave_da_api_aqui"
    and "sua_chave" not in chave_groq.lower()
)
st.markdown(
    '<div class="status-strip">'
    + desenhar_status("Motor SIEM", True)
    + desenhar_status("IA Groq", groq_configurada)
    + "</div>",
    unsafe_allow_html=True,
)

ips_afetados = sorted({
    str(ip)
    for alerta in alertas
    for ip in (
        [alerta.get("ip_origem")]
        if alerta.get("ip_origem")
        else alerta.get("ips_origem", [])
    )
    if ip
})

kpi_alertas, kpi_risco, kpi_usuarios, kpi_falhas, kpi_ips = st.columns(5)
kpi_alertas.metric("Alertas Ativos", len(alertas))
kpi_risco.metric("Críticos / Altos", quantidade_altos)
kpi_usuarios.metric("Usuários sob Ataque", len(usuarios_afetados))
kpi_falhas.metric("Falhas Detectadas", total_falhas)
kpi_ips.metric("IPs Únicos", len(ips_afetados))

st.divider()
aba_resumo, aba_incidentes, aba_triagem, aba_chat = st.tabs(
    ["Visão SOC", "Incidentes", "Triagem IA", "Copiloto SOC"]
)

with aba_resumo:
    st.subheader("Panorama de incidentes")
    st.markdown(
        '<p class="section-note">Distribuição calculada a partir do histórico atual de alertas.</p>',
        unsafe_allow_html=True,
    )
    grafico_severidade, grafico_usuarios = st.columns(2)
    with grafico_severidade:
        st.markdown("#### Alertas por severidade")
        if alertas:
            contagem = pd.Series(
                [str(alerta.get("severidade", "N/D")).upper() for alerta in alertas]
            ).value_counts().reindex(["CRÍTICA", "CRITICA", "ALTA", "MEDIA", "MÉDIA", "BAIXA", "N/D"], fill_value=0)
            contagem = contagem[contagem > 0]
            st.bar_chart(contagem.rename("Alertas"), horizontal=True, color="#45c7ad")
        else:
            st.info("Os gráficos serão preenchidos após a primeira análise.")

    with grafico_usuarios:
        st.markdown("#### Usuários mais afetados")
        contagem_usuarios = {}
        for alerta in alertas:
            for usuario in set(obter_usuarios(alerta)):
                contagem_usuarios[usuario] = contagem_usuarios.get(usuario, 0) + 1
        if contagem_usuarios:
            serie_usuarios = pd.Series(contagem_usuarios).sort_values(ascending=False).head(10)
            st.bar_chart(serie_usuarios.rename("Incidentes"), horizontal=True, color="#e0a84c")
        else:
            st.info("Ainda não há usuários associados a alertas.")

    eventos_processados = st.session_state.get("eventos_processados", [])
    grafico_ips, grafico_rede = st.columns(2)
    with grafico_ips:
        st.markdown("#### Eventos por IP")
        contagem_ips = {}
        for evento in eventos_processados:
            ip = evento.get("ip_origem") or "AUSENTE"
            contagem_ips[str(ip)] = contagem_ips.get(str(ip), 0) + 1
        if contagem_ips:
            serie_ips = pd.Series(contagem_ips).sort_values(ascending=False).head(10)
            st.bar_chart(serie_ips.rename("Eventos"), horizontal=True, color="#63a4ff")
        else:
            st.info("Nenhum evento processado disponível.")

    with grafico_rede:
        st.markdown("#### Distribuição por classificação de rede")
        contagem_rede = {}
        for alerta in alertas:
            classificacoes = alerta.get("classificacao_ips") or {
                ip: "N/D" for ip in alerta.get("ips_origem", [])
            }
            if alerta.get("classificacao_ip"):
                classificacoes = {
                    **classificacoes,
                    alerta.get("ip_origem") or "Alerta": alerta["classificacao_ip"],
                }
            for classificacao in classificacoes.values():
                nome = str(classificacao or "N/D")
                contagem_rede[nome] = contagem_rede.get(nome, 0) + 1
        if contagem_rede:
            serie_rede = pd.Series(contagem_rede).sort_values(ascending=False)
            st.bar_chart(serie_rede.rename("Alertas"), horizontal=True, color="#45c7ad")
        else:
            st.info("Nenhuma classificação de rede disponível.")

    st.markdown("#### Evolução temporal dos eventos")
    if eventos_processados:
        temporais = pd.DataFrame(eventos_processados)
        if "timestamp" in temporais:
            temporais["timestamp"] = pd.to_datetime(temporais["timestamp"], errors="coerce", utc=True)
            temporais = temporais.dropna(subset=["timestamp"])
            if not temporais.empty:
                temporais["hora"] = temporais["timestamp"].dt.strftime("%Y-%m-%d %H:00")
                evolucao = temporais.groupby("hora").size().sort_index()
                st.bar_chart(evolucao.rename("Eventos"), color="#b48cff")
            else:
                st.info("Os timestamps dos eventos não são válidos.")
        else:
            st.info("Os eventos não possuem timestamps.")
    else:
        st.info("Nenhuma evolução temporal disponível.")

    if st.session_state.get("ultima_total_eventos"):
        st.caption(
            f"Última ingestão: {st.session_state['ultima_total_eventos']} eventos, "
            f"{total_falhas} falhas."
        )

with aba_incidentes:
    st.subheader("Tabela de incidentes")
    if not alertas:
        st.info("Nenhum incidente registrado. Use a central de ingestão na barra lateral.")
    else:
        severidades = sorted({str(a.get("severidade", "N/D")).upper() for a in alertas})
        usuarios = sorted({usuario for alerta in alertas for usuario in obter_usuarios(alerta)})
        ips = sorted({
            str(ip)
            for alerta in alertas
            for ip in (
                [alerta.get("ip_origem")]
                if alerta.get("ip_origem")
                else alerta.get("ips_origem", [])
            )
            if ip
        })
        tecnicas = sorted({
            str(alerta.get("mitre_tecnica") or "Não mapeada")
            for alerta in alertas
        })
        filtro_sev_col, filtro_user_col, filtro_ip_col, filtro_mitre_col = st.columns(4)
        filtro_severidade = filtro_sev_col.multiselect(
            "Severidade", severidades, default=severidades, key="filtro_severidades"
        )
        filtro_usuario = filtro_user_col.multiselect(
            "Usuário afetado", usuarios, default=usuarios, key="filtro_usuarios"
        )
        filtro_ip = filtro_ip_col.multiselect("IP de origem", ips, default=ips, key="filtro_ips")
        filtro_mitre = filtro_mitre_col.multiselect("MITRE ATT&CK", tecnicas, default=tecnicas, key="filtro_mitre")
        filtrados = [
            alerta for alerta in alertas
            if str(alerta.get("severidade", "N/D")).upper() in filtro_severidade
            and (not obter_usuarios(alerta) or any(u in filtro_usuario for u in obter_usuarios(alerta)))
            and (
                not (
                    [alerta.get("ip_origem")]
                    if alerta.get("ip_origem")
                    else alerta.get("ips_origem", [])
                )
                or any(str(ip) in filtro_ip for ip in (
                    [alerta.get("ip_origem")]
                    if alerta.get("ip_origem")
                    else alerta.get("ips_origem", [])
                ) if ip)
            )
            and str(alerta.get("mitre_tecnica") or "Não mapeada") in filtro_mitre
        ]
        if filtrados:
            tabela = para_tabela(filtrados)
            tabela["severidade"] = tabela["severidade"].map(
                lambda valor: (
                    f"🔴 {valor}"
                    if str(valor).upper() in {"CRITICA", "CRÍTICA", "ALTA", "HIGH", "CRITICAL"}
                    else f"🟡 {valor}"
                    if str(valor).upper() in {"MEDIA", "MÉDIA", "MEDIUM"}
                    else f"🟢 {valor}"
                )
            )

            st.dataframe(
                tabela,
                width="stretch",
                hide_index=True,
                column_config={
                    "data": st.column_config.TextColumn("Data"),
                    "id": st.column_config.TextColumn("Regra"),
                    "severidade": st.column_config.TextColumn("Severidade"),
                    "usuario": st.column_config.TextColumn("Usuário"),
                    "ip_origem": st.column_config.TextColumn("IP de origem"),
                    "classificacao_ip": st.column_config.TextColumn("Rede"),
                    "usuarios": st.column_config.TextColumn("Contas atingidas"),
                    "tentativas": st.column_config.NumberColumn("Tentativas"),
                    "eventos_relacionados": st.column_config.NumberColumn("Eventos"),
                    "primeira_tentativa": st.column_config.TextColumn("Primeira tentativa"),
                    "ultima_tentativa": st.column_config.TextColumn("Última tentativa"),
                    "duracao_texto": st.column_config.TextColumn("Duração"),
                    "taxa_eventos_por_minuto": st.column_config.NumberColumn("Eventos/min", format="%.4f"),
                    "mitre_tecnica": st.column_config.TextColumn("MITRE técnica"),
                    "mitre_subtecnica": st.column_config.TextColumn("MITRE sub-técnica"),
                    "mitre_confianca": st.column_config.TextColumn("Confiança MITRE"),
                    "mitre_justificativa": st.column_config.TextColumn("Justificativa MITRE"),
                    "inicio": st.column_config.TextColumn("Início"),
                    "fim": st.column_config.TextColumn("Fim"),
                    "descricao": st.column_config.TextColumn("Descrição"),
                },
            )
            st.caption(f"Exibindo {len(filtrados)} de {len(alertas)} alertas.")
        else:
            st.info("Nenhum alerta corresponde aos filtros selecionados.")

with aba_triagem:
    st.subheader("🤖 Triagem Assistida por IA")
    if not alertas:
        st.info("Registre alertas para iniciar uma triagem assistida.")
    else:
        indices = list(range(len(alertas)))
        indice = st.selectbox(
            "Selecione um incidente",
            options=indices,
            format_func=lambda item: formatar_alerta(alertas[item]),
            key="alerta_para_ia",
        )
        alerta = alertas[indice]
        col_dados, col_parecer = st.columns([1, 1.5], gap="large")
        with col_dados:
            st.markdown('<div class="incident-panel">', unsafe_allow_html=True)
            st.markdown("#### Metadados do incidente")
            st.markdown(f"**Regra:** `{alerta.get('id', 'N/D')}`")
            st.markdown(f"**Severidade:** `{alerta.get('severidade', 'N/D')}`")
            st.markdown(f"**Data:** {alerta.get('data', 'N/D')}")
            st.markdown(f"**Usuário/IP:** {alerta.get('usuario') or alerta.get('ip_origem', 'N/D')}")
            st.markdown(f"**Tentativas:** {alerta.get('tentativas', 'N/D')}")
            st.markdown(f"**Janela:** {alerta.get('inicio', 'N/D')} → {alerta.get('fim', 'N/D')}")
            st.markdown(f"**Primeira / última:** {alerta.get('primeira_tentativa', alerta.get('inicio', 'N/D'))} → {alerta.get('ultima_tentativa', alerta.get('fim', 'N/D'))}")
            st.markdown(f"**Duração:** {alerta.get('duracao_texto', 'N/D')}")
            st.markdown(f"**Taxa:** {alerta.get('taxa_eventos_por_minuto', 'N/D')} eventos/min")
            st.markdown(f"**Eventos relacionados:** {alerta.get('eventos_relacionados', 'N/D')}")
            st.markdown(f"**Rede:** {alerta.get('classificacao_ip', 'N/D')}")
            st.markdown(f"**MITRE:** `{alerta.get('mitre_tecnica', 'Não mapeada')}` / `{alerta.get('mitre_subtecnica') or 'Sem sub-técnica evidenciada'}`")
            st.markdown(f"**Confiança MITRE:** {alerta.get('mitre_confianca', 'N/D')}")
            st.markdown(f"**Justificativa:** {alerta.get('mitre_justificativa', 'Não disponível')}")
            st.markdown(f"**Descrição:** {alerta.get('descricao', 'N/D')}")
            correlacao_evidencias = correlacionar_eventos(
                alerta,
                st.session_state.get("eventos_processados", []),
            )
            with st.expander("Evidências correlacionadas", expanded=False):
                st.caption("Critérios: " + (
                    ", ".join(correlacao_evidencias["criterios"])
                    or "Nenhum critério determinístico aplicado"
                ))
                evidencias = correlacao_evidencias["eventos"]
                if evidencias:
                    st.dataframe(
                        pd.DataFrame(evidencias),
                        width="stretch",
                        hide_index=True,
                    )
                else:
                    st.info("Nenhum evento correlacionado determinístico disponível.")
            st.markdown("</div>", unsafe_allow_html=True)

        with col_parecer:
            chave_alerta = "|".join(str(alerta.get(campo, "")) for campo in ("id", "data", "usuario", "ip_origem", "inicio", "fim"))
            if st.button(
                "🤖 Gerar Parecer Técnico com IA (Groq)",
                type="primary",
                width="stretch",
                key="gerar_parecer_ia",
            ):
                with st.spinner("Analisando evidências com o assistente Groq..."):
                    st.session_state["resultado_ia"] = analisar_alerta_com_ia(
                        alerta,
                        st.session_state.get("eventos_processados", []),
                    )
                    st.session_state["chave_alerta_ia"] = chave_alerta

            if (
                st.session_state.get("chave_alerta_ia") == chave_alerta
                and st.session_state.get("resultado_ia")
            ):
                parecer = st.session_state["resultado_ia"]
                relatorio = gerar_relatorio_markdown(alerta, parecer)
                st.markdown('<div class="incident-panel">', unsafe_allow_html=True)
                st.markdown(parecer)
                st.markdown("</div>", unsafe_allow_html=True)
                identificador = str(alerta.get("id", "incidente")).lower()
                data_arquivo = str(alerta.get("data", "sem-data"))
                st.download_button(
                    "Baixar relatório técnico (.md)",
                    data=relatorio,
                    file_name=f"sentinellab-{identificador}-{data_arquivo}.md",
                    mime="text/markdown",
                    width="stretch",
                )

with aba_chat:
    st.subheader("💬 Copiloto SOC — Chat Investigativo")
    st.caption(
        "As respostas usam os alertas e eventos processados nesta sessão. "
        "A IA não executa comandos nem ações de contenção."
    )

    st.session_state.setdefault("chat_soc", [])
    if not isinstance(st.session_state["chat_soc"], list):
        st.session_state["chat_soc"] = []

    if st.button("Limpar conversa", key="limpar_chat_soc"):
        st.session_state["chat_soc"] = []
        st.rerun()

    for mensagem in st.session_state["chat_soc"]:
        if (
            isinstance(mensagem, dict)
            and mensagem.get("role") in ("user", "assistant")
            and isinstance(mensagem.get("content"), str)
        ):
            with st.chat_message(mensagem["role"]):
                st.markdown(mensagem["content"])

    contexto_chat = st.selectbox(
        "Contexto da conversa",
        options=["Incidente selecionado na triagem", "Panorama geral"],
        key="contexto_chat_soc",
        help=(
            "A opção de incidente acompanha a seleção feita na aba Triagem IA. "
            "O panorama geral omite um incidente individual."
        ),
    )
    indice_triagem = st.session_state.get("alerta_para_ia")
    alerta_chat = None
    if (
        contexto_chat == "Incidente selecionado na triagem"
        and isinstance(indice_triagem, int)
        and 0 <= indice_triagem < len(alertas)
    ):
        alerta_chat = alertas[indice_triagem]

    eventos_sessao = st.session_state.get("eventos_processados", [])
    if alerta_chat:
        eventos_correlacionados_chat = correlacionar_eventos(
            alerta_chat,
            eventos_sessao,
        )["eventos"]
        st.caption("Contexto: " + formatar_alerta(alerta_chat))
    else:
        eventos_correlacionados_chat = eventos_sessao
        st.caption("Contexto: panorama geral dos alertas disponíveis.")

    st.markdown("#### Perguntas rápidas")
    pergunta_rapida = None
    botoes_chat = st.columns(3)
    perguntas_rapidas = (
        "Resuma o cenário geral de ameaças detectadas nos logs.",
        "Há indícios de comprometimento bem-sucedido após as falhas?",
        "Gere comandos Linux de contenção para o alerta selecionado.",
    )
    for coluna, pergunta in zip(botoes_chat, perguntas_rapidas):
        if coluna.button(pergunta, key=f"pergunta_rapida_{perguntas_rapidas.index(pergunta)}"):
            pergunta_rapida = pergunta

    st.caption(
        "Para fazer uma pergunta própria, escreva no campo abaixo e pressione "
        "Enter ou clique no ícone de envio. A consulta só acontece após enviar."
    )
    mensagem_digitada = st.chat_input(
        "Pergunte sobre alertas, eventos ou evidências...",
        key="entrada_chat_soc",
    )
    mensagem_nova = pergunta_rapida or mensagem_digitada

    if mensagem_nova and mensagem_nova.strip():
        st.session_state["chat_soc"].append({
            "role": "user",
            "content": mensagem_nova.strip(),
        })
        with st.chat_message("user"):
            st.markdown(mensagem_nova.strip())

        with st.spinner("Consultando o analista SOC assistido por IA..."):
            resposta_chat = conversar_com_analista_ia(
                mensagem_usuario=mensagem_nova,
                historico_chat=st.session_state["chat_soc"][:-1],
                alerta_selecionado=alerta_chat,
                todos_alertas=alertas,
                eventos_contexto=eventos_correlacionados_chat,
            )

        st.session_state["chat_soc"].append({
            "role": "assistant",
            "content": resposta_chat,
        })
        with st.chat_message("assistant"):
            st.markdown(resposta_chat)
