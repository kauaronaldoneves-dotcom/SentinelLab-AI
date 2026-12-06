# SentinelLab AI

[![Testes automatizados](https://github.com/kauaronaldoneves-dotcom/SentinelLab-AI/actions/workflows/tests.yml/badge.svg)](https://github.com/kauaronaldoneves-dotcom/SentinelLab-AI/actions/workflows/tests.yml)


Mini-SIEM educacional em Python para analisar eventos de autenticação, detectar padrões de falha, enriquecer alertas e apoiar investigações SOC com dashboard Streamlit e IA Groq.

> **Escopo:** projeto de laboratório e portfólio, não um SIEM empresarial ou serviço de monitoramento em produção. Os exemplos incluídos são sintéticos; recomendações da IA devem ser revisadas por um analista.

## Objetivo e público

O SentinelLab AI demonstra um fluxo defensivo semelhante a atividades iniciais de SOC: ingestão de logs, detecção baseada em regras, análise técnica e triagem assistida. É destinado a estudantes, profissionais em transição e recrutadores interessados em Python, fundamentos de SIEM e operação SOC Júnior.

## Funcionalidades implementadas

- Ingestão de logs no formato legado `hora|usuario|status` e no formato enriquecido `timestamp|usuario|status|ip|host|tipo_evento`.
- Dashboard com upload `.log`/`.txt`, entrada manual e leitura de `eventos.log`.
- Parsing e validação de timestamp, status e endereço IP; linhas inválidas são ignoradas pelo motor.
- Detecção de múltiplas falhas por conta (`AUTH-001`) e falhas distribuídas por origem (`AUTH-002`).
- Severidade determinada pelas regras de detecção.
- Enriquecimento com classificação de endereços IP, janela temporal, duração, intervalo médio e taxa de eventos por minuto.
- Mapeamento MITRE ATT&CK para T1110 e sub-técnicas apenas quando o padrão implementado fornece evidências suficientes; registra justificativa e confiança.
- Persistência JSON atômica e deduplicação de alertas.
- Dashboard Streamlit com KPIs, gráficos, filtros, visualização de metadados e exportação de relatório Markdown da triagem.
- Correlação determinística por usuário/IP e proximidade temporal.
- Triagem e chat investigativo iniciados pelo operador, com contexto estruturado enviado à API Groq. O histórico do chat é mantido na sessão do Streamlit.
- Testes automatizados que simulam a API Groq; a suíte não precisa de credencial nem acesso externo.

O sistema não monitora arquivos em tempo real, não executa comandos, não aplica contenção e não consulta reputação ou geolocalização externa.

## Tecnologias

- Python 3.10+
- Streamlit e Pandas
- Groq Python SDK e `python-dotenv`
- `ipaddress` da biblioteca padrão
- Pytest
- MITRE ATT&CK (mapeamentos documentados nas regras)

## Arquitetura

```mermaid
flowchart LR
    L[Arquivo, upload ou entrada manual] --> S[sentinel.py: parsing e detecção]
    S --> E[Enriquecimento IP, temporal e MITRE]
    E --> J[alertas.json: persistência local]
    J --> A[app.py: dashboard Streamlit]
    L -->|eventos da sessão| A
    A --> C[ai_analyst.py: correlação determinística]
    C --> I[Investigação explícita via Groq]
    I --> R[Parecer e relatório Markdown]
```

Detalhes por módulo estão em [docs/architecture.md](docs/architecture.md).

## Instalação no Linux

```bash
git clone https://github.com/kauaronaldoneves-dotcom/SentinelLab-AI.git
cd SentinelLab-AI
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Edite `.env` localmente e substitua o valor de exemplo por uma chave Groq válida. Não compartilhe nem versione esse arquivo.

Valide e execute:

```bash
python -m pytest -v
python -m compileall -q sentinel.py ai_analyst.py app.py
streamlit run app.py
```

O dashboard abre no endereço local indicado pelo Streamlit. Para executar apenas o motor no arquivo padrão:

```bash
python sentinel.py
```

## Configuração da IA

O módulo `ai_analyst.py` carrega `.env` a partir do diretório do projeto com `python-dotenv` e utiliza `GROQ_API_KEY`. Alternativamente, a variável pode ser definida no ambiente que inicia o processo.

```env
GROQ_API_KEY=sua_chave_groq
```

O arquivo `.env` real não deve ser enviado ao GitHub. `.env.example` contém somente um placeholder. Sem chave ou conectividade, detecção e dashboard continuam disponíveis; a investigação remota não.

## Demonstração

1. Inicie o dashboard e use a barra lateral para carregar `eventos.log`, enviar um `.log`/`.txt` UTF-8 ou colar eventos no formato documentado.
2. O dashboard processa o conteúdo recebido sem alterar o arquivo original de origem. Alertas gerados são persistidos localmente em `alertas.json`.
3. Consulte KPIs e gráficos; na aba de incidentes, filtre por severidade, usuário, IP e técnica MITRE.
4. Na aba **Triagem IA**, selecione um alerta e solicite explicitamente a análise. O parecer pode ser exportado em Markdown.
5. Na aba **Copiloto SOC**, escolha o incidente selecionado ou o panorama geral, digite uma pergunta e pressione Enter ou use uma pergunta rápida.
6. O botão **Limpar conversa** limpa apenas o histórico do chat na sessão atual.

Os exemplos de `eventos.log` usam usuários fictícios e endereços dos blocos reservados para documentação (RFC 5737); não são registros de clientes ou de uma rede real.

## Testes

```bash
python -m pytest -v
```

Os testes da integração Groq usam mocks. Nenhuma chamada de rede é necessária para a suíte. A integração real depende de credencial válida, disponibilidade e permissões dos modelos.

## Persistência e arquivos locais

- `eventos.log`: amostra sintética versionável para demonstração.
- `alertas.json`: estado de execução local, excluído do Git; será criado/atualizado pelo motor e dashboard.
- `.env`: credencial local, excluída do Git.

Não use os exemplos nem o JSON local para armazenar dados pessoais ou logs de produção em uma publicação pública.

## Limitações conhecidas

- Regras focadas em autenticação; não há ingestão de outros domínios de telemetria.
- Não há monitoramento contínuo, conectores corporativos, gestão multiusuário ou backend centralizado.
- Alertas são persistidos em arquivo JSON local, sem banco de dados ou controles multi-processo.
- Geolocalização, reputação de IP e contexto de identidade não são consultados.
- Correlação é determinística e limitada aos eventos enviados pela aplicação e aos critérios documentados.
- A saída de LLM pode conter erros; não substitui validação humana e não deve ser tratada como prova.
- Comandos Linux eventualmente sugeridos pela IA são apenas texto, não são executados pelo sistema.

## Tópicos sugeridos para o GitHub

`cybersecurity`, `python`, `siem`, `soc`, `security-monitoring`, `streamlit`, `threat-detection`, `mitre-attack`, `groq`, `blue-team`

Descrição sugerida:

> Python-based Mini-SIEM with security event detection, alert enrichment, Streamlit dashboard and AI-assisted SOC investigations.
