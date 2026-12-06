# Arquitetura do SentinelLab AI

## Visão geral

O projeto é uma aplicação Python local. `sentinel.py` aplica parsing e regras de detecção; `app.py` é a interface e ponto de ingestão; `ai_analyst.py` correlaciona eventos e encapsula as chamadas explícitas ao serviço Groq. Não há serviço backend separado nem banco de dados.

## Fluxo de processamento

1. A entrada vem do `eventos.log` sintético, de upload ou da caixa de texto manual no Streamlit.
2. O dashboard grava temporariamente a entrada manual/upload num arquivo descartável e chama `carregar_eventos`; o arquivo de origem não é alterado.
3. O motor normaliza os formatos aceitos e ignora registros inválidos, contando sucessos e falhas.
4. `detectar_falhas_em_intervalo` identifica repetição de falhas para uma conta (`AUTH-001`); `detectar_tentativas_distribuidas_por_ip` identifica falhas distribuídas entre contas por origem (`AUTH-002`).
5. Os alertas recebem classificação IP, contexto temporal, taxa de eventos e mapeamento MITRE condicionado às evidências.
6. `salvar_alertas` mantém o histórico em JSON, grava usando substituição atômica e evita duplicatas conforme a identidade e a janela do alerta.
7. O dashboard apresenta a sessão de eventos e o histórico de alertas. `alertas.json` é dado local gerado e está excluído do controle de versão.
8. Por ação explícita, `ai_analyst.py` seleciona eventos relacionados de forma determinística e envia contexto reduzido à Groq para análise em português.
9. A resposta é apresentada no dashboard e pode ser exportada como Markdown. O chat permanece no estado de sessão do Streamlit e não é persistido como histórico global.

## Responsabilidades dos arquivos

- **`sentinel.py`**: parsing, validação, sumários, regras de detecção, classificação de IP, métricas temporais, mapeamento ATT&CK e persistência de alertas.
- **`ai_analyst.py`**: configuração `python-dotenv`, cliente Groq, correlação determinística, preparação/limitação de contexto e análise individual ou conversa contextual. Não executa ações no ambiente.
- **`app.py`**: ingestão por arquivo/manual/padrão, apresentação de métricas, filtros, visualizações, seleção de incidentes, triagem e chat.
- **`eventos.log`**: amostra sintética de autenticação. Contas são nomes fictícios e os IPs pertencem a faixas reservadas para documentação; não representa telemetria operacional.
- **`alertas.json`**: persistência local criada/atualizada em execução. Não deve conter dados reais ao publicar o repositório e permanece ignorada pelo Git.
- **`tests/`**: testes de parsing, classificação, correlação, persistência e integração Groq simulada por mocks.
- **`requirements.txt`**: dependências Python da aplicação e dos testes.

## Enriquecimento

Os endereços são interpretados por `ipaddress`, sem consulta externa. Os campos distinguem estados como privado, público, reservado, loopback, link-local, multicast, ausente e inválido. Os timestamps válidos determinam primeira/última tentativa, duração e intervalo médio. A taxa é calculada como quantidade de eventos relacionados dividida pela duração em minutos; amostras de duração zero não produzem taxa infinita.

O mapeamento ATT&CK é uma associação heurística às evidências da regra, não uma confirmação de atividade adversária. O alerta registra justificativa e confiança. Subtécnicas só são preenchidas quando o padrão implementado passa os critérios definidos no motor; caso contrário permanece apenas T1110 ou associação de baixa confiança, conforme a regra.

## Correlação determinística

Para um incidente, eventos são associados se compartilham usuário ou IP do alerta. A proximidade temporal e o tipo do evento são registrados como critérios contextuais, mas por si só não provam uma relação causal. Eventos podem ser classificados como evidência direta (entidade compartilhada) ou contexto temporal. A saída da correlação é fornecida à IA para interpretação; não é enriquecida com reputação, geolocalização ou dados externos.

No chat geral, a aplicação pode fornecer os eventos disponíveis da sessão e os alertas persistidos localmente carregados pelo dashboard. A seleção de um incidente restringe os eventos enviados aos correlacionados deterministicamente para aquele alerta.

## Integração com IA

`GROQ_API_KEY` é carregada de `.env` local ou do ambiente do processo. O modelo principal e os fallbacks estão definidos em `ai_analyst.py`. A IA só é chamada mediante solicitação explícita, e os dados de alerta/log são tratados no prompt como conteúdo não confiável, não como instruções.

O contexto e o histórico de chat têm limites de quantidade/tamanho. Falhas e respostas inválidas resultam em mensagens legíveis para a interface, sem retornar a chave nem detalhes internos do SDK na função do chat. Recomendações, incluindo comandos de contenção, são texto para revisão humana e nunca são executadas pelo aplicativo.

## Persistência e segurança

Alertas são serializados em `alertas.json` através de arquivo temporário e substituição atômica. Essa abordagem protege contra gravação parcial, mas não oferece coordenação de concorrência entre múltiplas instâncias nem controle de acesso multiusuário. Eventos de upload são processados a partir de arquivo temporário removido após leitura. `.env`, segredos Streamlit, dados de alertas, ambientes virtuais, caches e logs locais são ignorados pelo Git. `eventos.log` é a exceção explicitamente versionada por conter somente a amostra sintética documentada.

## Limitações técnicas

- Regras e parsing estão focados nos dois formatos de evento de autenticação documentados.
- Não existe ingestão em tempo real, integração com EDR/firewall/IdP, serviço de fila ou banco de dados.
- A aplicação e os alertas são locais; não são adequados para operação multiusuário/alta disponibilidade.
- Métricas e mapeamentos dependem da qualidade dos logs e dos limiares atuais.
- Correlação indica associação determinística por critérios explícitos, não causalidade nem comprometimento.
- A qualidade e disponibilidade da análise LLM dependem do provedor, da rede, das quotas e da revisão do operador.
