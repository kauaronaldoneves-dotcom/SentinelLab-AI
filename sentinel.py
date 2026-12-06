from datetime import date, datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import tempfile


def analisar_eventos(eventos):
    return sum(evento["status"] == "FAILED" for evento in eventos)


def classificar_evento(tentativas):
    if tentativas >= 10:
        return "ALTA PRIORIDADE"
    if tentativas >= 5:
        return "ATENCAO"
    return "SEM ALERTA"


def analisar_falhas_por_usuario(eventos):
    falhas_por_usuario = {}
    for evento in eventos:
        if evento["status"] == "FAILED":
            usuario = evento["usuario"]
            falhas_por_usuario[usuario] = falhas_por_usuario.get(usuario, 0) + 1
    return falhas_por_usuario


def analisar_atividade_usuario(eventos):
    atividade = {}
    for evento in eventos:
        usuario = evento["usuario"]
        atividade.setdefault(usuario, {"SUCCESS": 0, "FAILED": 0})
        atividade[usuario][evento["status"]] += 1
    return atividade


def analisar_falhas_por_horario(eventos):
    falhas_por_horario = {}
    for evento in eventos:
        if evento["status"] == "FAILED":
            hora = evento["hora"]
            falhas_por_horario[hora] = falhas_por_horario.get(hora, 0) + 1
    return falhas_por_horario


def carregar_eventos(caminho):
    eventos = []

    with open(caminho, "r", encoding="utf-8") as arquivo:
        for numero_linha, linha in enumerate(arquivo, start=1):
            if not linha.strip():
                continue

            partes = linha.strip().split("|")
            if len(partes) == 3:
                horario, usuario, status = partes
                try:
                    horario_parseado = datetime.strptime(horario.strip(), "%H:%M")
                except ValueError:
                    print(f"Linha {numero_linha} ignorada: horario invalido.")
                    continue

                instante = datetime.combine(
                    date.today(), horario_parseado.time(), tzinfo=timezone.utc
                )
                ip_origem = None
                host = "unknown"
                tipo_evento = "AUTHENTICATION"
            elif len(partes) == 6:
                instante_texto, usuario, status, ip_origem, host, tipo_evento = partes
                try:
                    instante = datetime.fromisoformat(
                        instante_texto.strip().replace("Z", "+00:00")
                    )
                except ValueError:
                    print(f"Linha {numero_linha} ignorada: data-hora invalida.")
                    continue

                if instante.tzinfo is None:
                    instante = instante.replace(tzinfo=timezone.utc)
                else:
                    instante = instante.astimezone(timezone.utc)

                ip_origem = ip_origem.strip()
                if ip_origem in ("", "-"):
                    ip_origem = None
                else:
                    try:
                        ip_origem = str(ipaddress.ip_address(ip_origem))
                    except ValueError:
                        print(f"Linha {numero_linha} ignorada: IP invalido.")
                        continue
            else:
                print(f"Linha {numero_linha} ignorada: use 3 ou 6 campos.")
                continue

            usuario = usuario.strip()
            status = status.strip().upper()
            host = host.strip() or "unknown"
            tipo_evento = tipo_evento.strip().upper()

            if not usuario:
                print(f"Linha {numero_linha} ignorada: campo vazio.")
                continue
            if status not in ("SUCCESS", "FAILED"):
                print(f"Linha {numero_linha} ignorada: status invalido.")
                continue

            eventos.append({
                "timestamp": instante,
                "hora": instante.strftime("%H:%M"),
                "usuario": usuario,
                "status": status,
                "ip_origem": ip_origem,
                "host": host,
                "tipo_evento": tipo_evento,
            })

    return eventos


def formatar_instante(instante):
    return instante.isoformat(timespec="seconds")


def classificar_ip(ip_origem):
    """Classifica um endereço IPv4/IPv6 sem consultar serviços externos."""
    if ip_origem is None or str(ip_origem).strip() in ("", "-"):
        return "AUSENTE"

    try:
        endereco = ipaddress.ip_address(str(ip_origem).strip())
    except ValueError:
        return "INVALIDO"

    if endereco.is_unspecified:
        return "NAO ESPECIFICADO"
    if endereco.is_loopback:
        return "LOOPBACK"
    if endereco.is_multicast:
        return "MULTICAST"
    if endereco.is_link_local:
        return "LINK-LOCAL"

    redes_documentacao = (
        ipaddress.ip_network("192.0.2.0/24"),
        ipaddress.ip_network("198.51.100.0/24"),
        ipaddress.ip_network("203.0.113.0/24"),
    )
    if isinstance(endereco, ipaddress.IPv4Address) and any(
        endereco in rede for rede in redes_documentacao
    ):
        return "RESERVADO"

    if endereco.is_reserved:
        return "RESERVADO"
    if endereco.is_private:
        return "PRIVADO"
    if getattr(endereco, "is_global", False):
        return "PUBLICO"
    return "OUTRO"


def construir_metadados_ip(ip_origem):
    """Retorna metadados determinísticos de um endereço de origem."""
    if ip_origem is None:
        return {
            "valor": None,
            "classificacao": "AUSENTE",
            "versao": None,
        }

    try:
        endereco = ipaddress.ip_address(str(ip_origem).strip())
        versao = endereco.version
        status = classificar_ip(ip_origem)
    except ValueError:
        return {
            "valor": str(ip_origem),
            "classificacao": "INVALIDO",
            "versao": None,
        }

    return {
        "valor": str(endereco),
        "classificacao": status,
        "versao": versao,
    }


def calcular_contexto_temporal(instantes):
    """Calcula o contexto temporal de uma amostra relacionada de eventos."""
    instantes_ordenados = sorted(instantes)
    if not instantes_ordenados:
        return {
            "primeira_tentativa": None,
            "ultima_tentativa": None,
            "duracao_segundos": 0,
            "duracao_texto": "0 segundos",
            "intervalo_medio_segundos": None,
            "intervalo_medio_texto": None,
            "eventos_relacionados": 0,
            "taxa_eventos_por_minuto": 0.0,
        }

    primeira = instantes_ordenados[0]
    ultima = instantes_ordenados[-1]
    duracao_segundos = max(0, int((ultima - primeira).total_seconds()))

    if len(instantes_ordenados) >= 2:
        intervalo_medio_segundos = round(
            sum(
                (atual - anterior).total_seconds()
                for anterior, atual in zip(instantes_ordenados, instantes_ordenados[1:])
            )
            / (len(instantes_ordenados) - 1),
            2,
        )
    else:
        intervalo_medio_segundos = None

    if duracao_segundos > 0:
        taxa_por_minuto = round(len(instantes_ordenados) / (duracao_segundos / 60), 4)
    else:
        taxa_por_minuto = 0.0

    def formatar_duracao(total_segundos):
        if total_segundos is None:
            return None
        total_segundos = int(round(total_segundos))
        if total_segundos < 60:
            return f"{total_segundos} segundos"
        minutos, segundos = divmod(total_segundos, 60)
        return f"{minutos}m {segundos}s" if segundos else f"{minutos}m"

    return {
        "primeira_tentativa": formatar_instante(primeira),
        "ultima_tentativa": formatar_instante(ultima),
        "duracao_segundos": duracao_segundos,
        "duracao_texto": formatar_duracao(duracao_segundos),
        "intervalo_medio_segundos": intervalo_medio_segundos,
        "intervalo_medio_texto": formatar_duracao(intervalo_medio_segundos),
        "eventos_relacionados": len(instantes_ordenados),
        "taxa_eventos_por_minuto": taxa_por_minuto,
    }


def construir_mapeamento_mitre(id_alerta, evidencia=None):
    """Mapeia evidências de autenticação, sem transformar coincidências em técnicas."""
    evidencia = evidencia or {}

    if id_alerta == "AUTH-002":
        usuarios = evidencia.get("usuarios", [])
        tentativas = int(evidencia.get("tentativas", 0) or 0)
        duracao_segundos = int(evidencia.get("duracao_segundos", 0) or 0)
        contagens_usuario = evidencia.get("contagens_usuario", {})
        distribuicao_lenta = all(
            int(contagem) <= 2 for contagem in contagens_usuario.values()
        ) if contagens_usuario else False

        if (
            len(set(usuarios)) >= 3
            and tentativas >= 5
            and duracao_segundos <= 300
            and distribuicao_lenta
        ):
            subtecnica = "T1110.003"
            nome_subtecnica = "Password Spraying"
            confianca = "MEDIA"
            justificativa = (
                "A janela curta contém pelo menos cinco falhas distribuídas entre "
                "três ou mais contas, com até duas tentativas por conta. Esse padrão "
                "é compatível com Password Spraying (T1110.003), mas não comprova "
                "o objetivo do atacante."
            )
        else:
            subtecnica = None
            nome_subtecnica = None
            confianca = "BAIXA"
            justificativa = (
                "Há falhas distribuídas pelo mesmo IP, mas os dados não satisfazem "
                "todos os critérios de padronização usados para classificar password spraying. "
                "A associação permanece no T1110 geral."
            )
    else:
        subtecnica = "T1110.001"
        nome_subtecnica = "Password Guessing"
        confianca = "MEDIA"
        justificativa = (
            "Falhas repetidas contra uma única conta em janela curta são compatíveis "
            "com password guessing; não confirmam que o atacante obteve credenciais."
        )

    subtecnicas = []
    if subtecnica:
        subtecnicas.append(f"{subtecnica} — {nome_subtecnica}")

    return {
        "mitre_tecnicas": ["T1110 — Brute Force"],
        "mitre_tecnica": "T1110",
        "mitre_nome_tecnica": "Brute Force",
        "mitre_subtecnicas": subtecnicas,
        "mitre_subtecnica": subtecnica,
        "mitre_nome_subtecnica": nome_subtecnica,
        "mitre_justificativa": justificativa,
        "mitre_confianca": confianca,
    }


def detectar_falhas_em_intervalo(eventos, intervalo=5):
    falhas_por_usuario = {}
    for evento in eventos:
        if evento["status"] == "FAILED":
            falhas_por_usuario.setdefault(evento["usuario"], []).append(
                evento["timestamp"]
            )

    alertas = {}
    for usuario, instantes in falhas_por_usuario.items():
        instantes.sort()
        for inicio in range(len(instantes)):
            fim = inicio
            while (
                fim < len(instantes)
                and instantes[fim] - instantes[inicio] <= timedelta(minutes=intervalo)
            ):
                fim += 1

            quantidade = fim - inicio
            if quantidade < 3:
                continue

            inicio_alerta = instantes[inicio]
            fim_alerta = instantes[fim - 1]
            eventos_janela = [
                evento for evento in eventos
                if evento["usuario"] == usuario
                and evento["status"] == "FAILED"
                and inicio_alerta <= evento["timestamp"] <= fim_alerta
            ]
            ips_origem = sorted({
                evento["ip_origem"]
                for evento in eventos_janela
                if evento.get("ip_origem")
            })
            contexto = calcular_contexto_temporal([
                evento["timestamp"] for evento in eventos_janela
            ])
            alertas[f"AUTH-001:{usuario}"] = {
                "id": "AUTH-001",
                "data": inicio_alerta.date().isoformat(),
                "severidade": "ALTA" if quantidade >= 5 else "MEDIA",
                "usuario": usuario,
                "tentativas": quantidade,
                "inicio": formatar_instante(inicio_alerta),
                "fim": formatar_instante(fim_alerta),
                **contexto,
                "ips_origem": ips_origem,
                "ip_origem": ips_origem[0] if len(ips_origem) == 1 else None,
                "classificacao_ips": {
                    ip: classificar_ip(ip) for ip in ips_origem
                },
                "classificacao_ip": (
                    classificar_ip(ips_origem[0])
                    if len(ips_origem) == 1 else "MULTIPLO"
                ),
                "metadados_ips": [
                    construir_metadados_ip(ip) for ip in ips_origem
                ],
                "hosts": sorted({evento["host"] for evento in eventos_janela}),
                **construir_mapeamento_mitre("AUTH-001"),
                "descricao": (
                    "Multiplas falhas de autenticacao em curto intervalo"
                ),
            }
            break

    return alertas


def detectar_tentativas_distribuidas_por_ip(
    eventos, intervalo=5, limite_tentativas=5, usuarios_minimos=3
):
    falhas_por_ip = {}
    for evento in eventos:
        if (
            evento["status"] == "FAILED"
            and evento.get("ip_origem")
            and evento.get("tipo_evento", "AUTHENTICATION")
            in ("AUTHENTICATION", "LOGIN")
        ):
            falhas_por_ip.setdefault(evento["ip_origem"], []).append(evento)

    alertas = {}
    for ip_origem, falhas in falhas_por_ip.items():
        falhas.sort(key=lambda evento: evento["timestamp"])
        for inicio in range(len(falhas)):
            fim = inicio
            while (
                fim < len(falhas)
                and falhas[fim]["timestamp"] - falhas[inicio]["timestamp"]
                <= timedelta(minutes=intervalo)
            ):
                fim += 1

            janela = falhas[inicio:fim]
            usuarios = sorted({evento["usuario"] for evento in janela})
            if len(janela) >= limite_tentativas and len(usuarios) >= usuarios_minimos:
                instante_inicio = janela[0]["timestamp"]
                contexto = calcular_contexto_temporal([
                    evento["timestamp"] for evento in janela
                ])
                alertas[f"AUTH-002:{ip_origem}"] = {
                    "id": "AUTH-002",
                    "data": instante_inicio.date().isoformat(),
                    "severidade": "ALTA",
                    "ip_origem": ip_origem,
                    "classificacao_ip": classificar_ip(ip_origem),
                    "metadados_ip": construir_metadados_ip(ip_origem),
                    "usuarios": usuarios,
                    "tentativas": len(janela),
                    "inicio": formatar_instante(instante_inicio),
                    "fim": formatar_instante(janela[-1]["timestamp"]),
                    **contexto,
                    "hosts": sorted({evento["host"] for evento in janela}),
                    "tipo_evento": sorted({
                        evento["tipo_evento"] for evento in janela
                    }),
                    **construir_mapeamento_mitre("AUTH-002", {
                        "usuarios": usuarios,
                        "tentativas": len(janela),
                        "duracao_segundos": int(contexto["duracao_segundos"]),
                        "contagens_usuario": {
                            usuario: sum(
                                1 for evento in janela
                                if evento["usuario"] == usuario
                            )
                            for usuario in usuarios
                        },
                    }),
                    "descricao": (
                        "Falhas de autenticacao contra varias contas "
                        "a partir do mesmo IP em curto intervalo"
                    ),
                }
                break

    return alertas


def _data_do_alerta(alerta):
    data_alerta = alerta.get("data")
    if data_alerta:
        try:
            return date.fromisoformat(str(data_alerta)).isoformat()
        except ValueError:
            pass

    for campo in ("inicio", "registrado_em"):
        valor = alerta.get(campo)
        if not valor:
            continue
        try:
            instante = datetime.fromisoformat(str(valor).replace("Z", "+00:00"))
            return instante.date().isoformat()
        except ValueError:
            continue

    return date.today().isoformat()


def _carregar_historico(caminho):
    try:
        with caminho.open("r", encoding="utf-8") as arquivo:
            historico = json.load(arquivo)
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError):
        return []

    if not isinstance(historico, list):
        return []
    return [registro for registro in historico if isinstance(registro, dict)]


def salvar_alertas(alertas, caminho="alertas.json"):
    caminho = Path(caminho)
    historico = _carregar_historico(caminho)
    agora = datetime.now().astimezone().isoformat(timespec="seconds")
    novos_alertas = 0

    for dados in alertas.values():
        registro = {**dados, "data": _data_do_alerta(dados)}
        indice_duplicado = next((
            indice for indice, existente in enumerate(historico)
            if existente.get("id") == registro.get("id")
            and (
                registro.get("id") == "AUTH-001"
                and existente.get("usuario") == registro.get("usuario")
                or registro.get("id") == "AUTH-002"
                and existente.get("ip_origem") == registro.get("ip_origem")
                or registro.get("id") not in ("AUTH-001", "AUTH-002")
                and existente.get("usuario") == registro.get("usuario")
                and existente.get("ip_origem") == registro.get("ip_origem")
            )
            and _data_do_alerta(existente) == registro["data"]
            and existente.get("inicio") == registro.get("inicio")
            and existente.get("fim") == registro.get("fim")
        ), None)
        if indice_duplicado is not None:
            registro_atualizado = {**historico[indice_duplicado], **registro}
            registro_atualizado.setdefault("registrado_em", agora)
            historico[indice_duplicado] = registro_atualizado
            continue

        registro["registrado_em"] = agora
        historico.append(registro)
        novos_alertas += 1

    caminho.parent.mkdir(parents=True, exist_ok=True)
    arquivo_temporario = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=caminho.parent,
            prefix=f".{caminho.name}.",
            suffix=".tmp",
            delete=False,
        ) as arquivo:
            arquivo_temporario = Path(arquivo.name)
            json.dump(historico, arquivo, indent=4, ensure_ascii=False)
            arquivo.write("\n")
            arquivo.flush()
            os.fsync(arquivo.fileno())
        os.replace(arquivo_temporario, caminho)
    finally:
        if arquivo_temporario is not None and arquivo_temporario.exists():
            arquivo_temporario.unlink()

    print(f"Novos alertas registrados: {novos_alertas}")
    return novos_alertas


def main():
    try:
        eventos = carregar_eventos("eventos.log")
    except FileNotFoundError:
        print("Erro: arquivo eventos.log nao encontrado.")
        return

    if not eventos:
        print("Nenhum evento valido encontrado.")
        return

    total_eventos = len(eventos)
    total_falhas = analisar_eventos(eventos)
    total_sucessos = total_eventos - total_falhas

    print("\n========== SENTINELLAB AI ==========")
    print(f"\nTotal de eventos: {total_eventos}")
    print(f"Acessos bem-sucedidos: {total_sucessos}")
    print(f"Acessos malsucedidos: {total_falhas}")
    print("Classificacao geral:", classificar_evento(total_falhas))

    falhas = analisar_falhas_por_usuario(eventos)
    print("\n========== FALHAS POR USUARIO ==========")
    for usuario, quantidade in falhas.items():
        print(f"{usuario}: {quantidade} falhas")

    atividade = analisar_atividade_usuario(eventos)
    print("\n========== ATIVIDADE DOS USUARIOS ==========")
    for usuario, dados in atividade.items():
        print(f"\nUsuario: {usuario}")
        print(f"Acessos bem-sucedidos: {dados['SUCCESS']}")
        print(f"Acessos malsucedidos: {dados['FAILED']}")
        print("Classificacao:", classificar_evento(dados["FAILED"]))

    horarios = analisar_falhas_por_horario(eventos)
    print("\n========== FALHAS POR HORARIO ==========")
    for hora, quantidade in sorted(horarios.items()):
        print(f"{hora}: {quantidade} falhas")

    alertas = detectar_falhas_em_intervalo(eventos)
    alertas.update(detectar_tentativas_distribuidas_por_ip(eventos))
    print("\n========== ALERTAS DE SEGURANCA ==========")
    if alertas:
        for dados in alertas.values():
            print(f"\nID: {dados['id']}")
            print(f"Severidade: {dados['severidade']}")
            if dados.get("usuario"):
                print(f"Usuario: {dados['usuario']}")
                if dados.get("ips_origem"):
                    print(f"IPs de origem: {', '.join(dados['ips_origem'])}")
                if dados.get("hosts"):
                    print(f"Hosts: {', '.join(dados['hosts'])}")
            if dados.get("id") == "AUTH-002" and dados.get("ip_origem"):
                print(f"IP de origem: {dados['ip_origem']}")
                print(f"Contas atingidas: {', '.join(dados['usuarios'])}")
            print(f"Tentativas: {dados['tentativas']}")
            print(f"Intervalo: {dados['inicio']} ate {dados['fim']}")
            print(f"Descricao: {dados['descricao']}")
    else:
        print("Nenhum alerta identificado.")

    salvar_alertas(alertas)
    print("\nAlertas exportados para alertas.json")
    print("\n========== FIM DO RELATORIO ==========")


if __name__ == "__main__":
    main()