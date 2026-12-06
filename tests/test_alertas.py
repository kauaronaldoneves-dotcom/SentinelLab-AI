import json

import pytest

import sentinel
from sentinel import salvar_alertas


def criar_alerta(data="2026-12-05"):
    return {
        "id": "AUTH-001",
        "data": data,
        "severidade": "MEDIA",
        "usuario": "maria",
        "tentativas": 3,
        "inicio": "08:05",
        "fim": "08:07",
        "descricao": "Multiplas falhas de autenticacao",
    }


def test_exporta_alerta_json(tmp_path):
    caminho = tmp_path / "alertas.json"

    total = salvar_alertas({"AUTH-001:maria": criar_alerta()}, caminho)

    registros = json.loads(caminho.read_text(encoding="utf-8"))
    assert total == 1
    assert len(registros) == 1
    assert registros[0]["id"] == "AUTH-001"
    assert registros[0]["data"] == "2026-12-05"
    assert "registrado_em" in registros[0]


def test_ignora_duplicata_no_mesmo_dia_e_aceita_outro_dia(tmp_path):
    caminho = tmp_path / "alertas.json"

    assert salvar_alertas({"primeiro": criar_alerta("2026-12-05")}, caminho) == 1
    assert salvar_alertas({"repetido": criar_alerta("2026-12-05")}, caminho) == 0
    assert salvar_alertas({"dia-seguinte": criar_alerta("2026-12-06")}, caminho) == 1

    registros = json.loads(caminho.read_text(encoding="utf-8"))
    assert [registro["data"] for registro in registros] == [
        "2026-12-05",
        "2026-12-06",
    ]


@pytest.mark.parametrize("conteudo", ["", "{"], ids=["vazio", "corrompido"])
def test_recupera_json_vazio_ou_corrompido(tmp_path, conteudo):
    caminho = tmp_path / "alertas.json"
    caminho.write_text(conteudo, encoding="utf-8")

    total = salvar_alertas({"novo": criar_alerta()}, caminho)

    assert total == 1
    assert len(json.loads(caminho.read_text(encoding="utf-8"))) == 1


def test_substituicao_falha_preserva_arquivo_original(tmp_path, monkeypatch):
    caminho = tmp_path / "alertas.json"
    conteudo_original = '[{"id": "ANTIGO"}]'
    caminho.write_text(conteudo_original, encoding="utf-8")

    def falhar_substituicao(origem, destino):
        raise OSError("falha simulada de substituicao")

    monkeypatch.setattr(sentinel.os, "replace", falhar_substituicao)

    with pytest.raises(OSError, match="falha simulada"):
        salvar_alertas({"novo": criar_alerta()}, caminho)

    assert caminho.read_text(encoding="utf-8") == conteudo_original
    assert list(tmp_path.glob(".alertas.json.*.tmp")) == []