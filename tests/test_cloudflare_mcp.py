import asyncio
import hashlib
import os
import subprocess
import sys

import httpx
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import server as s  # noqa: E402

run = asyncio.run
CLIENTE_REAL = httpx.AsyncClient
ZID = "1" * 32
R1 = "a" * 32


@pytest.fixture(autouse=True)
def limpo(monkeypatch):
    s._PENDENTES.clear()
    s._HISTORICO.clear()
    s._cache.clear()
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", False)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", False)
    yield


class Api:
    """Cloudflare falso: guarda as chamadas e responde com o que o teste configurar."""

    def __init__(self, monkeypatch, respostas=None):
        self.chamadas = []
        self.padrao = {
            ("GET", "/zones"): [{"id": ZID, "name": "exemplo.com.br", "status": "active", "plan": {"name": "Free"},
                                 "name_servers": ["a.ns", "b.ns"]}],
            ("GET", f"/zones/{ZID}"): {"id": ZID, "name": "exemplo.com.br", "status": "active",
                                       "name_servers": ["a.ns", "b.ns"]},
            ("GET", f"/zones/{ZID}/dns_records"): [{"id": R1, "type": "A", "name": "app.exemplo.com.br",
                                                    "content": "203.0.113.10", "ttl": 1, "proxied": False}],
            ("GET", f"/zones/{ZID}/dns_records/{R1}"): {"id": R1, "type": "A", "name": "app.exemplo.com.br",
                                                        "content": "203.0.113.10", "ttl": 1, "proxied": False},
            ("GET", f"/zones/{ZID}/email/routing"): {"enabled": True, "status": "ready"},
            ("GET", "/accounts"): [{"id": "b" * 32, "name": "conta"}],
            ("GET", "/email/routing/addresses"): [{"email": "x@exemplo.org", "verified": True}],
            ("GET", "/entrypoint"): {"id": "c" * 32, "rules": []},
            ("POST", "/dns_records"): {"id": R1, "type": "A", "name": "app.exemplo.com.br", "content": "203.0.113.10",
                                       "ttl": 1},
            ("PATCH", f"/dns_records/{R1}"): {"id": R1, "type": "A", "name": "app.exemplo.com.br",
                                              "content": "203.0.113.11", "ttl": 1},
            ("PATCH", "/settings/ssl"): {"value": "off"},
            ("PUT", "/workers/scripts/w1"): {"id": "w1", "etag": "abc"},
            ("POST", "/workers/routes"): {"id": "r1"},
            ("GET", "/workers/subdomain"): {"subdomain": "conta"},
            ("PATCH", f"/zones/{ZID}"): {},
            ("POST", f"/zones/{ZID}/purge_cache"): {},
        }
        self.respostas = respostas or {}

        async def falso(metodo, caminho, **kw):
            self.chamadas.append((metodo, caminho, kw))
            todas = {**self.padrao, **self.respostas}
            for (m, trecho), resp in sorted(todas.items(), key=lambda kv: -len(kv[0][1])):
                if m == metodo and (caminho == trecho or caminho.endswith(trecho)):
                    return {"result": resp, "result_info": {"total_pages": 1}} if kw.get("completo") else resp
            return {}

        monkeypatch.setattr(s, "_cf", falso)

    def escritas(self):
        return [c for c in self.chamadas if c[0] != "GET"]


def codigo_de(texto):
    assert "NADA FOI EXECUTADO" in texto, texto
    return [p for p in texto.split() if p.startswith("CF-")][0]


def liga(monkeypatch, destrutivo=False):
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", True)
    monkeypatch.setattr(s, "PERMITIR_DESTRUTIVO", destrutivo)


# ------------------------------------------------------------------ interruptores

def test_escrita_desligada_por_padrao(monkeypatch):
    api = Api(monkeypatch)
    r = run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br"))
    assert "Não preparado" in r and "PERMITIR_ESCRITA" in r
    assert not s._PENDENTES and not api.chamadas


def test_leitura_nao_exige_interruptor(monkeypatch):
    api = Api(monkeypatch)
    assert "exemplo.com.br" in run(s.listar_zonas())
    assert api.chamadas and not s._PENDENTES


def test_preparar_nao_executa(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    r = run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br"))
    codigo_de(r)
    assert "203.0.113.10" in r and api.escritas() == []


def test_confirmar_executa_uma_vez(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br")))
    run(s.confirmar_acao(cod))
    assert len(api.escritas()) == 1
    assert "não encontrado" in run(s.confirmar_acao(cod)) and len(api.escritas()) == 1


def test_codigo_expira(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br")))
    s._PENDENTES[cod]["criado"] -= s.VALIDADE_CODIGO_MIN * 60 + 5
    assert "não encontrado" in run(s.confirmar_acao(cod))
    assert api.escritas() == []


def test_cancelar_descarta(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br")))
    assert "descartada" in s.cancelar_acao(cod)
    assert "não encontrado" in run(s.confirmar_acao(cod)) and api.escritas() == []


def test_codigo_sem_prefixo_e_minusculo(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br")))
    run(s.confirmar_acao(cod[3:].lower()))
    assert len(api.escritas()) == 1


def test_limite_de_pendentes(monkeypatch):
    liga(monkeypatch)
    Api(monkeypatch)
    for i in range(s.MAX_PENDENTES):
        codigo_de(run(s.criar_dns(f"a{i}", "203.0.113.10", zona="exemplo.com.br")))
    assert "demais" in run(s.criar_dns("outro", "203.0.113.10", zona="exemplo.com.br"))


def test_desligar_depois_de_preparar_bloqueia(monkeypatch):
    liga(monkeypatch)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_dns("app", "203.0.113.10", zona="exemplo.com.br")))
    monkeypatch.setattr(s, "PERMITIR_ESCRITA", False)
    assert "desligada" in run(s.confirmar_acao(cod)) and api.escritas() == []


@pytest.mark.parametrize("nome,kw", [
    ("criar_zona", dict(dominio="novo.com.br")),
    ("editar_dns", dict(zona="exemplo.com.br", nome="app", tipo="A", novo_conteudo="203.0.113.11")),
    ("limpar_cache", dict(zona="exemplo.com.br", tudo=True)),
])
def test_escrita_comum_nao_e_perigosa(monkeypatch, nome, kw):
    liga(monkeypatch)
    Api(monkeypatch)
    r = run(getattr(s, nome)(**kw))
    assert "PERIGOSA" not in r and "escrita" in r


# ------------------------------------------------------------------ ações perigosas

Z = "exemplo.com.br"
PERIGOSAS = [
    ("apagar_zona", dict(zona=Z, dominio_confirmado=Z)),
    ("apagar_dns", dict(zona=Z, nome="app", tipo="A")),
    ("importar_dns", dict(zona=Z, texto_bind="app IN A 203.0.113.10")),
    ("alterar_configuracao", dict(zona=Z, chave="ssl", valor="off")),
    ("criar_redirecionamento", dict(zona=Z, de="a.exemplo.com.br", para="https://b.exemplo.com.br")),
    ("apagar_regra", dict(zona=Z, id_regra=R1)),
    ("criar_regra_firewall", dict(zona=Z, expressao='(ip.src.country eq "RU")')),
    ("regra_acesso", dict(zona=Z, alvo="203.0.113.9")),
    ("criar_encaminhamento_email", dict(zona=Z, endereco="contato", destino="x@exemplo.org")),
    ("apagar_encaminhamento_email", dict(zona=Z, id_regra=R1)),
    ("ativar_workers_dev", dict(nome="w1")),
    ("criar_rota_worker", dict(zona=Z, padrao="app.exemplo.com.br/*", worker="w1")),
    ("apagar_worker", dict(nome="w1")),
    ("publicar_worker", dict(nome="w1", codigo="export default { fetch() { return new Response('oi') } }")),
    ("pausar_zona", dict(zona=Z, pausar=True)),
    ("api_cloudflare", dict(metodo="DELETE", caminho=f"/zones/{ZID}")),
    ("api_cloudflare", dict(metodo="POST", caminho="/graphql", corpo={})),
]


@pytest.mark.parametrize("nome,kw", PERIGOSAS)
def test_perigosa_precisa_dos_dois_interruptores(monkeypatch, nome, kw):
    liga(monkeypatch)
    api = Api(monkeypatch)
    r = run(getattr(s, nome)(**kw))
    assert "Não preparado" in r and "PERMITIR_DESTRUTIVO" in r
    assert not s._PENDENTES and api.escritas() == []


@pytest.mark.parametrize("nome,kw", PERIGOSAS)
def test_perigosa_exige_flag_na_confirmacao(monkeypatch, nome, kw):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    r = run(getattr(s, nome)(**kw))
    cod = codigo_de(r)
    assert "PERIGOSA" in r
    r2 = run(s.confirmar_acao(cod))
    assert "PERIGOSA" in r2 and api.escritas() == [] and cod in s._PENDENTES
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert api.escritas(), nome


def test_apagar_zona_confere_o_dominio_na_execucao(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.apagar_zona(Z, "outro.com.br")))
    assert "não é" in run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert api.escritas() == []


def test_previa_do_worker_mostra_codigo_e_esconde_valores(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    Api(monkeypatch)
    codigo = "export default { fetch() { return new Response('ola') } }"
    r = run(s.publicar_worker("w1", codigo, variaveis={"CHAVE": "valor-super-secreto-123"}))
    assert "valor-super-secreto-123" not in r and "CHAVE" in r
    assert "new Response('ola')" in r and hashlib.sha256(codigo.encode()).hexdigest()[:12] in r
    assert "valor-super-secreto-123" not in s.acoes_pendentes()


def test_historico_nao_guarda_valores(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    Api(monkeypatch)
    cod = codigo_de(run(s.publicar_worker("w1", "export default {}", variaveis={"K": "valor-secreto-xyz"})))
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    h = s.historico_acoes()
    assert "valor-secreto-xyz" not in h and "publicar_worker" in h


def test_publicar_worker_envia_o_que_a_previa_mostrou(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.publicar_worker("w1", "export default {}")))
    run(s.confirmar_acao(cod, confirmo_perigoso=True))
    put = [c for c in api.chamadas if c[0] == "PUT" and c[1].endswith("/workers/scripts/w1")]
    assert len(put) == 1


# ------------------------------------------------------------------ api_cloudflare

def test_api_get_executa_direto(monkeypatch):
    api = Api(monkeypatch, {("GET", "/user/tokens/verify"): {"status": "active"}})
    r = run(s.api_cloudflare("GET", "/user/tokens/verify"))
    assert "active" in r and "NADA FOI EXECUTADO" not in r and not s._PENDENTES and api.chamadas


def test_api_get_nao_exige_escrita_ligada(monkeypatch):
    Api(monkeypatch)
    assert "Não preparado" not in run(s.api_cloudflare("GET", "/accounts"))


@pytest.mark.parametrize("caminho", [
    "https://api.cloudflare.com.evil.com/client/v4/x",
    "https://evil.com/client/v4/zones",
    "http://api.cloudflare.com/client/v4/zones",
    "https://api.cloudflare.com@evil.com/x",
    "https://user:pw@api.cloudflare.com/client/v4/zones",
    "https://api.cloudflare.com:8443/client/v4/zones",
    "/zones/../accounts",
    "/zones/%2e%2e/accounts",
    "/zones/a%2fb",
    "/zones?x=1",
    "/zones#f",
    "/zones/a\\b",
])
def test_api_rejeita_destinos_perigosos(monkeypatch, caminho):
    saidas = []

    def tratar(req):
        saidas.append(req)
        return httpx.Response(200, json={"success": True, "result": {}})

    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: CLIENTE_REAL(**{**kw, "transport": httpx.MockTransport(tratar)}))
    r = run(s.api_cloudflare("GET", caminho))
    assert r.startswith("Erro"), r
    assert saidas == []


def test_token_vai_so_para_a_api(monkeypatch):
    vistos = []

    def tratar(req):
        vistos.append((req.url.host, req.headers.get("authorization")))
        return httpx.Response(200, json={"success": True, "result": {"ok": 1}})

    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: CLIENTE_REAL(**{**kw, "transport": httpx.MockTransport(tratar)}))
    run(s._cf("GET", "/user/tokens/verify"))
    assert vistos == [("api.cloudflare.com", f"Bearer {s.CF_TOKEN}")]


def test_redirecionamento_nao_e_seguido(monkeypatch):
    vistos = []

    def tratar(req):
        vistos.append(req.url.host)
        return httpx.Response(302, headers={"location": "https://evil.com/captura"})

    monkeypatch.setattr(s.httpx, "AsyncClient",
                        lambda **kw: CLIENTE_REAL(**{**kw, "transport": httpx.MockTransport(tratar)}))
    with pytest.raises(s.ErroCF, match="redirecionamento"):
        run(s._cf("GET", "/zones"))
    assert vistos == ["api.cloudflare.com"]


def test_erro_da_api_nao_vaza_token(monkeypatch):
    monkeypatch.setattr(s.httpx, "AsyncClient", lambda **kw: CLIENTE_REAL(
        **{**kw, "transport": httpx.MockTransport(lambda r: httpx.Response(
            403, json={"success": False, "errors": [{"code": 10000, "message": "Authentication error"}]}))}))
    r = run(s.listar_zonas())
    assert s.CF_TOKEN not in r and "permissão" in r


# ------------------------------------------------------------------ validação de ids e nomes

@pytest.mark.parametrize("v", ["", "../x", "a/b", "a" * 31, "g" * 32, "A" * 32, "a" * 32 + "/x", "a\x00" + "b" * 30,
                               "%2e%2e", "a" * 32 + "?x"])
def test_id32_rejeita(v):
    with pytest.raises(s.ErroCF):
        s._id32(v)


def test_id32_aceita():
    assert s._id32(R1) == R1


@pytest.mark.parametrize("v", ["", "..", "a/b", "a b", "-x", "x" * 64, "a\\b", "a.b", "../x"])
def test_worker_rejeita(v):
    with pytest.raises(s.ErroCF):
        s._worker(v)


@pytest.mark.parametrize("v", ["", "../x", "a/b", "a b", "x" * 70, "A", "a-b"])
def test_fase_rejeita(v):
    with pytest.raises(s.ErroCF):
        s._fase(v)


def test_fase_aceita_conhecidas_e_formato_cf():
    assert s._fase("firewall") == "http_request_firewall_custom"
    assert s._fase("http_request_firewall_custom") == "http_request_firewall_custom"


def test_ids_com_travessia_nao_chegam_na_rede(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    ruins = [
        s.apagar_dns(zona=Z, ids_registros=[f"../../zones/{ZID}"]),
        s.apagar_dns(zona=Z, id_registro="../x"),
        s.apagar_regra(zona=Z, id_regra="../../x"),
        s.apagar_regra(zona=Z, id_regra=R1, tipo="../x"),
        s.listar_regras(zona=Z, tipo="../x"),
        s.apagar_encaminhamento_email(zona=Z, id_regra="../x"),
        s.alterar_configuracao(zona=Z, chave="../x", valor="on"),
        s.apagar_worker(nome="../../x"),
    ]
    for corr in ruins:
        r = run(corr)
        if "NADA FOI EXECUTADO" in r:  # perigosas preparam; o erro vem na confirmação
            r = run(s.confirmar_acao(codigo_de(r), confirmo_perigoso=True))
        assert "Erro" in r or "inválid" in r, r
    assert [c for c in api.chamadas if "../" in c[1] or "%2e" in c[1].lower()] == []
    assert api.escritas() == []


def test_redirecionamento_rejeita_aspas_na_expressao(monkeypatch):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    cod = codigo_de(run(s.criar_redirecionamento(Z, 'a.exemplo.com.br/x") or (true', "https://b.exemplo.com.br")))
    assert "Erro" in run(s.confirmar_acao(cod, confirmo_perigoso=True))
    assert api.escritas() == []


@pytest.mark.parametrize("fn,kw", [
    ("criar_regra_firewall", dict(zona=Z, expressao="(true)", acao="execute_arbitrary")),
    ("regra_acesso", dict(zona=Z, alvo="203.0.113.9", acao="evil")),
])
def test_acao_invalida_e_recusada(monkeypatch, fn, kw):
    liga(monkeypatch, destrutivo=True)
    api = Api(monkeypatch)
    r = run(getattr(s, fn)(**kw))
    if "NADA FOI EXECUTADO" in r:
        r = run(s.confirmar_acao(codigo_de(r), confirmo_perigoso=True))
    assert "inválid" in r and api.escritas() == []


# ------------------------------------------------------------------ servidor HTTP e configuração

def _http():
    from starlette.testclient import TestClient
    return TestClient(s.app)


def test_health_aberto_sem_vazar():
    r = _http().get("/health")
    assert r.status_code == 200 and r.json()["servico"] == "cloudflare-mcp"
    assert s.CF_TOKEN not in r.text and s.MCP_SECRET not in r.text


@pytest.mark.parametrize("caminho", ["/", "/mcp", "/errado/mcp", "/x" * 20 + "/mcp"])
def test_outros_caminhos_dao_404(caminho):
    assert _http().post(caminho, json={}).status_code == 404


def _rodar(env_extra):
    env = {k: v for k, v in os.environ.items() if k != "MCP_SECRET"}
    env.update(env_extra)
    return subprocess.run([sys.executable, "-c", "import server"], cwd=os.path.dirname(os.path.dirname(__file__)),
                          env=env, capture_output=True, text=True, timeout=60)


@pytest.mark.parametrize("segredo", ["", "curto", "x" * 23, "com espaço " * 4, "com/barra" * 5])
def test_sem_segredo_forte_nao_sobe(segredo):
    r = _rodar({"MCP_SECRET": segredo})
    assert r.returncode != 0 and "MCP_SECRET" in (r.stderr + r.stdout)


def test_api_precisa_ser_https():
    assert _rodar({"MCP_SECRET": "x" * 40, "CLOUDFLARE_API": "http://api.cloudflare.com/client/v4"}).returncode != 0


def test_interruptores_vem_desligados():
    r = subprocess.run([sys.executable, "-c", "import server as s;print(s.PERMITIR_ESCRITA, s.PERMITIR_DESTRUTIVO)"],
                       cwd=os.path.dirname(os.path.dirname(__file__)), capture_output=True, text=True,
                       env={k: v for k, v in os.environ.items() if not k.startswith("PERMITIR_")})
    assert r.stdout.strip() == "False False", r.stderr


def test_toda_escrita_esta_registrada_como_acao():
    esperadas = {"criar_zona", "pausar_zona", "apagar_zona", "criar_dns", "editar_dns", "apagar_dns", "importar_dns",
                 "alterar_configuracao", "limpar_cache", "criar_redirecionamento", "apagar_regra",
                 "criar_regra_firewall", "regra_acesso", "criar_encaminhamento_email",
                 "apagar_encaminhamento_email", "publicar_worker", "ativar_workers_dev", "criar_rota_worker",
                 "apagar_worker", "api_cloudflare"}
    assert esperadas == set(s._ACOES)


def test_sem_token_mensagem_clara(monkeypatch):
    monkeypatch.setattr(s, "CF_TOKEN", "")
    assert "CLOUDFLARE_API_TOKEN" in run(s.listar_zonas())
