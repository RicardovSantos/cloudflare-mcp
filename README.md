<p align="center"><img src="docs/images/banner.svg" alt="cloudflare-mcp" width="100%"></p>

<p align="center">
  <a href="https://github.com/RicardovSantos/cloudflare-mcp/actions/workflows/ci.yml"><img src="https://github.com/RicardovSantos/cloudflare-mcp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/python-3.12-3776ab" alt="Python 3.12">
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-green" alt="MIT">
</p>

Servidor [MCP](https://modelcontextprotocol.io) que dá ao Claude (ou a qualquer cliente MCP) acesso à sua conta **Cloudflare** pela API v4: zonas, DNS, SSL e configurações, cache, redirecionamentos, firewall, encaminhamento de e-mail, Workers e tráfego.

**Leitura livre. Escrita desligada por padrão; quando ligada, toda escrita passa por prévia + código + confirmação.**

```
Claude ──(MCP)──> cloudflare-mcp ──(REST, token seu)──> api.cloudflare.com
```

<p align="center"><img src="docs/images/fluxo-confirmacao.svg" alt="Nenhuma escrita acontece sem prévia, código e confirmação" width="90%"></p>

> **Atenção:** DNS, e-mail e Workers decidem para onde vão o tráfego e as mensagens do seu domínio. O token define o poder real deste servidor: comece com um token **somente leitura**. Comentários e nomes vindos da API são conteúdo de terceiros. Leia o [SECURITY.md](SECURITY.md) antes de ligar a escrita.

## Por que eu fiz este MCP

| Problema | Solução |
|---|---|
| Migrei o DNS de vários domínios para o Cloudflare, e criar um subdomínio a cada serviço novo virou trabalho repetitivo no painel. | Zonas, DNS, cache, e-mail e Workers pela conversa. A escrita vem desligada e tem três níveis de poder, sempre com prévia e confirmação. |

## Três níveis de poder

| Nível | Como ligar | O que permite |
|---|---|---|
| **Leitura** (padrão) | nada | Ver zonas, DNS, configurações, regras, e-mail, Workers, tráfego; `api_cloudflare` com `GET` |
| **Escrita** | `PERMITIR_ESCRITA=true` | Criar zona, criar/editar registro DNS, limpar cache. Sempre em duas etapas |
| **Perigosa** | também `PERMITIR_DESTRUTIVO=true` | Apagar zona/DNS/regra/Worker, importar DNS, SSL e configurações, redirecionamentos, firewall, regras de acesso, encaminhamento de e-mail, publicar Worker e rotas, pausar zona, `api_cloudflare` que escreve. Duas etapas **e** `confirmo_perigoso=true` |

Cada ferramenta de escrita **só prepara**: valida, mostra a prévia do que mudaria (para Workers, o código e o hash; valores de variáveis nunca aparecem) e devolve um código `CF-XXXXXX`. Só `confirmar_acao` executa. O código vale uma vez e expira (padrão 15 min). Ações pendentes ficam só em memória.

## Ferramentas

**Leitura** (sempre disponíveis)

| Ferramenta | O que faz |
|---|---|
| `verificar_token` | Token ativo, validade, contas e total de zonas |
| `listar_zonas` / `ver_zona` | Domínios, status, plano, nameservers e principais configurações |
| `listar_dns` / `exportar_dns` | Registros DNS (filtros por tipo, nome, conteúdo) e exportação BIND |
| `ver_configuracoes` / `ver_certificados` | Configurações da zona; certificados de borda e modo SSL |
| `listar_regras` / `listar_regras_acesso` | Redirecionamentos, firewall, cache, etc.; regras de IP/país/ASN |
| `ver_email_routing` | Encaminhamento de e-mail: regras e destinos |
| `listar_workers` | Workers, rotas por zona e projetos do Pages |
| `trafego` | Requisições, visitantes, banda, cache, ameaças e países (GraphQL de analytics) |
| `verificar_ativacao` | Pede ao Cloudflare para checar se os nameservers já foram trocados (não altera a conta) |
| `api_cloudflare` (`GET`) | Qualquer leitura da API v4 |

**Escrita** (duas etapas)

| Ferramenta | Classe |
|---|---|
| `criar_zona`, `criar_dns`, `editar_dns`, `limpar_cache` | escrita |
| `apagar_zona`, `apagar_dns`, `importar_dns`, `alterar_configuracao`, `criar_redirecionamento`, `apagar_regra`, `criar_regra_firewall`, `regra_acesso`, `criar_encaminhamento_email`, `apagar_encaminhamento_email`, `publicar_worker`, `ativar_workers_dev`, `criar_rota_worker`, `apagar_worker`, `pausar_zona`, `api_cloudflare` (não `GET`) | perigosa |

**Controle das ações:** `confirmar_acao` (executa a preparada; `confirmo_perigoso=true` para as perigosas), `cancelar_acao`, `acoes_pendentes`, `historico_acoes` (sem valores).

## Como instalar

1. **Crie um token** em Cloudflare → My Profile → API Tokens, limitado às zonas que quer expor. Para começar só com leitura: *Zone:Read*, *DNS:Read*, *Zone Settings:Read*, *Analytics:Read* (e o que mais quiser ler). Dê permissões de edição apenas se for ligar `PERMITIR_ESCRITA`.
2. **Configure** copiando `.env.example` para `.env`:

| Variável | O que é | Onde o segredo vai |
|---|---|---|
| `MCP_SECRET` | Segredo do endpoint (24+ caracteres, `A-Za-z0-9_-`). **Obrigatório** | **só no `.env`/painel de segredos, nunca no Git**. `openssl rand -hex 24` |
| `CLOUDFLARE_API_TOKEN` | Token da API do Cloudflare | idem |
| `CLOUDFLARE_ACCOUNT_ID` | ID da conta (opcional: usa a primeira que o token enxerga) | não é segredo |
| `PERMITIR_ESCRITA` | `true` liga as escritas em duas etapas (padrão `false`) | não é segredo |
| `PERMITIR_DESTRUTIVO` | `true` libera as ações perigosas (padrão `false`) | não é segredo |
| `VALIDADE_CODIGO_MIN` | Validade do código de confirmação (padrão 15) | não é segredo |
| `PORT` | Porta (padrão 8000) | não é segredo |

3. **Suba:**

```bash
docker compose up -d --build        # escuta em 127.0.0.1:8000
curl http://127.0.0.1:8000/health   # {"ok": true, "servico": "cloudflare-mcp", ...}
```

Sem Docker: `pip install -r requirements.txt && uvicorn server:app --port 8000`.

4. **Conecte o cliente** MCP em `https://seu-dominio/<MCP_SECRET>/mcp`, atrás de um proxy reverso com HTTPS. Qualquer outro caminho responde 404.

## Testes

```bash
pip install -r requirements.txt pytest
python -m pytest -q
```

Sem rede nem token real: a API é simulada. Cobrem os interruptores, o fluxo prepare/confirme (uso único, expiração, cancelamento), a classificação das ações perigosas, a validação de destinos e identificadores (host exato, `..`, `%2e`, ids de 32 hex), o token nunca ir a outro host nem seguir redirecionamentos, e a prévia de Workers. O CI também roda o [gitleaks](https://github.com/gitleaks/gitleaks).

## Segurança

Leia o [SECURITY.md](SECURITY.md): o que o servidor faz, o que **não** faz (a confirmação é uma convenção do cliente, não uma barreira técnica) e como reportar uma falha.

## Licença

[MIT](LICENSE)
