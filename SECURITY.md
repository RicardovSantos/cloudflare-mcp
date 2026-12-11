# Segurança

Este servidor dá a um agente de IA acesso à sua conta Cloudflare. DNS, e-mail e Workers decidem para onde vão o tráfego e as mensagens dos seus domínios. O que ele consegue fazer é, no limite, **o que o seu token permite**. Leia antes de ligar a escrita.

## O que ele faz para reduzir risco

- **Somente leitura por padrão.** `PERMITIR_ESCRITA` e `PERMITIR_DESTRUTIVO` vêm desligados. Com a escrita desligada, as ferramentas de escrita nem preparam nada.
- **Escrita em duas etapas.** Cada ferramenta de escrita só prepara e devolve prévia + código. Só `confirmar_acao` executa. O código é de uso único, expira (padrão 15 min) e some também no cancelamento. Os interruptores são conferidos de novo na confirmação.
- **Ações perigosas com trava extra.** Apagar (zona, DNS, regra, Worker), importar DNS, alterar SSL/configurações, redirecionamentos, firewall e regras de acesso, encaminhamento de e-mail, publicar Worker, rotas, pausar zona e qualquer `api_cloudflare` que não seja `GET` exigem `PERMITIR_DESTRUTIVO=true` **e** `confirmo_perigoso=true`.
- **O token só vai para a API do Cloudflare.** Destino validado pelo host **exato** (`api.cloudflare.com`), https, sem usuário/senha e porta 443; `https://api.cloudflare.com.atacante.com/...` é recusado. **Redirecionamentos não são seguidos**, então o token não pode ser levado a outro host.
- **Identificadores validados.** Ids de registro, regra e e-mail só aceitam 32 caracteres hexadecimais; nomes de Worker, chaves de configuração e tipos de regra seguem formatos estritos. `..`, `/`, `%2e`, `%2f`, barra invertida e caracteres de controle são recusados, para um valor vindo de texto de terceiros não conseguir apontar a requisição (com o seu token) para outra rota da API.
- **Prévia honesta.** Mostra os parâmetros exatos. Para `publicar_worker`, mostra o código (até 3.000 caracteres), tamanho e hash, e avisa que ele passa a rodar na borda; **valores de variáveis nunca aparecem** (só os nomes), nem no histórico.
- **Sem estado em disco.** Ações pendentes e histórico ficam só em memória.
- **Fail-closed.** Sem `MCP_SECRET` válido (24+ caracteres) o servidor nem sobe; só `/<segredo>/mcp` responde, o resto é 404. A API configurada precisa ser https.
- Container roda como usuário sem privilégios.

## Limitações honestas

- **A confirmação é uma convenção, não uma barreira técnica.** O servidor não sabe se uma pessoa leu a prévia: quem chamar `confirmar_acao` com o código certo (e a flag, se perigosa) executa. Um agente enganado por texto malicioso poderia fazer as duas chamadas. A proteção real é o **token**: crie-o com o mínimo de permissões, só nas zonas necessárias, **somente leitura** sempre que der, e mantenha `PERMITIR_ESCRITA=false` a menos que precise.
- **Injeção de prompt.** Comentários de registros, nomes de regras, rotas e o conteúdo de Workers existentes podem conter texto feito para induzir o agente a agir. Leia a prévia (destino, conteúdo, e-mail) antes de aprovar e nunca aprove algo que você não pediu.
- **Criar/editar DNS é "escrita comum".** Apontar um registro para outro servidor ou trocar um MX pode desviar tráfego ou e-mail, mas é uma operação rotineira; por isso a prévia mostra o conteúdo exato e `apagar_dns` é que exige a trava extra. Se isso não é aceitável no seu cenário, deixe `PERMITIR_ESCRITA=false`.
- **`api_cloudflare` é genérico.** Não conhece o efeito de cada rota; toda escrita por ele é classificada como perigosa e a prévia mostra método, caminho e corpo como serão enviados. Com `GET`, ele lê qualquer coisa que o token alcance (por exemplo, listas de tokens, regras de acesso, configurações de Zero Trust), e isso passa pelo modelo e pelo serviço de IA que você usa.
- **Workers executam código.** Publicar um Worker com rota ligada permite responder por um domínio seu. A prévia mostra o código, mas não o analisa.
- **Mudanças já feitas não têm desfazer.** Apagar zona, Worker ou regra é irreversível aqui (`exportar_dns` serve de backup antes de mexer em DNS).
- **Ações pendentes e histórico se perdem ao reiniciar** o servidor.
- O segredo vai na URL, por compatibilidade com clientes que não enviam cabeçalho. Logs de proxy podem registrá-la: trate-a como senha. A comparação do caminho é feita pelo roteador, não em tempo constante.
- Sem TLS embutido e sem limite de requisições de entrada: use proxy reverso. Segredo único, sem rotação automática. A API do Cloudflare tem limite de requisições por token.

## Reportar uma vulnerabilidade

Abra uma *security advisory* privada em **Security → Report a vulnerability** neste repositório. Não abra issue pública com detalhes de exploração.
