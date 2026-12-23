"""Checagens determinísticas do Fecha a Porta.

Cada função recebe dados já coletados (headers, corpo, registros DNS…)
e devolve achados com explicação em PT-BR sem jargão. Separar coleta de
avaliação deixa tudo testável sem rede.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .models import Achado

# ---------------------------------------------------------------------------
# Arquivos que nunca deveriam estar acessíveis pela web.
# Só marcamos "exposto" se o status for 200 E o conteúdo bater com a
# assinatura — é isso que evita falso positivo em site SPA ou página
# de erro personalizada que responde 200 para qualquer caminho.
# ---------------------------------------------------------------------------

CAMINHOS_SENSIVEIS = [
    "/.env",
    "/.git/HEAD",
    "/.git/config",
    "/backup.zip",
    "/backup.sql",
    "/wp-config.php.bak",
    "/.DS_Store",
    "/phpinfo.php",
    "/info.php",
    "/.svn/entries",
]

PAINEIS_COMUNS = ["/admin", "/wp-admin", "/phpmyadmin"]


def _assinatura_env(texto: str) -> bool:
    atribuicoes = re.findall(r"(?m)^[A-Z][A-Z0-9_]{1,60}\s*=\s*\S+", texto)
    if len(atribuicoes) >= 2:
        return True
    return bool(
        re.search(
            r"(?m)^(DB_|DATABASE_|APP_KEY|SECRET|.*PASSWORD|.*_KEY|.*_TOKEN)[A-Z0-9_]*\s*=",
            texto,
        )
    )


def conteudo_confirma_exposicao(caminho: str, corpo: bytes) -> bool:
    """O corpo da resposta realmente parece o arquivo sensível esperado?"""
    texto = corpo.decode("utf-8", errors="ignore")
    if caminho == "/.env":
        return _assinatura_env(texto)
    if caminho == "/.git/HEAD":
        inicio = texto.strip()
        return inicio.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}", inicio))
    if caminho == "/.git/config":
        return "[core]" in texto and "repositoryformatversion" in texto
    if caminho == "/backup.zip":
        return corpo.startswith(b"PK\x03\x04")
    if caminho == "/backup.sql":
        return bool(
            re.search(
                r"(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)",
                texto,
                re.IGNORECASE,
            )
        )
    if caminho == "/wp-config.php.bak":
        return "DB_PASSWORD" in texto or bool(re.search(r"define\(\s*['\"]DB_", texto))
    if caminho == "/.DS_Store":
        return b"Bud1" in corpo[:64]
    if caminho in ("/phpinfo.php", "/info.php"):
        return "phpinfo()" in texto or ("PHP Version" in texto and "<table" in texto.lower())
    if caminho == "/.svn/entries":
        return "svn:" in texto or bool(re.search(r"(?m)^\d+\s*\n\s*\n\s*dir\s*$", texto))
    return False


_INFO_ARQUIVOS = {
    "/.env": (
        "critica",
        "Arquivo de senhas do site (.env) acessível",
        "O arquivo .env guarda as senhas e chaves que o site usa por dentro: "
        "banco de dados, e-mail, pagamentos.",
        "Quem baixa esse arquivo entra no banco de dados da loja e pode ver "
        "pedidos, clientes e senhas. É a chave da loja pendurada na porta.",
        "1) Tire o arquivo da pasta pública do site (ele deve ficar fora da "
        "pasta que a web enxerga). 2) Troque TODAS as senhas e chaves que "
        "estavam nele — considere que já foram vistas. 3) Peça ao provedor "
        "ou desenvolvedor para bloquear o acesso a arquivos começando com ponto.",
    ),
    "/.git/HEAD": (
        "critica",
        "Histórico do código (.git) acessível",
        "A pasta .git é o histórico de versões do código do site. Acessível "
        "pela web, ela permite baixar o código-fonte inteiro.",
        "Com o código na mão, um invasor procura falhas com calma — e o "
        "histórico pode conter senhas antigas que alguém já cometeu no código.",
        "1) Remova a pasta .git da pasta pública ou bloqueie o acesso a ela "
        "no servidor. 2) Revise o histórico procurando senhas e troque as que "
        "aparecerem. 3) No futuro, publique só os arquivos do site, sem a pasta .git.",
    ),
    "/.git/config": (
        "critica",
        "Configuração do repositório (.git/config) acessível",
        "Esse arquivo mostra onde o código do site é guardado e confirma que "
        "a pasta .git inteira está exposta.",
        "É o primeiro passo para baixar o código-fonte completo da loja e "
        "procurar falhas e senhas nele.",
        "Bloqueie o acesso à pasta .git no servidor (ou tire-a da pasta "
        "pública) e revise o histórico em busca de senhas expostas.",
    ),
    "/backup.zip": (
        "alta",
        "Backup do site (backup.zip) acessível",
        "Um arquivo compactado de backup está na pasta pública e qualquer "
        "pessoa pode baixá-lo sem senha.",
        "Backup costuma conter o site inteiro: código, configurações e às "
        "vezes o banco de dados com clientes e pedidos.",
        "1) Apague o arquivo da pasta pública. 2) Guarde backups fora da web "
        "(armazenamento privado, com senha). 3) Se o backup tinha senhas, troque-as.",
    ),
    "/backup.sql": (
        "critica",
        "Cópia do banco de dados (backup.sql) acessível",
        "Um arquivo com o conteúdo do banco de dados está acessível para "
        "download por qualquer pessoa.",
        "Banco de dados de loja tem nome, endereço, telefone e histórico de "
        "compra dos clientes — vazamento que gera multa (LGPD) e golpe contra eles.",
        "1) Apague o arquivo imediatamente. 2) Guarde cópias do banco fora da "
        "pasta pública, com acesso restrito. 3) Avalie, com orientação, se "
        "precisa avisar clientes e a ANPD sobre possível exposição.",
    ),
    "/wp-config.php.bak": (
        "critica",
        "Cópia da configuração do WordPress acessível",
        "O arquivo de configuração do WordPress guarda a senha do banco de "
        "dados. A cópia .bak é entregue como texto puro pelo servidor.",
        "Com a senha do banco, o invasor lê e altera tudo: produtos, preços, "
        "pedidos e dados dos clientes.",
        "1) Apague qualquer cópia (.bak, .old, .txt) de arquivos de "
        "configuração. 2) Troque a senha do banco de dados. 3) Nunca edite "
        "arquivo de configuração dentro da pasta pública.",
    ),
    "/.DS_Store": (
        "media",
        "Arquivo .DS_Store acessível",
        "Esse arquivo é criado pelo macOS e lista os nomes dos arquivos da pasta.",
        "Ele entrega o mapa da estrutura do site, o que facilita achar "
        "arquivos escondidos (backups, páginas internas).",
        "Apague os arquivos .DS_Store do servidor e bloqueie o acesso a "
        "arquivos que começam com ponto.",
    ),
    "/phpinfo.php": (
        "alta",
        "Página de diagnóstico do servidor (phpinfo) acessível",
        "A página phpinfo mostra a configuração completa do servidor: "
        "versões, pastas internas e ajustes.",
        "É o manual de instruções para um invasor escolher o ataque certo "
        "para as versões exatas que o site usa.",
        "Apague o arquivo phpinfo.php (e info.php, se existir). Diagnóstico "
        "de servidor não fica na pasta pública.",
    ),
    "/info.php": (
        "alta",
        "Página de diagnóstico do servidor (info.php) acessível",
        "A página info.php costuma ser um phpinfo esquecido, mostrando a "
        "configuração completa do servidor.",
        "É o manual de instruções para um invasor escolher o ataque certo "
        "para as versões exatas que o site usa.",
        "Apague o arquivo info.php (e phpinfo.php, se existir). Diagnóstico "
        "de servidor não fica na pasta pública.",
    ),
    "/.svn/entries": (
        "alta",
        "Histórico do código (.svn) acessível",
        "A pasta .svn é o histórico de versões (Subversion) do código do site.",
        "Permite reconstruir o código-fonte e procurar falhas e senhas antigas.",
        "Remova a pasta .svn da pasta pública ou bloqueie o acesso a ela no servidor.",
    ),
}


def achado_arquivo_exposto(caminho: str) -> Achado:
    severidade, titulo, o_que_e, por_que, como = _INFO_ARQUIVOS[caminho]
    return Achado(
        id=f"arquivo-exposto:{caminho}",
        titulo=titulo,
        severidade=severidade,
        o_que_e=o_que_e,
        por_que_importa=por_que,
        como_fechar=como,
        evidencia=f"GET {caminho} respondeu 200 com conteúdo compatível com o arquivo.",
    )


def achado_listagem_diretorio(caminho: str) -> Achado:
    return Achado(
        id=f"listagem-diretorio:{caminho}",
        titulo=f"Listagem de arquivos aberta em {caminho}",
        severidade="alta",
        o_que_e="O servidor está mostrando a lista de arquivos da pasta, "
        "como uma prateleira aberta para qualquer visitante.",
        por_que_importa="Quem vê a lista acha backups, arquivos internos e "
        "páginas que não deveriam ser públicas.",
        como_fechar="Desligue a listagem de diretório no servidor (no Apache: "
        "'Options -Indexes'; no Nginx, garanta que 'autoindex' esteja off) "
        "e coloque uma página inicial em cada pasta pública.",
        evidencia=f"GET {caminho} respondeu com página 'Index of'.",
    )


def achado_painel(caminho: str) -> Achado:
    severidade = "alta" if caminho == "/phpmyadmin" else "media"
    nome = {
        "/admin": "Painel administrativo (/admin) acessível",
        "/wp-admin": "Painel do WordPress (/wp-admin) acessível",
        "/phpmyadmin": "Gerenciador de banco de dados (phpMyAdmin) acessível",
    }[caminho]
    return Achado(
        id=f"painel:{caminho}",
        titulo=nome,
        severidade=severidade,
        o_que_e="A tela de login do painel responde para qualquer pessoa na "
        "internet. Existir não é falha — o risco é a proteção dela.",
        por_que_importa="É a porta que robôs testam dia e noite com senhas "
        "vazadas e senhas óbvias. Se uma senha fraca cair, a loja inteira cai junto.",
        como_fechar="1) Senha longa e única para cada pessoa. 2) Ative a "
        "verificação em duas etapas (2FA). 3) Limite tentativas de login "
        "(plugin ou regra do servidor). 4) Se possível, restrinja o painel "
        "aos IPs da loja ou coloque atrás de VPN.",
        evidencia=f"GET {caminho} respondeu com página de acesso (sem tentativa de login).",
    )


# ---------------------------------------------------------------------------
# HTTPS / certificado
# ---------------------------------------------------------------------------


def achados_https(
    https_responde: bool,
    http_redireciona_para_https: bool | None,
) -> list[Achado]:
    achados: list[Achado] = []
    if not https_responde:
        achados.append(
            Achado(
                id="https:ausente",
                titulo="Site não responde em HTTPS",
                severidade="critica",
                o_que_e="O site não abre com o cadeado (HTTPS) ou a conexão segura falhou.",
                por_que_importa="Sem cadeado, tudo que o cliente digita (senha, "
                "dados do pedido) viaja aberto pela rede e o navegador mostra "
                "'não seguro', espantando comprador.",
                como_fechar="Ative o certificado gratuito (Let's Encrypt) no "
                "provedor de hospedagem e force o redirecionamento de HTTP para HTTPS.",
            )
        )
        return achados
    if http_redireciona_para_https is False:
        achados.append(
            Achado(
                id="https:sem-redirecionamento",
                titulo="HTTP não redireciona para HTTPS",
                severidade="alta",
                o_que_e="Quem digita o endereço sem o 's' continua na versão "
                "sem cadeado do site.",
                por_que_importa="Cliente que entra pelo link antigo navega sem "
                "proteção e pode enviar dados pela conexão aberta.",
                como_fechar="Configure o servidor para redirecionar (301) todo "
                "acesso HTTP para o mesmo endereço em HTTPS.",
            )
        )
    return achados


def achados_certificado(
    valido: bool,
    dias_para_vencer: int | None,
    protocolo: str | None,
    erro: str = "",
) -> list[Achado]:
    achados: list[Achado] = []
    if not valido:
        achados.append(
            Achado(
                id="certificado:invalido",
                titulo="Certificado do cadeado inválido",
                severidade="critica",
                o_que_e="O certificado de segurança do site não passou na "
                "verificação do navegador.",
                por_que_importa="O navegador mostra tela de alerta vermelho e "
                "a maioria dos clientes desiste da compra na hora.",
                como_fechar="Renove/reinstale o certificado (Let's Encrypt é "
                "gratuito) e confira se ele cobre o domínio com e sem 'www'.",
                evidencia=erro,
            )
        )
    elif dias_para_vencer is not None and dias_para_vencer < 0:
        achados.append(
            Achado(
                id="certificado:vencido",
                titulo="Certificado do cadeado vencido",
                severidade="critica",
                o_que_e=f"O certificado venceu há {abs(dias_para_vencer)} dia(s).",
                por_que_importa="Site com certificado vencido mostra alerta de "
                "segurança e perde venda — e confiança.",
                como_fechar="Renove o certificado hoje e ative a renovação automática.",
            )
        )
    elif dias_para_vencer is not None and dias_para_vencer < 30:
        achados.append(
            Achado(
                id="certificado:vencendo",
                titulo=f"Certificado vence em {dias_para_vencer} dia(s)",
                severidade="alta",
                o_que_e="O certificado do cadeado está perto de vencer.",
                por_que_importa="Se vencer, o site passa a mostrar alerta de "
                "segurança para todo cliente até alguém renovar.",
                como_fechar="Renove agora e ative a renovação automática "
                "(Let's Encrypt renova sozinho quando bem configurado).",
            )
        )
    if protocolo and protocolo not in ("TLSv1.2", "TLSv1.3"):
        achados.append(
            Achado(
                id="certificado:protocolo-antigo",
                titulo=f"Conexão segura usa protocolo antigo ({protocolo})",
                severidade="alta",
                o_que_e="O servidor aceitou uma versão antiga do protocolo de "
                "criptografia da conexão.",
                por_que_importa="Versões antigas têm falhas conhecidas e podem "
                "ser interceptadas com mais facilidade.",
                como_fechar="Peça ao provedor para aceitar só TLS 1.2 e 1.3.",
                evidencia=f"Protocolo negociado: {protocolo}",
            )
        )
    return achados


def dias_ate(not_after: str, agora: datetime | None = None) -> int | None:
    """Dias até o vencimento a partir do formato do ssl.getpeercert()."""
    try:
        vencimento = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
    except (ValueError, TypeError):
        return None
    agora = agora or datetime.now(timezone.utc)
    return (vencimento - agora).days


# ---------------------------------------------------------------------------
# Headers de segurança, cookies e vazamento de versão
# ---------------------------------------------------------------------------

_HEADERS_SEGURANCA = [
    (
        "strict-transport-security",
        "media",
        "Falta o trinco do HTTPS (HSTS)",
        "O header HSTS manda o navegador usar sempre a versão com cadeado do site.",
        "Sem ele, um atacante na mesma rede do cliente pode tentar empurrar "
        "a visita para a versão sem cadeado.",
        "Adicione o header 'Strict-Transport-Security: max-age=31536000; "
        "includeSubDomains' no servidor ou na aplicação.",
    ),
    (
        "content-security-policy",
        "media",
        "Falta a política de conteúdo (CSP)",
        "O header Content-Security-Policy diz ao navegador de onde o site "
        "pode carregar scripts e outros conteúdos.",
        "Sem ele, se algum script malicioso entrar numa página, o navegador "
        "executa sem questionar — risco para quem compra e para quem administra.",
        "Comece com uma CSP em modo de observação "
        "('Content-Security-Policy-Report-Only') e depois ative a versão "
        "definitiva, liberando só as origens que o site realmente usa.",
    ),
    (
        "x-content-type-options",
        "baixa",
        "Falta o header X-Content-Type-Options",
        "Esse header impede o navegador de 'adivinhar' o tipo de um arquivo.",
        "Sem ele, um arquivo enviado por usuário pode ser interpretado como "
        "código e executado no navegador de outra pessoa.",
        "Adicione 'X-Content-Type-Options: nosniff' nas respostas do servidor.",
    ),
    (
        "referrer-policy",
        "baixa",
        "Falta a política de referência (Referrer-Policy)",
        "Esse header controla quanto do endereço da página é compartilhado "
        "quando o cliente clica num link externo.",
        "Sem ele, endereços internos (com códigos de pedido, por exemplo) "
        "podem vazar para sites de terceiros.",
        "Adicione 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
]


def _normalizar_headers(headers: dict[str, str]) -> dict[str, str]:
    return {nome.lower(): valor for nome, valor in headers.items()}


def achados_headers(headers: dict[str, str]) -> list[Achado]:
    h = _normalizar_headers(headers)
    achados: list[Achado] = []
    for nome, severidade, titulo, o_que_e, por_que, como in _HEADERS_SEGURANCA:
        if nome not in h:
            achados.append(
                Achado(
                    id=f"header:{nome}",
                    titulo=titulo,
                    severidade=severidade,
                    o_que_e=o_que_e,
                    por_que_importa=por_que,
                    como_fechar=como,
                    evidencia=f"Header '{nome}' ausente na página inicial.",
                )
            )
    # Proteção contra embutir o site em iframe de golpe (clickjacking):
    # vale X-Frame-Options OU frame-ancestors dentro da CSP.
    csp = h.get("content-security-policy", "")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        achados.append(
            Achado(
                id="header:x-frame-options",
                titulo="Site pode ser embutido em página de golpe (sem X-Frame-Options)",
                severidade="baixa",
                o_que_e="Nada impede outro site de mostrar a tua loja dentro "
                "de uma moldura invisível.",
                por_que_importa="Golpista pode sobrepor botões falsos e fazer "
                "o cliente clicar no que não vê (clickjacking).",
                como_fechar="Adicione 'X-Frame-Options: SAMEORIGIN' ou a "
                "diretiva 'frame-ancestors' na Content-Security-Policy.",
                evidencia="Sem X-Frame-Options e sem frame-ancestors na CSP.",
            )
        )
    return achados


def achados_cookies(set_cookies: list[str]) -> list[Achado]:
    """Avalia as flags dos cookies da página inicial, agrupando por problema."""
    if not set_cookies:
        return []
    sem_secure: list[str] = []
    sem_httponly: list[str] = []
    sem_samesite: list[str] = []
    for bruto in set_cookies:
        partes = [p.strip() for p in bruto.split(";")]
        nome = partes[0].split("=", 1)[0].strip() or "(sem nome)"
        atributos = {p.split("=", 1)[0].strip().lower() for p in partes[1:] if p}
        if "secure" not in atributos:
            sem_secure.append(nome)
        if "httponly" not in atributos:
            sem_httponly.append(nome)
        if "samesite" not in atributos:
            sem_samesite.append(nome)

    achados: list[Achado] = []
    if sem_secure:
        achados.append(
            Achado(
                id="cookie:sem-secure",
                titulo="Cookie sem a trava Secure",
                severidade="media",
                o_que_e="Cookie é o crachá que o site entrega ao navegador do "
                "cliente. A trava Secure faz esse crachá viajar só na conexão com cadeado.",
                por_que_importa="Sem a trava, o crachá pode vazar numa conexão "
                "sem cadeado e outra pessoa pode se passar pelo cliente logado.",
                como_fechar="Configure os cookies da aplicação com a flag Secure.",
                evidencia="Cookies sem Secure: " + ", ".join(sorted(set(sem_secure))),
            )
        )
    if sem_httponly:
        achados.append(
            Achado(
                id="cookie:sem-httponly",
                titulo="Cookie sem a trava HttpOnly",
                severidade="media",
                o_que_e="A trava HttpOnly impede que scripts da página leiam o "
                "crachá (cookie) do cliente.",
                por_que_importa="Se um script malicioso entrar numa página, ele "
                "rouba o crachá e entra na conta do cliente ou do administrador.",
                como_fechar="Configure os cookies de sessão/login com a flag HttpOnly.",
                evidencia="Cookies sem HttpOnly: " + ", ".join(sorted(set(sem_httponly))),
            )
        )
    if sem_samesite:
        achados.append(
            Achado(
                id="cookie:sem-samesite",
                titulo="Cookie sem a trava SameSite",
                severidade="baixa",
                o_que_e="A trava SameSite limita o envio do crachá quando o "
                "clique vem de outro site.",
                por_que_importa="Sem ela, um site malicioso pode disparar ações "
                "na tua loja usando a sessão de quem está logado (CSRF).",
                como_fechar="Configure os cookies com 'SameSite=Lax' (ou Strict, se o fluxo permitir).",
                evidencia="Cookies sem SameSite: " + ", ".join(sorted(set(sem_samesite))),
            )
        )
    return achados


def achados_versao(headers: dict[str, str]) -> list[Achado]:
    h = _normalizar_headers(headers)
    achados: list[Achado] = []
    for nome in ("server", "x-powered-by"):
        valor = h.get(nome, "")
        if valor and re.search(r"\d+\.\d+", valor):
            achados.append(
                Achado(
                    id=f"versao:{nome}",
                    titulo=f"Servidor anuncia a própria versão ({nome})",
                    severidade="baixa",
                    o_que_e=f"O header {nome} entrega a versão exata do "
                    f"software: '{valor}'.",
                    por_que_importa="Sabendo a versão, o invasor procura direto "
                    "as falhas conhecidas daquela versão, sem precisar testar.",
                    como_fechar="Configure o servidor para não anunciar versão "
                    "(Apache: 'ServerTokens Prod'; Nginx: 'server_tokens off'; "
                    "PHP: 'expose_php = Off').",
                    evidencia=f"{nome}: {valor}",
                )
            )
    return achados


# ---------------------------------------------------------------------------
# E-mail: SPF e DMARC
# ---------------------------------------------------------------------------


def achados_email(
    spf_registros: list[str] | None,
    dmarc_registros: list[str] | None,
) -> list[Achado]:
    """``None`` significa 'não foi possível verificar' — nunca chutamos."""
    achados: list[Achado] = []

    if spf_registros is None:
        achados.append(
            Achado(
                id="email:spf-nao-verificado",
                titulo="SPF não foi possível verificar",
                severidade="info",
                o_que_e="A consulta DNS do registro SPF não respondeu.",
                por_que_importa="Sem verificar, não dá para saber se alguém "
                "pode falsificar e-mails com o teu domínio.",
                como_fechar="Rode a auditoria de novo mais tarde; se persistir, "
                "confira o DNS do domínio no provedor.",
            )
        )
    elif not any(r.lower().startswith("v=spf1") for r in spf_registros):
        achados.append(
            Achado(
                id="email:sem-spf",
                titulo="E-mail sem SPF: qualquer um pode se passar pela loja",
                severidade="alta",
                o_que_e="O SPF é a lista oficial de servidores autorizados a "
                "enviar e-mail com o teu domínio. O domínio não tem essa lista.",
                por_que_importa="Golpista envia e-mail 'da tua loja' pedindo "
                "Pix ou senha, e o cliente acredita porque o endereço parece certo.",
                como_fechar="Publique um registro TXT de SPF no DNS com os "
                "serviços que enviam e-mail por ti (ex.: "
                "'v=spf1 include:_spf.google.com -all' para Google Workspace). "
                "Use o assistente do teu provedor de e-mail.",
            )
        )

    if dmarc_registros is None:
        achados.append(
            Achado(
                id="email:dmarc-nao-verificado",
                titulo="DMARC não foi possível verificar",
                severidade="info",
                o_que_e="A consulta DNS do registro DMARC não respondeu.",
                por_que_importa="Sem verificar, não dá para saber se e-mails "
                "falsificados com o teu domínio são barrados.",
                como_fechar="Rode a auditoria de novo mais tarde; se persistir, "
                "confira o DNS do domínio no provedor.",
            )
        )
    else:
        dmarc = next((r for r in dmarc_registros if r.lower().startswith("v=dmarc1")), None)
        if dmarc is None:
            achados.append(
                Achado(
                    id="email:sem-dmarc",
                    titulo="E-mail sem DMARC: falsificação não é barrada",
                    severidade="alta",
                    o_que_e="O DMARC diz aos provedores (Gmail, Outlook…) o que "
                    "fazer com e-mail que finge ser da tua loja: entregar, "
                    "jogar no spam ou recusar. O domínio não tem essa regra.",
                    por_que_importa="Sem DMARC, e-mail falso com o teu domínio "
                    "tem muito mais chance de chegar na caixa de entrada do cliente.",
                    como_fechar="Publique um registro TXT em '_dmarc' começando "
                    "com 'v=DMARC1; p=none; rua=mailto:teu-email' para observar, "
                    "e depois suba para 'p=quarantine' e 'p=reject'.",
                )
            )
        elif re.search(r"(?i)\bp\s*=\s*none\b", dmarc):
            achados.append(
                Achado(
                    id="email:dmarc-so-observa",
                    titulo="DMARC só observa (p=none), não barra falsificação",
                    severidade="media",
                    o_que_e="O DMARC existe, mas está no modo 'só observar': "
                    "e-mail falso continua sendo entregue.",
                    por_que_importa="É um bom primeiro passo, mas a porta "
                    "continua aberta para golpe com o nome da loja.",
                    como_fechar="Depois de conferir os relatórios por algumas "
                    "semanas, suba a política para 'p=quarantine' e depois 'p=reject'.",
                    evidencia=dmarc,
                )
            )
    return achados
