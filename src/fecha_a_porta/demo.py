"""Modo demo: achados fictícios, 100% offline.

Serve para conhecer o relatório sem tocar em site nenhum. A loja é
fictícia e o domínio usa .example de propósito — não existe.
"""

from __future__ import annotations

from . import checks
from .models import ResultadoAuditoria

DOMINIO_DEMO = "loja-da-ana.example.com.br"


def resultado_demo() -> ResultadoAuditoria:
    resultado = ResultadoAuditoria(dominio=DOMINIO_DEMO, demo=True)
    resultado.checagens_realizadas = [
        "HTTPS responde",
        "HTTP redireciona para HTTPS",
        "Certificado TLS (validade e protocolo)",
        "Headers de segurança",
        "Arquivos sensíveis expostos (com assinatura de conteúdo)",
        "Listagem de diretório",
        "Painéis comuns acessíveis (sem tentativa de login)",
        "Cookies da página inicial",
        "Vazamento de versão (Server/X-Powered-By)",
        "E-mail: SPF e DMARC (DNS TXT)",
    ]
    achados = []
    # A Loja da Ana (fictícia) deixou o .env na pasta pública…
    achados.append(checks.achado_arquivo_exposto("/.env"))
    # …não tem SPF (DMARC existe e está ok neste exemplo)…
    achados += [
        a for a in checks.achados_email([], ["v=DMARC1; p=reject; rua=mailto:ana@loja-da-ana.example.com.br"])
    ]
    # …não manda os headers HSTS e CSP (os outros ela manda)…
    achados += checks.achados_headers(
        {
            "X-Frame-Options": "SAMEORIGIN",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Server": "Apache/2.4.57 (Ubuntu)",
        }
    )
    # …o painel do WordPress responde para a internet…
    achados.append(checks.achado_painel("/wp-admin"))
    # …e o cookie de sessão não tem HttpOnly (tem Secure e SameSite).
    achados += checks.achados_cookies(
        ["sessao=exemplo-ficticio; Path=/; Secure; SameSite=Lax"]
    )
    # …e o servidor anuncia a versão.
    achados += checks.achados_versao({"Server": "Apache/2.4.57 (Ubuntu)"})
    resultado.achados = achados
    return resultado
