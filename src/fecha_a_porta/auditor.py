"""Coleta educada dos dados e orquestração da auditoria.

Regras de etiqueta (parte do design, não detalhe):
- Só requisições GET, sequenciais, com pausa entre caminhos.
- User-Agent identificável, com link do projeto.
- Timeout curto e corpo limitado — não baixamos arquivo grande.
- Nenhuma tentativa de login, força bruta, exploração ou bypass.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field

from . import checks
from .dns_txt import ErroDNS, consultar_txt
from .models import Achado, ResultadoAuditoria

USER_AGENT = "FechaAPorta/0.1 (+https://github.com/eufelipepereira/fecha-a-porta)"
TIMEOUT_PADRAO = 6.0
PAUSA_PADRAO = 0.35  # segundos entre requisições de caminhos
LIMITE_CORPO = 128 * 1024  # só precisamos do começo para conferir assinatura


@dataclass
class Resposta:
    status: int
    headers: dict[str, str] = field(default_factory=dict)
    set_cookies: list[str] = field(default_factory=list)
    corpo: bytes = b""


class _SemRedirecionar(urllib.request.HTTPRedirectHandler):
    """Não segue redirecionamento: queremos enxergar o 3xx."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _abrir(url: str, timeout: float) -> Resposta:
    requisicao = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    abridor = urllib.request.build_opener(_SemRedirecionar)
    try:
        with abridor.open(requisicao, timeout=timeout) as resp:
            return _ler_resposta(resp.status, resp.headers, resp)
    except urllib.error.HTTPError as exc:
        # 3xx/4xx/5xx também são resposta — lemos do mesmo jeito.
        return _ler_resposta(exc.code, exc.headers, exc)


def _ler_resposta(status: int, headers, fluxo) -> Resposta:
    try:
        corpo = fluxo.read(LIMITE_CORPO)
    except Exception:
        corpo = b""
    mapa = {nome: valor for nome, valor in headers.items()}
    cookies = headers.get_all("Set-Cookie") or [] if hasattr(headers, "get_all") else []
    return Resposta(status=status, headers=mapa, set_cookies=list(cookies), corpo=corpo)


def _buscar(url: str, timeout: float) -> Resposta | None:
    """GET único; devolve None se a conexão nem completar."""
    try:
        return _abrir(url, timeout)
    except (urllib.error.URLError, OSError, ValueError):
        return None


def _buscar_seguindo(url: str, timeout: float, max_saltos: int = 5) -> Resposta | None:
    """GET seguindo redirecionamentos manualmente (para a página inicial)."""
    atual = url
    for _ in range(max_saltos + 1):
        resposta = _buscar(atual, timeout)
        if resposta is None:
            return None
        destino = resposta.headers.get("Location") or resposta.headers.get("location")
        if resposta.status in (301, 302, 303, 307, 308) and destino:
            atual = urllib.request.urljoin(atual, destino)
            continue
        return resposta
    return resposta


def normalizar_dominio(entrada: str) -> str:
    """Aceita 'exemplo.com.br', 'https://exemplo.com.br/loja' etc."""
    dominio = entrada.strip().lower()
    dominio = re.sub(r"^https?://", "", dominio)
    dominio = dominio.split("/")[0].split("?")[0].split("#")[0]
    dominio = dominio.split("@")[-1].split(":")[0]
    return dominio.strip(".")


def _coletar_tls(dominio: str, timeout: float) -> tuple[bool, int | None, str | None, str]:
    """(certificado válido, dias para vencer, protocolo, erro)."""
    contexto = ssl.create_default_context()
    try:
        with socket.create_connection((dominio, 443), timeout=timeout) as sock:
            with contexto.wrap_socket(sock, server_hostname=dominio) as seguro:
                certificado = seguro.getpeercert() or {}
                dias = checks.dias_ate(certificado.get("notAfter", ""))
                return True, dias, seguro.version(), ""
    except ssl.SSLCertVerificationError as exc:
        erro = str(exc)
        # Tenta de novo sem verificar, só para informar o vencimento.
        contexto_livre = ssl._create_unverified_context()
        try:
            with socket.create_connection((dominio, 443), timeout=timeout) as sock:
                with contexto_livre.wrap_socket(sock, server_hostname=dominio) as seguro:
                    certificado = seguro.getpeercert() or {}
                    dias = checks.dias_ate(certificado.get("notAfter", ""))
                    return False, dias, seguro.version(), erro
        except OSError:
            return False, None, None, erro
    except OSError as exc:
        return False, None, None, str(exc)


def _parece_tela_de_login(texto_minusculo: str) -> bool:
    marcadores = (
        'type="password"',
        "type='password'",
        "wp-login",
        "phpmyadmin",
        "senha",
        "password",
        "entrar",
        "login",
    )
    return any(marcador in texto_minusculo for marcador in marcadores)


def auditar(
    dominio_entrada: str,
    *,
    timeout: float = TIMEOUT_PADRAO,
    pausa: float = PAUSA_PADRAO,
    base_url: str | None = None,
    verificar_tls: bool = True,
    verificar_dns: bool = True,
    servidor_dns: str = "1.1.1.1",
) -> ResultadoAuditoria:
    """Audita um domínio próprio/autorizado e devolve o resultado.

    ``base_url`` existe para testes locais (servidor de fixture em
    127.0.0.1); no uso real, a base é sempre https://<domínio>.
    """
    dominio = normalizar_dominio(dominio_entrada)
    base = (base_url or f"https://{dominio}").rstrip("/")
    resultado = ResultadoAuditoria(dominio=dominio)
    achados: list[Achado] = []
    realizadas = resultado.checagens_realizadas

    # 1) HTTPS responde? HTTP redireciona?
    inicial = _buscar_seguindo(base + "/", timeout)
    https_responde = inicial is not None
    realizadas.append("HTTPS responde")
    redireciona: bool | None = None
    if base_url is None:
        resposta_http = _buscar(f"http://{dominio}/", timeout)
        realizadas.append("HTTP redireciona para HTTPS")
        if resposta_http is not None:
            destino = (
                resposta_http.headers.get("Location")
                or resposta_http.headers.get("location")
                or ""
            )
            redireciona = resposta_http.status in (301, 302, 303, 307, 308) and (
                destino.startswith("https://")
            )
    achados += checks.achados_https(https_responde, redireciona)

    if inicial is not None:
        # 3) Headers de segurança
        realizadas.append("Headers de segurança")
        achados += checks.achados_headers(inicial.headers)
        # 6) Cookies
        realizadas.append("Cookies da página inicial")
        achados += checks.achados_cookies(inicial.set_cookies)
        # 7) Vazamento de versão
        realizadas.append("Vazamento de versão (Server/X-Powered-By)")
        achados += checks.achados_versao(inicial.headers)

    # 2) Certificado TLS
    if verificar_tls and base_url is None:
        realizadas.append("Certificado TLS (validade e protocolo)")
        valido, dias, protocolo, erro = _coletar_tls(dominio, timeout)
        if https_responde or not valido:
            achados += checks.achados_certificado(valido, dias, protocolo, erro)

    # 4) Arquivos expostos + 9) listagem de diretório (mesma passada)
    if inicial is not None:
        realizadas.append("Arquivos sensíveis expostos (com assinatura de conteúdo)")
        realizadas.append("Listagem de diretório")
        for caminho in checks.CAMINHOS_SENSIVEIS:
            if pausa:
                time.sleep(pausa)
            resposta = _buscar(base + caminho, timeout)
            if resposta is None or resposta.status != 200:
                continue
            if b"Index of /" in resposta.corpo or b"Index of " in resposta.corpo[:2048]:
                achados.append(checks.achado_listagem_diretorio(caminho))
            elif checks.conteudo_confirma_exposicao(caminho, resposta.corpo):
                achados.append(checks.achado_arquivo_exposto(caminho))

        # 5) Painéis comuns (só GET na porta; nunca tentamos login)
        realizadas.append("Painéis comuns acessíveis (sem tentativa de login)")
        for caminho in checks.PAINEIS_COMUNS:
            if pausa:
                time.sleep(pausa)
            resposta = _buscar_seguindo(base + caminho, timeout)
            if resposta is not None and resposta.status == 200:
                texto = resposta.corpo.decode("utf-8", errors="ignore").lower()
                if "index of /" in texto:
                    achados.append(checks.achado_listagem_diretorio(caminho))
                elif _parece_tela_de_login(texto):
                    # Só marcamos painel se a página realmente parecer uma
                    # tela de login — site SPA responde 200 para tudo e
                    # não pode gerar falso positivo aqui.
                    achados.append(checks.achado_painel(caminho))

    # 8) E-mail: SPF e DMARC
    if verificar_dns:
        realizadas.append("E-mail: SPF e DMARC (DNS TXT)")
        try:
            spf = consultar_txt(dominio, servidor=servidor_dns)
        except ErroDNS:
            spf = None
        try:
            dmarc = consultar_txt(f"_dmarc.{dominio}", servidor=servidor_dns)
        except ErroDNS:
            dmarc = None
        achados += checks.achados_email(spf, dmarc)

    resultado.achados = achados
    return resultado
