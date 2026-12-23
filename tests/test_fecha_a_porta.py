"""Testes do Fecha a Porta.

Nenhum teste acessa rede externa: os sites são servidores HTTP locais
de fixture (http.server em thread) e o DNS é testado com pacote
montado em bytes.
"""

from __future__ import annotations

import contextlib
import io
import json
import struct
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fecha_a_porta import checks
from fecha_a_porta.auditor import auditar, normalizar_dominio
from fecha_a_porta.cli import main
from fecha_a_porta.demo import resultado_demo
from fecha_a_porta.dns_txt import ErroDNS, analisar_resposta_txt, montar_consulta
from fecha_a_porta.models import Achado, ResultadoAuditoria
from fecha_a_porta.report import relatorio_html, relatorio_json


def subir_servidor(rotas: dict, padrao=None):
    """Sobe um servidor local; rotas: caminho -> (status, [(header, valor)], corpo)."""

    class Manipulador(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            status, headers, corpo = rotas.get(
                self.path, padrao or (404, [], b"nao encontrado")
            )
            if isinstance(corpo, str):
                corpo = corpo.encode()
            self.send_response(status)
            for nome, valor in headers:
                self.send_header(nome, valor)
            self.send_header("Content-Length", str(len(corpo)))
            self.end_headers()
            self.wfile.write(corpo)

        def log_message(self, *args):  # silencia o log do servidor de teste
            pass

    servidor = ThreadingHTTPServer(("127.0.0.1", 0), Manipulador)
    fio = threading.Thread(target=servidor.serve_forever, daemon=True)
    fio.start()
    return servidor, f"http://127.0.0.1:{servidor.server_address[1]}"


HEADERS_SEGUROS = [
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Server", "nginx"),
    ("Set-Cookie", "sessao=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
]


class TestAuditoriaLocal(unittest.TestCase):
    def auditar_local(self, rotas, padrao=None):
        servidor, base = subir_servidor(rotas, padrao)
        try:
            return auditar(
                "loja-teste.local",
                base_url=base,
                pausa=0,
                verificar_tls=False,
                verificar_dns=False,
            )
        finally:
            servidor.shutdown()
            servidor.server_close()

    def test_site_vulneravel(self):
        rotas = {
            "/": (
                200,
                [("Server", "Apache/2.4.57 (Ubuntu)"), ("Set-Cookie", "sessao=abc; Path=/")],
                "<html>Loja</html>",
            ),
            "/.env": (200, [], "APP_ENV=producao\nDB_HOST=localhost\nDB_PASSWORD=segredo\n"),
            "/wp-admin": (
                200,
                [],
                '<form><input type="password" name="pwd">Senha</form>',
            ),
            "/phpinfo.php": (200, [], "<title>Index of /</title>Index of /"),
        }
        resultado = self.auditar_local(rotas)
        ids = {a.id for a in resultado.achados}
        self.assertIn("arquivo-exposto:/.env", ids)
        self.assertIn("painel:/wp-admin", ids)
        self.assertIn("listagem-diretorio:/phpinfo.php", ids)
        self.assertIn("cookie:sem-secure", ids)
        self.assertIn("cookie:sem-httponly", ids)
        self.assertIn("cookie:sem-samesite", ids)
        self.assertIn("versao:server", ids)
        self.assertIn("header:strict-transport-security", ids)
        self.assertIn("header:content-security-policy", ids)
        self.assertLess(resultado.nota, 40)

    def test_site_seguro_nota_100(self):
        rotas = {"/": (200, HEADERS_SEGUROS, "<html>Loja segura</html>")}
        resultado = self.auditar_local(rotas)
        self.assertEqual(resultado.achados, [])
        self.assertEqual(resultado.nota, 100)

    def test_spa_sem_falso_positivo(self):
        # SPA responde 200 com a mesma página para qualquer caminho:
        # nada pode ser marcado como arquivo exposto nem painel.
        casca = (200, HEADERS_SEGUROS, "<html><div id='app'>Loja SPA</div></html>")
        resultado = self.auditar_local({"/": casca}, padrao=casca)
        ids = {a.id for a in resultado.achados}
        self.assertFalse(any(i.startswith("arquivo-exposto:") for i in ids), ids)
        self.assertFalse(any(i.startswith("painel:") for i in ids), ids)
        self.assertEqual(resultado.nota, 100)


class TestAssinaturas(unittest.TestCase):
    def test_env_precisa_de_assinatura(self):
        self.assertTrue(
            checks.conteudo_confirma_exposicao("/.env", b"DB_PASSWORD=x\nAPP_KEY=y\n")
        )
        self.assertFalse(
            checks.conteudo_confirma_exposicao("/.env", b"<html>pagina nao encontrada</html>")
        )

    def test_git_head(self):
        self.assertTrue(
            checks.conteudo_confirma_exposicao("/.git/HEAD", b"ref: refs/heads/main\n")
        )
        self.assertFalse(checks.conteudo_confirma_exposicao("/.git/HEAD", b"<html>oi</html>"))

    def test_backup_zip_e_sql(self):
        self.assertTrue(checks.conteudo_confirma_exposicao("/backup.zip", b"PK\x03\x04resto"))
        self.assertFalse(checks.conteudo_confirma_exposicao("/backup.zip", b"<html>oi</html>"))
        self.assertTrue(
            checks.conteudo_confirma_exposicao(
                "/backup.sql", b"-- MySQL dump\nCREATE TABLE pedidos (id int);"
            )
        )

    def test_phpinfo_e_ds_store(self):
        self.assertTrue(
            checks.conteudo_confirma_exposicao(
                "/phpinfo.php", b"<h1>PHP Version 8.2</h1><table></table>"
            )
        )
        self.assertTrue(checks.conteudo_confirma_exposicao("/.DS_Store", b"\x00\x00Bud1xyz"))


class TestAvaliacoes(unittest.TestCase):
    def test_headers_ausentes_e_frame_ancestors(self):
        ids = {a.id for a in checks.achados_headers({})}
        self.assertIn("header:x-frame-options", ids)
        # frame-ancestors na CSP dispensa o X-Frame-Options
        ids = {
            a.id
            for a in checks.achados_headers(
                {"Content-Security-Policy": "frame-ancestors 'self'"}
            )
        }
        self.assertNotIn("header:x-frame-options", ids)
        self.assertNotIn("header:content-security-policy", ids)

    def test_cookies_agrupados(self):
        achados = checks.achados_cookies(["a=1; Path=/", "b=2; Secure; HttpOnly; SameSite=Lax"])
        ids = {a.id for a in achados}
        self.assertEqual(
            ids, {"cookie:sem-secure", "cookie:sem-httponly", "cookie:sem-samesite"}
        )
        self.assertEqual(checks.achados_cookies([]), [])

    def test_versao_so_com_numero(self):
        self.assertEqual(checks.achados_versao({"Server": "nginx"}), [])
        self.assertEqual(len(checks.achados_versao({"X-Powered-By": "PHP/8.2.1"})), 1)

    def test_certificado(self):
        self.assertEqual(checks.achados_certificado(True, 90, "TLSv1.3"), [])
        ids = {a.id for a in checks.achados_certificado(True, 10, "TLSv1.3")}
        self.assertIn("certificado:vencendo", ids)
        ids = {a.id for a in checks.achados_certificado(True, -2, "TLSv1")}
        self.assertIn("certificado:vencido", ids)
        self.assertIn("certificado:protocolo-antigo", ids)
        ids = {a.id for a in checks.achados_certificado(False, None, None, "erro")}
        self.assertIn("certificado:invalido", ids)

    def test_email(self):
        ids = {a.id for a in checks.achados_email([], [])}
        self.assertEqual(ids, {"email:sem-spf", "email:sem-dmarc"})
        ids = {
            a.id
            for a in checks.achados_email(
                ["v=spf1 -all"], ["v=DMARC1; p=none; rua=mailto:a@b.com"]
            )
        }
        self.assertEqual(ids, {"email:dmarc-so-observa"})
        ids = {a.id for a in checks.achados_email(None, None)}
        self.assertEqual(
            ids, {"email:spf-nao-verificado", "email:dmarc-nao-verificado"}
        )
        self.assertEqual(
            checks.achados_email(["v=spf1 -all"], ["v=DMARC1; p=reject"]), []
        )

    def test_https(self):
        ids = {a.id for a in checks.achados_https(False, None)}
        self.assertEqual(ids, {"https:ausente"})
        ids = {a.id for a in checks.achados_https(True, False)}
        self.assertEqual(ids, {"https:sem-redirecionamento"})
        self.assertEqual(checks.achados_https(True, True), [])

    def test_nota_e_ordenacao(self):
        resultado = ResultadoAuditoria(dominio="x.example")
        resultado.achados = [
            Achado("b", "Baixa", "baixa", "", "", ""),
            Achado("c", "Crítica", "critica", "", "", ""),
            Achado("i", "Info", "info", "", "", ""),
        ]
        self.assertEqual(resultado.nota, 100 - 25 - 4)
        self.assertEqual(
            [a.severidade for a in resultado.achados_ordenados],
            ["critica", "baixa", "info"],
        )
        resultado.achados = [Achado(str(i), "C", "critica", "", "", "") for i in range(9)]
        self.assertEqual(resultado.nota, 0)  # nunca negativo


class TestDNS(unittest.TestCase):
    def _pacote_resposta(self, registros: list[bytes]) -> bytes:
        # Cabeçalho: 1 pergunta, N respostas
        cabecalho = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, len(registros), 0, 0)
        pergunta = b"\x07exemplo\x03com\x00" + struct.pack(">HH", 16, 1)
        respostas = b""
        for texto in registros:
            # TXT em dois pedaços para testar a concatenação
            meio = len(texto) // 2
            rdata = bytes([meio]) + texto[:meio] + bytes([len(texto) - meio]) + texto[meio:]
            respostas += b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
        return cabecalho + pergunta + respostas

    def test_parser_txt_com_ponteiro_e_pedacos(self):
        pacote = self._pacote_resposta([b"v=spf1 include:_spf.google.com -all", b"outro=registro"])
        self.assertEqual(
            analisar_resposta_txt(pacote),
            ["v=spf1 include:_spf.google.com -all", "outro=registro"],
        )

    def test_parser_nxdomain_e_lixo(self):
        cabecalho = struct.pack(">HHHHHH", 1, 0x8183, 1, 0, 0, 0)
        pergunta = b"\x03nao\x00" + struct.pack(">HH", 16, 1)
        self.assertEqual(analisar_resposta_txt(cabecalho + pergunta), [])
        with self.assertRaises(ErroDNS):
            analisar_resposta_txt(b"curto")

    def test_montar_consulta(self):
        consulta = montar_consulta("_dmarc.exemplo.com.br", id_consulta=7)
        self.assertTrue(consulta.startswith(struct.pack(">H", 7)))
        self.assertIn(b"\x06_dmarc\x07exemplo\x03com\x02br\x00", consulta)
        self.assertTrue(consulta.endswith(struct.pack(">HH", 16, 1)))


class TestCLIeDemo(unittest.TestCase):
    def test_recusa_sem_autorizado(self):
        erro = io.StringIO()
        with contextlib.redirect_stderr(erro):
            codigo = main(["auditar", "exemplo.com.br"])
        self.assertEqual(codigo, 2)
        self.assertIn("--autorizado", erro.getvalue())
        self.assertIn("autorização", erro.getvalue())

    def test_demo_offline_gera_relatorios(self):
        with tempfile.TemporaryDirectory() as pasta:
            html_path = str(Path(pasta) / "demo.html")
            json_path = str(Path(pasta) / "demo.json")
            saida = io.StringIO()
            with contextlib.redirect_stdout(saida):
                codigo = main(["demo", "--html", html_path, "--json", json_path])
            self.assertEqual(codigo, 0)
            self.assertIn("DEMO", saida.getvalue())
            dados = json.loads(Path(json_path).read_text(encoding="utf-8"))
            self.assertTrue(dados["demo"])
            self.assertIn("example", dados["dominio"])
            self.assertIn("fictícios", Path(html_path).read_text(encoding="utf-8"))

    def test_demo_nota_e_contagem(self):
        resultado = resultado_demo()
        contagem = resultado.contagem_por_severidade()
        self.assertEqual(contagem["critica"], 1)  # .env
        self.assertEqual(contagem["alta"], 1)  # sem SPF
        self.assertEqual(resultado.nota, 24)
        html_texto = relatorio_html(resultado)
        self.assertIn("Como fechar essa porta", html_texto)
        dados = json.loads(relatorio_json(resultado))
        self.assertEqual(dados["nota"], 24)

    def test_normalizar_dominio(self):
        self.assertEqual(
            normalizar_dominio("https://MinhaLoja.com.br/produtos?x=1"),
            "minhaloja.com.br",
        )
        self.assertEqual(normalizar_dominio("minhaloja.com.br"), "minhaloja.com.br")


if __name__ == "__main__":
    unittest.main()
