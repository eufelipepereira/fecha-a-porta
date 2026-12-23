"""Interface de linha de comando do Fecha a Porta."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .auditor import auditar
from .demo import resultado_demo
from .models import ResultadoAuditoria
from .report import relatorio_html, relatorio_json, resumo_terminal

MENSAGEM_RECUSA = """\
⛔ Auditoria recusada: faltou a flag --autorizado.

O Fecha a Porta só audita site próprio ou com autorização explícita do
dono. Auditar o site de outra pessoa sem permissão pode ser ilegal e
viola a ética de quem trabalha com segurança (é a regra número um do
bug bounty: só testar onde você tem permissão).

Se o site é teu — ou o dono autorizou por escrito — rode de novo assim:

  fecha-a-porta auditar {dominio} --autorizado

Quer só conhecer o relatório, sem tocar em site nenhum?

  fecha-a-porta demo
"""


def _salvar(resultado: ResultadoAuditoria, html_path: str | None, json_path: str | None) -> None:
    if html_path:
        Path(html_path).write_text(relatorio_html(resultado), encoding="utf-8")
        print(f"Relatório HTML salvo em {html_path}")
    if json_path:
        Path(json_path).write_text(relatorio_json(resultado), encoding="utf-8")
        print(f"Relatório JSON salvo em {json_path}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fecha-a-porta",
        description="Teu site tá com a porta aberta? Auditor de segurança "
        "defensivo do próprio domínio, em PT-BR e sem jargão.",
    )
    sub = parser.add_subparsers(dest="comando", required=True)

    p_auditar = sub.add_parser(
        "auditar", help="audita um domínio próprio ou autorizado"
    )
    p_auditar.add_argument("dominio", help="domínio a auditar (ex.: minhaloja.com.br)")
    p_auditar.add_argument(
        "--autorizado",
        action="store_true",
        help="declara que o domínio é teu ou que tens autorização explícita do dono",
    )
    p_auditar.add_argument("--html", metavar="ARQUIVO", help="salva o relatório HTML")
    p_auditar.add_argument("--json", metavar="ARQUIVO", help="salva o relatório JSON")

    p_demo = sub.add_parser(
        "demo", help="gera relatório fictício, 100%% offline, sem acessar site nenhum"
    )
    p_demo.add_argument("--html", metavar="ARQUIVO", help="salva o relatório HTML")
    p_demo.add_argument("--json", metavar="ARQUIVO", help="salva o relatório JSON")

    args = parser.parse_args(argv)

    if args.comando == "demo":
        resultado = resultado_demo()
        print(resumo_terminal(resultado))
        _salvar(resultado, args.html, args.json)
        return 0

    if not args.autorizado:
        print(MENSAGEM_RECUSA.format(dominio=args.dominio), file=sys.stderr)
        return 2

    print(f"Auditando {args.dominio} com requisições educadas (só leitura)…")
    resultado = auditar(args.dominio)
    print(resumo_terminal(resultado))
    _salvar(resultado, args.html, args.json)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
