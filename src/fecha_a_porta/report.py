"""Relatórios do Fecha a Porta: terminal, HTML (CSS embutido) e JSON."""

from __future__ import annotations

import html
import json

from .models import ROTULOS_SEVERIDADE, ResultadoAuditoria

_CORES = {
    "critica": "#b91c1c",
    "alta": "#ea580c",
    "media": "#ca8a04",
    "baixa": "#2563eb",
    "info": "#6b7280",
}


def resumo_terminal(resultado: ResultadoAuditoria) -> str:
    linhas = [
        f"Fecha a Porta · {resultado.dominio}" + ("  (DEMO — dados fictícios)" if resultado.demo else ""),
        f"Nota: {resultado.nota}/100 — {resultado.veredito()}",
    ]
    contagem = resultado.contagem_por_severidade()
    for severidade in ("critica", "alta", "media", "baixa", "info"):
        if contagem[severidade]:
            linhas.append(f"  {ROTULOS_SEVERIDADE[severidade]}: {contagem[severidade]}")
    if resultado.achados:
        linhas.append("")
        linhas.append("Portas abertas, da mais grave para a menos grave:")
        for achado in resultado.achados_ordenados:
            linhas.append(
                f"  [{ROTULOS_SEVERIDADE[achado.severidade]}] {achado.titulo}"
            )
    else:
        linhas.append("Nenhuma porta aberta encontrada nas checagens realizadas. 🎉")
    return "\n".join(linhas)


def relatorio_json(resultado: ResultadoAuditoria) -> str:
    return json.dumps(resultado.to_dict(), ensure_ascii=False, indent=2) + "\n"


def _cor_da_nota(nota: int) -> str:
    if nota >= 90:
        return "#15803d"
    if nota >= 70:
        return "#65a30d"
    if nota >= 40:
        return "#ca8a04"
    return "#b91c1c"


def relatorio_html(resultado: ResultadoAuditoria) -> str:
    esc = html.escape
    contagem = resultado.contagem_por_severidade()
    selo_demo = (
        '<p class="demo">⚠️ Relatório de demonstração — loja e achados '
        "fictícios, gerados offline. Nenhum site foi acessado.</p>"
        if resultado.demo
        else ""
    )
    cartoes = []
    for achado in resultado.achados_ordenados:
        cor = _CORES[achado.severidade]
        evidencia = (
            f'<p class="evidencia"><strong>Evidência:</strong> {esc(achado.evidencia)}</p>'
            if achado.evidencia
            else ""
        )
        cartoes.append(
            f"""
      <article class="achado" style="border-left-color:{cor}">
        <h3><span class="selo" style="background:{cor}">{esc(ROTULOS_SEVERIDADE[achado.severidade])}</span>
        {esc(achado.titulo)}</h3>
        <p><strong>O que é:</strong> {esc(achado.o_que_e)}</p>
        <p><strong>Por que importa:</strong> {esc(achado.por_que_importa)}</p>
        <p><strong>Como fechar essa porta:</strong> {esc(achado.como_fechar)}</p>
        {evidencia}
      </article>"""
        )
    if not cartoes:
        cartoes.append(
            '<article class="achado ok"><h3>🎉 Nenhuma porta aberta encontrada</h3>'
            "<p>As checagens realizadas não encontraram problemas. Continue "
            "atualizando o site e rode a auditoria de tempos em tempos.</p></article>"
        )
    checagens = "".join(f"<li>{esc(c)}</li>" for c in resultado.checagens_realizadas)
    resumo_severidades = " · ".join(
        f"{ROTULOS_SEVERIDADE[s]}: {contagem[s]}"
        for s in ("critica", "alta", "media", "baixa", "info")
        if contagem[s]
    ) or "Sem achados"
    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Fecha a Porta · {esc(resultado.dominio)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
         margin: 0; background: #f6f7f9; color: #1f2430; }}
  main {{ max-width: 820px; margin: 0 auto; padding: 32px 20px 64px; }}
  header {{ text-align: center; margin-bottom: 24px; }}
  h1 {{ margin: 0 0 4px; font-size: 1.7rem; }}
  .dominio {{ color: #555; margin: 0; }}
  .demo {{ background: #fef3c7; border: 1px solid #f59e0b; border-radius: 8px;
           padding: 10px 14px; }}
  .nota {{ font-size: 4rem; font-weight: 800; color: {_cor_da_nota(resultado.nota)};
           line-height: 1; margin: 16px 0 4px; }}
  .veredito {{ font-size: 1.1rem; margin: 0 0 6px; }}
  .resumo {{ color: #555; margin: 0; }}
  .achado {{ background: #fff; border: 1px solid #e3e6eb; border-left: 6px solid #999;
             border-radius: 10px; padding: 16px 20px; margin: 14px 0; }}
  .achado.ok {{ border-left-color: #15803d; }}
  .achado h3 {{ margin: 0 0 10px; font-size: 1.05rem; }}
  .selo {{ color: #fff; border-radius: 999px; padding: 2px 10px;
           font-size: .75rem; vertical-align: middle; margin-right: 6px; }}
  .evidencia {{ color: #555; font-size: .9rem; word-break: break-word; }}
  footer {{ color: #666; font-size: .9rem; margin-top: 32px; }}
</style>
</head>
<body>
<main>
  <header>
    <h1>🚪 Fecha a Porta</h1>
    <p class="dominio">{esc(resultado.dominio)}</p>
    {selo_demo}
    <p class="nota">{resultado.nota}<small>/100</small></p>
    <p class="veredito">{esc(resultado.veredito())}</p>
    <p class="resumo">{esc(resumo_severidades)}</p>
  </header>
  {''.join(cartoes)}
  <footer>
    <h2>Checagens realizadas</h2>
    <ul>{checagens}</ul>
    <p>Auditoria defensiva e educada: só requisições de leitura (GET), sem
    tentativa de login, sem exploração. Não substitui um teste de invasão
    (pentest) profissional. Gerado em {esc(resultado.gerado_em)} pelo
    <a href="https://github.com/eufelipepereira/fecha-a-porta">Fecha a Porta</a>.</p>
  </footer>
</main>
</body>
</html>
"""
