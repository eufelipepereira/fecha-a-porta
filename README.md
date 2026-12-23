# Fecha a Porta 🚪

**Teu site tá com a porta aberta?**

Auditor de segurança **defensivo** do teu próprio site, feito para dono
de pequena empresa entender — sem jargão, em português, com passo a
passo de correção para cada problema encontrado.

Loja pequena raramente cai por ataque sofisticado. Cai pela porta
aberta: o arquivo de senhas acessível, o backup esquecido na pasta
pública, o e-mail que qualquer um falsifica, o certificado que venceu.
O Fecha a Porta passa pelas portas que um invasor olharia primeiro —
**só olhando, sem forçar nada** — e devolve uma nota de 0 a 100 com a
lista do que fechar, da mais grave para a menos grave.

```
Fecha a Porta · loja-da-ana.example.com.br  (DEMO — dados fictícios)
Nota: 24/100 — Porta escancarada. Corrija os itens críticos hoje.
  Crítica: 1
  Alta: 1
  Média: 4
  Baixa: 1

Portas abertas, da mais grave para a menos grave:
  [Crítica] Arquivo de senhas do site (.env) acessível
  [Alta] E-mail sem SPF: qualquer um pode se passar pela loja
  [Média] Cookie sem a trava HttpOnly
  [Média] Falta a política de conteúdo (CSP)
  [Média] Falta o trinco do HTTPS (HSTS)
  [Média] Painel do WordPress (/wp-admin) acessível
  [Baixa] Servidor anuncia a própria versão (server)
```

## ⚖️ Ética: só no teu site (ou com autorização)

Esta é a regra número um de quem trabalha com segurança — e do bug
bounty: **só testar onde você tem permissão**.

- O comando de auditoria **exige** a flag `--autorizado`, declarando que
  o domínio é teu ou que o dono autorizou explicitamente. Sem ela, a
  ferramenta recusa e explica o porquê.
- Nada de força bruta, exploração ou bypass. Só requisições de leitura
  (GET), sequenciais, com pausa entre elas, timeout curto e
  User-Agent identificável:
  `FechaAPorta/0.1 (+https://github.com/eufelipepereira/fecha-a-porta)`.
- Nenhuma tentativa de login é feita — nem nos painéis encontrados.
- Arquivo sensível só é marcado como exposto se o **conteúdo** confirmar
  (assinatura), para não gerar falso positivo em site que responde a
  mesma página para qualquer endereço.

## Instalação

Requer Python 3.11+. **Zero dependências** — só a biblioteca padrão.

```bash
git clone https://github.com/eufelipepereira/fecha-a-porta.git
cd fecha-a-porta
pip install -e .
```

## Uso

Conhecer o relatório sem tocar em site nenhum (100% offline, dados
fictícios da "Loja da Ana"):

```bash
fecha-a-porta demo --html relatorio-demo.html
```

Auditar o teu site:

```bash
fecha-a-porta auditar minhaloja.com.br --autorizado \
  --html relatorio.html --json relatorio.json
```

O relatório HTML pode ser aberto no navegador, impresso ou enviado para
quem cuida do site. Cada achado vem com **o que é**, **por que importa**
e **como fechar essa porta**, em linguagem de dono de loja.

## O que é checado

| Checagem | O que procura |
|---|---|
| HTTPS | Site responde com cadeado? HTTP redireciona para HTTPS? |
| Certificado | Válido? Vence em menos de 30 dias? Protocolo antigo? |
| Headers de segurança | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy |
| Arquivos expostos | `.env`, `.git`, `backup.zip`, `backup.sql`, `wp-config.php.bak`, `.DS_Store`, `phpinfo.php`, `.svn` — sempre com assinatura de conteúdo |
| Painéis comuns | `/admin`, `/wp-admin`, `/phpmyadmin` respondendo para a internet (sem tentar login) |
| Cookies | Travas Secure, HttpOnly e SameSite nos cookies da página inicial |
| Vazamento de versão | `Server`/`X-Powered-By` anunciando a versão do software |
| E-mail | SPF e DMARC no DNS — alguém consegue falsificar e-mail da tua loja? |
| Listagem de diretório | Servidor mostrando a lista de arquivos de uma pasta |

Detalhe de cada checagem e das severidades em
[docs/checagens.md](docs/checagens.md). A nota começa em 100 e perde
pontos por achado: crítica −25, alta −15, média −8, baixa −4.

## Limitações honestas

- **Não substitui um pentest.** É uma passada pelas portas mais comuns,
  não um teste de invasão completo.
- **Não testa senhas** e não tenta entrar em nada — de propósito.
- **Não explora vulnerabilidade** nenhuma; só observa o que já está
  visível para qualquer visitante.
- Não enxerga o que está atrás de login, nem falhas no código da
  aplicação (SQL injection, XSS etc.).
- Se a consulta DNS falhar, SPF/DMARC são marcados como "não foi
  possível verificar" — a ferramenta nunca inventa resultado.

## Para quem é

- Dono de loja/site pequeno que quer saber, em português claro, se está
  exposto — e o que corrigir primeiro.
- Quem vende serviço para PME e quer mostrar, com relatório na mão,
  onde o cliente está vulnerável.
- Quem estuda segurança defensiva e quer um exemplo pequeno, legível e
  sem dependências (inclusive a consulta DNS TXT implementada na mão,
  com socket UDP da biblioteca padrão).

## Desenvolvimento

```bash
pip install -e .
python -m unittest discover -s tests -v
```

Os testes usam servidor HTTP local de fixture (site vulnerável, site
seguro e site SPA) — nenhum teste acessa rede externa.

## Licença

MIT — veja [LICENSE](LICENSE).
