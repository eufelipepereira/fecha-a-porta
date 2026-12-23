# Checagens do Fecha a Porta

Cada checagem é determinística: mesmos dados, mesmo resultado. A nota
começa em 100 e perde pontos por achado — **crítica −25, alta −15,
média −8, baixa −4, informativo 0** — com piso em 0.

## Ética e etiqueta da coleta

- Auditoria real só com `--autorizado` (domínio próprio ou autorização
  explícita do dono).
- Só requisições GET, sequenciais, com pausa de 0,35s entre caminhos,
  timeout de 6s e corpo limitado a 128 KB.
- User-Agent identificável:
  `FechaAPorta/0.1 (+https://github.com/eufelipepereira/fecha-a-porta)`.
- Nenhuma tentativa de login, força bruta, exploração ou bypass.

## 1. HTTPS

- **Site não responde em HTTPS** — crítica. Sem cadeado, dados do
  cliente viajam abertos e o navegador mostra "não seguro".
- **HTTP não redireciona para HTTPS** — alta. Quem entra pelo endereço
  antigo continua na versão sem proteção.

## 2. Certificado TLS

- **Certificado inválido ou vencido** — crítica. O navegador mostra
  alerta vermelho e o cliente desiste.
- **Vence em menos de 30 dias** — alta. Tempo de renovar antes do susto.
- **Protocolo antigo** (anterior ao TLS 1.2) — alta.

## 3. Headers de segurança (página inicial)

| Header ausente | Severidade | Para que serve |
|---|---|---|
| Strict-Transport-Security (HSTS) | média | Navegador usa sempre a versão com cadeado |
| Content-Security-Policy (CSP) | média | Limita de onde a página carrega scripts |
| X-Frame-Options / frame-ancestors | baixa | Impede embutir a loja em página de golpe |
| X-Content-Type-Options | baixa | Impede o navegador de adivinhar tipo de arquivo |
| Referrer-Policy | baixa | Limita o endereço compartilhado com sites externos |

`frame-ancestors` dentro da CSP conta como proteção equivalente ao
X-Frame-Options.

## 4. Arquivos expostos

Caminhos testados: `/.env`, `/.git/HEAD`, `/.git/config`,
`/backup.zip`, `/backup.sql`, `/wp-config.php.bak`, `/.DS_Store`,
`/phpinfo.php`, `/info.php`, `/.svn/entries`.

**Regra anti-falso-positivo:** só marca exposto se o status for 200
**e** o conteúdo bater com a assinatura esperada — por exemplo, `.env`
precisa conter atribuições `CHAVE=valor`, `.git/HEAD` precisa começar
com `ref: refs/`, `backup.zip` precisa começar com a assinatura ZIP
(`PK`). Site SPA ou página de erro personalizada que responde 200 para
tudo **não** gera achado.

Severidades: `.env`, `.git`, `backup.sql` e `wp-config.php.bak` são
**críticos** (senhas e dados de cliente); `backup.zip`, `phpinfo` e
`.svn` são **altos**; `.DS_Store` é **médio** (entrega o mapa de arquivos).

## 5. Painéis comuns

`/admin`, `/wp-admin` e `/phpmyadmin`. Só marcamos se a página
realmente parecer uma tela de login (campo de senha e afins) — de novo,
para não acusar site SPA. Existir não é falha: o achado (médio; alto
para phpMyAdmin) orienta senha forte, 2FA, limite de tentativas e
restrição de IP. **Nenhuma tentativa de login é feita.**

## 6. Cookies da página inicial

Agrupado por problema, listando os cookies afetados:

- **Sem Secure** — média: o crachá pode viajar sem cadeado.
- **Sem HttpOnly** — média: script da página consegue ler o crachá.
- **Sem SameSite** — baixa: outro site pode disparar ações com a sessão.

## 7. Vazamento de versão

`Server` ou `X-Powered-By` contendo número de versão (ex.:
`Apache/2.4.57`, `PHP/8.2.1`) — **baixa**. Sem número, sem achado.

## 8. E-mail: SPF e DMARC

Consulta DNS TXT implementada com socket UDP da biblioteca padrão
(parser próprio, com suporte a ponteiros de compressão e registros em
vários pedaços).

- **Sem SPF** — alta: qualquer um pode enviar e-mail fingindo ser a loja.
- **Sem DMARC** — alta: provedor não barra a falsificação.
- **DMARC com `p=none`** — média: só observa, não barra.
- **Consulta falhou** — informativo "não foi possível verificar".
  A ferramenta nunca inventa resultado de DNS.

## 9. Listagem de diretório

Página "Index of /" em qualquer caminho testado — **alta**: o servidor
está mostrando a lista de arquivos da pasta para qualquer visitante.

## O que o Fecha a Porta NÃO faz

Não testa senhas, não tenta login, não explora vulnerabilidade, não
procura falha de código (SQL injection, XSS…) e não substitui um
pentest profissional. Ele olha as portas que qualquer visitante
enxerga — no teu site, com a tua autorização.
