# Contribuindo com o Fecha a Porta

Obrigado pelo interesse! Este projeto nasceu para ajudar dono de pequena
empresa a entender a segurança do próprio site sem precisar de jargão.

## Regras da casa

1. **Defensivo, sempre.** Nenhuma contribuição pode adicionar exploração,
   força bruta, bypass, tentativa de login ou qualquer técnica ofensiva.
   O Fecha a Porta só faz requisições de leitura (GET) educadas em
   domínio próprio/autorizado.
2. **PT-BR sem jargão.** Todo achado novo precisa de "o que é", "por que
   importa" e "como fechar essa porta" escritos para quem não é técnico.
3. **Sem falso positivo.** Arquivo exposto só é marcado com assinatura de
   conteúdo confirmada — status 200 sozinho não basta.
4. **Zero dependências.** Só biblioteca padrão do Python.
5. **Teste junto.** Checagem nova vem com teste (servidor local de
   fixture ou teste unitário da função de avaliação).

## Rodando os testes

```bash
pip install -e .
python -m unittest discover -s tests -v
fecha-a-porta demo
```

## Ideias bem-vindas

- Novas checagens defensivas com explicação clara.
- Melhorias nas explicações e nos passos de correção.
- Correções de falso positivo/negativo com caso reproduzível.
