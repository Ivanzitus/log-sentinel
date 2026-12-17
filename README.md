# Log Sentinel

Analisador de logs de autenticação SSH em Python, criado como projeto de estudo de cibersegurança e automação defensiva.

Ele lê arquivos como `/var/log/auth.log` (Debian/Ubuntu) ou `/var/log/secure` (RHEL/CentOS), resume as tentativas de login e gera alertas de possível força bruta contra o SSH.

> Use apenas em laboratório próprio ou em servidores que você tem autorização para analisar. Os IPs do arquivo de exemplo são fictícios, reservados para documentação.

## O que ele detecta

- Quantidade de logins que falharam e que foram aceitos
- IPs de origem com mais tentativas que falharam
- Usuários mais visados (por exemplo, `root` e `admin`)
- Alertas quando um IP acumula muitas falhas em uma janela curta de tempo
- Se um IP que falhou várias vezes conseguiu um login aceito **depois** das falhas, o alerta sobe para nível **CRÍTICO** (um login aceito antes das falhas não conta, para não gerar falso positivo)

## Como executar

Requisito: Python 3.10 ou mais novo. Não há dependências externas.

```bash
git clone https://github.com/Ivanzitus/log-sentinel.git
cd log-sentinel
python3 src/log_sentinel.py samples/auth-exemplo.log --year 2026
```

Saída esperada com o exemplo:

```text
=== Log Sentinel — relatório de autenticação SSH ===
Linhas analisadas: 10
Logins que falharam: 7
Logins aceitos: 2

Alertas de possível força bruta:
  [ALTO] 203.0.113.10: 6 falhas entre 2026-12-14 19:02:11 e 2026-12-14 19:02:51, usuários admin, oracle, root, test.
```

## Opções

```bash
python3 src/log_sentinel.py /var/log/auth.log \
  --threshold 5 \
  --window 10 \
  --json relatorio.json \
  --csv alertas.csv
```

- `--threshold`: falhas mínimas na janela para gerar alerta (padrão: 5)
- `--window`: janela de tempo do alerta, em minutos (padrão: 10)
- `--year`: ano dos registros que não trazem ano no log (padrão: ano atual)
- `--json`: salva o relatório completo em JSON
- `--csv`: salva os alertas em CSV, para abrir em planilha

## Testes

Sem instalar nada (só a biblioteca padrão do Python):

```bash
python3 tests/run_tests.py
```

Se você tiver o pytest instalado, `python3 -m pytest tests/` também funciona.

## Estrutura

```text
log-sentinel/
├── src/
│   └── log_sentinel.py      # Analisador e interface de linha de comando
├── samples/
│   └── auth-exemplo.log     # Log fictício para demonstração
├── tests/
│   ├── test_log_sentinel.py # Testes automatizados
│   └── run_tests.py         # Roda os testes sem pytest
└── docs/
    └── como-funciona.md     # Explicação do método de detecção
```

## O que aprendi com este projeto

- Como o SSH registra sucessos e falhas de autenticação no Linux
- Como extrair dados de logs com expressões regulares
- Como transformar eventos soltos em um alerta com critério claro (limite + janela de tempo)
- Por que um login aceito depois de muitas falhas é um sinal crítico
- Medidas defensivas relacionadas: senhas fortes, autenticação por chave, fail2ban, desativar login direto de `root` e manter o sistema atualizado

## Próximos passos

- [ ] Suporte a logs de acesso web (Apache/Nginx) e erros 401/403 repetidos
- [ ] Relatório em HTML
- [ ] Integração com fail2ban para sugerir bloqueios
- [ ] Análise de logs compactados (`.gz`)

## Licença

MIT
