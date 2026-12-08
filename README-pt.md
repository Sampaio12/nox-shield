# nox-shield 🛡️

**Auditoria defensiva de segurança para código Python — local e offline.**
**Sem nuvem. Sem API key. Nenhum código sai da sua máquina.**

O `nox-shield` procura problemas reais de segurança em código Python — segredo embutido no código, SQL injection, command injection, criptografia fraca, deserialização insegura, TLS desativado — e depois roda uma **segunda passada** que descarta os prováveis falsos positivos, com o motivo de cada descarte. Ele só relata; nunca corrige sozinho. Um humano revisa e aprova cada correção.

Criado por [Marcelo Sampaio](https://github.com/Sampaio12), seguindo o princípio do [NOX-NEXT](https://github.com/Sampaio12): uma ferramenta pode propor, analisar e preparar — nunca assumir uma ação sensível sozinha.

## Por que o nox-shield é diferente

A IA escreve muito código hoje — e muito dele chega com as mesmas vulnerabilidades clássicas. As ferramentas em alta no fim de 2026 atacam isso de jeitos diferentes:

| Ferramenta / abordagem | Como funciona | Custo |
|---|---|---|
| **nox-shield (este projeto)** | Regras locais e offline + validador de segunda passada, só biblioteca padrão do Python | Sem nuvem, sem chave, nada sai da máquina; as regras são simples e dá para inspecionar |
| Skills de auditoria em nuvem | Enviam o código para um modelo revisar | Potente, mas o código sai da sua máquina e precisa de API key |
| Agentes locais de segurança com IA | Rodam um modelo no seu PC | Análise profunda, mas precisa de GPU / download grande e é lento num notebook comum |
| Scanners SAST clássicos | Motores de regras grandes, muitas vezes pagos | Completos, mas pesados de instalar e barulhentos sem ajuste |

O `nox-shield` é um scanner heurístico leve com 18 regras regex inspecionáveis. Ele encontra padrões de risco comuns, mas **não é um SAST completo**: pode deixar passar vulnerabilidades e também gerar falsos positivos. Um resultado limpo não prova que o código é seguro; achados importantes sempre exigem revisão humana.

Nenhum número de estrelas ou benchmark é afirmado aqui — rode no seu próprio código e julgue pelos resultados.

## Instalação

Sem dependências. Só Python 3.9+.

```bash
git clone https://github.com/Sampaio12/nox-shield.git
cd nox-shield
```

## Como usar

```bash
# Escanear um arquivo
python3 -m nox_shield.cli scan examples/vulnerable.py

# Escanear um projeto inteiro, com relatórios Markdown + JSON
python3 -m nox_shield.cli scan myproject/ --format both --output reports/

# Falhar no CI quando houver um achado high ou pior confirmado
python3 -m nox_shield.cli scan . --fail-on high

# Listar todas as regras
python3 -m nox_shield.cli rules
```

## Exemplo de saída

```
$ python3 -m nox_shield.cli scan examples/vulnerable.py
nox-shield — scanned examples/vulnerable.py
Findings: 23 total · 22 confirmed · 1 discarded by validator
  [CRITICAL] SEC001 examples/vulnerable.py:16 — Hardcoded secret / password / API key
  [CRITICAL] SEC001 examples/vulnerable.py:17 — Hardcoded secret / password / API key
  [CRITICAL] SEC010 examples/vulnerable.py:30 — Dynamic code execution (eval / exec)
  [HIGH]     SEC003 examples/vulnerable.py:52 — Possible SQL injection (string-built query)
  ...
```

> Nota: escanear este próprio repositório vai sinalizar os trechos intencionalmente vulneráveis de `examples/` e `tests/` — é de propósito. Escaneie os seus projetos, não os arquivos de teste.

O relatório em Markdown traz, para cada achado, *por que importa* e *como corrigir* — e uma seção separada com tudo o que o validador descartou, com o motivo.

## Regras (18)

| ID | Severidade | Regra |
|---|---|---|
| SEC001 | critical | Segredo / senha / API key embutido no código |
| SEC002 | critical | Chave de acesso AWS no código |
| SEC003 | high | SQL injection (query montada com string) |
| SEC004 | high | XSS (dado do usuário sem escape no HTML) |
| SEC005 | critical | Command injection (`os.system` / `shell=True`) |
| SEC006 | high | Path traversal (entrada do usuário no caminho do arquivo) |
| SEC007 | critical | Deserialização insegura (pickle / `yaml.load`) |
| SEC008 | medium | Hash fraco (MD5 / SHA1) |
| SEC009 | medium | Aleatoriedade fraca para valor de segurança |
| SEC010 | critical | Execução dinâmica de código (`eval` / `exec`) |
| SEC011 | high | Verificação TLS desativada (`verify=False`) |
| SEC012 | medium | Modo debug ligado (`debug=True`) |
| SEC013 | high | CORS aberto para todo mundo (`origins="*"`) |
| SEC014 | high | Segredo JWT / de sessão embutido no código |
| SEC015 | high | URL HTTP sem TLS |
| SEC016 | high | Contexto SSL sem verificação |
| SEC017 | medium | Dado sensível em log / print |
| SEC018 | low | Senha embutida numa URL / string de conexão |

## O validador (segunda passada)

Um scanner que grita “lobo” toda hora é pior que nenhum scanner. O validador relê cada achado no contexto e descarta — com motivo — quando claramente não é um risco real, por exemplo:

- um segredo que é claramente um placeholder (`your-api-key-here`)
- MD5 explicitamente chamado com `usedforsecurity=False`
- achados de `random` dentro de arquivos de teste (código de exemplo/demo e produção continua em análise)
- HTTP simples somente quando o host analisado é exatamente `localhost`, `127.0.0.1` ou `::1`

O validador **não confia** em comentários `# nosec` ou `# noqa`, não suprime debug hardcoded por causa de comentários próximos e não considera a palavra `example` em qualquer ponto da linha como prova de que um segredo é falso.

Os achados descartados continuam listados no relatório, para um humano conferir. O validador nunca apaga código.

## Segurança e privacidade

- **100% local e offline.** O scanner lê arquivos na sua máquina e escreve um relatório. Não faz nenhuma requisição de rede, não precisa de API key e não envia nada para lugar nenhum.
- Rejeita arquivos-fonte que sejam links simbólicos, limita cada arquivo a 10 MiB e cada projeto a 10.000 arquivos Python / 100 MiB, ignorando ambientes virtuais, VCS e dependências.
- Relatórios Markdown/JSON ocultam linhas associadas a possíveis segredos, senhas, chaves AWS, logs sensíveis e URLs com credenciais. Os arquivos são gravados atomicamente e destinos que sejam links simbólicos são rejeitados.
- `--min-severity` filtra apenas a exibição/relatório; não esconde achados da verificação independente `--fail-on` do CI.
- **Sem telemetria, sem rastreamento, sem cookies** — não há servidor nenhum.
- **Só defensivo.** A ferramenta encontra vulnerabilidades para um humano corrigir. Não contém código de exploit e não deve ser usada contra sistemas que você não possui ou não tem autorização explícita para testar.
- **Sem segredo real neste repositório.** Os exemplos usam só placeholders falsos. Se algum dia encontrar uma credencial real num commit, revogue-a imediatamente.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os testes cobrem todas as regras, os casos de falso positivo do validador, os dois arquivos de exemplo (o vulnerável tem que sinalizar, o limpo não pode) e os relatórios Markdown/JSON. Só biblioteca padrão — sem pytest.

## Como contribuir

Veja [CONTRIBUTING.md](CONTRIBUTING.md). Contribuições defensivas, local-first, sem segredos reais.

## Licença

MIT — veja [LICENSE](LICENSE). Copyright © 2026 Marcelo Sampaio.

---

*English: see [README.md](README.md).*
