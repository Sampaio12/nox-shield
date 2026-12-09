# Changelog — nox-shield

Todas as mudanças notáveis deste projeto serão documentadas neste arquivo.

O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).

## [Unreleased]

### Adicionado
- Registro inicial do estado atual do projeto, conforme o README: auditoria de segurança local e offline para código Python, sem nuvem e sem chave de API.
- Conjunto atual de 18 regras (SEC001 a SEC018) de detecção de segredos, injeção de comando, criptografia fraca e outras falhas, com interface de linha de comando e relatórios em JSON e SARIF, em Python apenas com a biblioteca padrão, com pacote `nox_shield/`, exemplos em `examples/` e testes em `tests/`.
