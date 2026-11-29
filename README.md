<div align="center">

# 🛡️ Log Sentinel

**Analisador de logs SSH e Nginx/Apache para detecção de ataques comuns (Blue Team)** — escrito em **Python puro**, sem dependências externas em produção.

<p>
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python 3.10+"/>
  <img src="https://img.shields.io/badge/Zero_Dependencies-stdlib-22c55e?style=for-the-badge" alt="Zero Dependencies"/>
  <img src="https://img.shields.io/badge/Blue_Team-Log_Analysis-0F172A?style=for-the-badge" alt="Blue Team"/>
  <img src="https://img.shields.io/badge/pytest-Testes-0A9EDC?style=for-the-badge&logo=pytest&logoColor=white" alt="pytest"/>
  <img src="https://img.shields.io/badge/Vibe_Coded-Google_Antigravity_%7C_Gemini-8E75FF?style=for-the-badge&logo=googlegemini&logoColor=white" alt="Vibe Coded com Google Antigravity e Gemini"/>
</p>

</div>

---

## 🤖 Desenvolvimento Assistido por IA (Vibe Coding)

Este projeto foi construído utilizando **Vibe Coding / AI-Assisted Engineering** no modelo **Human-in-the-Loop**:

- **Ferramenta / IA utilizada:** **Google Antigravity** (com modelos **Gemini**).
- **Papel humano (direção & segurança):** definição das regras de detecção de intrusão (SSH e Web), classificação de severidades, requisito arquitetural de **zero dependências externas** para rodar em qualquer servidor Linux, revisão do código e validação com logs de amostra e `pytest`.
- **Papel da IA:** aceleração na escrita dos parsers com regex, lógica de janela deslizante (*sliding window*), exportadores (texto, JSON e HTML) e criação dos testes automatizados.

---

## 🛠️ Linguagens & Stack Tecnológica

| Camada | Tecnologias |
|---|---|
| **Linguagem principal** | **Python 3** (100% biblioteca padrão em runtime — `re`, `json`, `argparse`, `datetime`, `collections`, `html`) |
| **Saídas & Relatórios** | CLI estruturado em **Texto**, **JSON** e **HTML** (com exit code `2` para integração com `cron` e CI/CD) |
| **Qualidade & Testes** | `pytest` + logs de exemplo em `samples/` |

---

## 🔍 O que detecta

| Regra | Severidade | Descrição |
|---|---|---|
| `ssh_success_after_bruteforce` | crítica | Login aceito logo após força bruta (possível comprometimento) |
| `ssh_bruteforce` | alta | N falhas na janela deslizante (padrão 5 em 5 min) |
| `ssh_user_enumeration` | média | Muitos usuários distintos testados pelo mesmo IP |
| `ssh_root_login` | média | Login direto como `root` |
| `web_malicious_payload` | alta | `.env`, `../`, SQLi, XSS, `wp-login`, `phpmyadmin`... |
| `web_login_bruteforce` | alta | Rajada de `POST`s em rotas de login |
| `web_scan` | média | Rajada de `401`/`403`/`404` (varredura de diretórios) |
| `web_scanner_ua` | baixa | User-Agent de `sqlmap`, `nikto`, `nmap`, `hydra`... |

## 🚀 Como usar

```bash
python -m logsentinel --ssh samples/auth.log --web samples/access.log
python -m logsentinel --ssh /var/log/auth.log --json
python -m logsentinel --web access.log --html relatorio.html
pytest
```

Retorna código de saída `2` quando há alertas críticos ou altos (ideal para alertas automatizados em `cron` e pipelines CI).

## 🧱 Estrutura do Projeto

```text
logsentinel/
  parsers.py    # parsing via regex dos formatos SSH e Nginx/Apache
  detectors.py  # regras de detecção com janela deslizante
  cli.py        # interface de linha de comando (texto / JSON / HTML)
samples/        # logs de exemplo para validação
tests/          # testes automatizados (pytest)
```

## 🗺️ Roadmap
- [ ] Bloqueio automático via `ufw`/`iptables` (modo `--block`)
- [ ] Geolocalização de IPs e alertas via Telegram
- [ ] Modo `--follow` (monitoramento em tempo real)

## 👤 Autor
**Ilker Sobrinho** — estudo prático de detecção de intrusão (Blue Team) e automação em segurança com Engenharia Assistida por IA.
