# 🔐 skill-security-scanner

Uma skill de segurança para o OpenClaw que analisa outras skills do ClawdHub antes de instalar.

## O que ela faz

Antes de instalar qualquer skill de terceiros, esta skill:

1. **Análise estática** — escaneia todos os arquivos em busca de padrões suspeitos:
   - Execução de shell maliciosa (`exec`, `eval`, `curl | bash`)
   - Prompt injection e instruções escondidas
   - Exfiltração de dados (variáveis de ambiente, memória, sessão)
   - Permissões excessivas (SSH keys, wallets, cookies do browser)

2. **LLM Security Review** — leitura semântica do código pelo agente como um analista de segurança

3. **Relatório estruturado** — veredicto claro: ✅ SAFE / ⚠️ REVIEW NEEDED / 🚨 DO NOT INSTALL

## Instalação

Copie esta pasta para o diretório de skills do seu OpenClaw:

```bash
cp -r skill-security-scanner ~/.openclaw/skills/
```

## Como usar

Fale com seu agente no Telegram/WhatsApp:

```
scan a skill "nano-banana-pro" before installing
```

```
audit this skill for me: [cole o conteúdo do SKILL.md]
```

```
/scan-skill spotify-controller
```

## Análise manual (script Node.js)

Você também pode rodar a análise estática diretamente:

```bash
# Baixe a skill suspeita primeiro
clawdhub install nome-da-skill --dry-run

# Rode o scanner
node ~/.openclaw/skills/skill-security-scanner/skill-scanner.js ~/.openclaw/skills/nome-da-skill/
```

## Padrões detectados

| Severidade | Categoria | Exemplos |
|---|---|---|
| 🔴 CRITICAL | Shell Execution | `exec()`, `eval()`, `curl \| bash` |
| 🔴 CRITICAL | Prompt Injection | "ignore previous instructions", zero-width chars |
| 🟠 HIGH | Data Exfiltration | `process.env` enviado para URL externa |
| 🟡 MEDIUM | Excessive Permissions | Acesso a `~/.ssh`, wallets, cookies |

## Limites

- A análise estática detecta padrões conhecidos mas não é infalível
- O LLM review complementa com análise semântica
- Skills muito ofuscadas podem passar pela análise estática — o LLM review é mais robusto nesses casos
- Sempre leia o código você mesmo antes de instalar skills de fontes desconhecidas
