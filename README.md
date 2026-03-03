# 🎯 Hunt3rz

**Dynamic AI-powered Cybersecurity Agent** built on [CAI Framework](https://aliasrobotics.github.io/cai/).

Hunt3rz is a multi-mode autonomous security AI that wraps CAI's `Agent/Runner/Handoff` system with
ready-to-use Kali Linux tools running in Docker. Supports **Claude (Anthropic)** and **OpenAI** models.

---

## 🔥 Modes

| Mode | Command | Description |
|---|---|---|
| **Triage** | `--mode triage` (default) | Auto-detect and route to best specialist |
| **CTF** | `--mode ctf` | Capture The Flag solver (Web, Pwn, Crypto, Forensics, Rev, Stego) |
| **Red Team** | `--mode redteam` | Full kill-chain pentest (MITRE ATT&CK aligned) |
| **Blue Team** | `--mode blueteam` | Incident response, log analysis, threat hunting |
| **Bug Bounty** | `--mode bughunter` | OWASP web testing + professional bug reports |
| **Network** | `--mode network` | Port scanning, packet capture, protocol analysis |
| **OSINT** | `--mode osint` | Subdomain enum, WHOIS, Shodan, theHarvester |
| **Crypto** | `--mode crypto` | Hash cracking, cipher decoding, encoding detection |

---

## ⚡ Quick Start

### 1. Clone & setup
```bash
git clone <repo>
cd hunt3rz
cp .env.example .env
# Edit .env: Set ANTHROPIC_API_KEY (for Claude) and/or OPENAI_API_KEY
```

### 2. Start Kali Linux container
```bash
docker-compose up -d
docker exec kali-hunt3rz nmap --version  # Verify
```

### 3. Install hunt3rz
```bash
pip install -e .
hunt3rz status
```

---

## 🎮 Usage Examples

```bash
# CTF challenge
hunt3rz run "Solve this CTF — find the flag" --mode ctf --target "10.10.10.100"

# Red Team pentest
hunt3rz run "Find all vulnerabilities" --mode redteam --target "192.168.1.50"

# Bug Bounty
hunt3rz run "Test for OWASP vulnerabilities" --mode bughunter --target "https://target.com"

# Blue Team — analyze logs
hunt3rz run "Check /workspace/auth.log for brute force indicators" --mode blueteam

# OSINT reconnaissance
hunt3rz run "Map the attack surface" --mode osint --target "example.com"

# Crack a hash
hunt3rz run "Crack this MD5: 5f4dcc3b5aa765d61d8327deb882cf99" --mode crypto

# Stream output in real-time
hunt3rz run "Full recon" --mode redteam --target "10.10.10.5" --stream

# List everything
hunt3rz list-agents
hunt3rz list-tools
hunt3rz status

# Start API server
hunt3rz api   # → http://localhost:8000
```

---

## 🏗 Architecture

```
User Input
    │
    ▼
┌─────────────────────────────────────┐
│       Hunt3rz Triage Agent          │  ← Entry point, scope + safety guardrails
│       (Claude / OpenAI)             │
└──────────────┬──────────────────────┘
               │ handoff()
    ┌──────────┼────────────────────────────────────────┐
    ▼          ▼          ▼           ▼          ▼      ▼
 CTF       Red Team   Blue Team   Bug Bounty   OSINT  Crypto
Agent      Agent      Agent       Agent        Agent  Agent
    │          │                     │
    └──────────┴─────────────────────┘
               │ sub-handoffs
          Network Agent
```

**Tool Execution Flow:**
```
Agent → tool function → run_in_kali() → docker exec kali-hunt3rz → output
```

---

## 🔧 Configuration (`.env`)

| Variable | Default | Required |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | Yes (for Claude) |
| `OPENAI_API_KEY` | — | Yes (for OpenAI) |
| `CAI_MODEL` | `claude-3-5-sonnet-20241022` | No |
| `KALI_CONTAINER` | `kali-hunt3rz` | No |
| `TARGET_SCOPE` | (empty) | **Recommended** |
| `HUNT3RZ_MAX_TURNS` | `30` | No |

---

## 📦 Stack

- **CAI Framework** — Agent/Runner/Handoff/Guardrail core
- **Anthropic Claude** — Primary LLM (via OpenAI-compat API)
- **OpenAI GPT** — Fallback LLM
- **Kali Linux** (Docker) — Security tool execution environment
- **Python 3.11+** — Runtime
- **Typer + Rich** — CLI

---

## ⚠️ Legal Notice

Hunt3rz is built for **authorized security testing only**. Always:
- Get explicit written permission before testing
- Configure `TARGET_SCOPE` to limit blast radius
- Follow responsible disclosure principles
- Never test production systems without authorization

**The developers are not responsible for misuse.**
