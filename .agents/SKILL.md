---
name: hunt3rz-cai
description: Hunt3rz dynamic cybersecurity agent skill — integrating CAI Framework with Kali Linux Docker tools for CTF, Red Team, Blue Team, Bug Bounty, OSINT, Network analysis and Crypto operations.
---

# Hunt3rz CAI Skill

Hunt3rz wraps the **Cybersecurity AI (CAI) Framework** (`cai.sdk.agents`) to build specialized security
agents backed by Kali Linux tools running in Docker. This skill documents how to build, extend, and run
hunt3rz agents.

---

## Project Layout

```
hunt3rz/
├── hunt3rz/
│   ├── config.py              # Settings (env vars, scope, model selection)
│   ├── main.py                # CLI (typer): run | list-agents | list-tools | status | api
│   ├── agents/
│   │   ├── _model.py          # Claude / OpenAI model factory
│   │   ├── triage.py          # Entry-point router → all specialists
│   │   ├── ctf.py             # Capture The Flag solver
│   │   ├── redteam.py         # Red Team (kill-chain pentest)
│   │   ├── blueteam.py        # Blue Team (incident response / detection)
│   │   ├── bughunter.py       # Bug Bounty (OWASP-focused web testing)
│   │   ├── network.py         # Network scanning / packet analysis
│   │   ├── osint.py           # OSINT / subdomain enum / DNS
│   │   └── crypto.py          # Hash cracking / cipher decoding
│   ├── tools/
│   │   ├── docker_runner.py   # Core: run_in_kali() execution engine
│   │   ├── kali_tools.py      # nmap, gobuster, sqlmap, hydra, hashcat…
│   │   ├── web_tools.py       # subfinder, httpx, nuclei, xsstrike, wafw00f…
│   │   └── osint_tools.py     # whois, amass, theHarvester, shodan, crt.sh…
│   ├── guardrails/
│   │   ├── scope_guard.py     # Block out-of-scope targets
│   │   └── safety_guard.py    # Block destructive commands in output
│   └── prompts/               # System prompt .txt files for each mode
├── Dockerfile.kali            # Kali Linux image with all tools pre-installed
├── docker-compose.yml         # Run Kali container: docker-compose up -d
└── .env.example               # Required environment variable template
```

---

## Setup

### 1. Copy env file and configure keys

```bash
cp .env.example .env
# Edit .env: set ANTHROPIC_API_KEY and/or OPENAI_API_KEY, KALI_CONTAINER, TARGET_SCOPE
```

### 2. Start Kali Linux Docker container

```bash
docker-compose up -d
# Verify:
docker exec kali-hunt3rz nmap --version
```

### 3. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 4. Install hunt3rz as a CLI tool

```bash
pip install -e .
```

---

## CLI Usage

```bash
# Check status
hunt3rz status

# CTF challenge
hunt3rz run "Find the flag" --mode ctf --target "10.10.10.100"

# Red Team
hunt3rz run "Pentest this host" --mode redteam --target "192.168.1.0/24"

# Blue Team (analyze a log file from workspace)
hunt3rz run "Analyze /workspace/auth.log for brute force attempts" --mode blueteam

# Bug Bounty
hunt3rz run "Find vulnerabilities" --mode bughunter --target "https://target.com"

# Stream output in real-time
hunt3rz run "Enumerate subdomains" --mode osint --target "example.com" --stream

# List agents and tools
hunt3rz list-agents
hunt3rz list-tools

# Start HTTP API server
hunt3rz api
```

---

## Extend with a New Agent

```python
# hunt3rz/agents/iot.py
from pathlib import Path
from cai.sdk.agents import Agent
from hunt3rz.agents._model import get_default_model
from hunt3rz.tools.kali_tools import nmap_scan, run_shell_command

iot_agent = Agent(
    name="IoT Agent",
    description="Specialist for IoT device security assessment",
    handoff_description="Specialist for IoT pentesting: firmware analysis, MQTT, CoAP, Zigbee",
    instructions="""You are an IoT security specialist. Focus on:
    - Firmware extraction and analysis (binwalk)
    - Insecure protocols (MQTT, CoAP, UPnP, Telnet)
    - Default credentials on embedded devices
    - Hardware debugging ports (JTAG, UART)
    """,
    tools=[nmap_scan, run_shell_command],
    model=get_default_model(),
)
```

Then register it in `hunt3rz/agents/triage.py`:
```python
from hunt3rz.agents.iot import iot_agent

# In AGENT_REGISTRY:
AGENT_REGISTRY["iot"] = iot_agent

# In triage_agent handoffs:
handoffs=[..., iot_agent]
```

---

## Add a New Tool

```python
# hunt3rz/tools/kali_tools.py or a new file

from hunt3rz.tools.docker_runner import run_in_kali

def feroxbuster_scan(target: str, wordlist: str = "/usr/share/wordlists/seclists/Discovery/Web-Content/common.txt") -> str:
    """
    Run feroxbuster recursive directory scan.

    Args:
        target: Target URL to scan (e.g. 'http://target.com')
        wordlist: Path to wordlist in Kali container

    Returns:
        Feroxbuster output with found paths
    """
    return run_in_kali(f"feroxbuster -u {target} -w {wordlist} -q --no-state 2>/dev/null")
```

---

## CAI Framework Key Imports Reference

```python
from cai.sdk.agents import (
    Agent,                        # Core agent class
    Runner,                       # Run agents: run() / run_sync() / run_streamed()
    handoff,                      # Customize handoff objects
    InputGuardrail,               # Input guardrail class
    OutputGuardrail,              # Output guardrail class  
    GuardrailFunctionOutput,      # Return type for guardrail functions
    RunContextWrapper,            # Context wrapper (typed context access)
    TResponseInputItem,           # Type for message list items
    input_guardrail,              # @input_guardrail decorator
    output_guardrail,             # @output_guardrail decorator
    OpenAIChatCompletionsModel,   # Model class (OpenAI + OpenAI-compat)
    set_tracing_disabled,         # Disable tracing for non-OpenAI keys
    trace,                        # Context manager for trace grouping
)

# Exceptions
from cai.sdk.agents.exceptions import (
    MaxTurnsExceeded,
    InputGuardrailTripwireTriggered,
    OutputGuardrailTripwireTriggered,
)

# Built-in CAI tools
from cai.tools.reconnaissance.generic_linux_command import generic_linux_command
```

---

## Environment Variables Reference

| Variable | Default | Purpose |
|---|---|---|
| `ANTHROPIC_API_KEY` | — | Claude API key (primary) |
| `OPENAI_API_KEY` | — | OpenAI API key (fallback) |
| `CAI_MODEL` | `claude-3-5-sonnet-20241022` | Primary model |
| `HUNT3RZ_FALLBACK_MODEL` | `gpt-4o` | Fallback model |
| `KALI_CONTAINER` | `kali-hunt3rz` | Docker container name |
| `KALI_TIMEOUT` | `120` | Tool timeout (seconds) |
| `HUNT3RZ_MAX_TURNS` | `30` | Max agent loop turns |
| `TARGET_SCOPE` | (empty=disabled) | Allowed targets, comma-separated |
