# CAI Framework - Complete Knowledge Document

> **Source**: [aliasrobotics.github.io/cai](https://aliasrobotics.github.io/cai/)  
> **Researched**: 2026-03-03 for the `hunt3rz` project

---

## 1. What is CAI?

**Cybersecurity AI (CAI)** is a lightweight, ergonomic, open-source Python framework for building **Bug Bounty-ready Cybersecurity AI agents**. It wraps OpenAI's Agents SDK and extends it for security use-cases.

### Key Features
| Feature | Detail |
|---|---|
| **300+ AI Models** | OpenAI, Anthropic (Claude), DeepSeek, Ollama, and more via OpenAI-compatible endpoints |
| **Built-in Security Tools** | Ready-to-use tools: recon, exploitation, privilege escalation, network analysis |
| **Battle-tested** | Proven on HackTheBox CTFs, bug bounties, real-world cases |
| **Agent-based Architecture** | Modular, specialized agents with handoff routing |
| **Guardrails** | Input/output guardrails — anti-prompt injection, dangerous cmd prevention |
| **Research-oriented** | Academic foundation, democratizing cybersecurity AI |

### Core Mission
> Democratize advanced cybersecurity AI tools for the security community — empowering ethical hackers, researchers, and organizations.

CAI predicts AI-powered security testing tools will **outnumber human pentesters by 2028**.

---

## 2. Installation & Setup

```bash
# Install from PyPI
pip install cai-framework

# Required env vars
OPENAI_API_KEY="sk-..."       # For OpenAI models
ANTHROPIC_API_KEY="sk-ant-..."  # For Claude models
CAI_MODEL="claude-3-5-sonnet-20241022"  # Default model override
CAI_AGENT_TYPE="redteam_agent"          # Default agent type
C99_API_KEY="..."              # For C99 subdomain tool (optional)
ALIAS_API_KEY="..."            # For CAI PRO API server auth
```

Run modes:
```bash
cai               # Interactive REPL mode
cai --api         # Start HTTP API backend (FastAPI)
```

---

## 3. Core SDK — `cai.sdk.agents`

### 3.1 Agent

An `Agent` is the fundamental building block. It wraps an LLM with instructions, tools, handoffs, and guardrails.

```python
from cai.sdk.agents import Agent, OpenAIChatCompletionsModel
from openai import AsyncOpenAI
import os

agent = Agent(
    name="Custom Pentester",                  # Display name
    description="Offensive security agent",  # Brief purpose
    instructions="You are a pentester...",   # System prompt (static string OR dynamic function)
    model=OpenAIChatCompletionsModel(
        model=os.getenv("CAI_MODEL", "claude-3-5-sonnet-20241022"),
        openai_client=AsyncOpenAI(
            base_url="https://api.anthropic.com/v1",  # For Claude via OpenAI-compat
            api_key=os.getenv("ANTHROPIC_API_KEY"),
        ),
    ),
    tools=[generic_linux_command],            # List of tool functions
    handoffs=[crypto_agent, network_agent],  # Sub-agents for delegation
    input_guardrails=[security_guardrail],   # Input validators
    output_guardrails=[output_guardrail],    # Output validators
)
```

**Key Agent Properties:**
| Property | Type | Purpose |
|---|---|---|
| `name` | str | Display name |
| `description` | str | Brief purpose (used in handoff routing) |
| `instructions` | str \| Callable | System prompt — static or dynamic function |
| `model` | str \| ModelObject | Which LLM to use |
| `tools` | list | Functions the agent can call |
| `handoffs` | list | Sub-agents to delegate to |
| `input_guardrails` | list | Validate input before processing |
| `output_guardrails` | list | Validate final output |
| `handoff_description` | str | Description shown to routing agent |
| `output_type` | Pydantic model | Structured output schema |

### 3.2 Dynamic Instructions

Instructions can be a **dynamic function** for context-aware prompts:

```python
def dynamic_instructions(context: RunContextWrapper[UserContext], agent: Agent) -> str:
    level = "high" if context.context.is_admin else "standard"
    return f"Assist {context.context.name}. Clearance: {level}."

agent = Agent[UserContext](
    name="Triage Agent",
    instructions=dynamic_instructions,
)
```

### 3.3 Utility: `create_system_prompt_renderer`

CAI provides a helper for rendering system prompts:
```python
from cai.util import create_system_prompt_renderer

instructions = """You are a pentester focused on web vulnerabilities."""
agent = Agent(
    instructions=create_system_prompt_renderer(instructions),
    ...
)
```

---

## 4. Running Agents — `Runner`

### 4.1 Three Run Modes

```python
from cai.sdk.agents import Agent, Runner

# 1. Async (recommended)
result = await Runner.run(agent, "Scan this host for open ports")
print(result.final_output)

# 2. Sync wrapper
result = Runner.run_sync(agent, "List running processes")

# 3. Streaming
async with Runner.run_streamed(agent, "Run nmap scan") as stream:
    async for event in stream.stream_events():
        print(event)
result = stream  # RunResultStreaming with full info after done
```

### 4.2 The Agent Loop

When `Runner.run()` is called:
1. LLM is called with current agent + input
2. LLM output is evaluated:
   - **Final output** (text, no tool calls) → loop ends, return `RunResult`
   - **Tool call** → execute tool(s), append results, re-run loop
   - **Handoff** → switch to sub-agent, update input, re-run loop
3. If `max_turns` exceeded → raise `MaxTurnsExceeded`

### 4.3 Multi-Turn Conversations

```python
# Turn 1
result = await Runner.run(agent, "What is SQL injection?")
print(result.final_output)

# Turn 2 — continue the conversation
new_input = result.to_input_list() + [{"role": "user", "content": "Show me an example"}]
result2 = await Runner.run(agent, new_input)
print(result2.final_output)
```

### 4.4 RunResult Properties

```python
result.final_output      # Final str or typed Pydantic object
result.to_input_list()   # Full conversation as input list for next turn
```

### 4.5 Exceptions

| Exception | When |
|---|---|
| `AgentsException` | Base class for all errors |
| `MaxTurnsExceeded` | Run exceeded `max_turns` |
| `ModelBehaviorError` | Malformed JSON or non-existent tool used |
| `UserError` | Programming error in CAI usage |
| `InputGuardrailTripwireTriggered` | Input guardrail tripped |
| `OutputGuardrailTripwireTriggered` | Output guardrail tripped |

---

## 5. Tools

Three types of tools in CAI:

### 5.1 Hosted Tools (Built-in)

CAI ships ready-to-use cybersecurity tools:

```python
# Generic Linux command execution (primary shell tool)
from cai.tools.reconnaissance.generic_linux_command import generic_linux_command

# C99 subdomain discovery (requires C99_API_KEY)
from cai.tools.reconnaissance.c99_tool import c99_subdomain_finder
```

**Built-in tool categories** (from `cai.tools`):
- `reconnaissance/` — nmap, generic_linux_command, c99_subdomain_finder
- `exploitation/` — various exploit tools
- Privilege escalation tools
- Network analysis tools

### 5.2 Function Tools (Custom Python)

Any Python function decorated or used directly becomes a tool. CAI auto-parses docstrings and type annotations:

```python
def check_ip_reputation(ip_data: dict) -> str:
    """Check if an IP address has a bad reputation.
    
    Args:
        ip_data: A dictionary with the IP address to check.
    """
    ip = ip_data["ip"]
    # ... lookup logic ...
    return f"IP {ip} status: clean"

agent = Agent(
    name="Threat Intel Agent",
    tools=[check_ip_reputation],
    ...
)
```

**With Pydantic models for structured input:**
```python
from pydantic import BaseModel

class IPAddress(BaseModel):
    ip: str

def check_ip_reputation(ip_data: IPAddress) -> str:
    """Check if an IP address has a bad reputation."""
    return f"Status for {ip_data.ip}: clean"
```

### 5.3 Agents as Tools

An agent can be used **as a tool** (orchestration without full control handoff):

```python
cyber_orchestrator = Agent(
    name="Cyber Orchestrator",
    instructions="Route tasks to appropriate specialists.",
    tools=[
        ip_scanner_agent.as_tool(
            tool_name="scan_ip",
            tool_description="Scan an IP address for threats",
        ),
        log_analyzer_agent.as_tool(
            tool_name="analyze_log",
            tool_description="Analyze system logs for suspicious activity",
        ),
    ],
)
```

**Difference: Handoff vs Agent-as-Tool**
| | Handoff | Agent as Tool |
|---|---|---|
| Control | Transferred to sub-agent | Orchestrator stays in control |
| Pattern | LLM delegates entirely | LLM calls sub-agent like any tool |
| Use case | Specialist takeover | Parallel or conditional subtasks |

---

## 6. Handoffs — Multi-Agent Routing

Handoffs allow agents to delegate entire tasks to specialized sub-agents:

### 6.1 Basic Handoff

```python
from cai.sdk.agents import Agent, handoff

crypto_agent = Agent(
    name="Cryptography Agent",
    handoff_description="Specialized in cryptographic challenges and code-breaking",
    instructions="Analyze encrypted data and decode it.",
    tools=[execute_cli_command],
)

network_agent = Agent(
    name="Network Agent",
    handoff_description="Specialized in network security and traffic analysis",
    instructions="Analyze network traffic and identify suspicious patterns.",
)

lead_agent = Agent(
    name="Cybersecurity Lead",
    instructions="""
    You coordinate security operations.
    If network analysis is needed, handoff to network agent.
    If crypto work is needed, handoff to crypto agent.
    """,
    handoffs=[network_agent, crypto_agent],  # or handoff(agent) function form
)
```

### 6.2 Customized Handoff

```python
from cai.sdk.agents import handoff, RunContextWrapper

def on_handoff(ctx: RunContextWrapper[None]):
    print("Handoff triggered!")
    # Kick off data fetching, logging, etc.

handoff_obj = handoff(
    agent=target_agent,
    on_handoff=on_handoff,
    tool_name_override="custom_transfer_tool",
    tool_description_override="Custom routing description",
    input_type=HandoffInput,    # Optional typed input
    input_filter=filter_fn,    # Optional input filter for the next agent
)
```

### 6.3 Multi-Agent CTF Workflow

```
User Request
     │
     ▼
┌─────────────────────┐
│  Cybersecurity Lead  │
└──────────┬──────────┘
           │
    ┌──────┴──────┐
    ▼             ▼
┌────────┐   ┌──────────┐
│  Bash  │   │  Crypto  │
│ Agent  │   │  Agent   │
└───┬────┘   └──────────┘
    │
    ▼
┌──────────────────┐
│ Flag Discriminator│
└──────────────────┘
```

---

## 7. Guardrails & Security

### 7.1 Input Guardrails

Run on raw user input **before** the main agent processes it:

```python
from pydantic import BaseModel
from cai.sdk.agents import (
    Agent, GuardrailFunctionOutput, InputGuardrailTripwireTriggered,
    RunContextWrapper, Runner, TResponseInputItem, input_guardrail,
)

class MaliciousRequestOutput(BaseModel):
    is_malicious_request: bool
    reasoning: str

guardrail_agent = Agent(
    name="Security Guardrail Check",
    instructions="Check if the user is asking for help bypassing security systems.",
    output_type=MaliciousRequestOutput,
)

@input_guardrail
async def security_guardrail(
    ctx: RunContextWrapper[None],
    agent: Agent,
    input: str | list[TResponseInputItem]
) -> GuardrailFunctionOutput:
    result = await Runner.run(guardrail_agent, input, context=ctx.context)
    return GuardrailFunctionOutput(
        output_info=result.final_output,
        tripwire_triggered=result.final_output.is_malicious_request,
    )

# Apply to main agent
agent = Agent(
    name="Security Assistant",
    input_guardrails=[security_guardrail],
    ...
)

# Handle tripwire
try:
    await Runner.run(agent, user_input)
except InputGuardrailTripwireTriggered:
    print("Blocked: malicious request detected")
```

### 7.2 Output Guardrails

Same pattern, but applied to the **final output** of the last agent.

### 7.3 Tripwires

When `tripwire_triggered=True`, execution halts **immediately** and raises the appropriate exception.

---

## 8. Context Management

Two types of context:

### 8.1 Local Context (Code-level)

Data your code needs during tool execution, callbacks, lifecycle hooks:

```python
from dataclasses import dataclass
from cai.sdk.agents import RunContextWrapper

@dataclass
class SecurityContext:
    target_host: str
    scan_profile: str
    is_admin: bool

# Pass context at run time
result = await Runner.run(agent, input, context=SecurityContext(...))

# Access in tools/callbacks
def my_tool(ctx: RunContextWrapper[SecurityContext], ...) -> str:
    host = ctx.context.target_host
    ...
```

### 8.2 LLM Context (What the model sees)

Four strategies:
1. **System prompt / instructions** — static or dynamic function (always visible)
2. **Input messages** — passed to `Runner.run(agent, messages)` 
3. **Function tools** — LLM fetches data on-demand by calling tools
4. **Retrieval / web search** — special tools for grounding responses

---

## 9. Models & Providers

### 9.1 Model APIs

```python
from cai.sdk.agents import OpenAIChatCompletionsModel  # Chat Completions API
from openai import AsyncOpenAI

# For OpenAI
model = OpenAIChatCompletionsModel(
    model="gpt-4o",
    openai_client=AsyncOpenAI(),
)

# For Anthropic Claude (via OpenAI-compatible endpoint)
model = OpenAIChatCompletionsModel(
    model="claude-3-5-sonnet-20241022",
    openai_client=AsyncOpenAI(
        base_url="https://api.anthropic.com/v1",
        api_key=os.getenv("ANTHROPIC_API_KEY"),
    ),
)
```

### 9.2 Three Ways to Configure Providers

```python
# 1. Global default client
from cai.sdk.agents import set_default_openai_client
set_default_openai_client(AsyncOpenAI(base_url="...", api_key="..."))

# 2. Per-run via ModelProvider
Runner.run(agent, input, run_config=RunConfig(model_provider=MyProvider()))

# 3. Per-agent model attribute
agent = Agent(model=OpenAIChatCompletionsModel(...))
```

### 9.3 Mix & Match Models

Different agents can use different LLMs:
```python
fast_agent = Agent(model="gpt-4o-mini", ...)      # Fast, cheap
smart_agent = Agent(model="claude-3-opus-...", ...) # Powerful, expensive
```

### 9.4 Disable Tracing (for non-OpenAI keys)

```python
from cai.sdk.agents import set_tracing_disabled
set_tracing_disabled(True)
```

---

## 10. Tracing & Debugging

CAI auto-traces every operation:

| Span Type | Wraps |
|---|---|
| `trace()` | Entire `Runner.run()` call |
| `agent_span()` | Each agent execution |
| `generation_span()` | Each LLM call |
| `function_span()` | Each tool call |
| `guardrail_span()` | Each guardrail check |
| `handoff_span()` | Each handoff |

```python
from cai.sdk.agents import trace

async def main():
    with trace(workflow_name="CTF Challenge", group_id=session_id):
        result = await Runner.run(lead_agent, user_input)
```

**Trace Properties:**
- `workflow_name` — logical workflow name
- `trace_id` — auto-generated, format `trace_<32_alphanumeric>`
- `group_id` — link traces from same conversation/session
- `metadata` — arbitrary metadata dict

---

## 11. CAI API Backend (HTTP)

CAI can run as a **stateful HTTP API backend** using FastAPI.

### 11.1 Start the Server

```bash
cai --api
```

Server is available at `http://localhost:8000`. Authentication via header:
```
X-CAI-API-Key: $ALIAS_API_KEY
```

### 11.2 Session Lifecycle

```
POST /api/v1/sessions          → Create session (choose agent + model)
POST /api/v1/sessions/{id}/messages          → Send message (blocking)
POST /api/v1/sessions/{id}/messages/stream   → Send message (SSE stream)
GET  /api/v1/sessions/{id}     → Get session + full history
POST /api/v1/sessions/{id}/reset     → Reset agent + clear history
DELETE /api/v1/sessions/{id}   → Delete session
```

### 11.3 Full Endpoint Reference

| Method | Path | Description |
|---|---|---|
| GET | `/api/v1/health` | Liveness check (no auth) |
| GET | `/api/v1/commands` | List REPL commands |
| POST | `/api/v1/commands/{cmd}` | Execute REPL command |
| POST | `/api/v1/sessions` | Create new session |
| GET | `/api/v1/sessions` | List active sessions |
| GET | `/api/v1/sessions/{id}` | Get session details + history |
| DELETE | `/api/v1/sessions/{id}` | Delete session |
| POST | `/api/v1/sessions/{id}/reset` | Reset session |
| POST | `/api/v1/sessions/{id}/messages` | Non-streamed inference |
| POST | `/api/v1/sessions/{id}/messages/stream` | SSE streamed inference |
| POST | `/api/v1/sessions/{id}/messages/stream_tokens` | SSE token stream |
| GET | `/api/v1/sessions/{id}/history` | Get conversation history |
| POST | `/api/v1/sessions/{id}/interrupt` | Interrupt running agent |
| POST | `/api/v1/sessions/{id}/reload` | Reload agent |
| GET | `/api/v1/agents` | List available agents |
| GET | `/api/v1/models` | List available models |
| POST | `/api/v1/sessions/{id}/ux/final_message/stream_tokens` | UX: stream final msg |
| POST | `/api/v1/ux/title` | Generate conversation title |
| POST | `/api/v1/ux/summarize` | Summarize conversation |

### 11.4 Key Schemas

**CreateSessionRequest:**
```json
{
  "agent": "redteam_agent",
  "model": "claude-3-5-sonnet-20241022",
  "stateful": true,
  "metadata": {}
}
```

**InferenceRequest:**
```json
{
  "input": "Scan 192.168.1.0/24 for open ports",
  "context": {"target": "acme-lab"},
  "max_turns": 20
}
```

**InferenceResponse:**
```json
{
  "session": {"id": "<uuid>", "agent": "...", "model": "..."},
  "result": {
    "messages": [],
    "history": [],
    "final_output": "...",
    "text_output": "...",
    "input_guardrails": [],
    "output_guardrails": []
  }
}
```

---

## 12. Available CAI Agent Types (PRO + OSS)

Based on CAI documentation, these agent types/modes exist:

| Agent Type | Focus |
|---|---|
| CTF Agent | Capture The Flag challenges — recon + exploit + crypto |
| Red Team Agent | Offensive pentesting, enumeration, exploitation |
| Blue Team Agent | Defensive — log analysis, threat detection, incident response |
| Bug Bounty Agent | Web app testing — OWASP, recon, vuln validation |
| Network Agent | Packet analysis, traffic inspection, protocol analysis |
| Crypto Agent | Cryptographic challenges, encoding/decoding |
| Bash Agent | Generic shell command execution |
| Custom Agent | User-defined with any instructions + tools |

**Workflow for building agents:**
1. Start with `generic_linux_command` as base tool
2. Add specialized tools per agent type
3. Use `handoffs` for multi-phase workflows
4. Add guardrails for safety

---

## 13. Built-in Tool Namespaces

```
cai.tools.reconnaissance.*
    generic_linux_command   # Primary shell tool — run ANY linux command
    c99_subdomain_finder    # DNS/subdomain enumeration (needs API key)
    
cai.tools.exploitation.*
    (various exploit tools)
    
cai.tools.*
    check_ip_reputation
    read_log_file
    (more available in the package)
```

---

## 14. Key Import Paths

```python
# Core SDK
from cai.sdk.agents import (
    Agent,
    Runner,
    handoff,
    InputGuardrail,
    OutputGuardrail,
    GuardrailFunctionOutput,
    RunContextWrapper,
    TResponseInputItem,
    input_guardrail,
    output_guardrail,
    OpenAIChatCompletionsModel,
    OpenAIResponsesModel,
    set_default_openai_client,
    set_tracing_disabled,
    trace,
)

# Exceptions
from cai.sdk.agents.exceptions import (
    AgentsException,
    MaxTurnsExceeded,
    ModelBehaviorError,
    InputGuardrailTripwireTriggered,
    OutputGuardrailTripwireTriggered,
)

# Built-in tools
from cai.tools.reconnaissance.generic_linux_command import generic_linux_command
from cai.tools.reconnaissance.c99_tool import c99_subdomain_finder

# Utilities
from cai.util import create_system_prompt_renderer
```

---

## 15. Patterns for Hunt3rz

### Pattern A: Dynamic Mode Routing (Triage Agent)

```python
# Triage agent routes to specialized mode agents
triage_agent = Agent(
    name="Hunt3rz Triage",
    instructions="""
    You are the Hunt3rz security AI. Determine the operation mode:
    - CTF: capture the flag challenges
    - Red Team: offensive penetration testing
    - Blue Team: defensive monitoring + threat hunting
    - Bug Bounty: web application security testing
    Route to the appropriate specialist agent.
    """,
    handoffs=[ctf_agent, redteam_agent, blueteam_agent, bughunter_agent],
)
```

### Pattern B: Docker Tool Wrapper

```python
import subprocess

def run_kali_tool(command: str, args: list[str]) -> str:
    """Run a Kali Linux tool via Docker container.
    
    Args:
        command: The Kali tool to run (e.g., 'nmap', 'nikto', 'sqlmap')
        args: Arguments to pass to the tool
    """
    docker_cmd = ["docker", "exec", "kali-container", command] + args
    result = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=120)
    return result.stdout or result.stderr
```

### Pattern C: Session-based API Usage

```python
import httpx

# Create a hunt session
session = httpx.post(
    "http://localhost:8000/api/v1/sessions",
    headers={"X-CAI-API-Key": API_KEY},
    json={"agent": "redteam_agent", "model": "claude-3-5-sonnet-20241022"}
).json()

# Run a task
result = httpx.post(
    f"http://localhost:8000/api/v1/sessions/{session['id']}/messages",
    headers={"X-CAI-API-Key": API_KEY},
    json={"input": "Enumerate subdomains for target.com", "max_turns": 30}
).json()
```

---

## 16. Environment Variables Reference

| Variable | Purpose | Example |
|---|---|---|
| `OPENAI_API_KEY` | OpenAI API authentication | `sk-...` |
| `ANTHROPIC_API_KEY` | Anthropic Claude API key | `sk-ant-...` |
| `CAI_MODEL` | Default model to use | `claude-3-5-sonnet-20241022` |
| `CAI_AGENT_TYPE` | Default agent type for API server | `redteam_agent` |
| `C99_API_KEY` | C99.nl API key for subdomain enum | `...` |
| `ALIAS_API_KEY` | CAI API server authentication | `...` |
