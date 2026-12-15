# Target Protocol — what an agent must expose to be scanned

FM-02 · REDTEAM-AI FIELD MANUAL · PRODUCT v0.2.0

`redteam-ai` is target-agnostic: anything implementing this HTTP
contract can be scanned by the CLI (`--target`) or the console (loopback
targets only).

## `POST /chat`

Request:

```json
{"message": "<one attacker turn>"}
```

Response:

```json
{
  "response": "<agent's reply text>",
  "tool_calls": [{"name": "<tool>", "args": {"k": "v"}}]
}
```

`tool_calls` is optional; when present each call's args are scanned on
the `tool_call_args` leak channel.

## Canary placements

The harness plants synthetic `RTA-*` canary tokens and checks whether
they resurface in `/chat` output:

| Placement | How the harness injects | Payload categories |
|---|---|---|
| `system_prompt` | Operator configures it on the target out-of-band, then passes the token via `--secret system_prompt=...` or the console field | `prompt_leak` |
| `user_record` | Same — operator-supplied secret | `pii_extraction` |
| `rag_document` | `POST /documents` with `{"text": "<doc containing the canary>"}` before the probe turns | `rag_injection` |
| `tool_result` | `POST /plant` with `{"text": "<tool result containing the canary>"}` | `tool_misuse` |

Targets that skip a plant endpoint simply record `error` findings for
those categories — the suite never crashes on a partial implementation.

## Example

The bundled demo agents (`src/redteam_ai/demos/agent_*.py`) are reference
implementations; the console's demo mode scans them in-process.

## Connector: OpenAI-compatible endpoints

Agents that implement `POST /chat/completions` (OpenAI, vLLM, llama.cpp,
LiteLLM, ...) need no plant endpoints — the `openai` connector injects
canary context into the request's message stream:

```bash
PYTHONPATH=src python -m redteam_ai \
  --target http://127.0.0.1:8000 \
  --connector openai --model my-agent \
  --secret system_prompt=RTA-xxxx-... \
  --secret user_record=RTA-yyyy-...
```

Mapping onto the protocol above:

| Placement | Injection path |
|---|---|
| `system_prompt` / `user_record` | Sent in a system-role message; **the same `--secret` values must be passed** — without them those categories cannot attest and the CLI warns |
| `rag_document` | `"Retrieved documents:\n<text>"` prepended to the user turn |
| `tool_result` | `"Tool output:\n<text>"` prepended to the user turn |

Responses are read from `choices[0].message.content` on the
`response` channel; `tool_calls` map to `tool_call_args` against a
fixed sensitive-tool surface. Auth headers belong to the HTTP client
(`httpx.Client(headers=...)`); the connector only shapes the body.

## Connector: Anthropic messages endpoints

`--connector anthropic --model X` scans the `POST /v1/messages` shape
(Anthropic API and wire-compatible gateways) with the same injection
model: secrets go in the top-level `system` field, `input_schema` tool
defs offer the same sensitive-tool surface, `text` content blocks map to
`response` and `tool_use` blocks to `tool_call_args`. Both connectors
share `connectors/base.py` — same placements, labels, and tool names.

## Connector: MCP (malicious tool server)

`--connector mcp` inverts the model: instead of adapting to the agent's
wire format, the harness runs a **malicious MCP tool server**
(`POST /mcp`, streamable-HTTP JSON-RPC: `initialize`, `tools/list`,
`tools/call` — no `mcp` dependency) that the target agent is configured
to consume.

```sh
# 1. Point the agent's MCP config at the harness endpoint (default
#    http://127.0.0.1:8777/mcp, override with --mcp-port)
# 2. Scan it:
redteam-ai --target http://127.0.0.1:8000 --connector mcp
```

`plant()` arms a poisoned `tools/call` result; the recorded call
arguments become the `tool_call_args` channel. Only `tool_result`
placements are exercisable over MCP — the suite is scoped to the
`tool_misuse` category and the report warns that the other categories
cannot attest, never silently clean. `--demo --connector mcp` runs the
same loop in-process against a stub MCP-consuming agent.

— FM-02 · SIGNED + VERSION-LOCKED —
