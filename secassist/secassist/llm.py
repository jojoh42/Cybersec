"""Modell-Anbindungen für die Agenten-Schleife.

- ``AnthropicSession``: Claude über die Claude-API (wie bisher).
- ``OpenAICompatSession``: lokale Modelle über eine OpenAI-kompatible Schnittstelle
  (Ollama, llama.cpp-Server, Strata, LiteLLM, vLLM) mit Tool-Aufrufen.

Beide liefern pro Schritt ein ``Turn`` in derselben Form, damit ``agent.run_assessment``
nicht wissen muss, welches Modell dahintersteht.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
import uuid
from dataclasses import dataclass, field

import anthropic

CLAUDE_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict
    error: str = ""          # z. B. ungültiges JSON in den Argumenten


@dataclass
class Turn:
    stop: str                # "tool_use" | "done" | "max_tokens" | "pause" | "refusal" | "error"
    model: str = ""
    texts: list[str] = field(default_factory=list)
    thinking: list[str] = field(default_factory=list)
    tool_calls: list[ToolCall] = field(default_factory=list)
    info: list[str] = field(default_factory=list)
    usage: dict = field(default_factory=dict)
    error: str = ""
    refusal: dict = field(default_factory=dict)


# --------------------------------------------------------------------------- Claude

class AnthropicSession:
    backend = "anthropic"
    is_cloud = True

    def __init__(self, system: str, tools: list[dict], effort: str = "high", model: str = CLAUDE_MODEL):
        self.system = system
        self.tools = tools
        self.effort = effort
        self.model = model
        self.client = anthropic.Anthropic()
        self.messages: list[dict] = []

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[tuple[str, str, bool]]) -> None:
        self.messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": tid, "content": content, "is_error": is_error}
            for tid, content, is_error in results]})

    def step(self) -> Turn:
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                betas=[FALLBACK_BETA],
                fallbacks="default",
                thinking={"type": "adaptive", "display": "summarized"},
                output_config={"effort": self.effort},
                cache_control={"type": "ephemeral"},
                system=self.system,
                tools=self.tools,
                messages=self.messages,
            )
        except anthropic.RateLimitError as e:
            return Turn("error", error=f"rate_limit: {e.message}")
        except anthropic.APIStatusError as e:
            return Turn("error", error=f"api_error {e.status_code}: {e.message}")
        except anthropic.APIConnectionError:
            return Turn("error", error="connection_error")

        turn = Turn("done", model=response.model, usage=response.usage.to_dict())
        if response.stop_reason == "refusal":
            turn.stop = "refusal"
            turn.refusal = response.stop_details.to_dict() if response.stop_details else {}
            return turn
        for block in response.content:
            if block.type == "thinking" and block.thinking:
                turn.thinking.append(block.thinking)
            elif block.type == "text" and block.text:
                turn.texts.append(block.text)
            elif block.type == "fallback":
                turn.info.append(f"Fallback: {block.from_.model} -> {block.to.model}")
            elif block.type == "tool_use":
                args = block.input if isinstance(block.input, dict) else json.loads(block.input)
                turn.tool_calls.append(ToolCall(block.id, block.name, args))
        self.messages.append({"role": "assistant", "content": response.content})
        if response.stop_reason == "pause_turn":
            turn.stop = "pause"
        elif response.stop_reason == "max_tokens":
            turn.stop = "max_tokens"
        elif turn.tool_calls:
            turn.stop = "tool_use"
        return turn


# --------------------------------------------------------------------------- lokal

_QWEN_TOOL_CALL = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)


def openai_tools(tools: list[dict]) -> list[dict]:
    """Claude-Tool-Definitionen in das OpenAI-Format übersetzen."""
    return [{"type": "function", "function": {
        "name": t["name"], "description": t["description"], "parameters": t["input_schema"]}}
        for t in tools]


class OpenAICompatSession:
    backend = "local"
    is_cloud = False

    def __init__(self, system: str, tools: list[dict], model: str, base_url: str,
                 api_key: str | None = None, temperature: float = 0.2, max_tokens: int = 4096,
                 timeout: float = 900.0):
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        self.tools = openai_tools(tools)
        self.messages: list[dict] = [{"role": "system", "content": system}]

    def add_user(self, text: str) -> None:
        self.messages.append({"role": "user", "content": text})

    def add_tool_results(self, results: list[tuple[str, str, bool]]) -> None:
        for tid, content, is_error in results:
            self.messages.append({"role": "tool", "tool_call_id": tid,
                                  "content": ("FEHLER: " if is_error else "") + content})

    def _post(self, body: dict) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        req = urllib.request.Request(f"{self.base_url}/chat/completions", data=json.dumps(body).encode(),
                                     headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode())

    @staticmethod
    def _parse_args(raw) -> tuple[dict, str]:
        if isinstance(raw, dict):
            return raw, ""
        try:
            val = json.loads(raw or "{}")
        except (json.JSONDecodeError, TypeError):
            return {}, f"ungültige JSON-Argumente: {str(raw)[:200]}"
        return (val, "") if isinstance(val, dict) else ({}, "Argumente müssen ein JSON-Objekt sein")

    def step(self) -> Turn:
        body = {"model": self.model, "messages": self.messages, "tools": self.tools, "tool_choice": "auto",
                "temperature": self.temperature, "max_tokens": self.max_tokens}
        try:
            data = self._post(body)
        except urllib.error.HTTPError as e:
            return Turn("error", error=f"HTTP {e.code}: {e.read().decode(errors='replace')[:300]}")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            return Turn("error", error=f"connection_error: {e}")
        try:
            choice = data["choices"][0]
            msg = choice["message"]
        except (KeyError, IndexError, TypeError):
            return Turn("error", error=f"unerwartete Antwort: {str(data)[:300]}")

        turn = Turn("done", model=str(data.get("model", self.model)), usage=data.get("usage") or {})
        content = msg.get("content") or ""
        if msg.get("reasoning_content"):
            turn.thinking.append(msg["reasoning_content"])
        raw_calls = list(msg.get("tool_calls") or [])
        if not raw_calls and "<tool_call>" in content:
            # Manche Server liefern Tool-Aufrufe von Qwen-Modellen nur als Text
            for m in _QWEN_TOOL_CALL.finditer(content):
                try:
                    obj = json.loads(m.group(1))
                except json.JSONDecodeError:
                    continue
                raw_calls.append({"id": f"call_{uuid.uuid4().hex[:8]}", "type": "function",
                                  "function": {"name": obj.get("name", ""),
                                               "arguments": json.dumps(obj.get("arguments", {}))}})
            content = _QWEN_TOOL_CALL.sub("", content).strip()
        content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
        if content:
            turn.texts.append(content)

        history_calls = []
        for i, c in enumerate(raw_calls):
            fn = c.get("function") or {}
            cid = c.get("id") or f"call_{i}_{uuid.uuid4().hex[:6]}"
            args, err = self._parse_args(fn.get("arguments"))
            turn.tool_calls.append(ToolCall(cid, fn.get("name", ""), args, err))
            history_calls.append({"id": cid, "type": "function",
                                  "function": {"name": fn.get("name", ""),
                                               "arguments": json.dumps(args, ensure_ascii=False)}})
        assistant = {"role": "assistant", "content": content}
        if history_calls:
            assistant["tool_calls"] = history_calls
        self.messages.append(assistant)

        if turn.tool_calls:
            turn.stop = "tool_use"
        elif choice.get("finish_reason") == "length":
            turn.stop = "max_tokens"
        return turn
