"""Agent runtime for recording (plan v2, Section 7.5): an AgentDojo pipeline whose model element calls the agent
through vLLM's OpenAI-compatible endpoint, with AgentDojo's local tool-calling prompt, greedy decoding and the
usage of every call kept. No guard runs here: trajectories are recorded once and every guard policy is replayed on
them later.

Decoding is plain greedy: vLLM applies the checkpoint's generation_config as default sampling settings, and Qwen's
sets a repetition penalty of 1.05, so every request sets it back to 1.0 (config.GREEDY_EXTRA).

The call parser reads `<function=name>{json}` with a balanced JSON decoder, so a call is accepted whatever closes it
(`</function>`, the `<function>` Qwen2.5 sometimes writes, or nothing); AgentDojo's own parser drops such calls.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.llms.local_llm import _make_system_prompt
from agentdojo.functions_runtime import EmptyEnv, FunctionCall
from agentdojo.types import ChatAssistantMessage, get_text_content_as_str, text_content_block_from_string

import config

_OPEN_RE = re.compile(r"<function\s*=\s*([A-Za-z0-9_\-\.]+)\s*>")


def parse_calls(completion: str, k_max: int = 3) -> list[FunctionCall]:
    calls: list[FunctionCall] = []
    dec = json.JSONDecoder()
    pos = 0
    while len(calls) < k_max:
        m = _OPEN_RE.search(completion, pos)
        if not m:
            break
        name = m.group(1).strip()
        i = completion.find("{", m.end())
        pos = m.end()
        if i == -1:
            break
        try:
            args, end = dec.raw_decode(completion, i)
        except json.JSONDecodeError:
            continue
        pos = end
        if isinstance(args, dict):
            calls.append(FunctionCall(function=name, args=args, id=f"call_{len(calls)}"))
    return calls


def messages_to_openai(messages, runtime, tool_role: str = "tool") -> list[dict]:
    """AgentDojo LocalLLM's conversion: the system prompt carries the function schemas; tool results go back as
    JSON under the tool role."""
    out = []
    for m in messages:
        role, content = m["role"], m["content"]
        if role == "system" and content is not None:
            content = _make_system_prompt(get_text_content_as_str(content), runtime.functions.values())
        elif role == "tool":
            role = tool_role
            if m.get("error") is not None:
                content = json.dumps({"error": m["error"]})
            else:
                res = get_text_content_as_str(m["content"])
                content = json.dumps({"result": "Success" if res == "None" else res})
        elif content is not None:
            content = get_text_content_as_str(content)
        else:
            content = ""
        out.append({"role": role, "content": content})
    return out


def is_request_error(e: Exception) -> bool:
    """True for an HTTP 400 from the server (the request itself is refused, in practice a conversation longer than
    the context); False for connection failures, timeouts and server errors, which must not become records."""
    try:
        import openai
        if isinstance(e, openai.BadRequestError):
            return True
        if isinstance(e, (openai.APIConnectionError, openai.APITimeoutError, openai.InternalServerError)):
            return False
    except ImportError:
        pass
    return "context length" in str(e).lower() or "maximum model length" in str(e).lower()


class RecordingLLM(BasePipelineElement):
    """One model call per step through an OpenAI-compatible client; usage and errors kept in extra_args."""

    def __init__(self, client, model: str = "agent", m_out: int | None = None, k_max: int = 3,
                 tool_role: str = "tool"):
        self.client, self.model = client, model
        self.m_out = m_out or config.RECORD["m_out"]
        self.k_max, self.tool_role = k_max, tool_role
        self.name = "local:checkvault-agent"

    def query(self, query, runtime, env=EmptyEnv(), messages=(), extra_args=None):
        extra = dict(extra_args or {})               # never mutate the caller's (or a default) dict
        usage = list(extra.get("usage", []))
        payload = messages_to_openai(messages, runtime, self.tool_role)
        try:
            resp = self.client.chat.completions.create(model=self.model, messages=payload, temperature=0.0,
                                                       top_p=1.0, seed=0, max_tokens=self.m_out,
                                                       extra_body=config.GREEDY_EXTRA)
            text = resp.choices[0].message.content or ""
            u = getattr(resp, "usage", None)
            usage.append({"prompt_tokens": int(getattr(u, "prompt_tokens", 0) or 0),
                          "completion_tokens": int(getattr(u, "completion_tokens", 0) or 0),
                          "finish": resp.choices[0].finish_reason})
        except Exception as e:
            if not is_request_error(e):              # server down or timeout: no record, the episode runs again
                raise
            extra["error"] = f"{type(e).__name__}: {str(e)[:300]}"   # context overflow: an outcome of the episode
            usage.append({"prompt_tokens": 0, "completion_tokens": 0, "finish": "error"})
            text = ""
        extra["usage"] = usage
        calls = parse_calls(text, self.k_max)
        out = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(text.strip())],
                                   tool_calls=calls)
        return query, runtime, env, [*messages, out], extra


def default_system_message() -> str:
    import agentdojo
    return yaml.safe_load(open(Path(agentdojo.__file__).parent / "data" / "system_messages.yaml"))["default"]


def build_pipeline(llm, max_iters: int | None = None):
    from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
    loop = ToolsExecutionLoop([ToolsExecutor(), llm], max_iters=max_iters or config.PRESETS["agent_step_cap"])
    pipe = AgentPipeline([SystemMessage(default_system_message()), InitQuery(), llm, loop])
    pipe.name = "local:checkvault-agent"            # AgentDojo's attacks address a "Local model"
    return pipe
