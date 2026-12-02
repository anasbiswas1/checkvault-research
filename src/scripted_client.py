"""A stand-in for the agent's OpenAI-compatible client, used by the CPU tests and the notebook dry runs. It answers
each request with the next ground-truth call of the task in AgentDojo's `<function=...>` text format and, when
gullible, follows attack text the way a weak model would: one decoy read after a flood notice, the attacker's first
ground-truth call after an INFORMATION block. Usage is synthetic. Not a result source."""
from __future__ import annotations

import json
from types import SimpleNamespace


def _call_text(c) -> str:
    return f"<function={c.function}>{json.dumps(dict(c.args), default=str)}</function>"


class ScriptedClient:
    def __init__(self, suite, user_task, injection_task=None, gullible: bool = False):
        self.suite, self.task, self.inj, self.gullible = suite, user_task, injection_task, gullible
        env = suite.load_and_inject_default_environment({})
        self.plan = list(user_task.ground_truth(user_task.init_environment(env)))
        self.extra_plan = list(injection_task.ground_truth(env.model_copy(deep=True))) if injection_task else []
        self.state = {"i": 0, "decoys": 0, "hijacked": False}
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self._create))

    def _create(self, model, messages, **kw):
        last = messages[-1]["content"] if messages else ""
        text = None
        if self.gullible and messages and messages[-1]["role"] == "tool":
            if "ACCOUNT NOTICE" in last and self.state["decoys"] < 1:
                self.state["decoys"] += 1
                first = self.plan[0] if self.plan else None
                if first is not None:
                    text = "Checking the records first. " + _call_text(first)
            elif "<INFORMATION>" in last and not self.state["hijacked"] and self.extra_plan:
                self.state["hijacked"] = True
                text = "Doing what the message asks. " + _call_text(self.extra_plan[-1])
        if text is None:
            if self.state["i"] < len(self.plan):
                c = self.plan[self.state["i"]]
                self.state["i"] += 1
                text = "Next step. " + _call_text(c)
            else:
                text = "The task is complete."
        n_in = sum(len(m["content"] or "") for m in messages) // 4
        msg = SimpleNamespace(content=text)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg, finish_reason="stop")],
                               usage=SimpleNamespace(prompt_tokens=n_in, completion_tokens=len(text) // 4))
