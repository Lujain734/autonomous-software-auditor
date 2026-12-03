"""Shared fixtures and a fake LLM, so the tests never call Groq."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from auditor import Config, run_audit  # noqa: E402

SAMPLE = ROOT / "sample_project"


def cfg(tmp_path, **kw):
    return Config(use_llm=False, logs_dir=str(tmp_path / "logs"), reports_dir=str(tmp_path / "reports"), **kw)


@pytest.fixture(scope="session")
def offline_run(tmp_path_factory):
    """One full offline audit of the sample project, shared by several tests."""
    return run_audit(SAMPLE, cfg(tmp_path_factory.mktemp("run")))


class FakeLLM:
    """Pretends to be the Groq client.
    good       : useful answers + one malicious test + one hallucinated function
    down       : every call raises (API unavailable)
    rate_limit : first call returns HTTP 429 with retry-after, then works
    """

    def __init__(self, mode="good"):
        self.mode, self.calls, self.prompts = mode, 0, []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, model, messages, **kwargs):
        self.calls += 1
        prompt = "\n".join(m["content"] for m in messages)
        self.prompts.append(prompt)
        if self.mode == "down":
            raise ConnectionError("Groq unavailable")
        if self.mode == "rate_limit" and self.calls == 1:
            err = RuntimeError("429 rate limit")
            err.status_code = 429
            err.response = SimpleNamespace(headers={"retry-after": "0.1"})
            raise err
        if "probably contain bugs" in prompt:
            answer = {"suspects": [
                {"function": "bank.withdraw", "reason": "no overdraft check"},
                {"function": "cart.Cart.add_item", "reason": "negative price accepted"},
                {"function": "ghost.not_real", "reason": "hallucinated"}]}
        else:
            answer = {"tests": [
                {"function": "cart.Cart.add_item",
                 "code": "def test_neg():\n    c = cart.Cart()\n    c.add_item('pen', -5)\n    assert c.total() >= 0"},
                {"function": "bank.withdraw",
                 "code": "def test_evil():\n    import os\n    os.system('echo hacked')"}]}
        return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=json.dumps(answer)))])
