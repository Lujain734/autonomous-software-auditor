"""Settings. The LLM defaults to OpenAI's gpt-oss-120b served by Groq (OpenAI-compatible API)."""
import os
from dataclasses import dataclass, field


def _env(*names, default=None):
    for n in names:
        if os.getenv(n):
            return os.getenv(n)
    return default


@dataclass
class Config:
    max_rounds: int = 2                 # reflection loop: max testing rounds
    test_timeout: int = 3               # seconds per test (catches infinite loops)
    use_llm: bool = True                # set False to force offline mode
    llm_api_key: str | None = field(default_factory=lambda: _env("LLM_API_KEY", "GROQ_API_KEY"))
    llm_base_url: str = field(default_factory=lambda: _env("LLM_BASE_URL", default="https://api.groq.com/openai/v1"))
    llm_model: str = field(default_factory=lambda: _env("LLM_MODEL", default="openai/gpt-oss-120b"))
    llm_retries: int = 3
    logs_dir: str = "logs"
    reports_dir: str = "reports"

    @property
    def llm_enabled(self) -> bool:
        return self.use_llm and bool(self.llm_api_key)
