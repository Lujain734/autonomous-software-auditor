"""Monitoring: every agent step, tool call, guardrail event and error -> one JSON line in logs/<run_id>.jsonl."""
import json
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


class Logger:
    def __init__(self, logs_dir="logs"):
        self.run_id = datetime.now().strftime("%Y%m%d_%H%M%S_%f")[:-3]
        Path(logs_dir).mkdir(parents=True, exist_ok=True)
        self.path = Path(logs_dir) / f"audit_{self.run_id}.jsonl"
        self.events = []

    def log(self, agent, event, **details):
        record = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                  "agent": agent, "event": event, **details}
        self.events.append(record)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, default=str) + "\n")

    def tool(self, agent, tool, ok, started, **details):
        self.log(agent, "tool_call", tool=tool, ok=ok, duration_ms=round((time.perf_counter() - started) * 1000, 1), **details)

    @contextmanager
    def span(self, agent):
        """Time one agent step and record any exception."""
        start = time.perf_counter()
        self.log(agent, "start")
        try:
            yield
        except Exception as exc:
            self.log(agent, "error", message=f"{type(exc).__name__}: {exc}")
            raise
        finally:
            self.log(agent, "end", duration_ms=round((time.perf_counter() - start) * 1000, 1))

    def summary(self):
        out = {}
        for e in self.events:
            a = out.setdefault(e["agent"], {"time_ms": 0.0, "tool_calls": 0, "guardrails": 0, "errors": 0})
            if e["event"] == "end":
                a["time_ms"] += e["duration_ms"]
            elif e["event"] == "tool_call":
                a["tool_calls"] += 1
            elif e["event"] == "guardrail":
                a["guardrails"] += 1
            elif e["event"] == "error":
                a["errors"] += 1
        return out
