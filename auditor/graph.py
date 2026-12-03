"""Orchestration with LangGraph.

START -> input_guard --(invalid)--> END
              |
              v
          analyzer -> tester -> reviewer --(unproven suspects & rounds left)--> tester   (reflection loop)
                                   |
                                   +--(done)--> report -> END
"""
import json
import time
from pathlib import Path
from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from . import agents, guardrails
from .config import Config
from .llm import LLM
from .logger import Logger


class State(TypedDict, total=False):
    root: str; valid: bool; errors: list; started: float
    files: dict; spec: str; functions: list; sanitized: dict; static_findings: list; suspects: list
    round: int; test_files: dict; test_meta: dict; blocked: list; results: list
    verdicts: dict; findings: list; open_suspects: list; retest: bool; feedback: str; notes: list; metrics: dict
    report: str


class Context:
    def __init__(self, config, logger, llm):
        self.config, self.logger, self.llm = config, logger, llm


def write_report(state, ctx):
    m = state["metrics"]
    lines = [f"# Software Audit Report — `{Path(state['root']).name}`", "",
             f"LLM: {ctx.config.llm_model if ctx.llm.available else 'off (offline mode)'}  |  run `{ctx.logger.run_id}`", "",
             "| Metric | Value |", "|---|---|"] + [f"| {k} | {v} |" for k, v in m.items()] + \
            ["", "## Findings", "| ID | Severity | Title | Location | Found by |", "|---|---|---|---|---|"]
    for f in state["findings"]:
        lines.append(f"| {f['id']} | {f['severity']} | {f['title']} | `{f['file']}:{f['line']}` | {f['agent']} |")
    lines += ["", "## Details"]
    for f in state["findings"]:
        lines += [f"### {f['id']} — {f['title']}", f"- **Severity:** {f['severity']} | **Location:** `{f['file']}:{f['line']}`",
                  f"- **Evidence:** {f['evidence']}"]
        if f["repro"]:
            lines += ["- **Reproduce with pytest:**", "```python", f["repro"], "```"]
        lines.append("")
    if state.get("open_suspects"):
        lines += ["## Unproven suspicions (not counted as bugs)"] + \
                 [f"- `{s['function']}`: {s['reason']}" for s in state["open_suspects"]] + [""]
    lines += ["## Reviewer notes"] + [f"- {n}" for n in state["notes"]]
    text = guardrails.mask_secrets("\n".join(lines) + "\n")          # output filtering
    out = Path(ctx.config.reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"audit_{ctx.logger.run_id}.md"
    path.write_text(text, encoding="utf-8")
    (out / f"audit_{ctx.logger.run_id}.json").write_text(
        guardrails.mask_secrets(json.dumps({"metrics": m, "findings": state["findings"]}, indent=2, default=str)))
    ctx.logger.log("Report", "written", path=str(path))
    return {"report": str(path)}


def build_graph(ctx):
    def input_guard(state):
        ok, errors = guardrails.validate_project(state.get("root"))
        ctx.logger.log("InputGuard", "guardrail", rule="input_validation", action="pass" if ok else "reject", errors=errors)
        return {"valid": ok, "errors": errors, "started": time.time()}

    g = StateGraph(State)
    g.add_node("input_guard", input_guard)
    g.add_node("analyzer", lambda s: agents.analyzer(s, ctx))
    g.add_node("tester", lambda s: agents.tester(s, ctx))
    g.add_node("reviewer", lambda s: agents.reviewer(s, ctx))
    g.add_node("report", lambda s: write_report(s, ctx))

    g.add_edge(START, "input_guard")
    g.add_conditional_edges("input_guard", lambda s: "ok" if s["valid"] else "invalid", {"ok": "analyzer", "invalid": END})
    g.add_edge("analyzer", "tester")
    g.add_edge("tester", "reviewer")
    g.add_conditional_edges("reviewer", lambda s: "retest" if s["retest"] else "done", {"retest": "tester", "done": "report"})
    g.add_edge("report", END)
    return g.compile()


def run_audit(project, config=None, llm_client=None):
    """Run the whole multi-agent audit. Returns (final_state, context)."""
    config = config or Config()
    logger = Logger(config.logs_dir)
    ctx = Context(config, logger, LLM(config, logger, llm_client))
    state = build_graph(ctx).invoke({"root": str(project)})
    return state, ctx
