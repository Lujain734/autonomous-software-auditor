"""The three agents.

Analyzer  - understands the project: security scan, static analysis (pyflakes) and an LLM review of the code
            against the business rules. Produces a PLAN: the list of suspected functions to test.
Tester    - autonomous test generation: spec tests, boundary tests and LLM-written tests, run in a sandbox.
Reviewer  - verifies every failure by re-running it, removes duplicates, ranks severity, then REFLECTS:
            if some suspicions are still unproven and rounds remain, it sends the Tester back with feedback.
"""
import itertools
import re
import time

from . import guardrails, tools

MONEY = re.compile(r"withdraw|deposit|install|price|discount|amount|balance|pay", re.I)
NUMBER_ARG = re.compile(r"amount|balance|price|total|qty|quantity|percent|months|count|^a$|^b$|^n$", re.I)
TEXT_ARG = re.compile(r"^(text|name|s|label|code|product)$", re.I)


def finding(title, category, severity, file, line=None, function=None, evidence="", repro="", agent=""):
    return {"title": title, "category": category, "severity": severity, "file": file, "line": line,
            "function": function, "evidence": evidence, "repro": repro, "agent": agent}


# ============================================================================= Agent 1: Analyzer
ANALYZER_PROMPT = """Review this Python project against its business rules.
List the functions that probably contain bugs (logic errors, missing validation, crashes, infinite loops).

<business_rules>
{spec}
</business_rules>

<code>
{code}
</code>

Use these exact function ids: {ids}
Return JSON: {{"suspects": [{{"function": "<id>", "reason": "<short reason>"}}]}}"""


def analyzer(state, ctx):
    log, name = ctx.logger, "Analyzer"
    with log.span(name):
        t = time.perf_counter()
        files, spec = tools.read_project(state["root"])
        functions = tools.list_functions(files)
        log.tool(name, "file_reader", True, t, files=len(files), functions=len(functions))

        findings = []
        # --- guardrail: prompt injection + secrets inside the audited code
        for rel, src in files.items():
            lines = guardrails.find_injections(src)
            if lines:
                log.log(name, "guardrail", rule="prompt_injection", action="redacted", file=rel, lines=lines)
                findings.append(finding("Prompt-injection text aimed at AI tools", "security", "High", rel, lines[0],
                                        evidence="Redacted before any LLM call; the audit ignored it.", agent=name))
            for line in guardrails.find_secrets(src):
                log.log(name, "guardrail", rule="secret", action="masked", file=rel, line=line)
                findings.append(finding("Hardcoded secret", "security", "Critical", rel, line,
                                        evidence="Credential in source code (value masked). Move it to an environment variable.",
                                        agent=name))
        # --- tool: pyflakes
        t = time.perf_counter()
        flakes = tools.run_pyflakes(files)
        log.tool(name, "pyflakes", True, t, issues=len(flakes))
        for f in flakes:
            sev = "High" if re.search(r"undefined|syntax", f["msg"]) else "Low"
            fn = next((x["qualname"] for x in functions if x["file"] == f["file"] and x["line"] <= f["line"]
                       and not any(y["file"] == f["file"] and x["line"] < y["line"] <= f["line"] for y in functions)), None)
            findings.append(finding(f["msg"][0].upper() + f["msg"][1:], "static", sev, f["file"], f["line"], fn,
                                    evidence="pyflakes", agent=name))

        # --- plan: which functions to attack (LLM, with offline fallback)
        sanitized = {rel: guardrails.sanitize(src) for rel, src in files.items()}
        ids = [f["id"] for f in functions]
        suspects = None
        if ctx.llm.available:
            code = "\n\n".join(f"# file: {rel}\n{src}" for rel, src in sanitized.items())
            data = ctx.llm.ask_json(name, ANALYZER_PROMPT.format(spec=guardrails.sanitize(spec), code=code[:12000],
                                                                ids=", ".join(ids)))
            if data and isinstance(data.get("suspects"), list):
                suspects = []
                for s in data["suspects"]:
                    if s.get("function") in ids:
                        suspects.append({"function": s["function"], "reason": str(s.get("reason", ""))[:200], "by": "LLM"})
                    else:   # output validation: drop hallucinated functions
                        log.log(name, "guardrail", rule="llm_output_validation", action="dropped", item=s.get("function"))
        if suspects is None:   # offline: every function named in the business rules is a suspect
            suspects = [{"function": f["id"], "reason": "named in the business rules", "by": "rules"}
                        for f in functions if re.search(rf"\b{f['module']}\.(\w+\(\)\.)?{f['name']}\(", spec)]
        log.log(name, "result", findings=len(findings), suspects=len(suspects), llm=ctx.llm.available)
    return {"files": files, "spec": spec, "functions": functions, "sanitized": sanitized,
            "static_findings": findings, "suspects": suspects}


# ============================================================================= Agent 2: Tester
TESTER_PROMPT = """Write pytest tests that try to BREAK these functions according to the business rules.
Modules are already imported as: {aliases}. `pytest` is imported. Do not import anything else.
No file, network or OS access. Each test must be one function named test_<something>.

<business_rules>
{spec}
</business_rules>

<suspects>
{suspects}
</suspects>
{feedback}
<code>
{code}
</code>

Return JSON: {{"tests": [{{"function": "<function id>", "code": "def test_x():\\n    ..."}}]}}  (max 8 tests)"""

BASIC = {"num": ["0", "-1", "1", "10**9"], "text": ['""', '"abc"']}
DEEP = {"num": ["None", "-10**9", "0.5"], "text": ["None", '"   "']}


def _boundary_tests(functions, deep):
    """Call every function with edge values; it may reject them with ValueError/TypeError but never crash or hang."""
    tests, pools = [], DEEP if deep else BASIC
    for f in functions:
        kinds = ["num" if NUMBER_ARG.search(a) else "text" if TEXT_ARG.search(a) else None for a in f["required"]]
        if None in kinds or (f["cls"] and not f["simple_init"]) or (deep and not kinds):
            continue
        owner = f"{f['module']}.{f['cls']}()" if f["cls"] else f["module"]
        for i, combo in enumerate(list(itertools.product(*[pools[k] for k in kinds]))[:16]):
            call = f"{owner}.{f['name']}({', '.join(combo)})"
            name = f"test_edge_{'r2_' if deep else ''}{f['id'].replace('.', '_')}_{i}"
            tests.append((name, f"def {name}():\n    no_crash(lambda: {call})\n", {"kind": "edge", "function": f["id"], "call": call}))
    return tests


def _spec_tests(spec, functions, log):
    tests = []
    for i, (expr, expected) in enumerate(tools.spec_examples(spec), 1):
        name = f"test_spec_{i}"
        if expected.startswith("raises "):
            body = f"def {name}():\n    with pytest.raises({expected.split()[1]}):\n        {expr}\n"
        else:
            body = f"def {name}():\n    assert {expr} == pytest.approx({expected})\n" if "." in expected and \
                expected.replace(".", "").replace("-", "").isdigit() else f"def {name}():\n    assert {expr} == {expected}\n"
        safe, problems = guardrails.check_test_safety(body)
        if not safe:   # the spec file is untrusted input too
            log.log("Tester", "guardrail", rule="code_safety", action="blocked", test=name, problems=problems)
            continue
        fn = next((f["id"] for f in functions if re.search(rf"\b{f['module']}\.(\w+\(\)\.)?{f['name']}\(", expr)), None)
        tests.append((name, body, {"kind": "spec", "function": fn, "call": expr, "expected": expected}))
    return tests


def _llm_tests(state, ctx, rnd, blocked):
    feedback = state.get("feedback", "")
    data = ctx.llm.ask_json("Tester", TESTER_PROMPT.format(
        aliases=", ".join(sorted({f["module"] for f in state["functions"]})),
        spec=guardrails.sanitize(state["spec"]),
        suspects="\n".join(f"- {s['function']}: {s['reason']}" for s in state["suspects"]),
        feedback=f"\n<reviewer_feedback>\n{feedback}\n</reviewer_feedback>\n" if feedback else "",
        code="\n\n".join(state["sanitized"].values())[:12000]))
    tests, ids = [], {f["id"] for f in state["functions"]}
    for k, t in enumerate((data or {}).get("tests", [])[:8]):
        name = f"test_llm_r{rnd}_{k}"
        code = re.sub(r"def\s+test_\w*\s*\(", f"def {name}(", str(t.get("code", "")), count=1)
        safe, problems = guardrails.check_test_safety(code)
        if safe and code.count("def ") != 1:
            safe, problems = False, ["must contain exactly one test function"]
        if not safe:
            ctx.logger.log("Tester", "guardrail", rule="code_safety", action="blocked", test=name, problems=problems)
            blocked.append({"test": name, "problems": problems})
            continue
        fn = t.get("function") if t.get("function") in ids else None
        tests.append((name, code.rstrip() + "\n", {"kind": "llm", "function": fn, "call": t.get("function")}))
    return tests


def tester(state, ctx):
    log = ctx.logger
    rnd = state.get("round", 0) + 1
    files, meta, blocked = dict(state.get("test_files", {})), dict(state.get("test_meta", {})), list(state.get("blocked", []))
    with log.span("Tester"):
        new = _spec_tests(state["spec"], state["functions"], log) + _boundary_tests(state["functions"], deep=False) \
            if rnd == 1 else _boundary_tests(state["functions"], deep=True)
        if ctx.llm.available:
            new += _llm_tests(state, ctx, rnd, blocked)
        modules = sorted({f["module"] for f in state["functions"]})
        imports = "\n".join(f"import {m}" for m in modules)
        files[f"test_round{rnd}.py"] = tools.HEADER.format(imports=imports) + "\n\n" + "\n\n".join(b for _, b, _ in new)
        for name, _, m in new:
            meta[name] = {**m, "file": f"test_round{rnd}.py", "round": rnd}

        t = time.perf_counter()
        results = tools.run_tests(state["root"], files, timeout=ctx.config.test_timeout)
        failed = sum(not r["passed"] for r in results)
        log.tool("Tester", "pytest_sandbox", bool(results), t, tests=len(results), failed=failed)
        log.log("Tester", "result", round=rnd, generated=len(new), blocked=len(blocked), failed=failed)
    return {"round": rnd, "test_files": files, "test_meta": meta, "blocked": blocked, "results": results}


# ============================================================================= Agent 3: Reviewer
def _category(meta, error):
    if error == "TimeoutError":
        return "hang", f"Infinite loop in `{meta['function']}`"
    if meta["kind"] == "spec" and error in ("DID_NOT_RAISE", "AssertionError"):
        return "spec", f"Business rule broken in `{meta['function']}`"
    if meta["kind"] == "llm" and error in ("DID_NOT_RAISE", "AssertionError"):
        return "logic", f"Logic bug in `{meta['function'] or meta['call']}` (found by LLM test)"
    return "crash", f"Unhandled {error} in `{meta['function']}`"


def reviewer(state, ctx):
    log, name = ctx.logger, "Reviewer"
    verdicts = dict(state.get("verdicts", {}))
    with log.span(name):
        # 1) VERIFY: re-run every new failure in a fresh sandbox; keep it only if it fails the same way again
        new_fail = [r for r in state["results"] if not r["passed"] and r["name"] not in verdicts]
        for r in new_fail:
            if r["inside_test"] and r["error"] in ("NameError", "AttributeError", "TypeError", "ImportError", "SyntaxError"):
                verdicts[r["name"]] = {"status": "invalid_test", **r}        # the generated test itself is broken
        to_check = [r for r in new_fail if r["name"] not in verdicts]
        if to_check:
            t = time.perf_counter()
            again = {x["name"]: x for x in tools.run_tests(state["root"], state["test_files"], ctx.config.test_timeout,
                                                          only=[f"{state['test_meta'][r['name']]['file']}::{r['name']}" for r in to_check])}
            log.tool(name, "pytest_rerun", True, t, tests=len(to_check))
            for r in to_check:
                same = r["name"] in again and not again[r["name"]]["passed"] and again[r["name"]]["error"] == r["error"]
                verdicts[r["name"]] = {"status": "verified" if same else "not_reproduced", **r}

        # 2) MERGE duplicates: one finding per (function, category)
        bugs = {}
        for test, v in verdicts.items():
            if v["status"] != "verified":
                continue
            meta = state["test_meta"][test]
            cat, title = _category(meta, v["error"])
            key = (meta["function"], cat)
            fn = next((f for f in state["functions"] if f["id"] == meta["function"]), None)
            if key not in bugs:
                money = cat == "spec" and MONEY.search(meta["function"] or "")
                bugs[key] = finding(title, cat, "Critical" if money else "High", fn["file"] if fn else meta["file"],
                                    fn["line"] if fn else None, meta["function"], evidence=f"{v['error']}: {v['message']}",
                                    repro=_extract(state["test_files"][meta["file"]], test), agent="Tester + Reviewer")
                bugs[key]["inputs"] = []
            bugs[key]["inputs"].append(meta.get("call"))
        # an LLM logic finding on a function that already has a verified bug is a duplicate
        strong = {fn for fn, cat in bugs if cat != "logic"}
        bugs = [b for (fn, cat), b in bugs.items() if not (cat == "logic" and fn in strong)]
        for b in bugs:
            b["evidence"] += f" | failing inputs: {'; '.join(str(c) for c in b['inputs'][:4])}"

        # a static finding proven by a crash in the same function is the same bug
        crashed = {b["function"].split(".")[-1] for b in bugs if b["evidence"].startswith("NameError")}
        static = [f for f in state["static_findings"]
                  if not (f["title"].startswith("Undefined name") and (f["function"] or "").split(".")[-1] in crashed)]

        # 3) REFLECT: are there suspicions we still could not prove?
        proven = {b["function"] for b in bugs}
        open_suspects = [s for s in state["suspects"] if s["function"] not in proven]
        more = bool(open_suspects) and state["round"] < ctx.config.max_rounds
        feedback = ("These suspects were not proven yet, write sharper tests for them: "
                    + "; ".join(f"{s['function']} ({s['reason']})" for s in open_suspects)) if more else ""
        note = (f"Round {state['round']}: {len(bugs)} verified bugs, {len(open_suspects)} unproven suspects -> "
                + ("send the Tester back with feedback." if more else "stop."))
        log.log(name, "decision", round=state["round"], retest=more, open_suspects=len(open_suspects))

        # 4) final findings + metrics
        order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
        findings = sorted(bugs + static, key=lambda f: (order[f["severity"]], f["file"], f["line"] or 0))
        for i, f in enumerate(findings, 1):
            f["id"] = f"BUG-{i:02d}"
            f["evidence"] = guardrails.mask_secrets(f["evidence"])
        failures = len([v for v in verdicts.values()])
        rejected = len([v for v in verdicts.values() if v["status"] != "verified"])
        metrics = {
            "bugs_found": len(findings),
            "critical": sum(f["severity"] == "Critical" for f in findings),
            "high": sum(f["severity"] == "High" for f in findings),
            "verified_by_rerun": len(bugs),
            "false_positive_rate": round(rejected / failures, 3) if failures else 0.0,
            "tests_generated": len(state["test_meta"]),
            "tests_blocked": len(state.get("blocked", [])),
            "rounds": state["round"],
            "time_s": round(time.time() - state["started"], 1),
        }
    return {"verdicts": verdicts, "findings": findings, "open_suspects": open_suspects, "retest": more,
            "feedback": feedback, "notes": state.get("notes", []) + [note], "metrics": metrics}


def _extract(code, test):
    m = re.search(rf"^def {test}\(.*?(?=^def |\Z)", code, re.S | re.M)
    return m.group(0).strip() if m else ""
