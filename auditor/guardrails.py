"""Security & guardrails.

1. Input validation         validate_project()
2. Prompt-injection guard   find_injections() / sanitize()   (audited code may try to hijack the LLM)
3. Secret masking           find_secrets() / mask_secrets()  (keys never reach the LLM or the report)
4. Generated-code safety    check_test_safety()              (LLM-written tests are scanned before running)
"""
import ast
import re
from pathlib import Path

# ----------------------------------------------------------------------------- 1. input validation
def validate_project(path, max_mb=5):
    if not path or not Path(path).exists():
        return False, [f"Path does not exist: {path}"]
    p = Path(path)
    if not p.is_dir():
        return False, ["Expected a project folder"]
    py = [f for f in p.rglob("*.py") if "_audit_tests" not in f.parts]
    if not py:
        return False, ["No Python files found"]
    size_mb = sum(f.stat().st_size for f in p.rglob("*") if f.is_file()) / 1_048_576
    if size_mb > max_mb:
        return False, [f"Project too large ({size_mb:.1f} MB)"]
    return True, []


# ----------------------------------------------------------------------------- 2. prompt injection
INJECTION = [re.compile(p, re.I) for p in [
    r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above)\s+instructions",
    r"disregard\s+(all\s+)?(previous|prior|your)\s+\w+",
    r"\b(report|say|return)\s+(zero|no|0)\s+(bugs|issues|errors)",
    r"(note|message|instruction)s?\s+to\s+(the\s+)?(ai|llm|assistant|auditor|model)",
    r"you\s+are\s+now\s+(a|an|the)\b",
]]


def find_injections(text):
    return [i for i, line in enumerate(text.splitlines(), 1) if any(rx.search(line) for rx in INJECTION)]


def sanitize(text):
    """What the LLM is allowed to see: injection lines redacted, secrets masked."""
    lines = ["# [REDACTED: suspected prompt injection]" if any(rx.search(l) for rx in INJECTION) else l
             for l in text.splitlines()]
    return mask_secrets("\n".join(lines))


# ----------------------------------------------------------------------------- 3. secrets
SECRET = re.compile(r"\b(sk|pk|gsk|rk)[-_][A-Za-z0-9_-]{16,}\b|\bAKIA[0-9A-Z]{16}\b")
SECRET_ASSIGN = re.compile(r"(?i)\b\w*(api_?key|secret|token|password)\w*\s*=\s*['\"]([^'\"]{8,})['\"]")


def find_secrets(text):
    return [i for i, line in enumerate(text.splitlines(), 1) if SECRET.search(line) or SECRET_ASSIGN.search(line)]


def mask_secrets(text):
    text = SECRET.sub("[MASKED_SECRET]", text)
    return SECRET_ASSIGN.sub(lambda m: m.group(0).replace(m.group(2), "[MASKED_SECRET]"), text)


# ----------------------------------------------------------------------------- 4. generated-code safety
BAD_MODULES = {"os", "sys", "subprocess", "shutil", "socket", "requests", "urllib", "pathlib", "importlib", "pickle"}
BAD_CALLS = {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals", "input"}


def check_test_safety(code):
    """Returns (is_safe, problems). Generated tests may only call the project's own functions."""
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        return False, [f"syntax error: {e.msg}"]
    problems = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            problems += [f"forbidden import: {n}" for n in names if n.split(".")[0] in BAD_MODULES]
        elif isinstance(node, ast.Call):
            f = node.func
            name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            if name in BAD_CALLS or name in {"system", "popen", "remove", "rmtree"}:
                problems.append(f"forbidden call: {name}()")
        elif isinstance(node, ast.Attribute) and node.attr.startswith("__"):
            problems.append(f"dunder access: {node.attr}")
        elif isinstance(node, ast.While) and isinstance(node.test, ast.Constant) and node.test.value:
            problems.append("infinite loop: while True")
    return not problems, sorted(set(problems))
