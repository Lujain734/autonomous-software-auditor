"""Tools the agents use: file reader, function finder (AST), pyflakes, and a sandboxed pytest runner."""
import ast
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path


# ----------------------------------------------------------------------------- reading the project
def read_project(root):
    files = {}
    for f in sorted(Path(root).rglob("*.py")):
        rel = f.relative_to(root).as_posix()
        if not any(part.startswith((".", "_audit")) or part == "__pycache__" for part in Path(rel).parts):
            files[rel] = f.read_text(encoding="utf-8", errors="replace")
    spec = Path(root, "spec.md")
    return files, spec.read_text(encoding="utf-8") if spec.exists() else ""


def list_functions(files):
    """Every public function and method: [{'id': 'cart.Cart.total', 'module', 'qualname', 'args', 'file', 'line', ...}]"""
    out = []
    for rel, src in files.items():
        module = rel[:-3].replace("/", ".")
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                out.append(_func(module, rel, node, None, True))
            elif isinstance(node, ast.ClassDef):
                init = next((n for n in node.body if isinstance(n, ast.FunctionDef) and n.name == "__init__"), None)
                simple_init = init is None or len(init.args.args) == 1
                out += [_func(module, rel, n, node.name, simple_init) for n in node.body
                        if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")]
    return [f for f in out if not f["name"].startswith("_")]


def _func(module, rel, node, cls, simple_init):
    args = [a.arg for a in node.args.args][1 if cls else 0:]
    required = args[: len(args) - len(node.args.defaults)] if node.args.defaults else args
    qual = f"{cls}.{node.name}" if cls else node.name
    return {"id": f"{module}.{qual}", "module": module, "qualname": qual, "name": node.name, "cls": cls,
            "args": args, "required": required, "file": rel, "line": node.lineno, "simple_init": simple_init}


# ----------------------------------------------------------------------------- static analysis tool
def run_pyflakes(files):
    from pyflakes import api, reporter

    class Collect(reporter.Reporter):
        def __init__(self):
            self.items = []

        def flake(self, m):
            self.items.append({"file": m.filename, "line": m.lineno, "msg": m.message % m.message_args})

        def syntaxError(self, filename, msg, lineno, offset, text):
            self.items.append({"file": filename, "line": lineno, "msg": f"syntax error: {msg}"})

        def unexpectedError(self, filename, msg):
            self.items.append({"file": filename, "line": 0, "msg": str(msg)})

    found = []
    for rel, src in files.items():
        c = Collect()
        api.check(src, rel, c)
        found += c.items
    return found


# ----------------------------------------------------------------------------- spec examples
def spec_examples(spec):
    block = re.search(r"```spec\s*\n(.*?)```", spec, re.S)
    lines = block.group(1).splitlines() if block else []
    return [tuple(part.strip() for part in l.split("=>", 1)) for l in lines if "=>" in l]


# ----------------------------------------------------------------------------- sandboxed test runner
CONFTEST = '''import signal, pytest

@pytest.fixture(autouse=True)
def _per_test_timeout():
    if not hasattr(signal, "SIGALRM"):      # Windows: only the global timeout applies
        yield
        return
    def stop(*_):
        raise TimeoutError("test took more than {t}s (possible infinite loop)")
    signal.signal(signal.SIGALRM, stop)
    signal.alarm({t})
    yield
    signal.alarm(0)

def no_crash(fn):
    """Robustness contract: bad input may raise ValueError/TypeError, nothing else."""
    try:
        fn()
    except (ValueError, TypeError):
        pass
'''

HEADER = '''import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pytest
from conftest import no_crash
{imports}
'''


def run_tests(root, test_files, timeout=3, only=None):
    """Copy the project to a temp dir, write the tests, run pytest in a subprocess with a clean environment."""
    with tempfile.TemporaryDirectory(prefix="audit_") as tmp:
        work = Path(tmp, "project")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns("__pycache__", ".*", "_audit_tests"))
        tests_dir = work / "_audit_tests"
        tests_dir.mkdir()
        (tests_dir / "conftest.py").write_text(CONFTEST.replace("{t}", str(timeout)))
        for name, code in test_files.items():
            (tests_dir / name).write_text(code, encoding="utf-8")
        xml = Path(tmp, "results.xml")
        targets = [f"_audit_tests/{t}" for t in only] if only else ["_audit_tests"]
        env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "PYTHONDONTWRITEBYTECODE": "1"}  # no API keys inside
        if os.name == "nt":
            env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "")
        try:
            subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", f"--junitxml={xml}", *targets],
                           cwd=work, env=env, capture_output=True, text=True, timeout=120)
        except subprocess.TimeoutExpired:
            return []
        return _read_junit(xml) if xml.exists() else []


def _read_junit(xml):
    results = []
    for case in ET.parse(xml).getroot().iter("testcase"):
        bad = case.find("failure") if case.find("failure") is not None else case.find("error")
        message = bad.get("message", "") if bad is not None else ""
        detail = (bad.text or "") if bad is not None else ""
        results.append({"name": case.get("name"), "file": case.get("classname", "").split(".")[-1] + ".py",
                        "passed": bad is None, "error": _error_type(message, detail), "message": message[:300],
                        "inside_test": _raised_in_test(detail)})
    return results


def _error_type(message, detail):
    if "DID NOT RAISE" in message:
        return "DID_NOT_RAISE"
    m = re.match(r"\s*(\w+(?:Error|Exception))\b", message)
    if m:
        return m.group(1)
    return "AssertionError" if "assert" in (message + detail) else ("" if not message else "Failure")


def _raised_in_test(detail):
    """True when the last traceback frame is the test file itself (a broken generated test, not a project bug)."""
    frames = re.findall(r"^([^\s:]+\.py):\d+: ", detail, re.M)
    return bool(frames) and "_audit_tests" in frames[-1]
