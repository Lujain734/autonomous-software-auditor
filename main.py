"""Command line:  python main.py sample_project  [--offline]"""
import sys

from dotenv import load_dotenv

from auditor import Config, run_audit

if __name__ == "__main__":
    load_dotenv()
    path = sys.argv[1] if len(sys.argv) > 1 else "sample_project"
    state, ctx = run_audit(path, Config(use_llm="--offline" not in sys.argv))
    if not state["valid"]:
        sys.exit(f"Invalid input: {state['errors']}")
    print("LLM used:", ctx.llm.available)
    print(state["metrics"])
    print("Report:", state["report"])
