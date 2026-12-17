"""Run the hidden evaluation tests against one generated implementation.

    python experiment/run_eval.py A          # uses experiment/A/spotcheck.py
    python experiment/run_eval.py B
    python experiment/run_eval.py B --impl path/to/fixed_spotcheck.py --tag B_fixed

The project is copied to experiment/_runs/<tag>/, the generated file replaces
modelseal/spotcheck.py there, and pytest runs eval_tests/ against it. The
result (per-test outcome, passed/failed/total, TPR) is written to
experiment/results/eval_<tag>.json. The working tree is never modified.
"""

import argparse
import json
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXP = ROOT / "experiment"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("experiment", choices=["A", "B"])
    ap.add_argument("--impl", help="implementation file (default experiment/<X>/spotcheck.py)")
    ap.add_argument("--tests", default=str(ROOT / "eval_tests"))
    ap.add_argument("--tag", help="name of the result file (default = experiment letter)")
    args = ap.parse_args()

    impl = Path(args.impl) if args.impl else EXP / args.experiment / "spotcheck.py"
    tag = args.tag or args.experiment
    tests = Path(args.tests)
    if not impl.is_file():
        sys.exit(f"implementation not found: {impl}")
    if not any(tests.glob("test_*.py")):
        sys.exit(f"no evaluation tests (test_*.py) in {tests}")

    run_dir = EXP / "_runs" / tag
    shutil.rmtree(run_dir, ignore_errors=True)
    shutil.copytree(ROOT / "modelseal", run_dir / "modelseal",
                    ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(impl, run_dir / "modelseal" / "spotcheck.py")
    (run_dir / "tests").mkdir()
    (run_dir / "tests" / "__init__.py").write_text("")
    shutil.copy(ROOT / "tests" / "conftest.py", run_dir / "tests" / "conftest.py")
    shutil.copytree(tests, run_dir / "eval_tests", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / "tests" / "conftest.py", run_dir / "eval_tests" / "conftest.py")

    junit = run_dir / "junit.xml"
    cmd = [sys.executable, "-m", "pytest", "eval_tests", "-p", "no:cacheprovider",
           "-o", "addopts=", f"--junitxml={junit}", "-q"]
    try:
        proc = subprocess.run(cmd, cwd=run_dir, capture_output=True, text=True, timeout=600)
        output = proc.stdout + proc.stderr
    except subprocess.TimeoutExpired:
        sys.exit("evaluation timed out after 600 s; record it as a defect")
    (run_dir / "pytest_output.txt").write_text(output)

    cases = []
    if junit.exists():
        for tc in ET.parse(junit).getroot().iter("testcase"):
            failed = tc.find("failure") is not None or tc.find("error") is not None
            skipped = tc.find("skipped") is not None
            outcome = "skipped" if skipped else ("failed" if failed else "passed")
            msg = ""
            for child in ("failure", "error"):
                node = tc.find(child)
                if node is not None:
                    msg = (node.get("message") or "")[:300]
            cases.append({"test": tc.get("name"), "outcome": outcome, "message": msg})
    if not cases:
        print(output)
        sys.exit("pytest produced no test results (import error in the generated file?). "
                 "See pytest_output.txt; every evaluation test counts as failed.")

    passed = sum(c["outcome"] == "passed" for c in cases)
    total = sum(c["outcome"] != "skipped" for c in cases)
    result = {
        "tag": tag, "implementation": str(impl), "run_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "total": total, "passed": passed, "failed": total - passed,
        "tpr_percent": round(100.0 * passed / total, 1) if total else 0.0, "cases": cases,
    }
    out = EXP / "results" / f"eval_{tag}.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(result, indent=2))
    print(f"[{tag}] passed {passed}/{total}  TPR = {result['tpr_percent']}%  -> {out}")
    for c in cases:
        print(f"  {c['outcome']:7} {c['test']}" + (f"  | {c['message'][:120]}" if c["message"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
