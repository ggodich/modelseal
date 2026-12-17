"""Assemble the two prompts from the frozen Week 1 project files.

    python experiment/build_prompts.py

Writes experiment/A/prompt_A.md and experiment/B/prompt_B.md.
Both start with the same instruction and the same task_spec.md; prompt B
additionally contains the project source code and the development tests.
Evaluation tests are never included (the script refuses if asked to).
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXP = ROOT / "experiment"

INSTRUCTION = (
    "You are implementing one module of an existing Python project called ModelSeal "
    "(integrity verification of deployed ML model files). Read the task below and "
    "return the complete source of modelseal/spotcheck.py in a single code block. "
    "Do not ask clarifying questions; make reasonable decisions and state them briefly "
    "after the code.\n"
)

# Context for Experiment B: existing source code, interfaces and development tests.
CONTEXT_FILES_B = [
    "README.md",
    "modelseal/errors.py",
    "modelseal/chunker.py",
    "modelseal/manifest.py",
    "modelseal/verifier.py",
    "modelseal/spotcheck.py",      # Week 1 stub with the expected interface
    "tests/conftest.py",
    "tests/dev/test_spotcheck_dev.py",
]


def fenced(rel: str) -> str:
    if rel.startswith("eval_tests"):
        raise SystemExit("evaluation tests must never be shown to the AI assistant")
    lang = "python" if rel.endswith(".py") else "markdown"
    body = (ROOT / rel).read_text(encoding="utf-8")
    return f"### File: `{rel}`\n\n````{lang}\n{body.rstrip()}\n````\n"


def main() -> None:
    spec = (EXP / "task_spec.md").read_text(encoding="utf-8")
    prompt_a = INSTRUCTION + "\n" + spec
    prompt_b = (prompt_a + "\n\n## Project context\n\nThe current project files are below. "
                "Your module must fit this code and make the development tests pass.\n\n"
                + "\n".join(fenced(f) for f in CONTEXT_FILES_B))
    (EXP / "A").mkdir(exist_ok=True)
    (EXP / "B").mkdir(exist_ok=True)
    (EXP / "A" / "prompt_A.md").write_text(prompt_a, encoding="utf-8")
    (EXP / "B" / "prompt_B.md").write_text(prompt_b, encoding="utf-8")
    for name, text in (("A", prompt_a), ("B", prompt_b)):
        print(f"prompt_{name}.md: {len(text):,} characters, ~{len(text) // 4:,} tokens")


if __name__ == "__main__":
    main()
