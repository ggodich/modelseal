# Evaluation tests (hidden from the AI assistant)

Write at least 6 tests here **yourself**, before running Experiment A and B:
2 typical, 2 boundary, 2 invalid input. Fix the expected results in advance
from the formulas in `experiment/task_spec.md` (a calculator or a short
Python session with `math.comb` is fine; do not ask an AI for them).

Rules
- Must differ from `tests/dev/test_spotcheck_dev.py` (other values, other situations).
- Never paste this folder into an AI chat. `experiment/build_prompts.py` refuses to include it.
- Commit this folder only after both AI responses are saved
  (`experiment/A/`, `experiment/B/`), so the history shows the tests were not available to the AI.
- Use the fixtures from `tests/conftest.py`: `model_file` (10 000 bytes, 10 chunks of 1024,
  last chunk 784 bytes), `key`, and the helper `flip(path, offset)`.

Run against one implementation:

    python experiment/run_eval.py A
    python experiment/run_eval.py B

Copy `test_eval_TEMPLATE.py.txt` to `test_eval.py` and fill it in.
