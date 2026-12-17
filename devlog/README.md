# Development log

One row per significant task in `devlog.csv`. Two approaches are compared
over the course:

- **Code Generation**: the AI writes new code from a description.
- **Code Review**: the AI reads existing code and points out defects; I make the changes.

Times are in minutes and measured with a timer, not estimated afterwards.
Defects = distinct root causes found during verification.

Fields: date, task, acceptance_criteria, ai_tool_and_model, approach,
context_given, impl_min, verif_min, corr_min, defects, decision_and_verification.
