# Contributing

Issues and pull requests are welcome, in Chinese or English.

## Adding a rule

1. Add a tuple to `RULES` in `agent_skill_audit/rules.py`:
   `(id, severity, regex, message)`. Severity is `low`, `medium`, or `high`.
2. Keep the message plain: say what the pattern does and why it matters.
3. Add a test in `tests/test_audit.py` with a small fixture that triggers it.
4. Run the tests:

```bash
python3 -m unittest discover -s tests -v
```

## Ground rules

- No dependencies: standard library only, so anyone can run it anywhere.
- A rule should flag something a human genuinely wants to review. If a
  pattern is common in harmless skills, it does not belong here.
- False-positive reports are valuable. Open an issue with the flagged line.
