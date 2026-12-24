# Contributing

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && pytest -q
```

A new modifier or condition form needs a test in `tests/test_sigma.py` taken from the Sigma specification. Anything the engine cannot do exactly must raise `Unsupported`, never match loosely. Report new results with the whole replay, as CI runs it.
