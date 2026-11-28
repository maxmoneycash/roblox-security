<!-- Thanks for contributing. Keep it defensive (see SECURITY.md / CONTRIBUTING.md). -->

## What this changes

A short description.

## Checklist

- [ ] This is **defensive** — it does not add offensive tooling or attack recipes.
- [ ] Tests pass: `luau aegis/tests/spec.luau`, `python3 tools/game-auditor/tests/run_cases.py`, `python3 tools/game-auditor/tests/test_inputs.py`.
- [ ] Auditor change? Added a case under `tools/game-auditor/tests/cases/` with the expected `--> AE0xx` marker.
- [ ] New/changed behavior is documented (module header comment and/or handbook).
- [ ] No secrets, credentials, or private game content included.
