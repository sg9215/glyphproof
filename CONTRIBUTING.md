# Contributing to glyphproof

Thank you for looking at glyphproof. The project is intentionally a single
stdlib file; contributions that keep that property are preferred.

## Reporting bugs

Open an issue with: the command you ran, the full output (reports are
payload-safe - they never reproduce smuggled text), and your Python version.
If the issue involves a payload you cannot share, the report's rule codes,
offsets and severities are enough.

## Adding a rule

Every new rule must ship with:

1. A sequential finding code (next is GP-016) and a registry entry in
   `RULES` with severity and category.
2. Detection logic in `scan_char_level` or `scan_text_level`.
3. Tests for BOTH directions: inputs that must trigger the rule, and clean
   inputs that must stay clean (no false positives).
4. An adversarial test in `tests/test_adversarial.py` covering the worst
   realistic abuse.
5. An entry in `references/finding-codes.md` and a CHANGELOG line.

## Non-goals

- No third-party dependencies; the confusable table stays curated and
  documented rather than embedding the full TR39 dataset.
- No network access, no subprocess execution, no filesystem writes outside
  the user-passed `--out` path.
- No silent rewriting of visible text (GP-010/GP-013 stay human decisions).

## Local checks

```bash
python3 -m pytest tests/ -q
python3 glyphproof.py selfcheck
```
