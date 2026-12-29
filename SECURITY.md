# Security Policy

## Reporting a vulnerability

Open a GitHub issue, or describe the finding in an issue with the rule codes
and offsets. glyphproof's own reports are payload-safe (flagged characters
render as [U+XXXX] placeholders), so pasting a report is safe.

## Security properties of this tool

- Zero dependencies; stdlib only (`unicodedata`, `argparse`, `json`, `os`,
  `re`, `sys`, `dataclasses`).
- No network access of any kind; no eval/exec/subprocess/input().
- Bounded input: --max-bytes (default 8 MiB); oversized input fails with
  exit 3 instead of a partial scan.
- Encoding detection is BOM-based or strict UTF-8; encoding is never guessed.
- Output is injection-safe: text reports use redacted contexts; JSON reports
  use json.dumps(ensure_ascii=True) and are round-trip tested.
- Sanitization is idempotent and audited; visible text is never rewritten.

## Scope

glyphproof is a static, offline text auditor. It does not execute, fetch,
or modify anything beyond the file passed via --out. Findings are evidence
for human decisions, not security guarantees: a CLEAN verdict means the
scanned rules found nothing, not that text is provably harmless.
