# Changelog

## 1.0.0 - 2026-12-29

Initial release.

- 15 numbered finding rules GP-001..GP-015: zero-width/invisible joiners,
  bidirectional controls (Trojan Source escalation), Unicode tag characters,
  stray BOM, variation selectors, invisible width lookalikes, PUA/unassigned
  codepoints, dangerous control characters, deceptive whitespace and hidden
  line breaks, protected-vocabulary confusables (skeleton match), NFC
  normalization mismatch, fullwidth/circled/mathematical lookalikes,
  mixed-script tokens, noncharacters/lone surrogates, terminal escape
  sequences.
- Verdicts CLEAN / SUSPICIOUS / BLOCKED; CI exit codes 0/1/2/3 with
  --fail-on threshold.
- Policy sanitizer: strip / escape (\u{XXXX} markers), optional NFC,
  --aggressive for private-use removal; idempotent with full audit trail.
- BOM-aware decoding (UTF-8/16/32), strict UTF-8 otherwise, --encoding
  override; --max-bytes budget (default 8 MiB); encoding never guessed.
- Payload-safe reports: flagged characters render as [U+XXXX] ASCII
  placeholders; JSON via ensure_ascii.
- CLI: scan, sanitize, explain, list-rules, demo (4 live payloads),
  selfcheck (registry + payload expectations + clean self-scan).
- 256 pytest tests including an adversarial suite and regression tests for
  every independent-review finding (payload-echo via messages, NFC DoS,
  invisible-character skeleton bypass, case-variant false positive, vocab
  decode crash, CI fixture assertions); pure-ASCII source with enforced
  clean self-scan.
