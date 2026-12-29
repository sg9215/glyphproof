# Threat model

glyphproof is a defensive, offline, static auditor for untrusted text that
is about to be consumed by an AI agent, a pipeline, or a human reviewer.

## Assets protected

1. **Agent integrity** - an agent's instructions must not be overridden by
   text hidden in retrieved/pasted content.
2. **Reviewer visibility** - a human reviewing diffs, logs, or reports must
   see the same logic the machine sees.
3. **Identity of names** - brands, domains, packages, and function names
   must not be impersonated via homoglyphs.
4. **Data hygiene** - identical-looking strings must compare consistently;
   control characters must not forge log lines or truncate C-string parsing.

## Adversaries and vectors

| Vector | Mechanism | glyphproof rules |
|---|---|---|
| Invisible prompt injection | zero-width chars (U+200B..200D, U+2060, FEFF), tag characters (U+E0000..E007F) carry instructions that render as nothing but are tokenized by LLMs | GP-001, GP-003, GP-005 |
| Trojan Source | bidi overrides (U+202A..202E, U+2066..2069) reorder rendered code; reviewed logic differs from executed logic (CVE-2021-42574) | GP-002 (+ source-like escalation) |
| Homoglyph / IDN spoof | Cyrillic/Greek/digit/fullwidth/math lookalikes impersonate protected names; "pаypal" has a Cyrillic U+0430 | GP-010 (vocab skeleton), GP-012, GP-013 |
| Normalization bypass | NFC vs decomposed forms compare unequal, defeat dedup and map keys | GP-011 (+ NFC sanitizer) |
| Log/terminal forgery | NUL truncates C strings, CR forges log lines, CSI/OSC sequences rewrite terminal output (title/hyperlink injection) | GP-008, GP-015 |
| Steganographic watermarking | variation selectors and braille/Hangul blank carriers encode side channels | GP-005, GP-006 |
| Encoding confusion | double BOMs, noncharacters, lone surrogates break interchange assumptions | GP-004, GP-014 |

## Out of scope (honest boundaries)

- glyphproof does not judge **natural-language semantics**: a plain-ASCII
  "ignore previous instructions" sentence is visible content, not a glyph
  attack; pair glyphproof with your prompt-injection policy layer.
- The confusable fold is a **curated subset** of the Unicode TR39 idea:
  Cyrillic and Greek homoglyphs, digit lookalikes (0->o, 1->l, 3->e, 4->a,
  5->s, 7->t, 8->b, 9->g), and punctuation lookalikes. Fullwidth, circled,
  and mathematical lookalikes are caught **structurally** by GP-012 and NFKD
  folding; skeleton() strips every invisible codepoint so hidden characters
  cannot defeat vocabulary matching. Homoglyphs from scripts outside the
  curated table (e.g. Armenian, Georgian) are an honest detection gap today.
- Source-like detection is a **heuristic** (file extension plus source
  markers); it can miss unusual formats and is deliberately conservative.
- Script classification is **block-based** (no CLDR); mixed-script rules
  target the Latin/Cyrillic/Greek abuse pattern only, to avoid flagging
  normal CJK text.
- A CLEAN verdict means the 15 rules found nothing - it is not a proof of
  safety, and it is never a substitute for the operator's own policy layer.

## Security invariants (tested)

1. No network imports; no eval/exec/subprocess/input() in the module
   (static test + selfcheck).
2. Reports never reproduce smuggled payloads verbatim (redaction tests).
3. Input budget enforced (default 8 MiB; oversized -> exit 3).
4. Encoding never guessed (strict decode; honest exit-3 on failure).
5. sanitize(sanitize(x)) == sanitize(x) for strip/escape/aggressive/NFC.
6. JSON output round-trips under injection-shaped text.
7. The tool's own pure-ASCII source scans CLEAN (self-scan in selfcheck).

## Privacy

glyphproof sends nothing anywhere. It reads the files you name (read-only)
and writes only the --out path you pass. No telemetry, no cache, no
temporary files.
