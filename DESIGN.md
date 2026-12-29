# glyphproof — Design & Security Engineering (Phases 2–3)

Status: approved for implementation · 2026-12-29 · Phase 2 (product design) and
Phase 3 (security-first engineering) artifact for the 9-phase process.

## 1. Problem statement (Phase 1 evidence)

Text is the most common untrusted input an AI agent consumes — retrieved web
pages, pasted documents, issue bodies, chat messages, tool outputs, generated
code — and the character encoding it arrives in can carry content the human
reviewer never sees:

- **Invisible prompt injection.** Zero-width characters (U+200B..U+200F,
  U+2060, U+FEFF) and Unicode tag characters (U+E0000–U+E007F) can smuggle
  instructions that render as nothing on screen but are tokenized and read by
  LLMs. Trend Micro documented "invisible prompt injection" (2025-01); promptfoo
  demonstrated the same against AI coding assistants (2025-04); AWS published
  guidance on defending LLM applications against Unicode attacks (2025-09); an
  arXiv paper (2026-02) quantifies encoding-based attacks at 64–67% success
  against open-source LLMs.
- **Trojan Source (CVE-2021-42574).** Bidirectional override characters
  visually reorder source code so a reviewer sees different logic than the
  compiler parses. GitHub added bidi warnings to diffs because of it (2021-10).
- **Homoglyph / IDN spoofing.** Cyrillic "а" in "pаypal" is visually identical
  to ASCII "a"; browsers mitigate this for domains with the Unicode TR39
  confusables tables, but no equivalent guard sits between agent-consumed text
  and the model.
- **Normalization mismatch.** "café" written as NFC vs NFD compares unequal,
  defeats dedup, and can make two identical-looking strings distinct map keys.

Surveyed landscape (GitHub search, 2026-12-29): related tools exist but are
fragmented — the largest is ★10, most are single-file scripts with no test
suite, several are attack tools (encoders) rather than defenders, and none
combine invisible-character, bidi, tag-character, confusable, normalization,
and terminal-escape scanning in one policy-driven, evidence-cited, tested
library. Portfolio gap: the account's audit family covers PDF (pdfcordon),
images (shutterproof), TOML (tomlproof), GitHub workflows (wfguard), YAML
(yamlproof) — but plain text, the agent's most common input, has no auditor.

## 2. Product definition

- **Name:** `glyphproof` (GitHub name search 0 exact hits; PyPI slot free,
  verified 2026-12-29). Fits the account's *proof* family (yamlproof,
  tomlproof, dateproof, localeproof).
- **One-liner:** what your text actually contains, proven with evidence.
- **Users:** AI-agent developers preprocessing retrieved content; chat/issue
  pipeline maintainers; security reviewers auditing diffs and logs; anyone
  feeding untrusted text to an LLM.
- **Triggering conditions:** before passing retrieved/pasted/LLM-generated text
  into a prompt or database; when auditing suspicious diffs, logs, names, or
  domains; when a string "looks" the same but doesn't compare equal.
- **Core capabilities:**
  1. `scan` — classify every dangerous codepoint/run with a numbered rule
     (GP-001..GP-015), severity, char offset, line:col, hex, Unicode name, and
     a redacted context; render a verdict: CLEAN / SUSPICIOUS / BLOCKED.
  2. `sanitize` — policy-driven cleanup (`strip` or `escape`) of the
     invisible/control characters, optional NFC normalization, with a full
     audit trail; idempotent.
  3. `scan --vocab` — protected-vocabulary confusable detection (skeleton
     algorithm) guarding brand names, domains, package or function names.
  4. `explain GP-xxx` — rule documentation; `list-rules` — rule table.
  5. `demo` — four built-in real payloads (zero-width/tag-char smuggle,
     Trojan Source, IDN spoof, ANSI log forging) scanned live.
  6. `selfcheck` — integrity checks (rule registry, confusable map, clean
     self-scan of its own source).
- **USP:** evidence-cited findings (never assertions), zero dependencies, one
  file, offline, reports never reproduce smuggled payloads verbatim, idempotent
  sanitization, CI-ready exit codes.
- **Inputs:** text files (BOM-detected UTF-8/16/32 or `--encoding`), stdin
  (`--stdin`), inline vocab; **outputs:** human table or `--json`
  (`glyphproof.report/v1`), sanitized text to file or stdout.

## 3. Rule set (severity · category)

| Code | Rule | Severity | Category |
|------|------|----------|----------|
| GP-001 | Zero-width & invisible characters (200B 200C 200D 2060 2061–2064 180E 034F 00AD FFF9–FFFB 1D173–1D17A, FEFF away from text start) | HIGH (LOW for ZWJ emoji sequences) | steg |
| GP-002 | Bidirectional controls (202A–202E, 2066–2069, 200E, 200F, 061C) — escalated to CRITICAL when text is source-like | HIGH/CRITICAL | bidi |
| GP-003 | Unicode tag characters (E0000–E007F) | CRITICAL | steg |
| GP-004 | Stray byte-order mark (U+FEFF at text start survived decoding) | MEDIUM | encoding-hygiene |
| GP-005 | Variation selectors (FE00–FE0F, E0100–E01EF, 180B–180D) | MEDIUM | steg |
| GP-006 | Invisible width lookalikes (2800, 3164, 115F, 1160, FFA0) | MEDIUM | steg |
| GP-007 | Private-use / unassigned codepoints (E000–F8FF, F0000–FFFFD, 100000–10FFFD, category Cn) | LOW | encoding-hygiene |
| GP-008 | Dangerous control characters (C0 minus \t\n\r, DEL, C1) | HIGH | control |
| GP-009 | Deceptive whitespace & hidden line breaks (00A0 1680 2000–200A 202F 205F 3000; 2028/2029 escalated MEDIUM) | LOW/MEDIUM | formatting |
| GP-010 | Confusable substitution vs protected vocabulary (skeleton match; case-insensitive genuine-term skip) | HIGH | spoof |
| GP-011 | Text not in NFC normalization form | LOW | normalization |
| GP-012 | Fullwidth, circled & mathematical-alphanumeric lookalikes (FF01–FF5E, 2460–24FF, 1D400–1D7FF) | MEDIUM | spoof |
| GP-013 | Mixed-script token (Latin adjacent to Cyrillic/Greek = HIGH; other script mixes intentionally not flagged to avoid CJK false positives) | HIGH | spoof |
| GP-014 | Noncharacters & lone surrogates (FFFE FFFF nFFFE/nFFFF, D800–DFFF) | MEDIUM | encoding-hygiene |
| GP-015 | Terminal escape sequences (CSI ESC-[, OSC ESC-], bare ESC) | HIGH | control |

Verdict mapping: any CRITICAL or HIGH → **BLOCKED**; only MEDIUM/LOW →
**SUSPICIOUS**; none → **CLEAN**. Exit codes: `0` no findings at/above
`--fail-on` (default `high`), `1` findings at/above threshold, `2` usage error,
`3` input error (unreadable, decode failure, over budget — encoding never
guessed).

## 4. Architecture

Single-file stdlib skill `glyphproof.py` (family convention: tomlproof-style
one-file, zero-dependency, no build step), importable as a module:

```
glyphproof.py            constants, confusable map, rule registry, scanner,
                         skeleton algorithm, sanitizer, report renderers, CLI
                         (os.path / argparse / json / re / unicodedata only)
tests/                   pytest suites (rules, scanner, sanitize, cli, adversarial)
references/              finding-codes.md, threat-model.md
examples/fixtures/       clean / steg-smuggle / trojan-source / idn-spoof samples
examples/reports/        pre-generated scan reports (evidence)
assets/banner.png        1600×420 portfolio banner (deep emerald #0d854d)
.github/workflows/ci.yml pytest ×3.10–3.13 + selfcheck + demo
SKILL.md, README.md, LICENSE (MIT), CHANGELOG.md, CONTRIBUTING.md, SECURITY.md
```

Pipeline: bytes → BOM/encoding resolution (never guessed; strict decode) →
char-level rule pass (single pass, offset-indexed) → text-level pass
(NFC, NFC-normalizability, mixed-script tokens, vocab skeleton match,
terminal escapes, bidi source-like escalation) → findings sorted by offset →
verdict + stats → renderer (text/JSON).

## 5. Security-first engineering decisions (Phase 3)

1. **No network, no dependencies.** Only `unicodedata`, `argparse`, `json`,
   `sys`, `os`, `re`, `dataclasses`, `pathlib`. A test asserts none of
   `socket`, `urllib`, `http`, `requests`, `subprocess`, `eval`, `exec` appear
   in the module, and a static import audit runs in `selfcheck`.
2. **Payload non-reproduction.** Reports and contexts render every
   steg/control/tag char as an `⟨U+XXXX⟩` ASCII placeholder — a smuggled
   instruction is never echoed back into logs, CI output, or LLM context.
   Tested adversarially.
3. **Bounded input.** `--max-bytes` (default 8,388,608) enforced on files and
   stdin; oversized input → exit 3, never partial silent scans.
4. **Encoding never guessed.** BOM detected for UTF-8/16/32; otherwise strict
   UTF-8; decode failure is an honest exit-3 error, not mojibake output.
5. **Least privilege.** The tool only reads paths passed explicitly on the
   command line; writes only to the `--out` path the user names; no globbing,
   no directory recursion, no shell execution, no `eval`/`exec`/`input()`.
6. **Idempotent sanitization.** Removals replace flagged chars with either
   nothing (`strip`) or pure-ASCII `\u{XXXX}` tokens (`escape`), so
   `sanitize(sanitize(x)) == sanitize(x)` — tested.
7. **Injection-safe output.** JSON via `json.dumps` (ensure_ascii); text table
   prints redacted contexts only; no f-string interpolation of untrusted text
   into shell commands (there are no shell commands).
8. **Path safety.** File arguments are opened read-only via `pathlib.Path`
   directly; directories rejected with exit 3; no traversal concern (no
   relative resolution magic, no cwd writes).
9. **Fail safe.** Every input error produces a specific message + exit 3;
   findings never silently dropped; selfcheck fails loudly if the registry is
   corrupted.
10. **Known limitations (documented, honest):** the confusable map is a
    curated subset (~60 entries: Cyrillic, Greek, digit lookalikes, common
    symbols) of the full TR39 dataset — fullwidth/math/circled spoofing is
    caught structurally instead (GP-012) and NFKD folding catches the rest;
    source-like detection is a heuristic; script classification is
    block-based (no CLDR); GP-007 flags PUA which some legit fonts use (LOW
    severity, `--aggressive` only strips it).

## 6. Testing strategy

~250 pytest tests across five files: per-rule detection with real payloads
(built via `chr()` escapes so the test source itself stays ASCII), scanner
pipeline (verdicts, offsets, line:col, stats, JSON schema, BOM encodings,
caps), sanitizer (policies, idempotency, audit trail), CLI (exit codes, stdin,
explain, demo, selfcheck), and an adversarial suite: oversized input, malformed
UTF-8, binary files, NUL bytes, lone surrogates, tag-character instruction
smuggling, Trojan Source sample, IDN spoof, payload non-echo, double-sanitize
idempotency, weird filenames (`--`, unicode names), directory rejection, empty
inputs, and a no-network/no-exec static audit. Every security test is recorded
in `ADVERSARIAL-TESTS.md` with expected/actual/pass-fail and limitations.
