<p align="center"><img src="assets/banner.png" alt="glyphproof" width="880"></p>

# glyphproof

**What your text actually contains, proven with evidence.**

glyphproof is a pre-flight text/glyph security auditor for AI agents.
Text is the most common untrusted input an agent consumes - retrieved web
pages, pasted documents, issue bodies, tool outputs, model-generated code -
and its character encoding can carry content no human reviewer ever sees:
invisible prompt instructions smuggled in zero-width and Unicode tag
characters, bidirectional overrides that reorder source code (Trojan Source,
CVE-2021-42574), homoglyph spoofs of your brand and package names, and
normalization pairs that look identical but never compare equal. glyphproof
scans the text **before** it reaches the model, reports every dangerous
codepoint with a numbered rule, byte position and redacted evidence, renders
a verdict (CLEAN / SUSPICIOUS / BLOCKED), and sanitizes on request - with a
policy, an audit trail, and idempotency guarantees.

It completes the input-safety family for this account: PDF (pdfcordon),
images (shutterproof), TOML (tomlproof), YAML (yamlproof), GitHub workflows
(wfguard) - and now **plain text**, the input agents consume most.

[![CI](https://github.com/sg9215/glyphproof/actions/workflows/ci.yml/badge.svg)](https://github.com/sg9215/glyphproof/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](#security-model)
[![Finding codes](https://img.shields.io/badge/finding%20codes-15-informational.svg)](references/finding-codes.md)
[![Tests](https://img.shields.io/badge/tests-256-brightgreen.svg)](tests/)

## The problem

Published research and incident write-ups agree on the mechanism:

- LLMs read invisible characters that render as nothing: Trend Micro
  documented "invisible prompt injection" via hidden text (2025-01), promptfoo
  demonstrated zero-width attacks against AI coding assistants (2025-04), and
  AWS published guidance on Unicode character attacks against LLM applications
  (2025-09). An arXiv study (2026-02) measured encoding-based attacks at
  64-67% success against open-source models.
- Trojan Source (CVE-2021-42574, GitHub advisory 2021-10) uses bidirectional
  overrides to make reviewed code look different from executed code.
- IDN/homoglyph phishing maps one visual character to many codepoints; the
  Unicode TR39 mitigations exist for domains, but nothing equivalent sits
  between agent-consumed text and the model.

A paste, a retrieved page, or a generated file passes visual review and
carries instructions no human approved. That is the gap glyphproof closes,
deterministically and offline.

## What it does

15 numbered rules (GP-001..GP-015), each finding with rule, severity, char
offset, line:col, codepoint label, Unicode name, and a **redacted context**
(`[U+200B]` placeholders - smuggled payloads are never reproduced verbatim):

| Range | Covers | Severity |
|---|---|---|
| GP-001 | zero-width / invisible joiners, soft hyphen | HIGH |
| GP-002 | bidirectional controls - CRITICAL in source-like text | HIGH |
| GP-003 | Unicode tag characters (invisible instruction carriers) | CRITICAL |
| GP-004 | stray byte-order mark | MEDIUM |
| GP-005 | variation selectors | MEDIUM |
| GP-006 | invisible width lookalikes (braille blank, Hangul fillers) | MEDIUM |
| GP-007 | private-use / unassigned codepoints | LOW |
| GP-008 | dangerous control characters (NUL, C1, DEL) | HIGH |
| GP-009 | deceptive whitespace / hidden line breaks | LOW |
| GP-010 | confusables vs a protected vocabulary (skeleton match) | HIGH |
| GP-011 | text not NFC-normalized | LOW |
| GP-012 | fullwidth, circled, mathematical lookalikes | MEDIUM |
| GP-013 | mixed-script tokens (Latin next to Cyrillic/Greek) | HIGH |
| GP-014 | noncharacters and lone surrogates | MEDIUM |
| GP-015 | terminal escape sequences (CSI/OSC injection) | HIGH |

Verdicts: **BLOCKED** (any CRITICAL/HIGH), **SUSPICIOUS** (MEDIUM/LOW),
**CLEAN** (nothing). CI exit codes: 0 clean, 1 findings at/above
`--fail-on`, 2 usage, 3 input error. Encoding is **never guessed** - BOM
detected for UTF-8/16/32, strict UTF-8 otherwise, honest failure on
undecodable bytes.

## What makes it different

- **Payload-safe reports.** A smuggled instruction is never echoed back into
  logs, CI output, or LLM context; flagged characters render as `[U+XXXX]`
  ASCII placeholders. Tested adversarially.
- **Protected vocabulary.** `--vocab paypal,apple,openai` guards your names:
  skeleton-based confusable detection flags `pаypal`, `paypa1`, fullwidth and
  mathematical lookalikes - while the genuine string is never flagged.
- **Idempotent sanitization.** `sanitize(sanitize(x)) == sanitize(x)`,
  with `strip` and `escape` policies and a full audit trail. Visible-content
  findings (GP-010/GP-013) are surfaced for human review, never silently
  rewritten.
- **One file, zero dependencies, offline.** Pure stdlib (`unicodedata`
  carries the Unicode intelligence). Nothing downloads, nothing phones home,
  nothing to build.
- **Clean self-scan.** The source is pure ASCII and NFC-normalized on
  purpose; `selfcheck` proves scanning glyphproof itself yields CLEAN.

## Installation

Nothing to install - it is one file with no dependencies:

```bash
git clone https://github.com/sg9215/glyphproof.git
cd glyphproof
python3 glyphproof.py --version
```

Requires Python 3.10+ (CI runs 3.10, 3.11, 3.12, 3.13).

## Usage examples

Scan one or more files before an agent ingests them:

```bash
python3 glyphproof.py scan retrieved-page.txt pasted-note.md
python3 glyphproof.py scan suspicious.py            # bidi -> CRITICAL here
```

Guard your brand and package names:

```bash
python3 glyphproof.py scan landing-page.txt --vocab paypal,apple,openai
python3 glyphproof.py scan issues.txt --vocab-file my-brand-terms.txt
```

Machine-readable report for pipelines (schema `glyphproof.report/v1`):

```bash
python3 glyphproof.py scan untrusted.txt --json --fail-on high
echo $?
```

Sanitize untrusted text (strip or escape, optional NFC, full audit trail):

```bash
python3 glyphproof.py sanitize untrusted.txt --policy escape --out clean.txt
python3 glyphproof.py sanitize untrusted.txt --policy strip --normalize
```

Learn the rules and see the threats live:

```bash
python3 glyphproof.py explain GP-003
python3 glyphproof.py list-rules
python3 glyphproof.py demo      # scans four real attack payloads
python3 glyphproof.py selfcheck # integrity checks incl. clean self-scan
```

A `demo` run looks like this (payloads built from ASCII escapes in the
source; hidden instructions are intentionally never printed):

```
glyphproof v1.0.0 - scan report for trojan-source.py
verdict: BLOCKED (max severity: CRITICAL) - 5 finding(s) (5 critical, ...)
  GP-002 CRITICAL line 1, char 24: U+202E Bidirectional control characters:
         bidirectional control reorders rendered text (Trojan Source pattern,
         CVE-2021-42574) [escalated: text is source-like; Trojan Source]
```

## Using it as an agent skill

The repo ships `SKILL.md` in agent-skill format. Trigger it whenever the
agent is about to pass retrieved, pasted, or model-generated text into a
prompt, a database, or a report - the workflow is scan, read the verdict,
and sanitize only when the operator asked for cleanup.

## Architecture

One stdlib file (`glyphproof.py`, ~1100 lines): BOM-aware decoding ->
single-pass char-level rules -> text-level passes (NFC check, mixed-script
tokens, vocabulary skeleton match, bidi source-like escalation) -> findings
sorted by offset -> verdict + stats -> text/JSON renderers -> policy
sanitizer. The confusable skeleton follows the Unicode TR39 shape (NFKD ->
strip combining marks -> curated fold table -> lowercase); the curated table
covers cross-script homoglyphs (Cyrillic, Greek), digit lookalikes and
punctuation lookalikes, while NFKD folding handles fullwidth/math/circled
forms structurally. Design notes and the threat model live in
[references/threat-model.md](references/threat-model.md) and
[references/finding-codes.md](references/finding-codes.md).

## Security model

- **No network, no dependencies, no eval/exec/subprocess/input().** A test
  asserts the module never imports socket/urllib/http and never executes
  anything; `selfcheck` re-verifies at runtime.
- **Bounded input.** `--max-bytes` (default 8 MiB) on files and stdin;
  oversized input is an honest exit-3 error, never a partial scan.
- **Encoding never guessed.** Strict decode; failures are exit 3, never
  mojibake passed downstream.
- **Least privilege.** Reads only explicitly passed paths, writes only the
  `--out` you name; no globbing, no recursion, no shell.
- **No payload reproduction.** Reports and contexts redact flagged characters
  (`[U+200B]`); JSON is `json.dumps(ensure_ascii=True)` - injection-safe and
  round-trip tested.
- **Honest limitations.** The confusable table is a documented curated
  subset of TR39 (fullwidth/math/circled are caught structurally instead);
  source-like detection is a heuristic; script classification is block-based
  (no CLDR). See references/threat-model.md.

## Testing

256 pytest tests across six files: per-rule detection with real payloads
(built from `chr()` escapes so the test source stays ASCII), scanner
pipeline (verdicts, offsets, line:col, JSON schema, BOM encodings, budgets),
sanitizer policies and idempotency, CLI behavior, and a dedicated
adversarial suite: invisible prompt injection end-to-end, full Trojan Source
sample, IDN homoglyph chains, ANSI log forging, NUL-byte privilege strings,
lone surrogates from JSON, payload non-echo, oversized/binary/malformed
inputs, JSON-injection round-trips, and static no-network/no-exec audits of
the module itself.

```bash
python3 -m pytest tests/ -q      # 236 passed
python3 glyphproof.py selfcheck  # integrity + clean self-scan
python3 glyphproof.py demo       # live payload walkthrough
```

## Known limitations

- GP-010 vocabulary protection is opt-in: without `--vocab`, confusable
  lookalikes are not judged against any brand terms (GP-012/GP-013 still
  catch the structural patterns).
- Sanitization removes invisible/control characters; it does not rewrite
  visible spoofed words (GP-010/GP-013) - that is a human decision by design.
- The skeleton fold is not the full TR39 dataset; exotic scripts outside the
  curated table (e.g. Armenian, Georgian lookalikes) are not detected today.
- Some legitimate typography is flagged by design, and the defaults are
  tuned so only clearly hostile content fails CI (`--fail-on high`):
  - ZWJ emoji sequences (`\u{1F468}\u{200D}\u{1F469}`) are downgraded to LOW
    when the ZWJ joins two astral-plane emoji, but still appear as GP-001.
  - Variation-selectored emoji (`\u{2764}\u{FE0F}`) and soft hyphens inside
    German words trigger GP-005/GP-001 (SUSPICIOUS, exit 0 by default).
  - Right-to-left scripts legitimately use bidi marks (RLM/ALM in Arabic,
    Hebrew text): expect GP-002 findings (HIGH) there - review them or tune
    `--fail-on`.
  - CJK fullwidth punctuation, ideographic spaces and circled numbers are
    GP-012/GP-009 SUSPICIOUS (exit 0 by default).
- `scan` reports character offsets; byte offsets differ for non-UTF-8
  encodings (line:col is always reported alongside).

## License

MIT - see [LICENSE](LICENSE).

## Contributing

Bug reports and rule additions welcome - every new rule needs a numbered
code, a severity, tests for both detection and non-detection (clean text
must stay clean), and an entry in references/finding-codes.md. See
[CONTRIBUTING.md](CONTRIBUTING.md).
