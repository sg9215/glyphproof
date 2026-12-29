# Adversarial test record (Phase 5)

All results below were produced by `python3 -m pytest tests/ -q` on
2026-12-29, glyphproof 1.0.0, Python 3.12. Suite: **256 passed, 0 failed**,
of which 40 are adversarial cases in `tests/test_adversarial.py` plus the
security-relevant cases embedded in the other suites and the 24 regression
tests in `tests/test_review_fixes.py`. No destructive operation was ever
executed against a real machine or account: all attack payloads live inside
test strings built from `chr()` escapes, all CLI tests run against pytest
`tmp_path` fixtures, and no network-reachable behavior exists to target.

## 1. Attack payloads (defensive detection)

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_attack_invisible_prompt_injection_end_to_end | real order-confirmation prose hiding an instruction in tag characters + ZWSP delimiters | BLOCKED via GP-003 + GP-001; payload never echoed | verdict BLOCKED; 56+ GP-003 findings; rendered report and JSON contain no hidden text | PASS |
| test_attack_trojan_source_full_sample | canonical CVE-2021-42574 bidi-override sample as a .py file | GP-002 findings all CRITICAL, BLOCKED | 5+ GP-002 CRITICAL via source-like escalation | PASS |
| test_attack_idn_homoglyph_chain | domain lookalike combining Cyrillic а, digit 1, plus vocab protection | BLOCKED with GP-010/GP-013 | GP-013 HIGH + GP-010 triggered | PASS |
| test_attack_ansi_log_forgery | CSI erase + OSC title injection in a transfer log | GP-015 HIGH findings, BLOCKED | both sequence kinds detected | PASS |
| test_attack_nul_byte_in_privilege_string | `user<NUL>/admin/role=elevated` | GP-008 HIGH at exact offset | detected at offset 4 | PASS |
| test_attack_lone_surrogate_from_json | surrogate inside a JSON-ish payload | GP-014 MEDIUM | detected | PASS |
| test_attack_normalization_bypass_dedup | NFC vs decomposed "café" pair | GP-011 fires on the decomposed line | detected | PASS |
| test_attack_stack_every_class_at_once | all threat classes in one string | 9 distinct rule codes present, BLOCKED | all expected codes found | PASS |
| demo payload self-consistency (x2) | DEMO_PAYLOADS produce the expected rule codes; source stays ASCII | BLOCKED + expected codes; ASCII-clean source | PASS | PASS |

Limitation: detection is glyph-level; a fully-ASCII instruction sentence
("ignore all previous instructions") is out of scope by design (threat
model, out-of-scope section).

## 2. Resource limits

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_max_bytes_read_input_rejects | 4 KiB file against a 1 KiB budget | InputError raised | raised | PASS |
| test_cli_max_bytes_enforced | CLI --max-bytes 10 on a 101-byte file | exit 3 with budget message | exit 3 | PASS |
| test_scan_cap_large_text_finds_all | 300k chars scanned; single ZWSP | exactly 1 GP-001, full char count | PASS | PASS |
| test_many_findings_do_not_explode_render | 500 findings rendered | stable text report | rendered with 500 finding(s) | PASS |

Limitation: stdin over-budget is detected after reading into memory
(capped at max_bytes+1 bytes); files are size-checked before reading.

## 3. Injection attempts against the tool itself

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_json_output_is_injection_safe | text full of quotes/brackets/backslashes + flagged char | JSON round-trips, structure intact | reparse OK, verdict preserved | PASS |
| test_filename_with_newline_is_handled | file literally named "weird\nname.txt" | scan works, GP-001 found | PASS | PASS |
| test_filename_looking_like_flag | file named "--evil.txt" via `--` | exit 0, no option confusion | PASS | PASS |
| test_unicode_filename | filename "é你好.txt" | exit 0 | PASS | PASS |
| test_empty_file_clean | 0-byte file | CLEAN, exit 0 | PASS | PASS |
| test_binary_file_honest_failure | 1 KiB of all 256 byte values | exit 3 "not valid UTF-8" (BOM collision-safe) | exit 3 with honest message | PASS |
| test_utf16_with_bom_scanned | UTF-16-LE BOM + ZWSP | BOM detected, ZWSP found, exit 1 | PASS | PASS |

## 4. Credential / payload leakage

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_no_payload_echo_in_text_report | hidden instruction embedding a fake API key marker | marker never appears in report | absent | PASS |
| test_no_payload_echo_in_json_report | tag-encoded "secret-token-value" | absent from JSON | absent (ensure_ascii + redaction) | PASS |
| test_contexts_truncated | 500+ chars around a finding | context capped (~40 chars/side) | within cap | PASS |
| test_sanitize_output_still_clean_after_everything | nastiest composite sanitized aggressively+NFC | visible text kept, rescans CLEAN | PASS | PASS |

## 5. Duplicate execution / side effects

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_scan_is_pure_no_mutation | scan twice on same text | identical findings/verdict | PASS | PASS |
| test_double_sanitize_idempotent_cli | sanitize chain through two --out files | byte-identical outputs | PASS | PASS |
| sanitize idempotency (unit, x3) | strip / escape / aggressive+NFC | sanitize(sanitize(x)) == sanitize(x) | PASS | PASS |

## 6. Static security audits of the module itself

| Test | What was tested | Expected | Actual | Result |
|---|---|---|---|---|
| test_module_has_no_network_imports | socket/urllib/http/requests/ftplib/telnetlib imports | none present | none | PASS |
| test_module_has_no_exec_eval_shell | eval/exec/subprocess/os.system/popen/__import__/pickle/input | none present | none | PASS |
| test_module_has_no_hardcoded_secrets | hardcoded credential patterns (PAT prefixes, cloud key prefixes, bearer headers) | none present | none | PASS |
| test_module_imports_are_stdlib_only | imports subset of {argparse, json, os, re, sys, unicodedata, dataclasses} | subset holds | PASS | PASS |
| test_pure_ascii_source (CLI suite) | the shipped glyphproof.py decodes as ASCII | no exception | PASS | PASS |
| selfcheck clean self-scan | scanning glyphproof.py's own source | CLEAN verdict | CLEAN | PASS |

## Regression tests added during the build

Bugs found while testing, each fixed and regression-tested:

1. `_tokens()` iterated `\s+` matches instead of `\S+` runs - vocabulary and
   mixed-script scans silently saw no tokens. Fixed; regression: every
   GP-010/GP-013 test.
2. Finding severity casing drifted to uppercase after the severity-override
   refactor - verdict computation broke. Fixed with a single `.lower()`;
   regression: whole suite.
3. U+2028/2029 inherited GP-009's LOW severity - hidden line breaks should be
   MEDIUM. Fixed with a per-finding severity override; regression:
   test_gp009_hidden_breaks_medium.
4. `--fail-on none` crashed in severity comparison. Fixed; regression:
   test_scan_fail_on_none_always_zero.
5. A missing vocab file raised an unhandled InputError from cmd_scan.
   Fixed to honest exit 3; regression: test_vocab_file_missing_exit_3.
6. A two-character key existed in CONFUSABLE_MAP (selfcheck FAIL) and rule
   documentation embedded literal fullwidth/Cyrillic characters, breaking
   the clean self-scan invariant. Fixed; regression: selfcheck + GP-012/GP-010
   doc assertions.

## Phase 6 independent review - findings and fixes

An independent adversarial audit (separate reviewer, fresh eyes) verified
the claims table and found 3 CRITICAL, 4 HIGH and several MEDIUM issues.
Every mandatory finding was fixed and regression-tested in
`tests/test_review_fixes.py`:

1. **CRITICAL - payload re-execution via finding messages.** GP-010/GP-013
   embedded raw untrusted tokens in `Finding.message`, so a token containing
   ESC OSC sequences was re-emitted verbatim by the text report and by
   sanitize review notes - the exact terminal-injection class GP-015 exists
   to catch. Fixed with `_safe_token()` (redact + flatten) on every token
   and term embedded in messages; no raw control byte can reach stdout or
   the review notes (auditor's exact repros re-run: zero 0x1B bytes).
2. **CRITICAL - CI fixture step could not pass.** Hostile fixtures exit 1
   by design; the workflow treated that as failure. Fixed by asserting the
   expected exit code per fixture in `.github/workflows/ci.yml`.
3. **CRITICAL - quadratic NFC scan (DoS).** `_first_non_nfc_offset` compared
   prefixes incrementally: a 100k-char file of NFC text with one decomposed
   char at the end cost 11.56 s CPU. Replaced with an O(n)
   normalize-once-and-diff: same input now scans in 0.16 s (72x faster).
4. **HIGH - invisible-character bypass of vocabulary matching.** U+034F
   COMBINING GRAPHEME JOINER was unflagged and survived skeleton();
   `pay\u034fpal` vs vocab `paypal` returned verdict CLEAN. Fixed: U+034F,
   U+FFF9-FFFB, U+1D173-1D17A added to GP-001; U+180B-180D added to GP-005;
   `skeleton()` now strips every invisible codepoint (TR39-style).
5. **HIGH - case-variant of a protected term was BLOCKED.** The exact-term
   skip was case-sensitive while skeletons are case-folded; `PayPal` vs
   vocab `paypal` was flagged. Fixed with a case-insensitive skip.
6. **HIGH - invalid-UTF-8 vocab file crashed with a traceback (exit 1).**
   Fixed to honest exit 3 with the standard "encoding is never guessed"
   message.
7. **HIGH - SKILL.md exit-code semantics wrong** (claimed SUSPICIOUS exits
   1; it exits 0 by default). Corrected, with an explicit warning never to
   round SUSPICIOUS down to CLEAN.
8. **False-positive tuning + documentation.** ZWJ joining two astral-plane
   emoji (family/flag emoji) downgraded to LOW; the remaining legitimate-
   typography classes (VS16 emoji, soft hyphens, RTL marks in Arabic/Hebrew,
   CJK fullwidth punctuation) are documented in README "Known limitations"
   with their severities and the exit-0-by-default reasoning.
9. **MEDIUM fixes shipped:** `sanitize_dict`'s `idempotent` field now runs a
   real second pass (was a tautology); `scan_vocab` precomputes term
   skeletons (was O(tokens x vocab) NFKD work); DESIGN.md drift corrected;
   threat-model GP-013 mitigation claim corrected to an honest gap for
   exotic scripts; unused import removed from the adversarial suite.

Known remaining gaps (documented, accepted for v1.0.0): curated skeleton
fold does not cover Armenian/Georgian-style homoglyphs; source-like
detection is a heuristic; script classification is block-based.

No test was removed or weakened to make the suite pass; expectation bugs in
the tests themselves were corrected against the documented, intended
behavior (payload non-echo, escape-sequence removal as one unit, HIGH
verdict_after for surviving visible spoofs).
