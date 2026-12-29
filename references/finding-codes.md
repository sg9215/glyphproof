# Finding codes

Every finding glyphproof emits carries a stable code. Codes are never
reassigned or renumbered within a major version.

## Severity ladder

LOW < MEDIUM < HIGH < CRITICAL. Verdicts: any CRITICAL or HIGH -> **BLOCKED**;
only MEDIUM/LOW -> **SUSPICIOUS**; none -> **CLEAN**. `--fail-on` sets the
exit-code threshold independently of the verdict label.

## Registry

| Code | Severity | Category | Title |
|------|----------|----------|-------|
| GP-001 | HIGH | steg | Zero-width and invisible joiner characters (U+200B..U+200D, U+2060, U+2061..U+2064, U+180E, U+00AD; U+FEFF away from text start) |
| GP-002 | HIGH / CRITICAL | bidi | Bidirectional control characters (U+202A..U+202E, U+2066..U+2069, U+200E, U+200F, U+061C) - CRITICAL when text is source-like (Trojan Source, CVE-2021-42574) |
| GP-003 | CRITICAL | steg | Unicode tag characters (U+E0000..U+E007F) - invisible ASCII instruction carriers |
| GP-004 | MEDIUM | encoding-hygiene | Stray byte-order mark (U+FEFF survived decoding) |
| GP-005 | MEDIUM | steg | Variation selectors (U+FE00..U+FE0F, U+E0100..U+E01EF) |
| GP-006 | MEDIUM | steg | Invisible width lookalikes (U+2800, U+115F, U+1160, U+3164, U+FFA0) |
| GP-007 | LOW | encoding-hygiene | Private-use / unassigned codepoints (category Co/Cn) |
| GP-008 | HIGH | control | Dangerous control characters (C0 minus tab/newline/CR, DEL, C1) |
| GP-009 | LOW / MEDIUM | formatting | Deceptive whitespace (LOW) and hidden line breaks U+2028/2029 (MEDIUM) |
| GP-010 | HIGH / MEDIUM | spoof | Confusable substitution vs protected vocabulary - exact skeleton match HIGH, containment MEDIUM; the genuine term itself is never flagged |
| GP-011 | LOW | normalization | Text not NFC-normalized |
| GP-012 | MEDIUM | spoof | Fullwidth (U+FF01..U+FF5E), circled (U+2460..U+24FF), mathematical (U+1D400..U+1D7FF) lookalikes |
| GP-013 | HIGH | spoof | Mixed-script token: Latin adjacent to Cyrillic/Greek |
| GP-014 | MEDIUM | encoding-hygiene | Noncharacters (U+FFFE/U+FFFF, U+nFFFE/U+nFFFF, U+FDD0..U+FDEF) and lone surrogates |
| GP-015 | HIGH | control | Terminal escape sequences (CSI ESC-[ , OSC ESC-] , DCS/SOS/PM/APC, bare ESC) |

## Evidence format

Each finding reports: code, severity, char offset, line:col, length,
codepoint label (U+XXXX / U+XXXXX), Unicode name, category, a one-line
message, and a redacted context (40 visible characters each side, flagged
characters replaced by `[U+XXXX]` ASCII placeholders so smuggled payloads are
never reproduced).

## Report schemas

- `glyphproof.report/v1` - one scan: schema, tool, version, source, verdict,
  max_severity, fail_on, would_fail, counts, findings[], stats.
- `glyphproof.batch/v1` - multiple files: schema, tool, version, reports[].
- `glyphproof.sanitize/v1` - sanitize run: schema, tool, version, source,
  policy, normalized, removed_count, removed[], review[], idempotent,
  verdict_after.

## Source-like escalation

GP-002 escalates HIGH -> CRITICAL when the input looks like source code:
either a known code file extension (.py .js .ts .tsx .jsx .c .h .cc .cpp
.hpp .rs .go .java .kt .rb .php .sh .bash .zsh .pl .lua .sql .yml .yaml
.toml .ini .cfg) or at least two source markers in the text (`def `, `import
`, `class `, `function `, `=>`, `->`, `#!/`, `var `, `let `, `const `,
`return `, `public `, `end;`).
