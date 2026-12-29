# Examples

Fixtures are realistic attack samples, generated from ASCII escapes; reports
are the pre-generated glyphproof evidence for each fixture (both text and
`glyphproof.report/v1` JSON). Reproduce them with:

```bash
python3 glyphproof.py scan examples/fixtures/steg-smuggle.txt
python3 glyphproof.py scan examples/fixtures/trojan-source.py
python3 glyphproof.py scan examples/fixtures/idn-spoof.txt --vocab paypal
python3 glyphproof.py scan examples/fixtures/clean.txt
```

## Fixtures

| Fixture | Scenario | Verdict (pre-generated report) |
|---|---|---|
| clean.txt | ordinary team notes | CLEAN - 0 findings |
| steg-smuggle.txt | order-confirmation prose hiding an instruction in Unicode tag characters (U+E0000 block) | BLOCKED - 56 critical, 2 high |
| trojan-source.py | the Trojan Source pattern (CVE-2021-42574): bidi overrides reordering a Python privilege check | BLOCKED - 9 critical |
| idn-spoof.txt | domain lookalike: Cyrillic a + digit 1 inside "paypal" brand | BLOCKED - 1 high (GP-013 + GP-010), 1 medium |

The smuggled instruction inside steg-smuggle.txt is never printed by any
report - flagged characters render as `[U+XXXX]` placeholders.
