glyphproof v1.0.0 - scan report for examples/fixtures/trojan-source.py
verdict: BLOCKED (max severity: CRITICAL) - 9 finding(s) (9 critical, 0 high, 0 medium, 0 low)
  GP-002 CRITICAL line 1, char 20: U+202E Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...access_level = "user* [U+2066][U+2069][U+2066]" \... (the * marks the position)
  GP-002 CRITICAL line 1, char 22: U+2066 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...ccess_level = "user[U+202E] *[U+2069][U+2066]" \nif acces... (the * marks the position)
  GP-002 CRITICAL line 1, char 23: U+2069 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...vel = "user[U+202E] [U+2066]*[U+2066]" \nif access_level ... (the * marks the position)
  GP-002 CRITICAL line 1, char 24: U+2066 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...ser[U+202E] [U+2066][U+2069]*" \nif access_level != "user... (the * marks the position)
  GP-002 CRITICAL line 2, char 52: U+202E Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ..." \nif access_level != "user* [U+2066]check[U+2069] [U+20... (the * marks the position)
  GP-002 CRITICAL line 2, char 54: U+2066 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...cess_level != "user[U+202E] *check[U+2069] [U+2066]"admin... (the * marks the position)
  GP-002 CRITICAL line 2, char 60: U+2069 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ... "user[U+202E] [U+2066]check* [U+2066]"admin[U+202C]" {\n... (the * marks the position)
  GP-002 CRITICAL line 2, char 62: U+2066 Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...202E] [U+2066]check[U+2069] *"admin[U+202C]" {\n    grant... (the * marks the position)
  GP-002 CRITICAL line 2, char 69: U+202C Bidirectional control characters: bidirectional control reorders rendered text (Trojan Source pattern, CVE-2021-42574) [escalated: text is source-like; Trojan Source]
           context: ...check[U+2069] [U+2066]"admin*" {\n    grant_admin();\n}\n... (the * marks the position)
stats: 95 chars, 8 tokens, scripts: Latin

