glyphproof v1.0.0 - scan report for examples/fixtures/idn-spoof.txt
verdict: BLOCKED (max severity: HIGH) - 2 finding(s) (0 critical, 1 high, 1 medium, 0 low)
  GP-010 MEDIUM   line 1, char 6: U+0070 token contains a lookalike of protected term 'paypal' (token 'pаypa1.com-secure-login.info')
           context: ...pаypa1.com-secure-login.info*... (the * marks the position)
  GP-013 HIGH     line 1, char 6: U+0070 mixed-script token: Latin adjacent to Cyrillic in 'pаypa1.com-secure-login.info'
           context: ...pаypa1.com-secure-login.info*... (the * marks the position)
stats: 70 chars, 8 tokens, scripts: Latin, Cyrillic

