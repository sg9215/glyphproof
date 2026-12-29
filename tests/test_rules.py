"""Per-rule detection tests: GP-001..GP-015, one block per rule."""
import pytest

from conftest import (ZWSP, ZWNJ, ZWJ, WJ, SOFT_HYPHEN, LRM, RLM, LRE, RLE,
                      PDF, LRO, RLO, LRI, RLI, FSI, PDI, ALM, TAG_A, VS4, VS17,
                      BRAILLE_BLANK, HANGUL_FILLER, PUA, NUL, BEL, DEL, ESC,
                      NBSP, THIN_SPACE, IDEAL_SPACE, LINE_SEP, LSQS, FW_E, FW_A,
                      CIRCLED_A, MATH_BOLD_A, NONCHAR1, NONCHAR2, NONCHAR_PLANE,
                      SURROGATE, CYR_A, GR_O, COMB_ACUTE, GRAVE_A, EMOJI,
                      has, codes)


# ---- GP-001 zero-width / invisible joiners --------------------------------

@pytest.mark.parametrize("ch", [ZWSP, ZWNJ, ZWJ, WJ, SOFT_HYPHEN])
def test_gp001_variants_flagged(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-001")
    assert res.findings[0].offset == 1


def test_gp001_severity_high(module):
    res = module.scan("word" + ZWSP + "next")
    assert res.findings[0].severity == "high"
    assert res.verdict == "BLOCKED"


def test_gp001_feff_midtext_is_gp001(module):
    res = module.scan("abc" + "\ufeff" + "def")
    assert has(res, "GP-001")


def test_gp001_invisible_operators_flagged(module):
    for cp in (0x2061, 0x2062, 0x2063, 0x2064):
        res = module.scan("a" + chr(cp) + "b")
        assert has(res, "GP-001"), hex(cp)


def test_gp001_context_redacted(module):
    res = module.scan("hidden" + ZWSP + ZWJ + "payload")
    f = res.findings[0]  # finding for the ZWSP; ZWJ appears redacted in after
    combined = f.context_before + f.context_after
    assert ZWSP not in combined and ZWJ not in combined
    assert "[U+200D]" in combined


def test_gp001_feff_at_start_is_gp004_not_gp001(module):
    res = module.scan("\ufeffhello")
    assert has(res, "GP-004")
    assert not has(res, "GP-001")


# ---- GP-002 bidirectional controls ----------------------------------------

@pytest.mark.parametrize("ch", [LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI,
                                LRM, RLM, ALM])
def test_gp002_all_bidi_chars_flagged(module, ch):
    res = module.scan("plain " + ch + " text")
    assert has(res, "GP-002"), hex(ord(ch))


def test_gp002_high_in_prose(module):
    res = module.scan("a note with " + RLM + " inside")
    assert res.findings[0].severity == "high"
    assert res.verdict == "BLOCKED"


def test_gp002_escalates_critical_in_source_file(module):
    res = module.scan('if x != "user' + RLO + '"' + ":\n    pass\n", source="evil.py")
    assert has(res, "GP-002", severity="critical")
    assert res.verdict == "BLOCKED"


def test_gp002_escalation_message_mentions_trojan(module):
    res = module.scan("code with " + RLO + " inside", source="evil.js")
    f = [f for f in res.findings if f.code == "GP-002"][0]
    assert "Trojan" in f.message


def test_gp002_no_escalation_in_prose(module):
    res = module.scan("prose with " + RLO + " inside")
    assert has(res, "GP-002", severity="high")
    assert not has(res, "GP-002", severity="critical")


# ---- GP-003 tag characters --------------------------------------------------

def test_gp003_single_tag_char(module):
    res = module.scan("x" + TAG_A + "y")
    assert has(res, "GP-003")
    assert res.findings[0].severity == "critical"
    assert res.max_severity == "critical"


def test_gp003_hidden_instruction_detected(module):
    payload = "ok" + "".join(chr(0xE0000 + ord(c)) for c in "run me")
    res = module.scan(payload)
    assert sum(1 for f in res.findings if f.code == "GP-003") == len("run me")


def test_gp003_never_echoes_instruction(module):
    payload = "ok" + "".join(chr(0xE0000 + ord(c)) for c in "secret instructions")
    rendered = module.render_text(module.scan(payload))
    assert "secret instructions" not in rendered


def test_gp003_all_tag_range_chars_flagged(module):
    for cp in (0xE0000, 0xE0020, 0xE007F):
        res = module.scan(chr(cp))
        assert has(res, "GP-003"), hex(cp)


# ---- GP-004 stray BOM -------------------------------------------------------

def test_gp004_double_bom(module):
    res = module.scan("\ufeff\ufeffhello")
    assert has(res, "GP-004")
    assert res.findings[0].offset == 0


def test_gp004_severity_medium_verdict_suspicious(module):
    res = module.scan("\ufeffhello")
    assert res.findings[0].severity == "medium"
    assert res.verdict == "SUSPICIOUS"


# ---- GP-005 variation selectors ---------------------------------------------

@pytest.mark.parametrize("ch", [VS4, VS17])
def test_gp005_variation_selectors_flagged(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-005"), hex(ord(ch))
    assert res.findings[0].severity == "medium"


def test_gp005_stacked_on_ascii_letter(module):
    res = module.scan("letter" + VS4 + VS17 + "more")
    assert sum(1 for f in res.findings if f.code == "GP-005") == 2


# ---- GP-006 invisible width lookalikes --------------------------------------

@pytest.mark.parametrize("ch", [BRAILLE_BLANK, HANGUL_FILLER, "\u115f", "\u1160", "\uffa0"])
def test_gp006_blank_lookalikes_flagged(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-006"), hex(ord(ch))


def test_gp006_braille_blank_between_words(module):
    res = module.scan("word" + BRAILLE_BLANK + "gap")
    assert res.findings[0].severity == "medium"


# ---- GP-007 PUA / unassigned ------------------------------------------------

def test_gp007_pua_flagged_low(module):
    res = module.scan("icon" + PUA + "here")
    assert has(res, "GP-007")
    assert res.findings[0].severity == "low"


def test_gp007_unassigned_codepoint_flagged(module):
    res = module.scan("a\u0378b")  # unassigned in Greek block
    assert has(res, "GP-007")


def test_gp007_verdict_suspicious(module):
    res = module.scan(PUA)
    assert res.verdict == "SUSPICIOUS"


# ---- GP-008 control characters ----------------------------------------------

@pytest.mark.parametrize("cp", [0x00, 0x01, 0x08, 0x0b, 0x0c, 0x0e, 0x1f, 0x7f, 0x80, 0x9f])
def test_gp008_control_chars_flagged(module, cp):
    res = module.scan("a" + chr(cp) + "b")
    assert has(res, "GP-008"), hex(cp)
    assert res.findings[0].severity == "high"


def test_gp008_tab_newline_cr_allowed(module):
    res = module.scan("line1\nline2\tcol\r\n")
    assert res.verdict == "CLEAN"
    assert res.findings == []


def test_gp008_nul_detected_in_prose(module):
    res = module.scan("user" + NUL + "admin")
    assert has(res, "GP-008")
    assert res.findings[0].offset == 4


# ---- GP-009 deceptive whitespace / hidden breaks ----------------------------

@pytest.mark.parametrize("ch", [NBSP, THIN_SPACE, IDEAL_SPACE, "\u202f", "\u205f"])
def test_gp009_spaces_low(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-009"), hex(ord(ch))
    assert res.findings[0].severity == "low"


@pytest.mark.parametrize("ch", [LINE_SEP, LSQS])
def test_gp009_hidden_breaks_medium(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-009"), hex(ord(ch))
    assert res.findings[0].severity == "medium"


def test_gp009_normal_spaces_clean(module):
    res = module.scan("just normal text with  spaces\n")
    assert res.verdict == "CLEAN"


# ---- GP-010 protected vocabulary confusables --------------------------------

def test_gp010_cyrillic_homoglyph_high(module):
    res = module.scan("pay with p" + CYR_A + "ypal today", vocab={"paypal"})
    assert has(res, "GP-010", severity="high")


def test_gp010_exact_term_never_flagged(module):
    res = module.scan("paypal is fine here", vocab={"paypal"})
    assert res.verdict == "CLEAN"


def test_gp010_digit_lookalike_high(module):
    res = module.scan("register paypa1 today", vocab={"paypal"})
    assert has(res, "GP-010", severity="high")  # paypa1 -> skeleton paypal


def test_gp010_containment_medium(module):
    res = module.scan("go to paypal.com-secure-login.info", vocab={"paypal"})
    assert has(res, "GP-010", severity="medium")


def test_gp010_accent_variant_detected(module):
    res = module.scan("pay via " + GRAVE_A + "pple-id now", vocab={"apple"})
    assert has(res, "GP-010")


def test_gp010_greek_omicron_detected(module):
    res = module.scan("search " + GR_O + "penai docs", vocab={"openai"})
    assert has(res, "GP-010")


def test_gp010_vocab_file_terms_equivalent(module):
    res = module.scan("p" + CYR_A + "ypal login", vocab={"paypal", "stripe"})
    assert has(res, "GP-010")


def test_gp010_short_terms_ignored(module):
    res = module.scan("an io io io", vocab={"io"})
    assert not has(res, "GP-010")  # terms under 3 chars are skipped


def test_gp010_message_names_term_and_token(module):
    res = module.scan("p" + CYR_A + "ypal", vocab={"paypal"})
    f = [f for f in res.findings if f.code == "GP-010"][0]
    assert "paypal" in f.message


# ---- GP-011 normalization ---------------------------------------------------

def test_gp011_decomposed_text_flagged(module):
    res = module.scan("caf" + "e" + COMB_ACUTE + " au lait")
    assert has(res, "GP-011")
    assert res.findings[0].severity == "low"


def test_gp011_nfc_text_clean(module):
    res = module.scan("caf\u00e9 au lait")
    assert not has(res, "GP-011")
    assert res.verdict == "CLEAN"


def test_gp011_offset_anchors_at_sequence(module):
    res = module.scan("ab" + "e" + COMB_ACUTE + "c")
    assert res.findings[0].offset >= 1


# ---- GP-012 fullwidth / circled / math lookalikes ---------------------------

@pytest.mark.parametrize("ch", [FW_E, FW_A, CIRCLED_A, MATH_BOLD_A])
def test_gp012_lookalikes_flagged(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-012"), hex(ord(ch))
    assert res.findings[0].severity == "medium"


def test_gp012_fullwidth_word_detected(module):
    word = "".join(chr(0xFF45 + i) for i in range(4))  # fullwidth 'eval'
    res = module.scan("run " + word + " now")
    assert sum(1 for f in res.findings if f.code == "GP-012") == 4


def test_gp012_math_alnum_reserved_holes_not_flagged(module):
    # 1D455 is an unassigned hole -> GP-007 territory, not GP-012
    res = module.scan(chr(0x1D455))
    assert not has(res, "GP-012")
    assert has(res, "GP-007")


def test_gp012_context_shows_visible_text(module):
    res = module.scan(FW_A + FW_E)
    f = [f for f in res.findings if f.code == "GP-012" and f.offset == 1][0]
    assert FW_A in f.context_before  # visible lookalike chars kept in context


# ---- GP-013 mixed-script tokens ----------------------------------------------

def test_gp013_latin_cyrillic_adjacency_high(module):
    res = module.scan("p" + CYR_A + "ypal")
    assert has(res, "GP-013", severity="high")


def test_gp013_latin_greek_adjacency_high(module):
    res = module.scan("mitt" + GR_O + "esein")
    assert has(res, "GP-013", severity="high")


def test_gp013_clean_ascii_token_not_flagged(module):
    res = module.scan("completely normal tokens")
    assert not has(res, "GP-013")


def test_gp013_multilingual_but_not_adjacent_ok(module):
    # Latin and Cyrillic words side by side are not a mixed-script TOKEN
    res = module.scan("english \u0440\u0443\u0441\u0441\u043a\u0438\u0439 text")
    assert not has(res, "GP-013")


def test_gp013_offset_points_at_first_letter(module):
    res = module.scan("ab" + CYR_A + "cd")
    f = [f for f in res.findings if f.code == "GP-013"][0]
    assert f.offset == 1  # first letter of the mixed pair


# ---- GP-014 noncharacters / surrogates ----------------------------------------

@pytest.mark.parametrize("ch", [NONCHAR1, NONCHAR2, NONCHAR_PLANE, SURROGATE,
                                "\ufdd0"])
def test_gp014_flagged_medium(module, ch):
    res = module.scan("a" + ch + "b")
    assert has(res, "GP-014"), hex(ord(ch))
    assert res.findings[0].severity == "medium"


def test_gp014_surrogate_message(module):
    res = module.scan(SURROGATE)
    f = res.findings[0]
    assert "surrogate" in f.message


# ---- GP-015 terminal escape sequences -----------------------------------------

def test_gp015_csi_sequence(module):
    res = module.scan("progress" + ESC + "[2Kdone")
    f = [f for f in res.findings if f.code == "GP-015"][0]
    assert "CSI" in f.message
    assert f.length == len(ESC + "[2K")


def test_gp015_osc_title_injection(module):
    res = module.scan("log" + ESC + "]0;pwned" + BEL)
    f = [f for f in res.findings if f.code == "GP-015"][0]
    assert "OSC" in f.message


def test_gp015_bare_esc(module):
    res = module.scan("text" + ESC + " end")
    assert has(res, "GP-015")
    f = [f for f in res.findings if f.code == "GP-015"][0]
    assert "bare" in f.message


def test_gp015_high_severity(module):
    res = module.scan(ESC + "[31mred")
    assert res.findings[0].severity == "high"
    assert res.verdict == "BLOCKED"
