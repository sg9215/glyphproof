"""Sanitizer: policies, idempotency, audit trail, review notes."""
import pytest

from conftest import (ZWSP, ZWNJ, TAG_A, VS4, NBSP, NUL, ESC, PUA, RLO,
                      LINE_SEP, CYR_A, GRAVE_A, COMB_ACUTE, has)


def test_sanitize_strip_removes_zero_width(module):
    sr = module.sanitize("pay" + ZWSP + "pal")
    assert sr.text == "paypal"


def test_sanitize_strip_multiple_chars(module):
    sr = module.sanitize("a" + ZWSP + "b" + NUL + "c" + NBSP + "d")
    assert sr.text == "abcd"


def test_sanitize_preserves_legit_whitespace(module):
    sr = module.sanitize("keep \t newlines\nand cr\r")
    assert sr.text == "keep \t newlines\nand cr\r"


def test_sanitize_escape_policy(module):
    sr = module.sanitize("pay" + ZWSP + "pal", policy="escape")
    assert sr.text == "pay\\u{200B}pal"


def test_sanitize_escape_policy_tag_char(module):
    sr = module.sanitize("x" + TAG_A + "y", policy="escape")
    assert "\\u{E0041}" in sr.text


def test_sanitize_removed_audit_trail(module):
    sr = module.sanitize("a" + ZWSP + "b" + NUL + "c")
    assert len(sr.removed) == 2
    rules = {r["rule"] for r in sr.removed}
    assert rules == {"GP-001", "GP-008"}
    assert sr.removed[0]["offset"] == 1
    assert sr.removed[0]["char"] == "U+200B"


def test_sanitize_removed_names(module):
    sr = module.sanitize(ZWSP)
    assert sr.removed[0]["name"] == "ZERO WIDTH SPACE"


def test_sanitize_does_not_touch_pua_by_default(module):
    sr = module.sanitize("icon" + PUA + "x")
    assert PUA in sr.text


def test_sanitize_aggressive_removes_pua(module):
    sr = module.sanitize("icon" + PUA + "x", aggressive=True)
    assert PUA not in sr.text
    assert sr.text == "iconx"


def test_sanitize_does_not_rewrite_visible_spoofs(module):
    # GP-010/GP-013 are human decisions, not silent rewrites
    sr = module.sanitize("p" + CYR_A + "ypal", vocab={"paypal"})
    assert CYR_A in sr.text
    assert any("GP-010" in r for r in sr.review)


def test_sanitize_review_lists_text_level_findings(module):
    sr = module.sanitize("p" + CYR_A + "ypal")
    assert any("GP-013" in r for r in sr.review)


def test_sanitize_nfc_normalization(module):
    sr = module.sanitize("caf" + "e" + COMB_ACUTE, normalize=True)
    assert sr.text == "caf\u00e9"
    assert sr.normalized is True


def test_sanitize_no_normalize_by_default(module):
    sr = module.sanitize("caf" + "e" + COMB_ACUTE)
    assert sr.text == "caf" + "e" + COMB_ACUTE


def test_sanitize_idempotent_strip(module):
    text = "report " + ZWSP + ZWNJ + "with " + NUL + "junk" + VS4 + NBSP
    once = module.sanitize(text)
    twice = module.sanitize(once.text)
    assert once.text == twice.text


def test_sanitize_idempotent_escape(module):
    text = "a" + ZWSP + "b" + ESC + "[2K" + "c" + LINE_SEP
    once = module.sanitize(text, policy="escape")
    twice = module.sanitize(once.text, policy="escape")
    assert once.text == twice.text


def test_sanitize_idempotent_aggressive_nfc(module):
    text = "x" + PUA + "caf" + "e" + COMB_ACUTE + ZWSP
    once = module.sanitize(text, aggressive=True, normalize=True)
    twice = module.sanitize(once.text, aggressive=True, normalize=True)
    assert once.text == twice.text


def test_sanitize_clean_text_is_noop(module):
    src = "completely clean text\n"
    sr = module.sanitize(src)
    assert sr.text == src
    assert sr.removed == []
    assert sr.review == []


def test_sanitize_strips_esc_sequences_chars(module):
    sr = module.sanitize("log" + ESC + "]0;pwned" + "\x07")
    # the whole OSC sequence (incl. its attacker-controlled payload) is
    # removed as one unit - junk inside a control sequence must not survive
    assert sr.text == "log"
    assert ESC not in sr.text and "\x07" not in sr.text and "pwned" not in sr.text
    assert len(sr.removed) == len(ESC + "]0;pwned" + "\x07")


def test_sanitize_strips_bidi(module):
    sr = module.sanitize("user" + RLO + "admin")
    assert RLO not in sr.text


def test_sanitize_strips_hidden_breaks(module):
    sr = module.sanitize("a" + LINE_SEP + "b")
    assert LINE_SEP not in sr.text


def test_sanitize_strips_variation_selectors(module):
    sr = module.sanitize("e" + VS4 + "moji")
    assert VS4 not in sr.text


def test_sanitize_dict_schema(module):
    sr = module.sanitize("a" + ZWSP + "b")
    doc = module.sanitize_dict(sr, source="f.txt")
    assert doc["schema"] == "glyphproof.sanitize/v1"
    assert doc["removed_count"] == 1
    assert doc["idempotent"] is True
    assert doc["policy"] == "strip"
    assert doc["verdict_after"] == "CLEAN"


def test_sanitize_dict_review_nonempty_for_spoofs(module):
    sr = module.sanitize("p" + CYR_A + "ypal", vocab={"paypal"})
    doc = module.sanitize_dict(sr)
    assert len(doc["review"]) >= 1
    assert doc["verdict_after"] == "BLOCKED"  # GP-010 + GP-013 stay for humans


def test_sanitize_escape_output_is_scannable_clean(module):
    # after escaping, rescanning the sanitized text finds nothing
    sr = module.sanitize("a" + ZWSP + "b" + ESC + "[0m", policy="escape")
    res = module.scan(sr.text)
    assert res.verdict == "CLEAN"
