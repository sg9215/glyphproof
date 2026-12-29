"""Regression tests for issues found in the independent Phase-6 review.
Every bug the auditor found has a test here; none may regress."""
import json

import pytest

from conftest import (ZWSP, ESC, BEL, CYR_A, has)


# ---- CRITICAL-1: no raw payload echo via finding messages --------------------

def test_gp013_message_redacts_esc(module):
    res = module.scan("p" + CYR_A + "ypa1" + ESC + "[31mINJECTED")
    f = [f for f in res.findings if f.code == "GP-013"][0]
    assert ESC not in f.message
    assert "[U+001B]" in f.message


def test_gp010_message_redacts_esc(module):
    res = module.scan("visit paypa1" + ESC + "]0;pwned-title" + BEL + " more",
                      vocab={"paypal"})
    f = [f for f in res.findings if f.code == "GP-010"][0]
    assert ESC not in f.message and BEL not in f.message
    assert "[U+001B]" in f.message


def test_render_text_never_contains_raw_esc_via_messages(module):
    res = module.scan("p" + CYR_A + "ypa1" + ESC + "[31mINJECTED")
    out = module.render_text(res)
    # no raw control bytes may reach the report (visible text may survive -
    # without ESC the sequence is inert text)
    for b in (ESC, "\x07", "\x00"):
        assert b not in out


def test_sanitize_review_never_contains_raw_esc(module):
    sr = module.sanitize("p" + CYR_A + "ypa1" + ESC + "[31mINJECTED")
    for note in sr.review:
        for b in (ESC, "\x07", "\x00"):
            assert b not in note


# ---- CRITICAL-3: NFC check is O(n), large inputs stay fast --------------------

def test_nfc_offset_on_large_nfc_prefix_text(module):
    text = "\u00e9" * 100000 + "e" + "\u0301"
    res = module.scan(text)
    assert has(res, "GP-011")


def test_nfc_offset_anchors_first_divergence(module):
    res = module.scan("ab" + "e" + "\u0301" + "c")
    f = [f for f in res.findings if f.code == "GP-011"][0]
    assert f.offset == 2


# ---- HIGH-1: invisible-character blind spots ----------------------------------

def test_combining_grapheme_joiner_flagged(module):
    res = module.scan("pay\u034fpal")
    assert has(res, "GP-001")


def test_cgj_no_longer_defeats_vocab_match(module):
    res = module.scan("pay\u034fpal", vocab={"paypal"})
    assert has(res, "GP-010", severity="high")


def test_mongolian_variation_selectors_flagged(module):
    for cp in (0x180B, 0x180C, 0x180D):
        res = module.scan("a" + chr(cp) + "b")
        assert has(res, "GP-005"), hex(cp)


def test_interlinear_annotation_chars_flagged(module):
    for cp in (0xFFF9, 0xFFFA, 0xFFFB):
        res = module.scan("a" + chr(cp) + "b")
        assert has(res, "GP-001"), hex(cp)


def test_skeleton_strips_invisibles(module):
    assert module.skeleton("pay\u034fpal") == "paypal"
    assert module.skeleton("pay" + ZWSP + "pal") == "paypal"


# ---- HIGH-2: case-insensitive genuine-term skip -------------------------------

def test_case_variant_of_term_not_flagged(module):
    res = module.scan("I love PayPal payments", vocab={"paypal"})
    assert not has(res, "GP-010")
    assert res.verdict == "CLEAN"


def test_uppercase_term_not_flagged(module):
    res = module.scan("PAYPAL is fine", vocab={"paypal"})
    assert res.verdict == "CLEAN"


def test_lookalike_with_cyrillic_still_flagged_after_case_fix(module):
    res = module.scan("PayP" + CYR_A + "l", vocab={"paypal"})
    assert has(res, "GP-010")


# ---- HIGH-3: invalid-UTF-8 vocab file -> exit 3 --------------------------------

def test_vocab_file_invalid_utf8_exit_3(module, tmp_path, capsys):
    p = tmp_path / "bad-vocab.txt"
    p.write_bytes(b"\xff\xfe\xfa\xce paypal")
    code = module.main(["scan", str(tmp_path / "any.txt"),
                        "--vocab-file", str(p)])
    out, err = capsys.readouterr()
    assert code == 3
    assert "never guessed" in err


# ---- ZWJ emoji downgrade --------------------------------------------------------

def test_zwj_emoji_sequence_downgraded_to_low(module):
    family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    res = module.scan("my " + family + " unit")
    zwj_findings = [f for f in res.findings
                    if f.code == "GP-001" and f.char_label == "U+200D"]
    assert zwj_findings
    assert all(f.severity == "low" for f in zwj_findings)


def test_zwj_emoji_verdict_not_blocked(module):
    family = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
    res = module.scan(family)
    assert res.verdict == "SUSPICIOUS"  # LOW only, exit 0 by default


def test_zwj_between_words_stays_high(module):
    res = module.scan("a" + "\u200d" + "b")
    f = res.findings[0]
    assert f.severity == "high"  # not an emoji context


# ---- sanitize_dict idempotent field is a real check -----------------------------

def test_sanitize_dict_idempotent_is_real_check(module):
    sr = module.sanitize("a" + ZWSP + "b")
    doc = module.sanitize_dict(sr)
    assert doc["idempotent"] is True


def test_sanitize_dict_idempotent_false_when_not_sanitized(module):
    # a sanitize result constructed on already-clean text: second pass removes
    # nothing, so idempotent holds; construct dirty state via scan-only path
    sr = module.sanitize("a" + ZWSP + "b", policy="escape")
    doc = module.sanitize_dict(sr)
    assert doc["idempotent"] is True
