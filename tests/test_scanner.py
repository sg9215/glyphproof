"""Scanner pipeline: verdicts, offsets, stats, encodings, JSON schema, caps."""
import json

import pytest

from conftest import (ZWSP, TAG_A, RLO, NBSP, PUA, NUL, ESC, CYR_A, EMOJI,
                      COMB_ACUTE, has, codes)


# ---- verdicts ---------------------------------------------------------------

def test_verdict_clean(module):
    assert module.scan("totally normal ascii text\n").verdict == "CLEAN"


def test_verdict_suspicious_on_medium(module):
    res = module.scan("\ufeffstray bom")
    assert res.max_severity == "medium"
    assert res.verdict == "SUSPICIOUS"


def test_verdict_suspicious_on_low(module):
    res = module.scan(NBSP)
    assert res.verdict == "SUSPICIOUS"


def test_verdict_blocked_on_high(module):
    assert module.scan(ZWSP).verdict == "BLOCKED"


def test_verdict_blocked_on_critical(module):
    assert module.scan(TAG_A).verdict == "BLOCKED"


def test_empty_text_clean(module):
    res = module.scan("")
    assert res.verdict == "CLEAN"
    assert res.findings == []
    assert res.stats["chars"] == 0


def test_legit_emoji_and_cjk_clean(module):
    res = module.scan("great " + EMOJI + " \u4f60\u597d \u3053\u3093\u306b\u3061\u306f")
    assert res.verdict == "CLEAN", [(f.code, f.message) for f in res.findings]


def test_legit_accents_nfc_clean(module):
    res = module.scan("caf\u00e9 cr\u00e8me br\u00fbl\u00e9e na\u00efve")
    assert res.verdict == "CLEAN"


# ---- findings metadata -------------------------------------------------------

def test_finding_offsets_sorted(module):
    res = module.scan("a" + ZWSP + "b" + NBSP + "c")
    offs = [f.offset for f in res.findings]
    assert offs == sorted(offs)
    assert offs == [1, 3]


def test_line_col_computed(module):
    res = module.scan("first line\nsecond " + ZWSP + "line")
    d = res.findings[0].to_dict(res.text)
    assert d["line"] == 2
    assert d["col"] == 8


def test_char_labels_hex(module):
    res = module.scan(ZWSP)
    assert res.findings[0].char_label == "U+200B"


def test_astral_char_label_five_digits(module):
    res = module.scan(TAG_A)
    assert res.findings[0].char_label == "U+E0041"


def test_stats_counts_chars_tokens_scripts(module):
    res = module.scan("hello world \u043f\u0440\u0438\u0432\u0435\u0442 " + CYR_A + "b")
    st = res.stats
    assert st["chars"] == len(res.text)
    assert st["tokens"] >= 3
    assert "Latin" in st["scripts"] and "Cyrillic" in st["scripts"]


def test_counts_breakdown(module):
    res = module.scan(ZWSP + NBSP + TAG_A)
    counts = res.counts()
    assert counts["total"] == 3
    assert counts["critical"] == 1 and counts["high"] == 1 and counts["low"] == 1


# ---- source-like escalation ---------------------------------------------------

def test_source_extension_escalates(module):
    res = module.scan("x = user" + RLO + " ;", source="evil.py")
    assert has(res, "GP-002", severity="critical")


def test_source_hint_heuristic_escalates(module):
    res = module.scan("import os" + RLO + "\nreturn os", source="<text>")
    assert has(res, "GP-002", severity="critical")


def test_stdin_source_not_treated_as_extension(module):
    res = module.scan("x" + RLO, source="<stdin>")
    assert has(res, "GP-002", severity="high")


# ---- JSON report schema --------------------------------------------------------

def test_report_schema_fields(module):
    res = module.scan("x" + ZWSP + "y", source="t.txt")
    doc = module.report_dict(res, fail_on="high")
    assert doc["schema"] == "glyphproof.report/v1"
    assert doc["tool"] == "glyphproof"
    assert doc["version"] == module.__version__
    assert doc["verdict"] == "BLOCKED"
    assert doc["max_severity"] == "HIGH"
    assert doc["would_fail"] is True
    assert doc["counts"]["total"] == 1
    assert doc["stats"]["chars"] == 3


def test_report_json_roundtrip(module):
    res = module.scan("a" + ZWSP + "b" + NBSP + "c")
    doc = module.report_dict(res)
    dumped = json.dumps(doc, ensure_ascii=True)
    loaded = json.loads(dumped)
    assert loaded["verdict"] == doc["verdict"]
    assert loaded["findings"][0]["code"] == "GP-001"


def test_report_json_ensure_ascii_no_raw_payload(module):
    payload = "ok" + "".join(chr(0xE0000 + ord(c)) for c in "hidden order")
    res = module.scan(payload)
    dumped = json.dumps(module.report_dict(res), ensure_ascii=True)
    assert "hidden order" not in dumped


def test_report_clean_would_fail_false(module):
    res = module.scan("clean")
    doc = module.report_dict(res, fail_on="high")
    assert doc["would_fail"] is False
    assert doc["verdict"] == "CLEAN"


# ---- text renderer -------------------------------------------------------------

def test_render_text_contains_verdict_and_rules(module):
    res = module.scan("a" + ZWSP + "b" + ESC + "[2K")
    out = module.render_text(res)
    assert "BLOCKED" in out
    assert "GP-001" in out and "GP-015" in out
    assert "stats:" in out


def test_render_text_clean_module(module):
    res = module.scan("nothing wrong")
    out = module.render_text(res)
    assert "no findings" in out


def test_render_text_no_raw_control_chars(module):
    res = module.scan("before" + ESC + "[31m" + "after")
    out = module.render_text(res)
    assert ESC not in out  # raw ESC never reaches the report


# ---- byte-level input: decode_bytes --------------------------------------------

def test_decode_utf8(module):
    assert module.decode_bytes("héllo".encode("utf-8")) == "héllo"


def test_decode_utf8_sig_bom_stripped(module):
    data = b"\xef\xbb\xbfhello"
    assert module.decode_bytes(data) == "hello"


def test_decode_utf16_le_bom(module):
    data = "héllo".encode("utf-16-le")
    assert module.decode_bytes(b"\xff\xfe" + data) == "héllo"


def test_decode_utf16_be_bom(module):
    data = "hello".encode("utf-16-be")
    assert module.decode_bytes(b"\xfe\xff" + data) == "hello"


def test_decode_utf32_le_bom(module):
    data = "hello".encode("utf-32-le")
    assert module.decode_bytes(b"\xff\xfe\x00\x00" + data) == "hello"


def test_decode_explicit_encoding(module):
    data = "café".encode("latin-1")
    assert module.decode_bytes(data, encoding="latin-1") == "café"


def test_decode_invalid_raises_inputerror(module):
    with pytest.raises(module.InputError):
        module.decode_bytes(b"\x80\x81\x82")  # invalid UTF-8, no BOM prefix


def test_decode_invalid_explicit_encoding_raises(module):
    with pytest.raises(module.InputError):
        module.decode_bytes(b"\xff\xfe\xfa\xce", encoding="utf-8")


# ---- skeleton ------------------------------------------------------------------

def test_skeleton_ascii_identity(module):
    assert module.skeleton("paypal") == "paypal"


def test_skeleton_folds_fullwidth(module):
    fw_pal = chr(0xFF50) + chr(0xFF41) + chr(0xFF4C)  # fullwidth p, a, l
    assert module.skeleton(fw_pal) == "pal"


def test_skeleton_folds_math_bold(module):
    assert module.skeleton("\U0001d400\U0001d401\U0001d402") == "abc"


def test_skeleton_folds_circled(module):
    assert module.skeleton("\u24d0\u24d1\u24d2") == "abc"


def test_skeleton_strips_combining(module):
    assert module.skeleton("e" + COMB_ACUTE) == "e"


def test_skeleton_maps_cyrillic(module):
    assert module.skeleton("p" + CYR_A + "ypal") == "paypal"


def test_skeleton_maps_digits(module):
    assert module.skeleton("paypa1") == "paypal"
    assert module.skeleton("goog1e") == "google"


def test_skeleton_lowercase(module):
    assert module.skeleton("PAYPAL") == "paypal"


def test_confusable_map_integrity(module):
    for k, v in module.CONFUSABLE_MAP.items():
        assert len(k) == 1 and v.isascii(), (k, v)


def test_rule_registry_sequential(module):
    assert [r[0] for r in module.RULES] == ["GP-%03d" % i for i in range(1, 16)]


def test_sanitizable_codes_exist(module):
    for c in module.SANITIZABLE_CODES:
        assert c in module.RULE_BY_CODE


def test_sev_ordering_helpers(module):
    assert module.sev_at_least("high", "high")
    assert module.sev_at_least("critical", "high")
    assert not module.sev_at_least("medium", "high")
    assert not module.sev_at_least("clean", "low")
