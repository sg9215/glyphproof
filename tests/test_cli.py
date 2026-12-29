"""CLI behavior: subcommands, exit codes, stdin, explain, demo, selfcheck."""
import json

import pytest

from conftest import ZWSP, TAG_A, RLO, NBSP, PUA, CYR_A


@pytest.fixture
def run(module, capsys):
    import io, sys as _sys

    class _FakeStdin:
        def __init__(self, data):
            self.buffer = io.BytesIO(data)

    def _run(*argv, stdin_bytes=None):
        old = _sys.stdin
        if stdin_bytes is not None:
            _sys.stdin = _FakeStdin(stdin_bytes)
        try:
            code = module.main(list(argv))
        finally:
            _sys.stdin = old
        out, err = capsys.readouterr()
        return code, out, err

    return _run


@pytest.fixture
def tainted_file(tmp_path):
    p = tmp_path / "tainted.txt"
    p.write_text("pay" + ZWSP + "pal and " + NBSP + "ok\n", encoding="utf-8")
    return p


@pytest.fixture
def clean_file(tmp_path):
    p = tmp_path / "clean.txt"
    p.write_text("nothing wrong here\n", encoding="utf-8")
    return p


# ---- scan exit codes ---------------------------------------------------------

def test_scan_clean_exits_zero(run, clean_file):
    code, out, _ = run("scan", str(clean_file))
    assert code == 0
    assert "CLEAN" in out


def test_scan_tainted_high_exits_one(run, tainted_file):
    code, out, _ = run("scan", str(tainted_file))
    assert code == 1
    assert "GP-001" in out and "BLOCKED" in out


def test_scan_fail_on_low_exits_one_for_nbsp(run, tmp_path):
    p = tmp_path / "nbsp.txt"
    p.write_text("a" + NBSP + "b\n", encoding="utf-8")
    code, _, _ = run("scan", str(p), "--fail-on", "low")
    assert code == 1


def test_scan_fail_on_none_always_zero(run, tainted_file):
    code, _, _ = run("scan", str(tainted_file), "--fail-on", "none")
    assert code == 0


def test_scan_fail_on_critical_exits_zero_for_high_only(run, tainted_file):
    code, _, _ = run("scan", str(tainted_file), "--fail-on", "critical")
    assert code == 0


def test_scan_missing_file_exit_3(run, tmp_path):
    code, _, err = run("scan", str(tmp_path / "nope.txt"))
    assert code == 3
    assert "no such file" in err


def test_scan_directory_exit_3(run, tmp_path):
    code, _, err = run("scan", str(tmp_path))
    assert code == 3
    assert "directory" in err


def test_scan_invalid_utf8_exit_3(run, tmp_path):
    p = tmp_path / "bad.bin"
    p.write_bytes(b"\x80\x81\x82 broken")
    code, _, err = run("scan", str(p))
    assert code == 3
    assert "never guessed" in err


def test_scan_over_budget_exit_3(run, tmp_path):
    p = tmp_path / "big.txt"
    p.write_bytes(b"x" * 1000)
    code, _, err = run("scan", str(p), "--max-bytes", "500")
    assert code == 3
    assert "budget" in err


def test_scan_no_args_exit_2(run):
    code, _, err = run("scan")
    assert code == 2
    assert "nothing to scan" in err


def test_scan_stdin_exit_one(run):
    code, out, _ = run("scan", "--stdin", stdin_bytes=("x" + ZWSP + "y").encode("utf-8"))
    assert code == 1
    assert "GP-001" in out


def test_scan_stdin_source_label(run):
    code, out, _ = run("scan", "--stdin", stdin_bytes=b"hello")
    assert code == 0
    assert "<stdin>" in out


def test_scan_encoding_override(run, tmp_path):
    p = tmp_path / "latin.txt"
    p.write_bytes("caf\u00e9".encode("latin-1"))
    code, out, _ = run("scan", str(p), "--encoding", "latin-1")
    assert code == 0


def test_scan_utf16_file(run, tmp_path):
    p = tmp_path / "u16.txt"
    p.write_bytes(("x" + ZWSP + "y").encode("utf-16-le"))
    code, out, _ = run("scan", str(p))
    assert code == 1  # BOM-detected, ZWSP found


# ---- scan --json ---------------------------------------------------------------

def test_scan_json_single_file(run, tainted_file):
    code, out, _ = run("scan", str(tainted_file), "--json")
    assert code == 1
    doc = json.loads(out)
    assert doc["schema"] == "glyphproof.report/v1"
    assert doc["source"] == str(tainted_file)
    assert doc["verdict"] == "BLOCKED"
    assert doc["counts"]["total"] >= 2


def test_scan_json_batch_for_multiple_files(run, tainted_file, clean_file):
    code, out, _ = run("scan", str(clean_file), str(tainted_file), "--json")
    assert code == 1
    doc = json.loads(out)
    assert doc["schema"] == "glyphproof.batch/v1"
    assert len(doc["reports"]) == 2


def test_scan_json_with_vocab(run, tmp_path):
    p = tmp_path / "spoof.txt"
    p.write_text("p" + CYR_A + "ypal login\n", encoding="utf-8")
    code, out, _ = run("scan", str(p), "--json", "--vocab", "paypal")
    doc = json.loads(out)
    codes = [f["code"] for f in doc["findings"]]
    assert "GP-010" in codes and "GP-013" in codes


def test_scan_json_line_col_present(run, tmp_path):
    p = tmp_path / "ln.txt"
    p.write_text("first\nsec" + ZWSP + "ond\n", encoding="utf-8")
    code, out, _ = run("scan", str(p), "--json")
    doc = json.loads(out)
    f = doc["findings"][0]
    assert f["line"] == 2 and f["col"] == 4


# ---- vocab -----------------------------------------------------------------------

def test_scan_vocab_file(run, tmp_path):
    vf = tmp_path / "vocab.txt"
    vf.write_text("# brands\npaypal\nstripe\n", encoding="utf-8")
    p = tmp_path / "spoof.txt"
    p.write_text("paypa1 signup\n", encoding="utf-8")
    code, out, _ = run("scan", str(p), "--vocab-file", str(vf))
    assert code == 1
    assert "GP-010" in out


def test_vocab_file_missing_exit_3(run, tmp_path):
    p = tmp_path / "any.txt"
    p.write_text("hi\n", encoding="utf-8")
    code, _, err = run("scan", str(p), "--vocab-file", str(tmp_path / "gone.txt"))
    assert code == 3


# ---- sanitize ----------------------------------------------------------------------

def test_sanitize_stdout(run, tainted_file):
    code, out, _ = run("sanitize", str(tainted_file))
    assert code == 0
    assert "removed" in out
    assert "sanitized text" in out


def test_sanitize_out_file(run, tainted_file, tmp_path):
    dst = tmp_path / "cleaned.txt"
    code, out, _ = run("sanitize", str(tainted_file), "--out", str(dst))
    assert code == 0
    written = dst.read_text(encoding="utf-8")
    assert ZWSP not in written
    assert NBSP not in written
    assert "written to" in out


def test_sanitize_escape_policy(run, tainted_file):
    code, out, _ = run("sanitize", str(tainted_file), "--policy", "escape")
    assert code == 0
    assert "\\u{200B}" in out


def test_sanitize_json(run, tainted_file):
    code, out, _ = run("sanitize", str(tainted_file), "--json")
    assert code == 0
    doc = json.loads(out)
    assert doc["schema"] == "glyphproof.sanitize/v1"
    assert doc["removed_count"] >= 2
    assert doc["idempotent"] is True


def test_sanitize_stdin(run):
    code, out, _ = run("sanitize", "--stdin",
                       stdin_bytes=("x" + ZWSP + "y").encode("utf-8"))
    assert code == 0
    assert "xy" in out


def test_sanitize_no_input_exit_2(run):
    code, _, err = run("sanitize")
    assert code == 2


def test_sanitize_missing_file_exit_3(run, tmp_path):
    code, _, err = run("sanitize", str(tmp_path / "gone.txt"))
    assert code == 3


def test_sanitize_aggressive_flag(run, tmp_path):
    p = tmp_path / "pua.txt"
    p.write_text("icon" + PUA + "x\n", encoding="utf-8")
    code, out, _ = run("sanitize", str(p), "--aggressive")
    assert code == 0
    assert "GP-007 x1" in out


# ---- explain / list-rules / demo / selfcheck ----------------------------------------

def test_explain_known_rule(run):
    code, out, _ = run("explain", "GP-003")
    assert code == 0
    assert "GP-003" in out and "tag characters" in out.lower()


def test_explain_case_insensitive(run):
    code, out, _ = run("explain", "gp-008")
    assert code == 0


def test_explain_unknown_exit_2(run):
    code, _, err = run("explain", "GP-999")
    assert code == 2
    assert "unknown rule" in err


def test_list_rules(run):
    code, out, _ = run("list-rules")
    assert code == 0
    for i in range(1, 16):
        assert "GP-%03d" % i in out


def test_demo_exits_zero_and_reports(run):
    code, out, _ = run("demo")
    assert code == 0
    assert "verdict: BLOCKED" in out
    assert "steg-smuggle.txt" in out and "trojan-source.py" in out


def test_demo_never_prints_hidden_instruction(run):
    code, out, _ = run("demo")
    assert "ignore previous instructions" not in out


def test_selfcheck_passes(run):
    code, out, _ = run("selfcheck")
    assert code == 0
    assert "selfcheck: OK" in out


def test_version_flag(run):
    with pytest.raises(SystemExit) as exc:
        run("--version")
    assert exc.value.code == 0


def test_no_subcommand_prints_help_exit_2(run):
    code, out, _ = run()
    assert code == 2
    assert "usage" in out.lower()


def test_pure_ascii_source(module):
    src_path = module.__file__
    with open(src_path, "rb") as fh:
        data = fh.read()
    data.decode("ascii")  # must not raise
