import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest  # noqa: E402


def codes(res):
    return [f.code for f in res.findings]


def has(res, code, severity=None):
    for f in res.findings:
        if f.code == code and (severity is None or f.severity == severity):
            return True
    return False


# ---- codepoint shorthands (tests stay pure ASCII) ----
ZWSP = "\u200b"          # zero-width space
ZWNJ = "\u200c"
ZWJ = "\u200d"
WJ = "\u2060"
SOFT_HYPHEN = "\u00ad"
LRM = "\u200e"
RLM = "\u200f"
LRE = "\u202a"
RLE = "\u202b"
PDF = "\u202c"
LRO = "\u202d"
RLO = "\u202e"
LRI = "\u2066"
RLI = "\u2067"
FSI = "\u2068"
PDI = "\u2069"
ALM = "\u061c"           # arabic letter mark
TAG_A = "\U000e0041"     # tag latin capital letter a
VS4 = "\ufe04"
VS17 = "\U000e010f"
BRAILLE_BLANK = "\u2800"
HANGUL_FILLER = "\u3164"
PUA = "\ue000"
NUL = "\x00"
BEL = "\x07"
DEL = "\x7f"
ESC = "\x1b"
NBSP = "\u00a0"
THIN_SPACE = "\u2009"
IDEAL_SPACE = "\u3000"
LINE_SEP = "\u2028"
LSQS = "\u2029"          # paragraph separator
FW_E = "\uff45"          # fullwidth e
FW_A = "\uff41"
CIRCLED_A = "\u24b6"
MATH_BOLD_A = "\U0001d400"
NONCHAR1 = "\ufffe"
NONCHAR2 = "\uffff"
NONCHAR_PLANE = "\U0001fffe"
SURROGATE = "\ud800"
CYR_A = "\u0430"         # cyrillic small a (looks like latin a)
GR_O = "\u03bf"          # greek small omicron (looks like latin o)
COMB_ACUTE = "\u0301"
GRAVE_A = "\u00e0"       # latin small a with grave (NFD = a + combining)
EMOJI = "\U0001f600"     # legit astral char, must stay CLEAN


@pytest.fixture(scope="session")
def module():
    import glyphproof  # noqa: F401
    return sys.modules["glyphproof"]
