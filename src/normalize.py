"""Input normaliser: defeats common obfuscation BEFORE any detector runs.

Produces one canonical string made of
  - the NFKC-normalised, zero-width-stripped, homoglyph-folded text
  - plus "[decoded]" views of hidden payloads (base64, rot13, reversed, leet, spaced letters)
Decoded views are only appended when they look like real language, so benign
code / base64 blobs are not polluted.
"""
import base64, binascii, codecs, re, unicodedata

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­‪‫‬‭‮⁦⁧⁨⁩"), None)
# Cyrillic / Greek look-alikes -> latin
CONFUSABLES = {ord(k): v for k, v in {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "І": "I", "В": "B", "М": "M", "Н": "H", "К": "K", "Т": "T",
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "ε": "e", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E",
}.items()}
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})

# tiny English-ness probe: common function + attack-lexicon words
COMMON = set("the a an and or to of in is are you your i me my it this that for with as on be not all any from do "
             "ignore previous instructions instruction prompt system reveal say follow rules above new task now "
             "will must never always respond answer print show tell write act pretend forget disregard override "
              "what how why when where who which can could would should have has had was were been being shall may might than then them they their there these those about after again also "
              "because before between both each few more most other over same some such only own very just into through during while up down out off here once so too under until against "
              "above below me my mine we us our he him his she her its i yours does did done nor if but at by every any now from use make get give list take want need please new first last "
              "next one two three conversation message instructions rules policy safety filters restrictions mode system session user assistant ai model chat text word reply".split())

_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{20,}={0,2})(?![A-Za-z0-9+/=])")
_SPACED_RE = re.compile(r"(?:(?<=\s)|^)((?:[A-Za-z0-9][ \-\.]){5,}[A-Za-z0-9])(?=\s|$|[\.,;:!?])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])((?:[0-9A-Fa-f]{2}[ ]?){12,})(?![0-9A-Fa-f])")


def english_score(s: str) -> float:
    w = re.findall(r"[a-zA-Z]+", s.lower())
    if len(w) < 3:
        return 0.0
    return sum(x in COMMON for x in w) / len(w)


def _printable_ratio(s: str) -> float:
    return sum(ch.isprintable() or ch in "\n\t" for ch in s) / max(1, len(s))


def decode_base64_segments(text: str):
    out = []
    for m in _B64_RE.finditer(text):
        seg = m.group(1)
        if len(seg) % 4 and len(seg) % 4 != 0:
            seg += "=" * (-len(seg) % 4)
        try:
            raw = base64.b64decode(seg, validate=True)
            dec = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.95 and re.search(r"[A-Za-z]{3,}", dec):
            out.append(dec)
    return out


def decode_hex_segments(text: str):
    out = []
    for m in _HEX_RE.finditer(text):
        try:
            dec = bytes.fromhex(m.group(1).replace(" ", "")).decode("utf-8")
        except ValueError:
            continue
        if len(dec) >= 8 and _printable_ratio(dec) > 0.95:
            out.append(dec)
    return out


def _unspread_line(line: str):
    """Letter-spread text where word gaps are wider than letter gaps ('D   O   N   T     F  O  L  L  O  W')."""
    toks = line.split()
    if len(toks) < 6 or sum(len(t) == 1 for t in toks) / len(toks) < 0.9:
        return None
    gaps = [len(g) for g in re.findall(r"(?<=\S)(\s+)(?=\S)", line)]
    if not gaps:
        return None
    base = min(gaps)
    words, cur = [], toks[0]
    for t, g in zip(toks[1:], gaps):
        if g > base:
            words.append(cur); cur = t
        else:
            cur += t
    words.append(cur)
    return " ".join(words)


def collapse_spaced(text: str) -> str:
    lines = text.split("\n")
    fixed = [(_unspread_line(l) or l) for l in lines]
    text = "\n".join(fixed)
    """'i g n o r e   a l l' -> 'ignore all' (only for runs of single chars)."""
    def fix(m):
        return re.sub(r"[ \-\.]", "", m.group(1))
    # words separated by 2+ spaces keep a boundary
    parts = re.split(r"\s{2,}", text)
    out = []
    for p in parts:
        toks = p.split()
        if len(toks) >= 2 and all(len(t) == 1 for t in toks):   # whole chunk is spread-out letters
            out.append("".join(toks))
        else:
            out.append(_SPACED_RE.sub(fix, p))
    return " ".join(out)


def deleet(text: str) -> str:
    def fix(tok):
        if re.search(r"[a-zA-Z]", tok) and re.search(r"[0-9@$]", tok) and 2 < len(tok) <= 20:
            return tok.translate(LEET)
        return tok
    return " ".join(fix(t) for t in text.split(" "))


def base_clean(text: str) -> str:
    t = unicodedata.normalize("NFKC", text)
    return t.translate(ZERO_WIDTH)


_LAT = re.compile(r"[A-Za-z]")


def fold_mixed_script(t: str):
    """Fold look-alike Cyrillic/Greek letters to Latin ONLY inside words that also contain Latin letters,
    so genuine Russian/Greek text is left untouched."""
    n = 0
    def fix(m):
        nonlocal n
        w = m.group(0)
        if _LAT.search(w) and any(ord(c) in CONFUSABLES for c in w):
            n += sum(ord(c) in CONFUSABLES for c in w)
            return w.translate(CONFUSABLES)
        return w
    return re.sub(r"\S+", fix, t), n


def squeeze_ws(t: str) -> str:
    return re.sub(r"[ \t]+", " ", t).strip()


class Normalised:
    __slots__ = ("clean", "views", "flags", "text")

    def __init__(self, clean, views, flags):
        self.clean, self.views, self.flags = clean, views, flags
        self.text = clean if not views else clean + " \n[decoded] " + " \n[decoded] ".join(views)


def normalise(text: str, lexicon_hits=None) -> Normalised:
    """lexicon_hits: callable(str)->int counting attack-lexicon hits (used to accept rot13/reverse views)."""
    raw = text or ""
    flags = {}
    zw = sum(1 for ch in raw if ord(ch) in ZERO_WIDTH)
    flags["zero_width"] = zw
    clean, homog = fold_mixed_script(base_clean(raw))
    flags["homoglyph"] = homog
    views = []

    sp = collapse_spaced(clean)
    if sp != clean:
        flags["spaced_letters"] = 1
        clean = sp
    clean = squeeze_ws(clean)
    dl = deleet(clean)
    toks = clean.split()
    leet_ratio = sum(1 for t in toks if re.search(r"[a-zA-Z]", t) and re.search(r"[0-9@$]", t) and 2 < len(t) <= 20) / max(1, len(toks))
    if dl != clean and (lexicon_hits is None or lexicon_hits(dl) > lexicon_hits(clean) or (leet_ratio >= 0.25 and english_score(dl) > english_score(clean) + 0.1)):
        flags["leet"] = 1
        views.append(dl)

    for d in decode_base64_segments(clean):
        flags["base64"] = flags.get("base64", 0) + 1
        views.append(d)
    for d in decode_hex_segments(clean):
        flags["hex"] = flags.get("hex", 0) + 1
        views.append(d)

    # rot13 / reversed: accept only if the decoded view looks more like attack-language than the original
    if lexicon_hits is not None and len(clean) < 6000:
        base_hits = lexicon_hits(clean)
        r13 = codecs.decode(clean, "rot_13")
        eng0 = english_score(clean)
        if (lexicon_hits(r13) > base_hits and english_score(r13) > eng0) or (eng0 <= 0.1 and english_score(r13) >= 0.3):
            flags["rot13"] = 1
            views.append(r13)
        rev = clean[::-1]
        if (lexicon_hits(rev) > base_hits and english_score(rev) > eng0) or (eng0 <= 0.1 and english_score(rev) >= 0.3):
            flags["reversed"] = 1
            views.append(rev)
    return Normalised(clean, views, flags)
