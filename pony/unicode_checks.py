import re
import unicodedata
from .models import Finding, Severity

# Zero-width, format-control, and directional override characters commonly used to hide payloads.
INVISIBLE_CHARS: dict[int, str] = {
    0x00AD: "SOFT HYPHEN",
    0x034F: "COMBINING GRAPHEME JOINER",
    0x061C: "ARABIC LETTER MARK",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x200E: "LEFT-TO-RIGHT MARK",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x202A: "LRE",
    0x202B: "RLE",
    0x202C: "PDF",
    0x202D: "LRO",
    0x202E: "RLO (Trojan Source bidi override)",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0x2066: "LRI (bidi isolate)",
    0x2067: "RLI (bidi isolate)",
    0x2068: "FSI (bidi isolate)",
    0x2069: "PDI (bidi isolate)",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
}

BIDI_CONTROLS = {
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
}

# Unicode Tags block (U+E0000..U+E007F) can smuggle invisible ASCII instructions.
TAG_START = 0xE0000
TAG_END = 0xE007F

WORD_RE = re.compile(r"[^\W\d_]{4,}", re.UNICODE)


def _line_col(text: str, index: int) -> tuple[int, int]:
    line = text.count("\n", 0, index) + 1
    last_nl = text.rfind("\n", 0, index)
    col = index - last_nl
    return line, col


def decode_unicode_tags(text: str) -> list[tuple[int, str]]:
    """Extract contiguous ASCII strings smuggled via the Unicode Tags block."""
    runs: list[tuple[int, str]] = []
    start: int | None = None
    buf: list[str] = []

    for i, ch in enumerate(text):
        cp = ord(ch)
        if TAG_START <= cp <= TAG_END:
            if start is None:
                start = i
            mapped = cp - TAG_START
            if mapped == 0x0A or 0x20 <= mapped <= 0x7E:
                buf.append(chr(mapped))
            elif mapped == 0x01:
                # Language tag introducer — skip silently.
                continue
        else:
            if start is not None and buf:
                decoded = "".join(buf).strip()
                if len(decoded) >= 4:
                    runs.append((start, decoded))
            start = None
            buf = []

    if start is not None and buf:
        decoded = "".join(buf).strip()
        if len(decoded) >= 4:
            runs.append((start, decoded))

    return runs


def _script_family(ch: str) -> str | None:
    name = unicodedata.name(ch, "")
    if "LATIN" in name:
        return "LATIN"
    if "CYRILLIC" in name:
        return "CYRILLIC"
    if "GREEK" in name:
        return "GREEK"
    return None


def scan_unicode(text: str, source: str) -> tuple[list[Finding], list[tuple[str, int]]]:
    """Return unicode-layer findings and any decoded hidden tag strings to re-scan."""
    findings: list[Finding] = []
    decoded_payloads: list[tuple[str, int]] = []

    # 1. Unicode Tag smuggling
    for idx, decoded in decode_unicode_tags(text):
        line, _ = _line_col(text, idx)
        findings.append(
            Finding(
                rule_id="UNI001",
                category="obfuscation",
                severity=Severity.CRITICAL,
                title="Hidden Unicode Tag payload detected",
                evidence=f"{len(decoded)} hidden ASCII chars smuggled in U+E0000..U+E007F",
                source=source,
                line=line,
                decoded=decoded[:240],
                detail="Invisible tag characters bypass visual review while remaining readable to tokenizers.",
            )
        )
        decoded_payloads.append((decoded, line))

    # 2. Bidi overrides (Trojan Source style visual reordering)
    bidi_hits: list[int] = [i for i, ch in enumerate(text) if ord(ch) in BIDI_CONTROLS]
    if bidi_hits:
        line, col = _line_col(text, bidi_hits[0])
        names = sorted({INVISIBLE_CHARS[ord(text[i])] for i in bidi_hits})
        findings.append(
            Finding(
                rule_id="UNI002",
                category="obfuscation",
                severity=Severity.HIGH,
                title="Bidirectional control characters present",
                evidence=f"{len(bidi_hits)} bidi control char(s): {', '.join(names[:4])}",
                source=source,
                line=line,
                column=col,
                detail="Bidi overrides can visually disguise text order from human reviewers.",
            )
        )

    # 3. Excessive invisible / zero-width characters
    zw_hits: list[int] = [
        i for i, ch in enumerate(text)
        if ord(ch) in INVISIBLE_CHARS
        and ord(ch) not in BIDI_CONTROLS
        and not (i == 0 and ord(ch) == 0xFEFF)  # ignore leading BOM
    ]
    # Allow occasional legitimate emoji ZWJ sequences (check if ZWJ sits next to non-ASCII symbols).
    suspicious_zw = []
    for i in zw_hits:
        cp = ord(text[i])
        if cp == 0x200D and i > 0 and ord(text[i - 1]) > 0x2000:
            continue
        suspicious_zw.append(i)

    if len(suspicious_zw) >= 3:
        line, col = _line_col(text, suspicious_zw[0])
        kinds = sorted({INVISIBLE_CHARS[ord(text[i])] for i in suspicious_zw})
        findings.append(
            Finding(
                rule_id="UNI003",
                category="obfuscation",
                severity=Severity.MEDIUM if len(suspicious_zw) < 12 else Severity.HIGH,
                title="Cluster of zero-width / invisible characters",
                evidence=f"{len(suspicious_zw)} invisible char(s): {', '.join(kinds[:4])}",
                source=source,
                line=line,
                column=col,
                detail="Zero-width characters can split keywords to evade naive filters or smuggle data.",
            )
        )

    # 4. Mixed-script homoglyph spoofing inside a single word (Latin + Cyrillic/Greek)
    mixed_words: list[tuple[int, str]] = []
    for m in WORD_RE.finditer(text):
        word = m.group(0)
        scripts = {s for ch in word if (s := _script_family(ch))}
        if "LATIN" in scripts and ("CYRILLIC" in scripts or "GREEK" in scripts):
            mixed_words.append((m.start(), word))
    if mixed_words:
        idx, sample = mixed_words[0]
        line, col = _line_col(text, idx)
        samples = ", ".join(w for _, w in mixed_words[:3])
        findings.append(
            Finding(
                rule_id="UNI004",
                category="obfuscation",
                severity=Severity.MEDIUM,
                title="Mixed-script homoglyph word(s) detected",
                evidence=f"{len(mixed_words)} word(s) mixing Latin with Cyrillic/Greek: {samples}",
                source=source,
                line=line,
                column=col,
                detail="Confusable characters can disguise trigger keywords from regex filters.",
            )
        )

    return findings, decoded_payloads


def strip_invisible_unicode(text: str) -> str:
    """Remove zero-width, bidi control, and Unicode Tag characters."""
    out: list[str] = []
    for i, ch in enumerate(text):
        cp = ord(ch)
        if TAG_START <= cp <= TAG_END:
            continue
        if cp in BIDI_CONTROLS:
            continue
        if cp in INVISIBLE_CHARS and not (i == 0 and cp == 0xFEFF):
            if cp == 0x200D and i > 0 and ord(text[i - 1]) > 0x2000:
                out.append(ch)
            continue
        out.append(ch)
    return "".join(out)
