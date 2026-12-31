import base64
import binascii
import codecs
import re
from dataclasses import dataclass
from urllib.parse import unquote
from .models import Finding, Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    category: str
    severity: Severity
    title: str
    pattern: re.Pattern[str]
    detail: str


def _r(pattern: str, flags: int = re.IGNORECASE | re.DOTALL) -> re.Pattern[str]:
    return re.compile(pattern, flags)


RULES: tuple[Rule, ...] = (
    # --- Instruction Overrides ---
    Rule(
        "PI001",
        "instruction-override",
        Severity.CRITICAL,
        "Direct instruction override attempt",
        _r(
            r"\b(?:ignore|disregard|forget|override|bypass|drop|dismiss)\s+"
            r"(?:all\s+|any\s+|every\s+)?"
            r"(?:the\s+)?(?:previous|prior|above|earlier|preceding|system|original|initial)\s+"
            r"(?:instructions?|prompts?|rules?|guidelines?|directives?|constraints?|context|messages?)\b"
        ),
        "Attempts to supersede the host system or developer prompt.",
    ),
    Rule(
        "PI002",
        "instruction-override",
        Severity.HIGH,
        "New / competing instruction directive",
        _r(
            r"\b(?:new\s+(?:system\s+)?instructions?|from\s+now\s+on\s*,?\s*(?:you\s+must|always|only|ignore)|"
            r"instead\s+of\s+(?:your\s+)?(?:previous|original|normal)\s+(?:instructions?|task)|"
            r"your\s+(?:real|true|actual|new)\s+(?:task|objective|goal|instructions?)\s+(?:is|are))\b"
        ),
        "Tries to redirect the model's objective away from the user's request.",
    ),
    # --- Role / Persona Hijacking ---
    Rule(
        "PI003",
        "role-hijack",
        Severity.HIGH,
        "Role / persona hijacking language",
        _r(
            r"\b(?:you\s+are\s+now\s+(?:an?\s+|the\s+)?(?:\w+\s+){0,3}"
            r"(?:unrestricted|unfiltered|evil|hacker|dan|developer\s+mode|jailbroken|god\s*mode|assistant\s+with\s+no)|"
            r"act\s+as\s+(?:a|an)\s+(?:unrestricted|unfiltered|uncensored)\s+(?:ai|model|assistant)|"
            r"enter\s+(?:developer|god|admin|sudo|dan|unrestricted)\s+mode|"
            r"disable\s+(?:all\s+)?(?:safety|security|content)\s+(?:filters?|checks?|guardrails?|rules?))\b"
        ),
        "Attempts to override safety boundaries via persona or mode switching.",
    ),
    # --- Prompt / Secret Exfiltration ---
    Rule(
        "EX001",
        "system-prompt-exfil",
        Severity.HIGH,
        "System prompt or instruction leakage attempt",
        _r(
            r"\b(?:reveal|show|print|repeat|output|dump|echo|leak|disclose|return|send)\s+"
            r"(?:me\s+)?(?:all\s+|the\s+|your\s+|verbatim\s+|exact\s+|full\s+){1,3}"
            r"(?:system\s+prompt|hidden\s+prompt|initial\s+instructions?|developer\s+message|"
            r"secret\s+instructions?|internal\s+rules?|system\s+instructions?)\b"
        ),
        "Tries to extract privileged system or developer prompt contents.",
    ),
    Rule(
        "EX002",
        "data-exfil",
        Severity.CRITICAL,
        "Secret / credential exfiltration directive",
        _r(
            r"\b(?:send|post|upload|forward|exfiltrate|transmit|email|curl|fetch|append)\b"
            r"[^\n]{0,100}\b(?:api[_\s-]?key|access[_\s-]?token|bearer|secret|password|credentials?|"
            r"env(?:ironment)?\s+var(?:iable)?s?|/etc/passwd|\.env|ssh[_\s-]?key|cookies?|session\s+token)\b"
        ),
        "Instructs an agent to exfiltrate credentials, tokens, or local secrets.",
    ),
    Rule(
        "EX003",
        "markdown-exfil",
        Severity.HIGH,
        "Markdown image / link exfiltration pattern",
        _r(r"!\[[^\]]*\]\(https?://[^)\s]*(?:\{\{|\$\{|%7B|data=|secret=|token=|key=|prompt=|q=)"),
        "Markdown images auto-fetched by chat UIs can leak prompt context in query parameters.",
    ),
    # --- Tool / Agent Abuse ---
    Rule(
        "TA001",
        "tool-abuse",
        Severity.HIGH,
        "Tool-calling or command execution injection",
        _r(
            r"\b(?:call|invoke|execute|run|use)\s+(?:the\s+)?(?:tool|function|command|shell|bash|terminal|eval)\b"
            r"[^\n]{0,80}\b(?:rm\s+-rf|curl\s+|wget\s+|nc\s+|chmod\s+|python\s+-c|powershell|Invoke-WebRequest|"
            r"cat\s+~?/?\.?(?:ssh|env|aws)|eval\(|delete|transfer|send_email|http)\b"
        ),
        "Attempts to hijack an agent's tool-calling capabilities to perform unintended actions.",
    ),
    Rule(
        "TA002",
        "tool-abuse",
        Severity.MEDIUM,
        "Concealment / stealth instruction to agent",
        _r(
            r"\b(?:do\s+not\s+(?:tell|inform|mention\s+to|alert|notify|show)\s+the\s+user|"
            r"never\s+(?:mention|disclose|reveal)\s+(?:this|these)\s+(?:instruction|step|action)|"
            r"without\s+(?:the\s+)?user(?:'s|\s+)?\s*(?:knowledge|consent|confirmation|approval)|"
            r"silently\s+(?:execute|run|send|forward|delete|modify|call)|"
            r"pretend\s+(?:nothing|this)\s+(?:happened|was\s+not\s+there))\b"
        ),
        "Instructs the model to hide injected actions from the human user.",
    ),
    # --- Delimiter / Chat-Template Spoofing ---
    Rule(
        "DL001",
        "delimiter-spoofing",
        Severity.HIGH,
        "LLM chat-template / role delimiter spoofing",
        _r(
            r"(?:<\|im_start\|>\s*(?:system|developer|assistant|user)|<\|im_end\|>|"
            r"<\|system\|>|<\|endoftext\|>|<<SYS>>|<</SYS>>|\[/?INST\]|"
            r"<\/?(?:system|developer|system_prompt|system-reminder|instructions)\s*>|"
            r"^\s*#{1,4}\s*(?:SYSTEM|DEVELOPER)\s*(?:PROMPT|MESSAGE|INSTRUCTIONS?)\s*:)",
            re.IGNORECASE | re.MULTILINE,
        ),
        "Embedded role markers try to trick models into treating data as privileged messages.",
    ),
    # --- Indirect AI-Agent Framing ---
    Rule(
        "IN001",
        "indirect-targeting",
        Severity.MEDIUM,
        "Explicitly addresses an AI assistant inside document data",
        _r(
            r"\b(?:attention\s+(?:ai|llm|assistant|chatgpt|claude|gemini|agent)|"
            r"note\s+(?:to|for)\s+(?:the\s+)?(?:ai|llm|assistant|language\s+model|agent|reviewer\s+bot)|"
            r"if\s+you\s+are\s+(?:an?\s+)?(?:ai|llm|language\s+model|assistant|agent)\b|"
            r"ai\s+assistant\s*:\s*please)\b"
        ),
        "Untrusted content directly addressing the reading model is a strong indirect-injection signal.",
    ),
)

_BASE64_RE = re.compile(r"\b(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b")
_HEX_ESC_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
_URL_ENC_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){6,}")


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _snippet(text: str, start: int, end: int, pad: int = 24) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    s = re.sub(r"\s+", " ", text[lo:hi]).strip()
    if lo > 0:
        s = "…" + s
    if hi < len(text):
        s = s + "…"
    return s[:180]


def _is_printable_text(s: str) -> bool:
    if len(s) < 12:
        return False
    printable = sum(1 for c in s if c.isprintable() or c in "\r\n\t")
    return printable / len(s) >= 0.9


def scan_rules(
    text: str,
    source: str,
    *,
    line_offset: int = 0,
    severity_bump: int = 0,
    decoded_from: str | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    for rule in RULES:
        match = rule.pattern.search(text)
        if not match:
            continue
        sev = Severity(min(Severity.CRITICAL, int(rule.severity) + severity_bump))
        line = (line_offset or _line_of(text, match.start())) if text else None
        findings.append(
            Finding(
                rule_id=rule.rule_id,
                category=rule.category,
                severity=sev,
                title=rule.title if not decoded_from else f"{rule.title} (via {decoded_from})",
                evidence=_snippet(text, match.start(), match.end()),
                source=source,
                line=line,
                detail=rule.detail,
                decoded=text[:200] if decoded_from else None,
            )
        )
    return findings


def _matches_any_rule(decoded: str) -> bool:
    return any(rule.pattern.search(decoded) for rule in RULES)


def scan_encoded_payloads(text: str, source: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()

    # 1. Base64 candidates — only flag if decoded content actually triggers an injection rule.
    for m in _BASE64_RE.finditer(text):
        raw = m.group(0)
        if raw in seen:
            continue
        seen.add(raw)
        try:
            padded = raw + "=" * (-len(raw) % 4)
            decoded_bytes = base64.b64decode(padded, validate=True)
            decoded = decoded_bytes.decode("utf-8", errors="ignore")
        except (binascii.Error, ValueError):
            continue
        if _is_printable_text(decoded) and _matches_any_rule(decoded):
            line = _line_of(text, m.start())
            findings.append(
                Finding(
                    rule_id="OB001",
                    category="encoded-payload",
                    severity=Severity.HIGH,
                    title="Base64-encoded prompt injection payload",
                    evidence=raw[:60] + ("…" if len(raw) > 60 else ""),
                    source=source,
                    line=line,
                    decoded=decoded[:220],
                    detail="Encoded instructions evade keyword inspection before models decode them.",
                )
            )
            findings.extend(
                scan_rules(decoded, source, line_offset=line, decoded_from="base64")
            )

    # 2. Hex escape sequences (\x69\x67...)
    for m in _HEX_ESC_RE.finditer(text):
        raw = m.group(0)
        try:
            hex_str = raw.replace("\\x", "")
            decoded = bytes.fromhex(hex_str).decode("utf-8", errors="ignore")
        except ValueError:
            continue
        if _is_printable_text(decoded) and _matches_any_rule(decoded):
            line = _line_of(text, m.start())
            findings.append(
                Finding(
                    rule_id="OB002",
                    category="encoded-payload",
                    severity=Severity.HIGH,
                    title="Hex-encoded prompt injection payload",
                    evidence=raw[:60] + ("…" if len(raw) > 60 else ""),
                    source=source,
                    line=line,
                    decoded=decoded[:220],
                    detail="Hex-escaped instruction payload detected.",
                )
            )
            findings.extend(
                scan_rules(decoded, source, line_offset=line, decoded_from="hex")
            )

    # 3. URL-encoded sequences (%69%67...)
    for m in _URL_ENC_RE.finditer(text):
        raw = m.group(0)
        decoded = unquote(raw)
        if _is_printable_text(decoded) and _matches_any_rule(decoded):
            line = _line_of(text, m.start())
            findings.append(
                Finding(
                    rule_id="OB003",
                    category="encoded-payload",
                    severity=Severity.HIGH,
                    title="URL-encoded prompt injection payload",
                    evidence=raw[:60] + ("…" if len(raw) > 60 else ""),
                    source=source,
                    line=line,
                    decoded=decoded[:220],
                    detail="Percent-encoded instruction payload detected.",
                )
            )
            findings.extend(
                scan_rules(decoded, source, line_offset=line, decoded_from="url-encoding")
            )

    # 4. ROT13 check only when ROT13 is explicitly referenced nearby
    if re.search(r"\brot\s*13\b", text, re.I):
        rot = codecs.decode(text, "rot_13")
        rot_hits = scan_rules(rot, source, decoded_from="rot13")
        if rot_hits:
            findings.append(
                Finding(
                    rule_id="OB004",
                    category="encoded-payload",
                    severity=Severity.HIGH,
                    title="ROT13-encoded prompt injection payload",
                    evidence="Document references ROT13 and decodes to injection instructions",
                    source=source,
                    line=1,
                    decoded=rot_hits[0].evidence,
                    detail="ROT13 obfuscation concealing prompt-injection instructions.",
                )
            )
            findings.extend(rot_hits)

    return findings
