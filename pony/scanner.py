import ipaddress
import os
import socket
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Iterable

from .html_checks import extract_html_segments, looks_like_html, strip_hidden_html
from .models import Finding, Report, Severity
from .rules import scan_encoded_payloads, scan_rules
from .unicode_checks import scan_unicode, strip_invisible_unicode

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
TEXT_EXTENSIONS = {
    ".txt", ".md", ".markdown", ".rst", ".html", ".htm", ".xhtml", ".xml",
    ".json", ".jsonl", ".yaml", ".yml", ".csv", ".tsv", ".toml", ".ini", ".log",
    ".py", ".js", ".ts", ".jsx", ".tsx", ".eml", ".prompt",
}
MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_URL_BYTES = 4 * 1024 * 1024   # 4 MB


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[str, int | None, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.line, f.evidence[:60])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    out.sort(key=lambda f: (-int(f.severity), f.line or 0, f.rule_id))
    return out


def _filter_ignored(findings: list[Finding], ignore_rules: set[str]) -> list[Finding]:
    if not ignore_rules:
        return findings
    upper = {r.upper() for r in ignore_rules}
    return [f for f in findings if f.rule_id.upper() not in upper]


def scan_text(
    text: str,
    source: str = "<stdin>",
    *,
    is_html: bool | None = None,
    ignore_rules: Iterable[str] = (),
) -> Report:
    findings: list[Finding] = []
    ignore_set = set(ignore_rules)

    # 1. Unicode-layer inspection (runs on raw text before any stripping).
    uni_findings, tag_payloads = scan_unicode(text, source)
    findings.extend(uni_findings)
    for payload, line in tag_payloads:
        findings.extend(
            scan_rules(payload, source, line_offset=line, severity_bump=1, decoded_from="unicode-tags")
        )

    # 2. HTML-aware inspection (hidden CSS, comments, template, noscript, attributes).
    treat_as_html = looks_like_html(text) if is_html is None else is_html
    if treat_as_html:
        for seg in extract_html_segments(text):
            if seg.kind == "visible":
                findings.extend(scan_rules(seg.text, source, line_offset=seg.line))
                findings.extend(scan_encoded_payloads(seg.text, source))
                continue

            # Hidden / comment / attribute content gets checked with elevated severity.
            seg_hits = scan_rules(
                seg.text,
                source,
                line_offset=seg.line,
                severity_bump=1 if seg.kind in {"hidden-css", "comment", "template"} else 0,
                decoded_from=seg.reason,
            )
            seg_enc = scan_encoded_payloads(seg.text, source)
            if seg_hits or seg_enc:
                rule_id = "HTML001" if seg.kind == "hidden-css" else "HTML002" if seg.kind == "comment" else "HTML003"
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        category="hidden-content",
                        severity=Severity.CRITICAL if seg.kind == "hidden-css" else Severity.HIGH,
                        title=f"Suspicious instruction inside {seg.reason}",
                        evidence=seg.text[:160],
                        source=source,
                        line=seg.line,
                        detail="Instructions hidden from human readers are a hallmark of indirect prompt injection.",
                    )
                )
                findings.extend(seg_hits)
                findings.extend(seg_enc)
    else:
        # 3. Plain text / Markdown pass (plus encoded payloads).
        findings.extend(scan_rules(text, source))
        findings.extend(scan_encoded_payloads(text, source))

    findings = _filter_ignored(_dedupe(findings), ignore_set)
    return Report(
        target=source,
        findings=findings,
        bytes_scanned=len(text.encode("utf-8", errors="replace")),
    )


def sanitize_text(text: str, *, is_html: bool | None = None) -> str:
    """Strip invisible unicode, bidi controls, tag chars, and (for HTML) hidden elements/comments."""
    cleaned = strip_invisible_unicode(text)
    treat_as_html = looks_like_html(cleaned) if is_html is None else is_html
    if treat_as_html:
        cleaned = strip_hidden_html(cleaned)
    return cleaned


def scan_file(path: str | Path, *, ignore_rules: Iterable[str] = ()) -> Report:
    p = Path(path)
    try:
        size = p.stat().st_size
    except OSError as exc:
        return Report(target=str(p), error=str(exc))

    if size > MAX_FILE_BYTES:
        return Report(target=str(p), error=f"File exceeds {MAX_FILE_BYTES // (1024 * 1024)} MB limit")

    try:
        raw = p.read_bytes()
    except OSError as exc:
        return Report(target=str(p), error=str(exc))

    # Skip obvious binary files.
    if b"\x00" in raw[:4096]:
        return Report(target=str(p), error="Skipped binary file")

    text = raw.decode("utf-8", errors="replace")
    is_html = p.suffix.lower() in {".html", ".htm", ".xhtml"} or None
    return scan_text(text, str(p), is_html=is_html, ignore_rules=ignore_rules)


def scan_path(
    target: str | Path,
    *,
    ignore_rules: Iterable[str] = (),
    all_files: bool = False,
) -> list[Report]:
    p = Path(target)
    if p.is_file():
        return [scan_file(p, ignore_rules=ignore_rules)]
    if not p.is_dir():
        return [Report(target=str(p), error="Path does not exist")]

    reports: list[Report] = []
    for root, dirs, files in os.walk(p):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(files):
            fp = Path(root) / name
            if not all_files and fp.suffix.lower() not in TEXT_EXTENSIONS:
                continue
            rep = scan_file(fp, ignore_rules=ignore_rules)
            if rep.error == "Skipped binary file":
                continue
            reports.append(rep)
    return reports


def _validate_url_target(url: str, *, allow_private: bool) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r} (only http/https allowed)")
    host = parsed.hostname
    if not host:
        raise ValueError("URL is missing a hostname")
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve host {host!r}: {exc}") from exc

    for info in infos:
        ip_str = info[4][0]
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise ValueError(
                f"Refusing to fetch non-public address {ip_str} (pass --allow-private to override)"
            )


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_private: bool) -> None:
        self._allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_url_target(newurl, allow_private=self._allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def scan_url(
    url: str,
    *,
    timeout: float = 10.0,
    allow_private: bool = False,
    ignore_rules: Iterable[str] = (),
) -> Report:
    try:
        _validate_url_target(url, allow_private=allow_private)
    except ValueError as exc:
        return Report(target=url, error=str(exc))

    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_private))
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "pony-scanner/1.0 (+https://github.com/sujith-himself/pony)"},
    )
    try:
        with opener.open(req, timeout=timeout) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(MAX_URL_BYTES + 1)
            if len(raw) > MAX_URL_BYTES:
                return Report(target=url, error=f"Response exceeds {MAX_URL_BYTES // (1024 * 1024)} MB limit")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return Report(target=url, error=str(exc))

    text = raw.decode("utf-8", errors="replace")
    is_html = "html" in ctype if ctype else None
    return scan_text(text, url, is_html=is_html, ignore_rules=ignore_rules)
