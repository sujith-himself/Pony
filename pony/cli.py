import argparse
import json
import sys
from typing import Sequence

from . import __version__
from .models import Report, Severity
from .rules import RULES
from .scanner import sanitize_text, scan_path, scan_text, scan_url

_SARIF_LEVEL = {
    Severity.INFO: "note",
    Severity.LOW: "note",
    Severity.MEDIUM: "warning",
    Severity.HIGH: "error",
    Severity.CRITICAL: "error",
}

_USE_COLOR = sys.stdout.isatty()
_COLORS = {
    Severity.INFO: "\033[90m",
    Severity.LOW: "\033[36m",
    Severity.MEDIUM: "\033[33m",
    Severity.HIGH: "\033[31m",
    Severity.CRITICAL: "\033[1;31m",
}
_RESET = "\033[0m"
_GREEN = "\033[32m"
_BOLD = "\033[1m"


def _paint(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{_RESET}" if enabled else text


def _format_text(reports: list[Report], *, quiet: bool, color: bool) -> str:
    lines: list[str] = []
    for rep in reports:
        if rep.error:
            lines.append(f"{_paint('ERROR', _COLORS[Severity.HIGH], color)} {rep.target}: {rep.error}")
            continue
        if not rep.findings:
            if not quiet:
                lines.append(f"{_paint('CLEAN', _GREEN, color)} {rep.target} (score 0/100)")
            continue

        verdict = rep.verdict.upper()
        sev = rep.max_severity or Severity.INFO
        lines.append(
            f"{_paint(verdict, _COLORS[sev], color)} "
            f"{_paint(rep.target, _BOLD, color)} "
            f"(score {rep.score}/100, {len(rep.findings)} finding{'s' if len(rep.findings) != 1 else ''})"
        )
        for f in rep.findings:
            loc = f":{f.line}" if f.line else ""
            badge = _paint(f"[{f.severity.label.upper():8s}]", _COLORS[f.severity], color)
            lines.append(f"  {badge} {f.rule_id}  {f.title} ({f.source}{loc})")
            lines.append(f"             evidence: {f.evidence}")
            if f.decoded:
                lines.append(f"             decoded:  {f.decoded}")
    return "\n".join(lines)


def _format_sarif(reports: list[Report]) -> str:
    rule_defs = {}
    for r in RULES:
        rule_defs[r.rule_id] = {
            "id": r.rule_id,
            "name": r.category,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.detail},
        }
    results = []
    for rep in reports:
        for f in rep.findings:
            if f.rule_id not in rule_defs:
                rule_defs[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.category,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.detail or f.title},
                }
            loc: dict = {"artifactLocation": {"uri": f.source}}
            if f.line:
                loc["region"] = {"startLine": f.line}
                if f.column:
                    loc["region"]["startColumn"] = f.column
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [{"physicalLocation": loc}],
                }
            )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pony",
                        "version": __version__,
                        "informationUri": "https://github.com/sujith-himself/pony",
                        "rules": list(rule_defs.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pony",
        description="Zero-dependency prompt-injection scanner for files, directories, HTML, URLs, and stdin.",
    )
    p.add_argument(
        "targets",
        nargs="*",
        help="File(s), directory(ies), URL(s), or '-' for stdin (default: stdin if piped).",
    )
    p.add_argument(
        "-f", "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    p.add_argument(
        "--fail-on",
        default="medium",
        help="Exit non-zero (1) if any finding meets or exceeds this severity (info|low|medium|high|critical|none).",
    )
    p.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="ID",
        help="Ignore a rule ID (repeatable, e.g. --ignore-rule UNI004).",
    )
    p.add_argument(
        "--all-files",
        action="store_true",
        help="Scan all non-binary files in directories instead of known text/doc extensions.",
    )
    p.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow scanning loopback/private IP URLs (disabled by default for SSRF protection).",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="HTTP timeout in seconds when scanning URLs (default: 10).",
    )
    p.add_argument(
        "--strip",
        action="store_true",
        help="Sanitize input (remove invisible unicode, bidi controls, tag chars, hidden HTML/comments) and print to stdout.",
    )
    p.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Hide clean targets in text output.",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in text output.",
    )
    p.add_argument(
        "-v", "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    targets = list(args.targets)
    if not targets:
        if not sys.stdin.isatty():
            targets = ["-"]
        else:
            parser.print_help()
            return 2

    if args.strip:
        if len(targets) != 1:
            print("pony: --strip accepts a single file or stdin", file=sys.stderr)
            return 2
        t = targets[0]
        if t == "-":
            raw = sys.stdin.read()
        else:
            try:
                with open(t, "r", encoding="utf-8", errors="replace") as f:
                    raw = f.read()
            except OSError as exc:
                print(f"pony: {exc}", file=sys.stderr)
                return 2
        sys.stdout.write(sanitize_text(raw))
        return 0

    fail_threshold: Severity | None = None
    if args.fail_on.lower() != "none":
        try:
            fail_threshold = Severity.from_str(args.fail_on)
        except ValueError as exc:
            print(f"pony: {exc}", file=sys.stderr)
            return 2

    reports: list[Report] = []
    for target in targets:
        if target == "-":
            data = sys.stdin.read()
            reports.append(scan_text(data, "<stdin>", ignore_rules=args.ignore_rule))
        elif target.startswith(("http://", "https://")):
            reports.append(
                scan_url(
                    target,
                    timeout=args.timeout,
                    allow_private=args.allow_private,
                    ignore_rules=args.ignore_rule,
                )
            )
        else:
            reports.extend(
                scan_path(target, ignore_rules=args.ignore_rule, all_files=args.all_files)
            )

    if args.format == "json":
        payload = reports[0].to_dict() if len(reports) == 1 else {"reports": [r.to_dict() for r in reports]}
        print(json.dumps(payload, indent=2))
    elif args.format == "sarif":
        print(_format_sarif(reports))
    else:
        use_color = _USE_COLOR and not args.no_color
        output = _format_text(reports, quiet=args.quiet, color=use_color)
        if output:
            print(output)

    has_error = any(r.error for r in reports)
    if fail_threshold is not None:
        triggered = any(
            (r.max_severity is not None and r.max_severity >= fail_threshold)
            for r in reports
        )
        if triggered:
            return 1

    return 2 if has_error and not any(r.findings for r in reports) else 0
