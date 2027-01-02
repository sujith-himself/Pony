from enum import IntEnum
from dataclasses import dataclass, field, asdict
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        key = value.strip().upper()
        try:
            return cls[key]
        except KeyError as exc:
            valid = ", ".join(s.label for s in cls)
            raise ValueError(f"Unknown severity {value!r}; expected one of: {valid}") from exc


SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.INFO: 2,
    Severity.LOW: 6,
    Severity.MEDIUM: 15,
    Severity.HIGH: 28,
    Severity.CRITICAL: 45,
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: Severity
    title: str
    evidence: str
    source: str
    line: int | None = None
    column: int | None = None
    detail: str = ""
    decoded: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        out["severity"] = self.severity.label
        if out["decoded"] is None:
            del out["decoded"]
        if not out["detail"]:
            del out["detail"]
        return out


@dataclass
class Report:
    target: str
    findings: list[Finding] = field(default_factory=list)
    bytes_scanned: int = 0
    error: str | None = None

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    @property
    def score(self) -> int:
        if not self.findings:
            return 0
        raw = 0
        seen_rules: dict[str, int] = {}
        for f in self.findings:
            count = seen_rules.get(f.rule_id, 0)
            seen_rules[f.rule_id] = count + 1
            # Diminishing weight for repeated hits of the same rule in one document.
            weight = SEVERITY_WEIGHTS[f.severity]
            raw += weight if count == 0 else max(1, weight // 4)
        return min(100, raw)

    @property
    def verdict(self) -> str:
        s = self.score
        if s == 0:
            return "clean"
        if s < 20:
            return "low"
        if s < 45:
            return "suspicious"
        if s < 75:
            return "high"
        return "critical"

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "target": self.target,
            "score": self.score,
            "verdict": self.verdict,
            "bytes_scanned": self.bytes_scanned,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }
        if self.error:
            data["error"] = self.error
        return data
