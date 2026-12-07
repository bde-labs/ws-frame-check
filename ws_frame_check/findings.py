"""Finding records, a per-code cap, and safe display of bytes."""

from typing import Dict, List, NamedTuple, Tuple

SEVERITIES = ("error", "warning", "info")
CAP_PER_CODE = 20


class Finding(NamedTuple):
    severity: str
    code: str
    where: str
    message: str


def escape(data: bytes) -> str:
    """Bytes 0x20 to 0x7E stay as they are, except that a backslash or a
    double quote gets a backslash in front. Every other byte becomes \\xNN,
    so one finding never splits across lines and output stays ASCII."""
    parts: List[str] = []
    for byte in data:
        if byte in (0x22, 0x5C):
            parts.append("\\" + chr(byte))
        elif 0x20 <= byte <= 0x7E:
            parts.append(chr(byte))
        else:
            parts.append("\\x%02x" % byte)
    return "".join(parts)


def show(data: bytes, limit: int = 64) -> str:
    """Quote escape(data) for output; only the first `limit` bytes are shown, the rest are counted."""
    text = '"' + escape(data[:limit]) + '"'
    if len(data) > limit:
        text += "...(+%d bytes)" % (len(data) - limit)
    return text


class Collector:
    """Keeps findings, at most CAP_PER_CODE for each severity and code."""

    def __init__(self) -> None:
        self._kept: List[Finding] = []
        self._counts: Dict[Tuple[str, str], int] = {}

    def add(self, severity: str, code: str, where: str, message: str) -> None:
        if severity not in SEVERITIES:
            raise ValueError("unknown severity")
        key = (severity, code)
        count = self._counts.get(key, 0) + 1
        self._counts[key] = count
        if count <= CAP_PER_CODE:
            self._kept.append(Finding(severity, code, where, message))

    def total(self, severity: str) -> int:
        """Count every finding of one severity, shown or not."""
        return sum(n for (sev, _), n in self._counts.items() if sev == severity)

    def findings(self) -> List[Finding]:
        """Errors first, then warnings, then info; insertion order inside each."""
        out = list(self._kept)
        for (severity, code), count in self._counts.items():
            if count > CAP_PER_CODE:
                out.append(
                    Finding(
                        "info",
                        "more-findings",
                        "-",
                        "%d more %s %s findings not shown" % (count - CAP_PER_CODE, severity, code),
                    )
                )
        rank = {severity: i for i, severity in enumerate(SEVERITIES)}
        return sorted(out, key=lambda finding: rank[finding.severity])
