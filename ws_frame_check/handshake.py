"""RFC 6455 opening handshake checks (Sections 1.3, 4.1, 4.2.2).

Only the values of Sec-WebSocket-Key, Sec-WebSocket-Accept and
Sec-WebSocket-Version, the method, the HTTP version and the status code are
ever printed. Other values (Host, the request target, Cookie,
Authorization and so on) never reach the output.
"""

import base64
import hashlib
from typing import List, NamedTuple, Optional, Tuple

from .findings import Collector, Finding, show

GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TCHAR = frozenset(b"!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
B64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
CANONICAL_LAST = b"AQgw"


class Head(NamedTuple):
    start_line: bytes
    fields: List[Tuple[bytes, bytes]]


class HandshakeResult(NamedTuple):
    request_fields: int
    response_fields: int
    key: Optional[bytes]
    expected_accept: Optional[bytes]
    findings: List[Finding]
    errors: int
    warnings: int
    infos: int


def accept_for(key: bytes) -> bytes:
    """Section 4.2.2: base64 of SHA-1 of the key text plus the GUID."""
    return base64.b64encode(hashlib.sha1(key + GUID).digest())


def check_key(key: bytes, sink: Collector) -> None:
    """Section 4.1 step 7: base64 of exactly 16 bytes, in canonical spelling."""
    where = "request"
    if len(key) != 24 or key[22:] != b"==" or any(c not in B64_ALPHABET for c in key[:22]):
        sink.add(
            "error",
            "bad-key",
            where,
            "Sec-WebSocket-Key %s is not base64 of 16 bytes (24 characters: 22 base64 characters, then ==)"
            % show(key),
        )
        return
    if key[21] not in CANONICAL_LAST:
        canonical = base64.b64encode(base64.b64decode(key))
        sink.add(
            "warning",
            "non-canonical-key",
            where,
            "Sec-WebSocket-Key %s decodes to 16 bytes but is not canonical (RFC 4648 Section 3.5); the canonical spelling is %s (Verified erratum 3150)"
            % (show(key), show(canonical)),
        )


def split_head(data: bytes, label: str, sink: Collector) -> Optional[Head]:
    """Split one saved message into its start line and field lines."""
    lines: List[bytes] = []
    pos = 0
    ended = False
    bare_lf = False
    while pos < len(data):
        newline = data.find(b"\n", pos)
        if newline < 0:
            lines.append(data[pos:])
            pos = len(data)
            break
        line = data[pos:newline]
        pos = newline + 1
        if line.endswith(b"\r"):
            line = line[:-1]
        else:
            bare_lf = True
        if line == b"":
            ended = True
            break
        lines.append(line)
    if not lines:
        sink.add("error", "empty-message", label, "no start line")
        return None
    if bare_lf:
        sink.add("warning", "bare-lf", label, "a line ends in LF without CR (HTTP/1.1 uses CRLF)")
    if not ended:
        sink.add("warning", "head-not-terminated", label, "no empty line ends the field lines")
    elif pos < len(data):
        sink.add("info", "bytes-after-head", label, "%d bytes after the empty line are not read" % (len(data) - pos))
    fields: List[Tuple[bytes, bytes]] = []
    for number, line in enumerate(lines[1:], start=2):
        where = "%s line %d" % (label, number)
        if line[:1] in (b" ", b"\t"):
            sink.add("error", "bad-field-line", where, "line folding (obs-fold) is not allowed")
            continue
        colon = line.find(b":")
        name = line[:colon] if colon > 0 else b""
        if colon <= 0 or any(c not in TCHAR for c in name):
            sink.add("error", "bad-field-line", where, "not a field line: the name must be a token followed by a colon")
            continue
        fields.append((name.lower(), line[colon + 1 :].strip(b" \t")))
    return Head(lines[0], fields)


def values(head: Head, name: bytes) -> List[bytes]:
    return [value for field, value in head.fields if field == name]


def tokens(head: Head, name: bytes) -> List[bytes]:
    out: List[bytes] = []
    for value in values(head, name):
        out.extend(item.strip(b" \t").lower() for item in value.split(b","))
    return [item for item in out if item]


def check_version(version: bytes, label: str, sink: Collector) -> None:
    """Print the version only when it has the HTTP/d.d shape, so no other text leaks."""
    shaped = len(version) == 8 and version[:5] == b"HTTP/" and version[6:7] == b"."
    shaped = shaped and version[5:6].isdigit() and version[7:8].isdigit()
    if not shaped:
        sink.add("error", "bad-http-version", label, "the version is not HTTP/x.y; at least HTTP/1.1 is needed")
    elif (version[5], version[7]) < (ord("1"), ord("1")):
        sink.add("error", "bad-http-version", label, "HTTP version %s; at least HTTP/1.1 is needed" % version.decode("ascii"))


def one_value(head: Head, name: bytes, label: str, sink: Collector) -> Optional[bytes]:
    found = values(head, name)
    shown = name.decode("ascii")
    if not found:
        sink.add("error", "missing-field", label, "no %s field" % shown)
        return None
    if len(found) > 1:
        sink.add("error", "repeated-field", label, "%s appears %d times; it must appear once" % (shown, len(found)))
        return None
    return found[0]


def check_upgrade_fields(head: Head, label: str, exact: bool, sink: Collector) -> None:
    upgrade = tokens(head, b"upgrade")
    if not values(head, b"upgrade"):
        sink.add("error", "missing-field", label, "no upgrade field")
    elif (exact and upgrade != [b"websocket"]) or (not exact and b"websocket" not in upgrade):
        need = "exactly websocket" if exact else "the websocket keyword"
        sink.add("error", "bad-upgrade", label, "Upgrade must hold %s (ASCII case-insensitive)" % need)
    if not values(head, b"connection"):
        sink.add("error", "missing-field", label, "no connection field")
    elif b"upgrade" not in tokens(head, b"connection"):
        sink.add("error", "bad-connection", label, "Connection must list the upgrade token (ASCII case-insensitive)")


def check_request(data: bytes, sink: Collector) -> Tuple[int, Optional[bytes]]:
    head = split_head(data, "request", sink)
    if head is None:
        return 0, None
    parts = head.start_line.split(b" ")
    if len(parts) != 3 or not all(parts):
        sink.add("error", "bad-request-line", "request line 1", "not METHOD SP TARGET SP VERSION")
    else:
        if parts[0] != b"GET":
            sink.add("error", "bad-method", "request line 1", "the method is not GET (the method is not printed)")
        check_version(parts[2], "request line 1", sink)
    host = values(head, b"host")
    if not host:
        sink.add("error", "missing-field", "request", "no host field")
    elif len(host) > 1:
        sink.add("error", "repeated-field", "request", "host appears %d times; it must appear once" % len(host))
    check_upgrade_fields(head, "request", False, sink)
    version = one_value(head, b"sec-websocket-version", "request", sink)
    if version is not None and version != b"13":
        sink.add("error", "bad-websocket-version", "request", "Sec-WebSocket-Version %s; it must be 13" % show(version, 16))
    key = one_value(head, b"sec-websocket-key", "request", sink)
    if key is not None:
        check_key(key, sink)
    return len(head.fields), key


def check_response(data: bytes, key: Optional[bytes], sink: Collector) -> Tuple[int, Optional[bytes]]:
    head = split_head(data, "response", sink)
    if head is None:
        return 0, None
    line = head.start_line
    ok = len(line) >= 12 and line[8:9] == b" " and line[9:12].isdigit() and line[12:13] in (b"", b" ")
    if not ok:
        sink.add("error", "bad-status-line", "response line 1", "not VERSION SP STATUS-CODE SP REASON")
        return len(head.fields), None
    check_version(line[:8], "response line 1", sink)
    if line[9:12] != b"101":
        sink.add("error", "not-101", "response line 1", "status %s; the handshake needs 101" % line[9:12].decode("ascii"))
        return len(head.fields), None
    check_upgrade_fields(head, "response", True, sink)
    extensions = values(head, b"sec-websocket-extensions")
    if len(extensions) > 1:
        sink.add(
            "info",
            "extensions-repeated",
            "response",
            "%d Sec-WebSocket-Extensions lines are read as one list (allowed by Verified erratum 3433)" % len(extensions),
        )
    accept = one_value(head, b"sec-websocket-accept", "response", sink)
    expected = accept_for(key) if key is not None else None
    if accept is not None and expected is None:
        sink.add("info", "accept-not-checked", "response", "no single Sec-WebSocket-Key in the request")
    elif accept is not None and expected is not None and accept != expected:
        sink.add("error", "accept-mismatch", "response", "expected %s, found %s" % (show(expected), show(accept)))
    return len(head.fields), expected


def check_handshake(request: bytes, response: bytes) -> HandshakeResult:
    sink = Collector()
    request_fields, key = check_request(request, sink)
    response_fields, expected = check_response(response, key, sink)
    if expected is None and key is not None:
        expected = accept_for(key)
    return HandshakeResult(
        request_fields,
        response_fields,
        key,
        expected,
        sink.findings(),
        sink.total("error"),
        sink.total("warning"),
        sink.total("info"),
    )
