"""RFC 6455 frame parsing and stream rules (Sections 5.1 to 5.7, 7.4)."""

from typing import Dict, List, NamedTuple, Optional, Tuple

from .findings import Collector, Finding
from .reader import InputError

MAX_FRAMES = 10000
OPCODE_NAMES = {0: "continuation", 1: "text", 2: "binary", 8: "close", 9: "ping", 10: "pong"}
CONTROL = (8, 9, 10)
FORBIDDEN_CLOSE = (1005, 1006, 1015)


class Frame(NamedTuple):
    index: int
    offset: int
    fin: bool
    rsv: Tuple[int, int, int]
    opcode: int
    masked: bool
    mask_key: Optional[bytes]
    length: int
    header_length: int
    payload: bytes
    in_text: bool

    @property
    def truncated(self) -> bool:
        return len(self.payload) < self.length


class StreamResult(NamedTuple):
    frames: List[Frame]
    findings: List[Finding]
    errors: int
    warnings: int
    infos: int


def opcode_name(opcode: int) -> str:
    return OPCODE_NAMES.get(opcode, "reserved")


def unmask(payload: bytes, key: bytes) -> bytes:
    """Section 5.3: octet i XOR masking-key octet (i mod 4)."""
    if not payload:
        return b""
    size = len(payload)
    stream = (key * (size // 4 + 1))[:size]
    value = int.from_bytes(payload, "big") ^ int.from_bytes(stream, "big")
    return value.to_bytes(size, "big")


def close_code_finding(code: int) -> Optional[Tuple[str, str, str]]:
    """Section 7.4: (severity, finding code, message) for one Close status code."""
    if code < 1000:
        return ("error", "close-code-unused", "close code %d is in 0-999, which is not used" % code)
    if code in FORBIDDEN_CLOSE:
        return ("error", "close-code-forbidden", "close code %d MUST NOT be sent in a Close frame" % code)
    if code == 1004:
        return ("warning", "close-code-reserved", "close code 1004 is reserved")
    if code <= 1011:
        return None
    if code <= 2999:
        return (
            "info",
            "close-code-unassigned",
            "close code %d is not defined in RFC 6455 (not checked against the IANA registry)" % code,
        )
    if code <= 3999:
        return ("info", "close-code-library", "close code %d is in 3000-3999 (libraries, frameworks, applications)" % code)
    if code <= 4999:
        return ("info", "close-code-private", "close code %d is in 4000-4999 (private use)" % code)
    return ("error", "close-code-out-of-range", "close code %d is above 4999; RFC 6455 defines no such range" % code)


def utf8_error(data: bytes) -> Optional[int]:
    """Offset of the first byte that is not valid UTF-8, or None (strict decoder)."""
    try:
        data.decode("utf-8")
    except UnicodeDecodeError as exc:
        return exc.start
    return None


class _Stream:
    def __init__(self, sender: str, allow_rsv: bool) -> None:
        self.sender = sender
        self.allow_rsv = allow_rsv
        self.sink = Collector()
        self.open_kind: Optional[int] = None
        self.open_first = 0
        self.open_checked = True
        self.parts: List[bytes] = []
        self.closed_at = 0
        self.keys: Dict[bytes, int] = {}

    def header_rules(self, frame: Frame, where: str) -> None:
        sink = self.sink
        if any(frame.rsv) and not self.allow_rsv:
            bits = "".join(str(bit) for bit in frame.rsv)
            sink.add("error", "rsv-set", where, "RSV bits %s set with no extension (use --allow-rsv if one was negotiated)" % bits)
        if self.sender == "client" and not frame.masked:
            sink.add("error", "unmasked-client-frame", where, "a client frame must be masked (Section 5.1)")
        if self.sender == "server" and frame.masked:
            sink.add("error", "masked-server-frame", where, "a server frame must not be masked (Section 5.1)")
        if frame.mask_key is not None:
            first = self.keys.get(frame.mask_key)
            if first is None:
                self.keys[frame.mask_key] = frame.index
            else:
                sink.add(
                    "warning",
                    "repeated-mask-key",
                    where,
                    "same masking key as frame %d; Section 5.3 asks for a fresh unpredictable key per frame (one stream cannot show whether keys are random)"
                    % first,
                )
        if frame.opcode not in OPCODE_NAMES:
            sink.add("error", "reserved-opcode", where, "opcode %d is reserved" % frame.opcode)

    def stream_rules(self, frame: Frame, where: str) -> None:
        sink = self.sink
        opcode = frame.opcode
        if opcode not in OPCODE_NAMES:
            return
        if self.closed_at and opcode not in CONTROL:
            sink.add("error", "data-after-close", where, "data frame after the Close frame %d" % self.closed_at)
        if opcode in CONTROL:
            if frame.length > 125:
                sink.add("error", "control-too-long", where, "control frame payload is %d bytes; at most 125" % frame.length)
            if not frame.fin:
                sink.add("error", "control-fragmented", where, "control frame with FIN=0; control frames are never fragmented")
            if opcode == 8:
                self.close_rules(frame, where)
            return
        if opcode == 0:
            if self.open_kind is None:
                sink.add("error", "orphan-continuation", where, "continuation frame with no open message")
                return
            self.parts.append(frame.payload)
        else:
            if self.open_kind is not None:
                sink.add(
                    "error",
                    "interleaved-message",
                    where,
                    "new %s message while the message from frame %d is not finished" % (opcode_name(opcode), self.open_first),
                )
            self.open_kind = opcode
            self.open_first = frame.index
            self.open_checked = not (any(frame.rsv) and self.allow_rsv)
            self.parts = [frame.payload]
        if frame.fin:
            self.finish(frame.index, where)

    def finish(self, last: int, where: str) -> None:
        if self.open_kind == 1:
            if not self.open_checked:
                self.sink.add("info", "text-not-checked", where, "text message with RSV bits set; UTF-8 is not checked")
            else:
                bad = utf8_error(b"".join(self.parts))
                if bad is not None:
                    self.sink.add(
                        "error",
                        "text-not-utf8",
                        where,
                        "text message from frame %d to frame %d is not valid UTF-8 at message byte %d"
                        % (self.open_first, last, bad),
                    )
        self.open_kind = None
        self.parts = []

    def close_rules(self, frame: Frame, where: str) -> None:
        if not self.closed_at:
            self.closed_at = frame.index
        body = frame.payload
        if len(body) == 1:
            self.sink.add("error", "close-body-one-byte", where, "a Close body is empty or starts with a 2-byte status code")
            return
        if len(body) < 2:
            return
        found = close_code_finding(int.from_bytes(body[:2], "big"))
        if found is not None:
            self.sink.add(found[0], found[1], where, found[2])
        bad = utf8_error(body[2:])
        if bad is not None:
            self.sink.add("error", "close-reason-not-utf8", where, "Close reason is not valid UTF-8 at reason byte %d" % bad)

    def truncated(self, where: str, missing: int, at_least: bool) -> None:
        """The frame needs `missing` more bytes; `at_least` when its payload length is not known yet."""
        how = "at least %d" % missing if at_least else "%d" % missing
        self.sink.add("error", "truncated-frame", where, "input ends %s bytes before this frame ends" % how)


def parse_frames(data: bytes, sender: str, allow_rsv: bool = False) -> StreamResult:
    """Parse one direction of a frame stream and apply every rule."""
    if sender not in ("client", "server"):
        raise ValueError("sender must be client or server")
    state = _Stream(sender, allow_rsv)
    frames: List[Frame] = []
    pos = 0
    size = len(data)
    while pos < size:
        index = len(frames) + 1
        if index > MAX_FRAMES:
            raise InputError("more than %d frames" % MAX_FRAMES)
        where = "frame %d at offset %d" % (index, pos)
        available = size - pos
        if available < 2:
            state.truncated(where, 2 - available, True)
            break
        first, second = data[pos], data[pos + 1]
        masked = bool(second & 0x80)
        short = second & 0x7F
        extra = 2 if short == 126 else 8 if short == 127 else 0
        header = 2 + extra + (4 if masked else 0)
        if available < 2 + extra:
            state.truncated(where, header - available, True)
            break
        length = int.from_bytes(data[pos + 2 : pos + 2 + extra], "big") if extra else short
        if extra == 8 and length >> 63:
            state.sink.add("error", "length-top-bit", where, "64-bit length has its top bit set; parsing stops here")
            break
        if (extra == 2 and length < 126) or (extra == 8 and length < 65536):
            state.sink.add("error", "non-minimal-length", where, "length %d uses the %d-bit form; the minimal form is required" % (length, extra * 8))
        if available < header:
            state.truncated(where, header + length - available, False)
            break
        mask_key = data[pos + 2 + extra : pos + header] if masked else None
        body = data[pos + header : pos + header + length]
        if mask_key is not None:
            body = unmask(body, mask_key)
        opcode = first & 0x0F
        frame = Frame(
            index,
            pos,
            bool(first & 0x80),
            ((first >> 6) & 1, (first >> 5) & 1, (first >> 4) & 1),
            opcode,
            masked,
            mask_key,
            length,
            header,
            body,
            opcode == 1 or (opcode == 0 and state.open_kind == 1),
        )
        frames.append(frame)
        state.header_rules(frame, where)
        if frame.truncated:
            state.truncated(where, length - len(body), False)
            break
        state.stream_rules(frame, where)
        pos += header + length
    if state.open_kind is not None:
        state.sink.add("info", "message-unfinished", "end", "the stream ends inside the message from frame %d" % state.open_first)
    sink = state.sink
    return StreamResult(frames, sink.findings(), sink.total("error"), sink.total("warning"), sink.total("info"))
