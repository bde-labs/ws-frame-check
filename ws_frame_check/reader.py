"""Read saved input as bytes: raw, escaped text, or hex."""

import os
from typing import Any, Callable, Optional

from .findings import show

MAX_INPUT_BYTES = 1048576
MAX_HEAD_BYTES = 65536

SIMPLE_ESCAPES = {ord("r"): 13, ord("n"): 10, ord("t"): 9, ord("\\"): 92}
HEX_DIGITS = b"0123456789abcdefABCDEF"
HEX_SPACE = b" \t\r\n"


class InputError(Exception):
    """The input cannot be read or decoded (exit code 2)."""


def read_file(path: str, limit: int, opener: Optional[Callable[..., Any]] = None) -> bytes:
    """Read at most `limit` bytes from `path`; larger files are an InputError."""
    open_file = opener if opener is not None else open
    name = show(os.fsencode(path))
    try:
        with open_file(path, "rb") as handle:
            data = handle.read(limit + 1)
    except (OSError, ValueError) as exc:
        raise InputError("cannot read %s: %s" % (name, type(exc).__name__))
    if len(data) > limit:
        raise InputError("%s is larger than %d bytes" % (name, limit))
    return bytes(data)


def decode_escaped(data: bytes) -> bytes:
    """Turn escaped text into bytes.

    Literal CR and LF bytes only lay out the file and are dropped. Other
    bytes must be printable ASCII (0x20 to 0x7E). A backslash starts one of
    \\r, \\n, \\t, \\\\ or \\xNN (two hex digits). Anything else is an InputError.
    """
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        byte = data[i]
        if byte in (10, 13):
            i += 1
            continue
        if byte < 0x20 or byte > 0x7E:
            raise InputError("escaped input: byte 0x%02x at offset %d is not printable ASCII" % (byte, i))
        if byte != 0x5C:
            out.append(byte)
            i += 1
            continue
        if i + 1 >= n:
            raise InputError("escaped input: backslash at end of input (offset %d)" % i)
        nxt = data[i + 1]
        if nxt in SIMPLE_ESCAPES:
            out.append(SIMPLE_ESCAPES[nxt])
            i += 2
            continue
        if nxt == ord("x"):
            digits = data[i + 2 : i + 4]
            if len(digits) == 2 and all(d in HEX_DIGITS for d in digits):
                out.append(int(digits.decode("ascii"), 16))
                i += 4
                continue
            raise InputError("escaped input: \\x at offset %d needs two hex digits" % i)
        raise InputError("escaped input: unknown escape at offset %d" % i)
    return bytes(out)


def decode_hex(data: bytes) -> bytes:
    """Turn hex text into bytes. SP, HTAB, CR and LF are ignored."""
    digits = bytearray()
    for i, byte in enumerate(data):
        if byte in HEX_SPACE:
            continue
        if byte not in HEX_DIGITS:
            raise InputError("hex input: byte 0x%02x at offset %d is not a hex digit" % (byte, i))
        digits.append(byte)
    if len(digits) % 2:
        raise InputError("hex input: odd number of hex digits (%d)" % len(digits))
    return bytes.fromhex(digits.decode("ascii"))
