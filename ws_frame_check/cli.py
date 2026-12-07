"""Command line: ws-frame-check handshake | frames."""

import argparse
import json
import sys
from typing import Any, Callable, Dict, List, Optional, TextIO

from .findings import Finding, escape, show
from .frames import Frame, StreamResult, opcode_name, parse_frames
from .handshake import HandshakeResult, check_handshake
from .reader import MAX_HEAD_BYTES, MAX_INPUT_BYTES, InputError, decode_escaped, decode_hex, read_file

SHOWN_PAYLOAD = 32


class UsageError(Exception):
    """Bad command line (exit code 2)."""


class HelpRequested(Exception):
    """-h or --help: the help text goes to the injected stdout (exit code 0)."""


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Any:  # type: ignore[override]
        raise UsageError(message)

    def print_help(self, file: Optional[TextIO] = None) -> None:
        raise HelpRequested(self.format_help())


def build_parser() -> Parser:
    parser = Parser(prog="ws-frame-check", description="Offline RFC 6455 WebSocket handshake and frame checker.")
    commands = parser.add_subparsers(dest="command", parser_class=Parser)
    hand = commands.add_parser("handshake", help="check one saved request and response")
    hand.add_argument("request")
    hand.add_argument("response")
    hand.add_argument("--escaped", action="store_true", help="files use \\r \\n \\t \\\\ \\xNN escapes")
    hand.add_argument("--json", action="store_true")
    frames = commands.add_parser("frames", help="check one saved frame stream from one direction")
    frames.add_argument("file")
    frames.add_argument("--from", dest="sender", choices=("client", "server"), required=True)
    form = frames.add_mutually_exclusive_group()
    form.add_argument("--escaped", action="store_true", help="file uses \\r \\n \\t \\\\ \\xNN escapes")
    form.add_argument("--hex", action="store_true", help="file is hex digits; whitespace is ignored")
    frames.add_argument("--allow-rsv", action="store_true", help="an extension was negotiated; RSV bits are allowed")
    frames.add_argument("--json", action="store_true")
    return parser


def finding_line(finding: Finding) -> str:
    return "%s %s %s: %s" % (finding.severity, finding.code, finding.where, finding.message)


def finding_dict(finding: Finding) -> Dict[str, str]:
    return {"severity": finding.severity, "code": finding.code, "where": finding.where, "message": finding.message}


def capped(data: bytes) -> str:
    """escape() of the first SHOWN_PAYLOAD bytes, plus a count of the rest."""
    text = escape(data[:SHOWN_PAYLOAD])
    if len(data) > SHOWN_PAYLOAD:
        text += "...(+%d bytes)" % (len(data) - SHOWN_PAYLOAD)
    return text


def payload_hex(frame: Frame) -> str:
    text = frame.payload[:SHOWN_PAYLOAD].hex()
    if len(frame.payload) > SHOWN_PAYLOAD:
        text += "...(+%d bytes)" % (len(frame.payload) - SHOWN_PAYLOAD)
    return text


def close_code(frame: Frame) -> Optional[int]:
    if frame.opcode == 8 and len(frame.payload) >= 2 and not frame.truncated:
        return int.from_bytes(frame.payload[:2], "big")
    return None


def frame_line(frame: Frame) -> str:
    parts = [
        "frame %d at offset %d:" % (frame.index, frame.offset),
        "FIN=%d" % int(frame.fin),
        "RSV=%s" % "".join(str(bit) for bit in frame.rsv),
        "opcode=%d (%s)" % (frame.opcode, opcode_name(frame.opcode)),
        "MASK=%d" % int(frame.masked),
    ]
    if frame.mask_key is not None:
        parts.append("key=%s" % frame.mask_key.hex())
    parts.append("length=%d" % frame.length)
    if frame.truncated:
        parts.append("present=%d (truncated)" % len(frame.payload))
    parts.append("payload=%s" % (payload_hex(frame) or "-"))
    if frame.in_text:
        parts.append("text=%s" % show(frame.payload, SHOWN_PAYLOAD))
    code = close_code(frame)
    if code is not None:
        parts.append("close=%d" % code)
        parts.append("reason=%s" % show(frame.payload[2:], SHOWN_PAYLOAD))
    return " ".join(parts)


def frame_dict(frame: Frame) -> Dict[str, Any]:
    return {
        "index": frame.index,
        "offset": frame.offset,
        "fin": frame.fin,
        "rsv": list(frame.rsv),
        "opcode": frame.opcode,
        "opcode_name": opcode_name(frame.opcode),
        "masked": frame.masked,
        "mask_key": frame.mask_key.hex() if frame.mask_key is not None else None,
        "length": frame.length,
        "header_length": frame.header_length,
        "present": len(frame.payload),
        "payload_hex": payload_hex(frame),
        "text": capped(frame.payload) if frame.in_text else None,
        "close_code": close_code(frame),
        "close_reason": capped(frame.payload[2:]) if close_code(frame) is not None else None,
    }


def summary(errors: int, warnings: int, infos: int) -> Dict[str, int]:
    return {"errors": errors, "warnings": warnings, "info": infos}


def summary_line(errors: int, warnings: int, infos: int) -> str:
    return "summary: errors=%d warnings=%d info=%d" % (errors, warnings, infos)


def report_handshake(result: HandshakeResult, as_json: bool, out: TextIO) -> None:
    expected = result.expected_accept.decode("ascii") if result.expected_accept is not None else None
    if as_json:
        document = {
            "command": "handshake",
            "request_fields": result.request_fields,
            "response_fields": result.response_fields,
            "key": escape(result.key) if result.key is not None else None,
            "expected_accept": expected,
            "findings": [finding_dict(f) for f in result.findings],
            "summary": summary(result.errors, result.warnings, result.infos),
        }
        out.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
        return
    lines: List[str] = [
        "request: %d field lines" % result.request_fields,
        "response: %d field lines" % result.response_fields,
    ]
    if result.key is not None:
        lines.append("key: %s" % show(result.key))
    if result.expected_accept is not None:
        lines.append("expected accept: %s" % show(result.expected_accept))
    lines.extend(finding_line(f) for f in result.findings)
    lines.append(summary_line(result.errors, result.warnings, result.infos))
    out.write("\n".join(lines) + "\n")


def report_frames(result: StreamResult, sender: str, as_json: bool, out: TextIO) -> None:
    if as_json:
        document = {
            "command": "frames",
            "from": sender,
            "frames": [frame_dict(frame) for frame in result.frames],
            "findings": [finding_dict(f) for f in result.findings],
            "summary": dict(summary(result.errors, result.warnings, result.infos), frames=len(result.frames)),
        }
        out.write(json.dumps(document, indent=2, sort_keys=True) + "\n")
        return
    lines = [frame_line(frame) for frame in result.frames]
    lines.extend(finding_line(f) for f in result.findings)
    lines.append("frames: %d" % len(result.frames))
    lines.append(summary_line(result.errors, result.warnings, result.infos))
    out.write("\n".join(lines) + "\n")


def load(path: str, limit: int, mode: str, opener: Optional[Callable[..., Any]]) -> bytes:
    data = read_file(path, limit, opener)
    if mode == "escaped":
        return decode_escaped(data)
    if mode == "hex":
        return decode_hex(data)
    return data


def run(args: argparse.Namespace, out: TextIO, opener: Optional[Callable[..., Any]]) -> int:
    if args.command == "handshake":
        mode = "escaped" if args.escaped else "raw"
        request = load(args.request, MAX_HEAD_BYTES, mode, opener)
        response = load(args.response, MAX_HEAD_BYTES, mode, opener)
        result = check_handshake(request, response)
        report_handshake(result, args.json, out)
        return 1 if result.errors else 0
    mode = "escaped" if args.escaped else "hex" if args.hex else "raw"
    data = load(args.file, MAX_INPUT_BYTES, mode, opener)
    stream = parse_frames(data, args.sender, args.allow_rsv)
    report_frames(stream, args.sender, args.json, out)
    return 1 if stream.errors else 0


def main(
    argv: Optional[List[str]] = None,
    stdout: Optional[TextIO] = None,
    stderr: Optional[TextIO] = None,
    opener: Optional[Callable[..., Any]] = None,
) -> int:
    out = stdout if stdout is not None else sys.stdout
    err = stderr if stderr is not None else sys.stderr
    try:
        args = build_parser().parse_args(sys.argv[1:] if argv is None else argv)
        if args.command is None:
            raise UsageError("choose a command: handshake or frames")
        return run(args, out, opener)
    except HelpRequested as exc:
        out.write(str(exc))
        return 0
    except UsageError as exc:
        err.write("ws-frame-check: usage error: %s\n" % escape(str(exc).encode("ascii", "backslashreplace")[:200]))
        return 2
    except InputError as exc:
        err.write("ws-frame-check: input error: %s\n" % exc)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
