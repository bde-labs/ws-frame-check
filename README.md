# ws-frame-check

Check a saved WebSocket handshake and frame stream against RFC 6455, so a bad accept key, an unmasked client frame or a forbidden close code shows up before you blame the network.

[![Checks](https://github.com/bde-labs/ws-frame-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/ws-frame-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

`ws-frame-check` reads bytes you saved earlier: one opening handshake (the client request and the server response) or one stream of frames sent in one direction.
It recomputes `Sec-WebSocket-Accept`, checks the key spelling, and parses every frame header, mask, fragment, control frame and Close code by hand.
It imports no WebSocket library and never opens a network connection.

## Quickstart (30 seconds)

```sh
uvx --from git+https://github.com/bde-labs/ws-frame-check ws-frame-check frames --hex --from server samples/server-rfc.hex
pipx install git+https://github.com/bde-labs/ws-frame-check
python3 -B -m ws_frame_check handshake --escaped samples/rfc-request.txt samples/rfc-response.txt
```

Input forms:

- Raw bytes (the default).
- `--escaped`: printable ASCII text where `\r`, `\n`, `\t`, `\\` and `\xNN` are escapes. The file's own CR and LF bytes are dropped, so each header line can sit on its own line.
- `--hex` (`frames` only): hex digits; spaces, tabs and line ends are ignored.

## Examples

The RFC 6455 Section 1.3 handshake passes:

```console
$ python3 -B -m ws_frame_check handshake --escaped samples/rfc-request.txt samples/rfc-response.txt
request: 7 field lines
response: 4 field lines
key: "dGhlIHNhbXBsZSBub25jZQ=="
expected accept: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
summary: errors=0 warnings=0 info=0
```

`samples/bad-request.txt` uses the key printed in RFC 6455 Section 4.1, and `samples/bad-response.txt` drops `upgrade` from `Connection` and reuses the Section 1.3 accept value:

```console
$ python3 -B -m ws_frame_check handshake --escaped samples/bad-request.txt samples/bad-response.txt
request: 6 field lines
response: 3 field lines
key: "AQIDBAUGBwgJCgsMDQ4PEC=="
expected accept: "OfS0wDaT5NoxF2gqm7Zj2YtetzM="
error bad-connection response: Connection must list the upgrade token (ASCII case-insensitive)
error accept-mismatch response: expected "OfS0wDaT5NoxF2gqm7Zj2YtetzM=", found "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
warning non-canonical-key request: Sec-WebSocket-Key "AQIDBAUGBwgJCgsMDQ4PEC==" decodes to 16 bytes but is not canonical (RFC 4648 Section 3.5); the canonical spelling is "AQIDBAUGBwgJCgsMDQ4PEA==" (Verified erratum 3150)
summary: errors=2 warnings=1 info=0
```

The RFC prints the example key `AQIDBAUGBwgJCgsMDQ4PEC==`. It decodes to the bytes 1 to 16, but its pad bits are not zero; the canonical spelling is `AQIDBAUGBwgJCgsMDQ4PEA==` (Verified erratum 3150). A 16-byte key always ends in `A==`, `Q==`, `g==` or `w==`, so any other ending points at a broken key generator.

Server frames built from the RFC 6455 Section 5.7 examples, with a ping between two fragments:

```console
$ python3 -B -m ws_frame_check frames --hex --from server samples/server-rfc.hex
frame 1 at offset 0: FIN=1 RSV=000 opcode=1 (text) MASK=0 length=5 payload=48656c6c6f text="Hello"
frame 2 at offset 7: FIN=0 RSV=000 opcode=1 (text) MASK=0 length=3 payload=48656c text="Hel"
frame 3 at offset 12: FIN=1 RSV=000 opcode=9 (ping) MASK=0 length=5 payload=48656c6c6f
frame 4 at offset 19: FIN=1 RSV=000 opcode=0 (continuation) MASK=0 length=2 payload=6c6f text="lo"
frame 5 at offset 23: FIN=1 RSV=000 opcode=8 (close) MASK=0 length=2 payload=03e8 close=1000 reason=""
frames: 5
summary: errors=0 warnings=0 info=0
```

The two masked Section 5.7 client frames use the same masking key:

```console
$ python3 -B -m ws_frame_check frames --hex --from client samples/client-rfc.hex
frame 1 at offset 0: FIN=1 RSV=000 opcode=1 (text) MASK=1 key=37fa213d length=5 payload=48656c6c6f text="Hello"
frame 2 at offset 11: FIN=1 RSV=000 opcode=10 (pong) MASK=1 key=37fa213d length=5 payload=48656c6c6f
warning repeated-mask-key frame 2 at offset 11: same masking key as frame 1; Section 5.3 asks for a fresh unpredictable key per frame (one stream cannot show whether keys are random)
frames: 2
summary: errors=0 warnings=1 info=0
```

Made-up server frames that break six rules:

```console
$ python3 -B -m ws_frame_check frames --hex --from server samples/server-bad.hex
frame 1 at offset 0: FIN=1 RSV=000 opcode=1 (text) MASK=0 length=5 payload=48656c6c6f text="Hello"
frame 2 at offset 9: FIN=1 RSV=000 opcode=3 (reserved) MASK=0 length=0 payload=-
frame 3 at offset 11: FIN=1 RSV=000 opcode=1 (text) MASK=0 length=2 payload=c328 text="\xc3("
frame 4 at offset 15: FIN=1 RSV=000 opcode=0 (continuation) MASK=0 length=1 payload=21
frame 5 at offset 18: FIN=1 RSV=000 opcode=8 (close) MASK=0 length=2 payload=03ed close=1005 reason=""
frame 6 at offset 22: FIN=1 RSV=000 opcode=1 (text) MASK=0 length=1 payload=21 text="!"
error non-minimal-length frame 1 at offset 0: length 5 uses the 16-bit form; the minimal form is required
error reserved-opcode frame 2 at offset 9: opcode 3 is reserved
error text-not-utf8 frame 3 at offset 11: text message from frame 3 to frame 3 is not valid UTF-8 at message byte 0
error orphan-continuation frame 4 at offset 15: continuation frame with no open message
error close-code-forbidden frame 5 at offset 18: close code 1005 MUST NOT be sent in a Close frame
error data-after-close frame 6 at offset 22: data frame after the Close frame 5
frames: 6
summary: errors=6 warnings=0 info=0
```

Add `--json` to any command for one JSON object with the same findings.
Exit codes: `0` no error-level finding, `1` at least one error-level finding, `2` usage or input error.

## What it checks

Handshake (`handshake REQUEST RESPONSE`), RFC 6455 Sections 1.3, 4.1 and 4.2.2:

| Code | Severity | Rule |
|---|---|---|
| `accept-mismatch` | error | `Sec-WebSocket-Accept` is not base64(SHA-1(key text + `258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)); outer spaces and tabs are ignored |
| `bad-key` | error | `Sec-WebSocket-Key` is not 22 base64 characters followed by `==` |
| `non-canonical-key` | warning | the key decodes to 16 bytes but its pad bits are not zero (Verified erratum 3150); the canonical spelling is shown |
| `bad-method`, `bad-http-version`, `bad-request-line` | error | the request line is not `GET target HTTP/1.1` (or a later version) |
| `bad-websocket-version` | error | `Sec-WebSocket-Version` is not `13` |
| `bad-upgrade` | error | request `Upgrade` lacks `websocket`; response `Upgrade` is not exactly `websocket` |
| `bad-connection` | error | `Connection` does not list `upgrade` |
| `missing-field`, `repeated-field` | error | `Host`, `Upgrade`, `Connection`, `Sec-WebSocket-Key`, `Sec-WebSocket-Version` or `Sec-WebSocket-Accept` is absent, or a single-use field appears twice |
| `not-101`, `bad-status-line` | error | the response is not `HTTP/1.1 101` |
| `bad-field-line`, `empty-message` | error | a field line is folded, has no colon, or its name is not a token |
| `bare-lf`, `head-not-terminated` | warning | a line ends in LF alone, or no empty line ends the head |
| `extensions-repeated` | info | several `Sec-WebSocket-Extensions` lines in a response are allowed (Verified erratum 3433) |
| `bytes-after-head`, `accept-not-checked` | info | bytes after the empty line are not read; no single key to check the accept value against |

Frames (`frames FILE --from client|server`), RFC 6455 Sections 5.1 to 5.7 and 7.4:

| Code | Severity | Rule |
|---|---|---|
| `unmasked-client-frame`, `masked-server-frame` | error | client frames are masked, server frames are not |
| `non-minimal-length` | error | a 16-bit length below 126 or a 64-bit length below 65536 |
| `length-top-bit` | error | the 64-bit length has its top bit set; parsing stops |
| `truncated-frame` | error | the input ends early; the number of missing bytes is shown ("at least N" while the payload length itself is cut off) and no next frame is guessed |
| `rsv-set` | error | RSV1, RSV2 or RSV3 is set (allowed with `--allow-rsv`) |
| `reserved-opcode` | error | opcode 3 to 7 or 11 to 15 |
| `control-too-long`, `control-fragmented` | error | a Close, Ping or Pong frame with more than 125 payload bytes or FIN=0 |
| `orphan-continuation`, `interleaved-message` | error | a continuation frame with no open message, or a new message while one is open |
| `text-not-utf8`, `close-reason-not-utf8` | error | a reassembled text message or a Close reason is not valid UTF-8 (strict decoder) |
| `close-body-one-byte` | error | a Close body of exactly one byte |
| `close-code-forbidden`, `close-code-unused`, `close-code-out-of-range` | error | Close code 1005, 1006 or 1015; 0 to 999; 5000 or above |
| `data-after-close` | error | a text, binary or continuation frame after a Close frame |
| `close-code-reserved` | warning | Close code 1004 |
| `repeated-mask-key` | warning | two frames share a masking key (Section 5.3 asks for a fresh key per frame; one stream cannot show whether keys are random) |
| `close-code-unassigned`, `close-code-library`, `close-code-private` | info | 1012 to 1014 and 1016 to 2999 (not checked against the IANA registry); 3000 to 3999; 4000 to 4999 |
| `message-unfinished`, `text-not-checked`, `more-findings` | info | the stream ends inside a message; a text message with RSV bits under `--allow-rsv` is not UTF-8 checked; more than 20 findings with one code |

Limits: a handshake file is at most 65,536 bytes, a frame file at most 1,048,576 bytes, and a stream at most 10,000 frames. A larger input exits with code 2.
Payloads print as hex (first 32 bytes) and, inside text messages, as quoted text in which any byte outside 0x20 to 0x7E is shown as `\xNN`.

## Privacy

A saved handshake can hold session cookies or bearer tokens. Do not paste a real one into any tool you do not control.
This tool prints no header values except `Sec-WebSocket-Key`, `Sec-WebSocket-Accept` and `Sec-WebSocket-Version`. From the start line it prints only an `HTTP/d.d` version and the 3-digit status code, never the method, the target or the reason phrase.
Frame payloads are printed, so do not share the output of a real stream.

## Scope and non-goals

- One handshake, or one direction of one frame stream, per run. It does not join the two.
- Not covered: extensions and what their RSV bits mean (RFC 7692 permessage-deflate), subprotocol negotiation, HTTP/2 bootstrapping (RFC 8441), TLS, `Origin` and `Host` policy, timing and ping rates.
- It cannot tell whether masking keys or handshake keys are random; it only sees one capture.
- It checks the Verified errata 3150 and 3433. Held and reported errata are not applied.
- It never opens a network connection and never judges a live server.

## Development

```sh
bash check
```

`check` runs every test with `python3 -B`, offline, with the standard library only, and writes no files.

## Contributing

Issues, new sample captures (made up, never real traffic) and pull requests are welcome.
A good report includes the command, the input in `--hex` or `--escaped` form, what the tool printed, and the RFC 6455 section you expected it to follow.

Questions and ideas are welcome in [Discussions](https://github.com/bde-labs/ws-frame-check/discussions). Report bugs in [Issues](https://github.com/bde-labs/ws-frame-check/issues).
