import unittest

from ws_frame_check.findings import CAP_PER_CODE
from ws_frame_check.frames import MAX_FRAMES, close_code_finding, parse_frames, unmask
from ws_frame_check.reader import InputError

KEY = bytes.fromhex("37fa213d")


def frame(opcode, payload=b"", fin=True, key=None, rsv=0):
    """Build one frame with the minimal length form."""
    first = (0x80 if fin else 0) | (rsv << 4) | opcode
    size = len(payload)
    mask_bit = 0x80 if key is not None else 0
    if size < 126:
        head = bytes([first, mask_bit | size])
    elif size < 65536:
        head = bytes([first, mask_bit | 126]) + size.to_bytes(2, "big")
    else:
        head = bytes([first, mask_bit | 127]) + size.to_bytes(8, "big")
    if key is None:
        return head + payload
    return head + key + unmask(payload, key)


def codes(result):
    return [(f.severity, f.code) for f in result.findings]


class VectorTests(unittest.TestCase):
    def test_rfc_5_7_vectors(self):
        cases = [
            ("81 05 48 65 6c 6c 6f", "server", [(1, True, False, 5, b"Hello")]),
            ("81 85 37 fa 21 3d 7f 9f 4d 51 58", "client", [(1, True, True, 5, b"Hello")]),
            ("01 03 48 65 6c 80 02 6c 6f", "server", [(1, False, False, 3, b"Hel"), (0, True, False, 2, b"lo")]),
            ("89 05 48 65 6c 6c 6f", "server", [(9, True, False, 5, b"Hello")]),
            ("8a 85 37 fa 21 3d 7f 9f 4d 51 58", "client", [(10, True, True, 5, b"Hello")]),
        ]
        for text, sender, expected in cases:
            with self.subTest(text=text):
                result = parse_frames(bytes.fromhex(text), sender)
                self.assertEqual(result.findings, [])
                got = [(f.opcode, f.fin, f.masked, f.length, f.payload) for f in result.frames]
                self.assertEqual(got, expected)
        self.assertEqual(parse_frames(bytes.fromhex("8a 85 37 fa 21 3d 7f 9f 4d 51 58"), "client").frames[0].mask_key, KEY)
        for header, size in (("82 7e 01 00", 256), ("82 7f 00 00 00 00 00 01 00 00", 65536)):
            with self.subTest(header=header):
                data = bytes.fromhex(header) + bytes(range(256)) * (size // 256)
                result = parse_frames(data, "server")
                self.assertEqual(result.findings, [])
                self.assertEqual([(f.opcode, f.length, f.header_length) for f in result.frames],
                                 [(2, size, len(bytes.fromhex(header)))])
                self.assertEqual(frame(2, data[-size:]), data)

    def test_unmask(self):
        self.assertEqual(unmask(bytes.fromhex("7f9f4d5158"), KEY), b"Hello")
        self.assertEqual(unmask(b"", KEY), b"")
        payload = bytes(range(256)) * 3
        self.assertEqual(unmask(unmask(payload, KEY), KEY), payload)
        self.assertEqual(unmask(b"\x00" * 6, KEY), KEY + KEY[:2])


class HeaderTests(unittest.TestCase):
    def test_length_forms(self):
        short16 = bytes.fromhex("82 7e 00 7c") + bytes(124)
        short64 = bytes.fromhex("82 7f 00 00 00 00 00 00 00 7c") + bytes(124)
        mid64 = bytes.fromhex("82 7f 00 00 00 00 00 00 ff ff") + bytes(65535)
        for name, data in (("16-bit 124", short16), ("64-bit 124", short64), ("64-bit 65535", mid64)):
            with self.subTest(name=name):
                result = parse_frames(data, "server")
                self.assertEqual(codes(result), [("error", "non-minimal-length")])
                self.assertEqual(len(result.frames), 1)
        self.assertEqual(parse_frames(bytes.fromhex("82 7e 00 7e") + bytes(126), "server").findings, [])
        self.assertEqual(parse_frames(frame(2, bytes(125)), "server").findings, [])

    def test_length_top_bit_stops(self):
        data = bytes.fromhex("82 7f 80 00 00 00 00 00 00 05") + b"Hello" + frame(1, b"x")
        result = parse_frames(data, "server")
        self.assertEqual(codes(result), [("error", "length-top-bit")])
        self.assertEqual(result.frames, [])

    def test_huge_length_reads_only_what_is_there(self):
        data = bytes.fromhex("82 7f 40 00 00 00 00 00 00 00") + b"abc"
        result = parse_frames(data, "server")
        self.assertEqual(codes(result), [("error", "truncated-frame")])
        self.assertEqual(result.findings[0].message, "input ends %d bytes before this frame ends" % (2 ** 62 - 3))
        self.assertEqual((result.frames[0].length, result.frames[0].payload), (2 ** 62, b"abc"))

    def test_truncated_frames(self):
        cases = [
            ("81", "server", "at least 1", 0),
            ("81 7e 00", "server", "at least 1", 0),
            ("81 fe 01 00 37 fa", "client", "258", 0),
            ("81 85 37 fa", "client", "7", 0),
            ("81 05 48 65", "server", "3", 1),
            ("81 01 21 81", "server", "at least 1", 1),
        ]
        for text, sender, missing, frames in cases:
            with self.subTest(text=text):
                result = parse_frames(bytes.fromhex(text), sender)
                self.assertEqual(codes(result), [("error", "truncated-frame")])
                self.assertEqual(result.findings[0].message, "input ends %s bytes before this frame ends" % missing)
                self.assertEqual(len(result.frames), frames)
        result = parse_frames(bytes.fromhex("81 7f 00 00 00 00 00 00 00 05 48"), "server")
        self.assertEqual(codes(result), [("error", "non-minimal-length"), ("error", "truncated-frame")])
        self.assertEqual(result.findings[1].message, "input ends 4 bytes before this frame ends")
        result = parse_frames(bytes.fromhex("81 01 21 81"), "server")
        self.assertEqual(result.findings[0].where, "frame 2 at offset 3")

    def test_rsv_bits_and_allow_rsv(self):
        for rsv, bits in ((4, "100"), (2, "010"), (1, "001"), (7, "111")):
            with self.subTest(bits=bits):
                result = parse_frames(frame(2, b"x", rsv=rsv), "server")
                self.assertEqual(codes(result), [("error", "rsv-set")])
                self.assertIn("RSV bits %s set" % bits, result.findings[0].message)
        result = parse_frames(frame(1, b"\xff\xfe", rsv=4), "server", allow_rsv=True)
        self.assertEqual(codes(result), [("info", "text-not-checked")])
        self.assertEqual(parse_frames(frame(2, b"\xff", rsv=4), "server", allow_rsv=True).findings, [])

    def test_reserved_opcodes(self):
        for opcode in (3, 4, 5, 6, 7, 11, 12, 13, 14, 15):
            with self.subTest(opcode=opcode):
                result = parse_frames(frame(opcode, b"x") + frame(1, b"ok"), "server")
                self.assertEqual(codes(result), [("error", "reserved-opcode")])
                self.assertEqual(result.frames[0].opcode, opcode)
                self.assertEqual(len(result.frames), 2)

    def test_direction_masking(self):
        self.assertEqual(codes(parse_frames(frame(1, b"a"), "client")), [("error", "unmasked-client-frame")])
        self.assertEqual(codes(parse_frames(frame(1, b"a", key=KEY), "server")), [("error", "masked-server-frame")])
        self.assertEqual(parse_frames(frame(1, b"a", key=KEY), "client").findings, [])
        with self.assertRaises(ValueError):
            parse_frames(b"", "proxy")

    def test_repeated_mask_key(self):
        other = bytes.fromhex("01020304")
        data = frame(1, b"a", key=KEY) + frame(1, b"b", key=other) + frame(1, b"c", key=KEY)
        result = parse_frames(data, "client")
        self.assertEqual(codes(result), [("warning", "repeated-mask-key")])
        self.assertEqual(result.findings[0].where, "frame 3 at offset 14")
        self.assertIn("same masking key as frame 1", result.findings[0].message)
        self.assertIn("cannot show whether keys are random", result.findings[0].message)


class StreamTests(unittest.TestCase):
    def test_fragment_rules(self):
        clean = frame(1, b"He", fin=False) + frame(9, b"p") + frame(0, b"l", fin=False) + frame(10) + frame(0, b"lo")
        self.assertEqual(parse_frames(clean, "server").findings, [])
        self.assertEqual(codes(parse_frames(frame(0, b"x"), "server")), [("error", "orphan-continuation")])
        result = parse_frames(frame(1, b"a", fin=False) + frame(2, b"b"), "server")
        self.assertEqual(codes(result), [("error", "interleaved-message")])
        self.assertIn("message from frame 1 is not finished", result.findings[0].message)
        result = parse_frames(frame(2, b"a", fin=False) + frame(0, b"b", fin=False), "server")
        self.assertEqual(codes(result), [("info", "message-unfinished")])
        self.assertEqual(result.findings[0].where, "end")
        self.assertEqual([f.in_text for f in parse_frames(clean, "server").frames], [True, False, True, False, True])

    def test_control_frame_rules(self):
        result = parse_frames(frame(9, bytes(126)), "server")
        self.assertEqual(codes(result), [("error", "control-too-long")])
        self.assertEqual(codes(parse_frames(frame(9, bytes(125)), "server")), [])
        self.assertEqual(codes(parse_frames(frame(10, b"", fin=False), "server")), [("error", "control-fragmented")])
        result = parse_frames(frame(8, b"\x03\xe8" + bytes(124), fin=False), "server")
        self.assertEqual(codes(result), [("error", "control-too-long"), ("error", "control-fragmented")])

    def test_close_codes(self):
        table = {
            0: "close-code-unused", 999: "close-code-unused", 1000: None, 1001: None, 1002: None, 1003: None,
            1004: "close-code-reserved", 1005: "close-code-forbidden", 1006: "close-code-forbidden",
            1007: None, 1008: None, 1009: None, 1010: None, 1011: None, 1012: "close-code-unassigned",
            1014: "close-code-unassigned", 1015: "close-code-forbidden", 1016: "close-code-unassigned",
            2999: "close-code-unassigned", 3000: "close-code-library", 3999: "close-code-library",
            4000: "close-code-private", 4999: "close-code-private", 5000: "close-code-out-of-range",
            65535: "close-code-out-of-range",
        }
        severity = {"close-code-unused": "error", "close-code-forbidden": "error", "close-code-out-of-range": "error",
                    "close-code-reserved": "warning", "close-code-unassigned": "info", "close-code-library": "info",
                    "close-code-private": "info"}
        for code, name in table.items():
            with self.subTest(code=code):
                result = parse_frames(frame(8, code.to_bytes(2, "big") + b"bye"), "server")
                self.assertEqual(codes(result), [] if name is None else [(severity[name], name)])
                found = close_code_finding(code)
                self.assertEqual(None if found is None else found[1], name)

    def test_close_body_and_reason(self):
        self.assertEqual(codes(parse_frames(frame(8, b"\x03"), "server")), [("error", "close-body-one-byte")])
        self.assertEqual(parse_frames(frame(8), "server").findings, [])
        result = parse_frames(frame(8, b"\x03\xe8ok\xff"), "server")
        self.assertEqual(codes(result), [("error", "close-reason-not-utf8")])
        self.assertEqual(result.findings[0].message, "Close reason is not valid UTF-8 at reason byte 2")
        self.assertEqual(parse_frames(frame(8, b"\x03\xe8" + "caf\u00e9".encode("utf-8")), "server").findings, [])

    def test_text_utf8(self):
        euro = frame(1, b"\xe2\x82", fin=False) + frame(0, b"\xac")
        self.assertEqual(parse_frames(euro, "server").findings, [])
        for payload, offset in ((b"ab\xc0\xaf", 2), (b"\xed\xa0\x80", 0), (b"ok\xf4\x90\x80\x80", 2), (b"\xe2\x82", 0)):
            with self.subTest(payload=payload):
                result = parse_frames(frame(1, payload), "server")
                self.assertEqual(codes(result), [("error", "text-not-utf8")])
                self.assertIn("not valid UTF-8 at message byte %d" % offset, result.findings[0].message)
        self.assertEqual(parse_frames(frame(2, b"\xff"), "server").findings, [])
        result = parse_frames(frame(1, b"a", fin=False) + frame(9) + frame(0, b"\xff"), "server")
        self.assertEqual(result.findings[0].message, "text message from frame 1 to frame 3 is not valid UTF-8 at message byte 1")

    def test_data_after_close(self):
        data = frame(8, b"\x03\xe8") + frame(9) + frame(1, b"x") + frame(0, b"y")
        result = parse_frames(data, "server")
        self.assertEqual(codes(result), [("error", "data-after-close"), ("error", "data-after-close"),
                                         ("error", "orphan-continuation")])
        self.assertEqual(result.findings[0].message, "data frame after the Close frame 1")

    def test_frame_limit(self):
        self.assertEqual(len(parse_frames(frame(9) * MAX_FRAMES, "server").frames), MAX_FRAMES)
        with self.assertRaises(InputError) as caught:
            parse_frames(frame(9) * (MAX_FRAMES + 1), "server")
        self.assertEqual(str(caught.exception), "more than 10000 frames")

    def test_findings_are_capped(self):
        result = parse_frames(frame(3) * 30, "server")
        self.assertEqual(result.errors, 30)
        self.assertEqual(len(result.findings), CAP_PER_CODE + 1)
        self.assertEqual(result.findings[-1].message, "10 more error reserved-opcode findings not shown")


if __name__ == "__main__":
    unittest.main()
