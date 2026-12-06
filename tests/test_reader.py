import io
import unittest

from ws_frame_check.findings import CAP_PER_CODE, Collector, escape, show
from ws_frame_check.reader import InputError, decode_escaped, decode_hex, read_file


def opener_for(data: bytes):
    def opener(path, mode):
        return io.BytesIO(data)

    return opener


def failing_opener(path, mode):
    raise PermissionError(13, "denied")


class FindingTests(unittest.TestCase):
    def test_show_escapes(self):
        self.assertEqual(show(b"Hello"), '"Hello"')
        self.assertEqual(show(b'a"b\\c'), '"a\\"b\\\\c"')
        self.assertEqual(show(b"\r\n\x00\x7f\xff"), '"\\x0d\\x0a\\x00\\x7f\\xff"')
        self.assertEqual(show(b"abcdef", 4), '"abcd"...(+2 bytes)')
        self.assertEqual(show(b""), '""')
        self.assertEqual(escape(b'a"\\\n' * 40), 'a\\"\\\\\\x0a' * 40)

    def test_collector_caps_and_orders(self):
        sink = Collector()
        sink.add("info", "i", "w", "m")
        for n in range(CAP_PER_CODE + 5):
            sink.add("error", "e", "frame %d" % n, "m")
        sink.add("warning", "w", "w", "m")
        found = sink.findings()
        self.assertEqual([f.severity for f in found[:CAP_PER_CODE]], ["error"] * CAP_PER_CODE)
        self.assertEqual(found[CAP_PER_CODE].code, "w")
        self.assertEqual([f.code for f in found[-2:]], ["i", "more-findings"])
        self.assertEqual(found[-1].message, "5 more error e findings not shown")
        self.assertEqual((sink.total("error"), sink.total("warning"), sink.total("info")), (25, 1, 1))
        with self.assertRaises(ValueError):
            sink.add("fatal", "x", "w", "m")


class ReaderTests(unittest.TestCase):
    def test_read_file_limits(self):
        self.assertEqual(read_file("f", 4, opener_for(b"\x00\xff\r\n")), b"\x00\xff\r\n")
        with self.assertRaises(InputError) as caught:
            read_file("big\nname", 4, opener_for(b"12345"))
        self.assertEqual(str(caught.exception), '"big\\x0aname" is larger than 4 bytes')

    def test_read_file_unreadable(self):
        with self.assertRaises(InputError) as caught:
            read_file("no\tsuch", 10, failing_opener)
        self.assertEqual(str(caught.exception), 'cannot read "no\\x09such": PermissionError')
        self.assertFalse(issubclass(InputError, ValueError))

    def test_decode_escaped(self):
        text = b"GET / HTTP/1.1\\r\\n\nA: \\x41\\t\\\\z\\r\\n\r\n\\r\\n\n"
        self.assertEqual(decode_escaped(text), b"GET / HTTP/1.1\r\nA: A\t\\z\r\n\r\n")
        self.assertEqual(decode_escaped(b"\\xff\\x00\\xAb"), b"\xff\x00\xab")
        self.assertEqual(decode_escaped(b""), b"")

    def test_decode_escaped_errors(self):
        cases = [
            (b"a\tb", "escaped input: byte 0x09 at offset 1 is not printable ASCII"),
            (b"a\xc3\xa9", "escaped input: byte 0xc3 at offset 1 is not printable ASCII"),
            (b"ab\\", "escaped input: backslash at end of input (offset 2)"),
            (b"\\x4", "escaped input: \\x at offset 0 needs two hex digits"),
            (b"\\xg0", "escaped input: \\x at offset 0 needs two hex digits"),
            (b"\\q", "escaped input: unknown escape at offset 0"),
            (b"\\0", "escaped input: unknown escape at offset 0"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                with self.assertRaises(InputError) as caught:
                    decode_escaped(data)
                self.assertEqual(str(caught.exception), message)

    def test_decode_hex(self):
        self.assertEqual(decode_hex(b"81 05 48\t65\r\n6C 6c 6f\n"), b"\x81\x05Hello")
        self.assertEqual(decode_hex(b"  \n"), b"")

    def test_decode_hex_errors(self):
        cases = [
            (b"81 0", "hex input: odd number of hex digits (3)"),
            (b"81 zz", "hex input: byte 0x7a at offset 3 is not a hex digit"),
            (b"0x81", "hex input: byte 0x78 at offset 1 is not a hex digit"),
            (b"81,05", "hex input: byte 0x2c at offset 2 is not a hex digit"),
        ]
        for data, message in cases:
            with self.subTest(data=data):
                with self.assertRaises(InputError) as caught:
                    decode_hex(data)
                self.assertEqual(str(caught.exception), message)


if __name__ == "__main__":
    unittest.main()
