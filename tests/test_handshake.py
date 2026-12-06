import unittest

from ws_frame_check.handshake import B64_ALPHABET, accept_for, check_handshake

RFC_REQUEST = [
    "GET /chat HTTP/1.1",
    "Host: server.example.com",
    "Upgrade: websocket",
    "Connection: Upgrade",
    "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
    "Origin: http://example.com",
    "Sec-WebSocket-Protocol: chat, superchat",
    "Sec-WebSocket-Version: 13",
]
RFC_RESPONSE = [
    "HTTP/1.1 101 Switching Protocols",
    "Upgrade: websocket",
    "Connection: Upgrade",
    "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
    "Sec-WebSocket-Protocol: chat",
]
MARKER = "zq-marker-7d1f"


def message(lines):
    return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


def replace(lines, index, line):
    out = list(lines)
    if line is None:
        del out[index]
    else:
        out[index] = line
    return out


def codes(result):
    return sorted({(f.severity, f.code) for f in result.findings})


def with_key(key):
    request = replace(RFC_REQUEST, 4, "Sec-WebSocket-Key: " + key)
    accept = accept_for(key.encode("latin-1")).decode("ascii")
    response = replace(RFC_RESPONSE, 3, "Sec-WebSocket-Accept: " + accept)
    return check_handshake(message(request), message(response))


class AcceptTests(unittest.TestCase):
    def test_rfc_accept_vector(self):
        self.assertEqual(accept_for(b"dGhlIHNhbXBsZSBub25jZQ=="), b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_rfc_handshake_is_clean(self):
        result = check_handshake(message(RFC_REQUEST), message(RFC_RESPONSE))
        self.assertEqual(result.findings, [])
        self.assertEqual((result.request_fields, result.response_fields), (7, 4))
        self.assertEqual(result.key, b"dGhlIHNhbXBsZSBub25jZQ==")
        self.assertEqual(result.expected_accept, b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        self.assertEqual((result.errors, result.warnings, result.infos), (0, 0, 0))

    def test_accept_whitespace_mismatch_missing_repeated(self):
        for value in (" s3pPLMBiTxaQ9kYGzzhZRbK+xOo=  ", "\ts3pPLMBiTxaQ9kYGzzhZRbK+xOo="):
            response = replace(RFC_RESPONSE, 3, "Sec-WebSocket-Accept:" + value)
            self.assertEqual(check_handshake(message(RFC_REQUEST), message(response)).findings, [])
        response = replace(RFC_RESPONSE, 3, "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo")
        result = check_handshake(message(RFC_REQUEST), message(response))
        self.assertEqual(codes(result), [("error", "accept-mismatch")])
        self.assertEqual(
            result.findings[0].message,
            'expected "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", found "s3pPLMBiTxaQ9kYGzzhZRbK+xOo"',
        )
        response = replace(RFC_RESPONSE, 3, None)
        self.assertEqual(codes(check_handshake(message(RFC_REQUEST), message(response))), [("error", "missing-field")])
        response = RFC_RESPONSE + ["sec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo="]
        self.assertEqual(codes(check_handshake(message(RFC_REQUEST), message(response))), [("error", "repeated-field")])


class KeyTests(unittest.TestCase):
    def test_key_shapes(self):
        for key in ("", "dGhlIHNhbXBsZSBub25jZQ=", "dGhlIHNhbXBsZSBub25jZQ===", "dGhlIHNhbXBsZSBub25jZ===",
                    "dGhlIHNhbXBsZSBub25jZQ-=", "dGhlIHNhbXBsZSBub25j*Q==", "dGhlIHNhbXBsZSBub25jZQ.."):
            with self.subTest(key=key):
                result = with_key(key)
                self.assertEqual(codes(result), [("error", "bad-key")])
        for last in B64_ALPHABET.decode("ascii"):
            with self.subTest(last=last):
                result = with_key("AQIDBAUGBwgJCgsMDQ4PE" + last + "==")
                if last in "AQgw":
                    self.assertEqual(result.findings, [])
                else:
                    self.assertEqual(codes(result), [("warning", "non-canonical-key")])

    def test_rfc_example_key_erratum_3150(self):
        result = with_key("AQIDBAUGBwgJCgsMDQ4PEC==")
        self.assertEqual(codes(result), [("warning", "non-canonical-key")])
        self.assertIn('the canonical spelling is "AQIDBAUGBwgJCgsMDQ4PEA=="', result.findings[0].message)
        self.assertIn("Verified erratum 3150", result.findings[0].message)
        self.assertEqual(result.warnings, 1)
        self.assertEqual(with_key("AQIDBAUGBwgJCgsMDQ4PEA==").findings, [])


class PairTests(unittest.TestCase):
    def test_bad_pairs(self):
        cases = [
            ("post", replace(RFC_REQUEST, 0, "POST /chat HTTP/1.1"), RFC_RESPONSE, [("error", "bad-method")]),
            ("http-junk", replace(RFC_REQUEST, 0, "GET /chat HTTP/one"), RFC_RESPONSE, [("error", "bad-http-version")]),
            ("http10", replace(RFC_REQUEST, 0, "GET /chat HTTP/1.0"), RFC_RESPONSE, [("error", "bad-http-version")]),
            ("no-upgrade", replace(RFC_REQUEST, 2, None), RFC_RESPONSE, [("error", "missing-field")]),
            ("no-host", replace(RFC_REQUEST, 1, None), RFC_RESPONSE, [("error", "missing-field")]),
            ("bad-req-line", replace(RFC_REQUEST, 0, "GET  /chat HTTP/1.1"), RFC_RESPONSE, [("error", "bad-request-line")]),
            ("version-8", replace(RFC_REQUEST, 7, "Sec-WebSocket-Version: 8"), RFC_RESPONSE, [("error", "bad-websocket-version")]),
            ("two-keys", RFC_REQUEST + ["Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ=="], RFC_RESPONSE,
             [("error", "repeated-field"), ("info", "accept-not-checked")]),
            ("conn-close", RFC_REQUEST, replace(RFC_RESPONSE, 2, "Connection: close"), [("error", "bad-connection")]),
            ("upgrade-two", RFC_REQUEST, replace(RFC_RESPONSE, 1, "Upgrade: websocket, h2c"), [("error", "bad-upgrade")]),
            ("status-200", RFC_REQUEST, replace(RFC_RESPONSE, 0, "HTTP/1.1 200 OK"), [("error", "not-101")]),
            ("bad-status", RFC_REQUEST, replace(RFC_RESPONSE, 0, "HTTP/1.1 1010"), [("error", "bad-status-line")]),
            ("resp-http10", RFC_REQUEST, replace(RFC_RESPONSE, 0, "HTTP/1.0 101 Switching Protocols"),
             [("error", "bad-http-version")]),
        ]
        for name, request, response, expected in cases:
            with self.subTest(name=name):
                self.assertEqual(codes(check_handshake(message(request), message(response))), expected)

    def test_names_and_tokens_are_case_insensitive(self):
        request = replace(RFC_REQUEST, 2, "UPGRADE: WebSocket")
        request = replace(request, 3, "connection: keep-alive,  UPGRADE")
        response = replace(RFC_RESPONSE, 1, "upgrade: WEBSOCKET")
        response = replace(response, 2, "CONNECTION: Upgrade")
        self.assertEqual(check_handshake(message(request), message(response)).findings, [])
        split = RFC_REQUEST[:3] + ["Connection: keep-alive", "Connection: Upgrade"] + RFC_REQUEST[4:]
        self.assertEqual(check_handshake(message(split), message(RFC_RESPONSE)).findings, [])

    def test_extensions_repeated_is_info(self):
        response = RFC_RESPONSE + ["Sec-WebSocket-Extensions: a", "Sec-WebSocket-Extensions: b"]
        result = check_handshake(message(RFC_REQUEST), message(response))
        self.assertEqual(codes(result), [("info", "extensions-repeated")])
        self.assertIn("Verified erratum 3433", result.findings[0].message)
        self.assertEqual(result.errors, 0)

    def test_head_shapes(self):
        bare = ("\n".join(RFC_REQUEST) + "\n\n").encode("ascii")
        self.assertEqual(codes(check_handshake(bare, message(RFC_RESPONSE))), [("warning", "bare-lf")])
        open_head = ("\r\n".join(RFC_REQUEST) + "\r\n").encode("ascii")
        self.assertEqual(codes(check_handshake(open_head, message(RFC_RESPONSE))), [("warning", "head-not-terminated")])
        extra = message(RFC_RESPONSE) + b"\x81\x05Hello"
        result = check_handshake(message(RFC_REQUEST), extra)
        self.assertEqual(codes(result), [("info", "bytes-after-head")])
        self.assertEqual(result.findings[0].message, "7 bytes after the empty line are not read")
        for empty in (b"", b"\r\n\r\n"):
            result = check_handshake(empty, message(RFC_RESPONSE))
            self.assertEqual(codes(result), [("error", "empty-message"), ("info", "accept-not-checked")])
        for line in (" folded", "Bad Name: x", "Host : x", ": x", "no colon"):
            with self.subTest(line=line):
                result = check_handshake(message(RFC_REQUEST + [line]), message(RFC_RESPONSE))
                self.assertEqual(codes(result), [("error", "bad-field-line")])
                self.assertEqual(result.findings[0].where, "request line 9")

    def test_values_never_printed(self):
        request = [
            "POST /chat?token=%s HTTP/1.1" % MARKER,
            "Host: %s.example" % MARKER,
            "Cookie: id=%s" % MARKER,
            "Authorization: Bearer %s" % MARKER,
            "Origin: http://%s.example" % MARKER,
            "Upgrade: %s" % MARKER,
            "Connection: %s" % MARKER,
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version: 13",
            "X-%s: 1" % MARKER,
            "%s" % MARKER,
        ]
        response = ["HTTP/1.1 101 " + MARKER, "Set-Cookie: s=" + MARKER, "Upgrade: " + MARKER, "Connection: " + MARKER]
        result = check_handshake(message(request), message(response))
        self.assertGreaterEqual(result.errors, 6)
        starts = [MARKER, "Authorization: Bearer " + MARKER, MARKER + " / HTTP/1.1", "GET / " + MARKER,
                  "GET / HTTP/" + MARKER, "HTTP/1.1 101 " + MARKER]
        results = [result] + [check_handshake(message([line] + request[1:]), message([line] + response[1:]))
                              for line in starts]
        for line, checked in zip([""] + starts, results):
            with self.subTest(line=line):
                self.assertTrue(checked.findings)
                for finding in checked.findings:
                    self.assertNotIn(MARKER, finding.message)
                    self.assertNotIn(MARKER, finding.where)


if __name__ == "__main__":
    unittest.main()
