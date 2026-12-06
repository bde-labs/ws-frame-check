import ast
import io
import json
import os
import subprocess
import sys
import unittest

from ws_frame_check.cli import main
from ws_frame_check.frames import MAX_FRAMES

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROMPT = "$ python3 -B -m ws_frame_check "
PACKAGE_IMPORTS = {"argparse", "base64", "hashlib", "json", "os", "sys", "typing"}
TEST_IMPORTS = {"ast", "io", "json", "os", "subprocess", "sys", "unittest", "ws_frame_check"}


def sample(name):
    return os.path.join(ROOT, "samples", name)


def run(argv, opener=None):
    out = io.StringIO()
    err = io.StringIO()
    code = main(argv, out, err, opener)
    return code, out.getvalue(), err.getvalue()


def opener_for(files):
    def opener(path, mode):
        if path not in files:
            raise FileNotFoundError(2, "missing")
        return io.BytesIO(files[path])

    return opener


def readme_examples():
    with open(os.path.join(ROOT, "README.md"), encoding="ascii") as handle:
        lines = handle.read().split("\n")
    examples = []
    for i, line in enumerate(lines):
        if line.startswith(PROMPT):
            end = lines.index("```", i)
            examples.append((line[len(PROMPT):].split(), "\n".join(lines[i + 1:end]) + "\n"))
    return examples


def imports_of(path):
    with open(path, encoding="ascii") as handle:
        tree = ast.parse(handle.read())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


class ReadmeTests(unittest.TestCase):
    def test_readme_examples(self):
        examples = readme_examples()
        self.assertEqual(len(examples), 5)
        cwd = os.getcwd()
        os.chdir(ROOT)
        try:
            for argv, expected in examples:
                with self.subTest(argv=argv):
                    code, out, err = run(argv)
                    self.assertEqual((out, err), (expected, ""))
                    self.assertEqual(code, 1 if "summary: errors=0 " not in out else 0)
        finally:
            os.chdir(cwd)


class OutputTests(unittest.TestCase):
    def test_handshake_json(self):
        code, out, err = run(["handshake", "--escaped", "--json", sample("bad-request.txt"), sample("bad-response.txt")])
        self.assertEqual((code, err), (1, ""))
        document = json.loads(out)
        self.assertEqual(
            sorted(document),
            ["command", "expected_accept", "findings", "key", "request_fields", "response_fields", "summary"],
        )
        self.assertEqual(document["key"], "AQIDBAUGBwgJCgsMDQ4PEC==")
        self.assertEqual(document["expected_accept"], "OfS0wDaT5NoxF2gqm7Zj2YtetzM=")
        self.assertEqual([f["code"] for f in document["findings"]], ["bad-connection", "accept-mismatch", "non-canonical-key"])
        self.assertEqual(sorted(document["findings"][0]), ["code", "message", "severity", "where"])
        self.assertEqual(document["summary"], {"errors": 2, "warnings": 1, "info": 0})
        long_key = b"GET / HTTP/1.1\r\nSec-WebSocket-Key: " + b"A" * 79 + b'"\r\n\r\n'
        _, out, _ = run(["handshake", "--json", "q", "r"], opener_for({"q": long_key, "r": b""}))
        self.assertEqual(json.loads(out)["key"], "A" * 79 + '\\"')

    def test_frames_json(self):
        code, out, err = run(["frames", "--hex", "--json", "--from", "client", sample("client-rfc.hex")])
        self.assertEqual((code, err), (0, ""))
        document = json.loads(out)
        self.assertEqual(document["from"], "client")
        self.assertEqual(document["summary"], {"errors": 0, "warnings": 1, "info": 0, "frames": 2})
        self.assertEqual(document["frames"][0], {
            "fin": True, "header_length": 6, "index": 1, "length": 5, "mask_key": "37fa213d", "masked": True,
            "offset": 0, "opcode": 1, "opcode_name": "text", "payload_hex": "48656c6c6f", "present": 5, "rsv": [0, 0, 0],
            "text": "Hello", "close_code": None, "close_reason": None,
        })
        code, out, _ = run(["frames", "--json", "--from", "server", "f"],
                           opener_for({"f": bytes.fromhex("88 24 03 e8") + b'"' + b"r" * 32 + b"\xff"}))
        close = json.loads(out)["frames"][0]
        self.assertEqual((close["text"], close["close_code"]), (None, 1000))
        self.assertEqual(close["close_reason"], '\\"' + "r" * 31 + "...(+2 bytes)")
        self.assertEqual(document["findings"][0]["code"], "repeated-mask-key")

    def test_payload_display_is_capped_and_escaped(self):
        data = bytes([0x81, 40]) + b'"\\\n' + b"a" * 37
        code, out, _ = run(["frames", "--from", "server", "f"], opener_for({"f": data}))
        self.assertEqual(code, 0)
        self.assertIn("payload=225c0a" + "61" * 29 + "...(+8 bytes)", out)
        self.assertIn('text="\\"\\\\\\x0a' + "a" * 29 + '"...(+8 bytes)', out)
        code, out, _ = run(["frames", "--from", "server", "f"], opener_for({"f": bytes.fromhex("88 03 03 e8 ff")}))
        self.assertEqual(code, 1)
        self.assertIn('close=1000 reason="\\xff"', out)

    def test_input_modes_agree(self):
        with open(sample("server-rfc.hex"), "rb") as handle:
            raw = bytes.fromhex(handle.read().decode("ascii"))
        escaped = "".join("\\x%02x" % b for b in raw).encode("ascii")
        files = {"raw": raw, "esc": escaped}
        results = [
            run(["frames", "--from", "server", "--hex", sample("server-rfc.hex")]),
            run(["frames", "--from", "server", "raw"], opener_for(files)),
            run(["frames", "--from", "server", "--escaped", "esc"], opener_for(files)),
        ]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[0], results[2])
        request = b"GET / HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        request += b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        response = b"HTTP/1.1 101 OK\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
        response += b"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        code, out, _ = run(["handshake", "q", "r"], opener_for({"q": request, "r": response}))
        self.assertEqual((code, out.splitlines()[-1]), (0, "summary: errors=0 warnings=0 info=0"))

    def test_values_never_printed(self):
        args = [sample("bad-request.txt"), sample("bad-response.txt")]
        for extra in ([], ["--json"]):
            _, out, _ = run(["handshake", "--escaped"] + extra + args)
            self.assertNotIn("made-up-marker-value", out)
            self.assertNotIn("server.example.com", out)
            self.assertNotIn("/chat", out)


class ExitTests(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(run(["frames", "--hex", "--from", "client", sample("client-rfc.hex")])[0], 0)
        self.assertEqual(run(["frames", "--hex", "--from", "server", sample("client-rfc.hex")])[0], 1)
        self.assertEqual(run(["frames", "--hex", "--from", "server", sample("server-bad.hex")])[0], 1)
        self.assertEqual(run(["frames", "--from", "server", "e"], opener_for({"e": b""}))[:2],
                         (0, "frames: 0\nsummary: errors=0 warnings=0 info=0\n"))

    def test_usage_errors(self):
        cases = [
            [],
            ["unknown"],
            ["frames", sample("server-rfc.hex")],
            ["frames", "--from", "proxy", sample("server-rfc.hex")],
            ["frames", "--from", "server", "--hex", "--escaped", sample("server-rfc.hex")],
            ["frames", "--from", "server"],
            ["handshake", sample("rfc-request.txt")],
            ["handshake", "--hex", sample("rfc-request.txt"), sample("rfc-response.txt")],
            ["frames", "--from", "server", "--bogus", sample("server-rfc.hex")],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err.startswith("ws-frame-check: usage error: "))
                self.assertEqual(err.count("\n"), 1)

    def test_help(self):
        for argv in (["-h"], ["--help"], ["frames", "-h"], ["handshake", "--help"]):
            with self.subTest(argv=argv):
                code, out, err = run(argv)
                self.assertEqual((code, err), (0, ""))
                self.assertTrue(out.startswith("usage: ws-frame-check"))

    def test_input_errors(self):
        files = {
            "big": b"\x00" * 1048577,
            "bighead": b"G" * 65537,
            "badhex": b"81 0",
            "badesc": b"\\q",
            "many": b"\x89\x00" * (MAX_FRAMES + 1),
        }
        cases = [
            (["frames", "--from", "server", "missing"], 'cannot read "missing": FileNotFoundError'),
            (["frames", "--from", "server", "big"], '"big" is larger than 1048576 bytes'),
            (["handshake", "bighead", "badhex"], '"bighead" is larger than 65536 bytes'),
            (["frames", "--from", "server", "--hex", "badhex"], "hex input: odd number of hex digits (3)"),
            (["handshake", "--escaped", "badesc", "badhex"], "escaped input: unknown escape at offset 0"),
            (["frames", "--from", "server", "many"], "more than 10000 frames"),
        ]
        for argv, message in cases:
            with self.subTest(argv=argv):
                code, out, err = run(argv, opener_for(files))
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(err, "ws-frame-check: input error: %s\n" % message)


class PackageTests(unittest.TestCase):
    def test_module_entry_points(self):
        before = sorted(os.listdir(os.path.join(ROOT, "ws_frame_check")))
        args = ["frames", "--hex", "--from", "server", os.path.join("samples", "server-rfc.hex")]
        expected = run(["frames", "--hex", "--from", "server", sample("server-rfc.hex")])[1]
        for module in ("ws_frame_check", "ws_frame_check.cli"):
            with self.subTest(module=module):
                done = subprocess.run(
                    [sys.executable, "-B", "-m", module] + args,
                    cwd=ROOT,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    universal_newlines=True,
                )
                self.assertEqual((done.returncode, done.stdout, done.stderr), (0, expected, ""))
        self.assertEqual(sorted(os.listdir(os.path.join(ROOT, "ws_frame_check"))), before)

    def test_import_allowlist(self):
        package = os.path.join(ROOT, "ws_frame_check")
        for name in sorted(os.listdir(package)):
            if not name.endswith(".py"):
                continue
            with self.subTest(module=name):
                found = imports_of(os.path.join(package, name))
                self.assertLessEqual(found, PACKAGE_IMPORTS)
                if name != "handshake.py":
                    self.assertFalse(found & {"base64", "hashlib"})
                if name != "reader.py" and name != "cli.py":
                    self.assertNotIn("os", found)
                with open(os.path.join(package, name), encoding="ascii") as handle:
                    text = handle.read()
                for banned in ("websocket" + "s", "wsproto", "aiohttp", "tornado", "socket"):
                    self.assertNotIn("import " + banned, text)
        tests = os.path.join(ROOT, "tests")
        for name in sorted(os.listdir(tests)):
            if name.endswith(".py"):
                with self.subTest(test=name):
                    self.assertLessEqual(imports_of(os.path.join(tests, name)), TEST_IMPORTS)


if __name__ == "__main__":
    unittest.main()
