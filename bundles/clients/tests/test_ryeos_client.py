import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / ".ryeos/tools/clients/python/lib/ryeos_client.py"
VECTORS_PATH = (
    ROOT.parents[1] / "crates/support/ryeos-request-signing/tests/vectors/request_signing.json"
)


def load():
    spec = importlib.util.spec_from_file_location("ryeos_client", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules["ryeos_client"] = module
    spec.loader.exec_module(module)
    return module


client = load()
VECTORS = json.loads(VECTORS_PATH.read_text())


class SigningVectors(unittest.TestCase):
    def test_every_vector_reproduces(self):
        key = client.key_from_seed(bytes([VECTORS["signing_key_seed_byte"]]) * 32)
        self.assertTrue(VECTORS["vectors"])
        for v in VECTORS["vectors"]:
            name = v["name"]
            canon = client.canonical_path_and_query(v["path_and_query"])
            self.assertEqual(canon, v["canonical_path"], name)
            digest = client.body_digest(v["body"].encode())
            self.assertEqual(digest, v["body_digest"], name)
            ts = str(v["timestamp"])
            self.assertEqual(
                client.string_to_sign(v["method"], canon, digest, ts, v["nonce"], v["audience"]),
                v["string_to_sign"],
                name,
            )
            self.assertEqual(
                client.content_hash(v["method"], canon, digest, ts, v["nonce"], v["audience"]),
                v["content_hash"],
                name,
            )
            headers = client.signature_header(
                key,
                v["method"],
                v["path_and_query"],
                v["body"].encode(),
                v["audience"],
                timestamp=ts,
                nonce=v["nonce"],
            )
            self.assertEqual(headers["x-ryeos-signature"], v["signature"], name)


class ErrorKinds(unittest.TestCase):
    def test_the_type_is_error_code_then_code_then_none(self):
        self.assertEqual(client.error_kind({"error": "x", "error_code": "a", "code": "b"}), "a")
        self.assertEqual(client.error_kind({"code": "not_found"}), "not_found")
        self.assertEqual(client.error_kind({"error": "text only"}), None)
        self.assertEqual(client.error_kind(None), None)
        err = client.NodeError(403, {"error": "t"}, "{}")
        self.assertIsNone(err.kind)
        self.assertEqual(err.status, 403)


class ExactIntegers(unittest.TestCase):
    def test_u64_above_2_pow_53_stays_an_int(self):
        for n in (9007199254740993, 18446744073709551615):
            got = client.Reply(200, '{"n": %d}' % n).json()["n"]
            self.assertIs(type(got), int)
            self.assertEqual(got, n)

    def test_u64_is_written_by_digits(self):
        self.assertIn("9007199254740993", json.dumps({"n": 9007199254740993}))


class Frames(unittest.TestCase):
    def test_ids_and_missing_ids(self):
        lines = [
            "event: stream_started\n", "data: {}\n", "\n",
            "id: 4\n", "event: x\n", "data: {\"a\":1}\n", "\n",
            ": keepalive\n", "\n",
            "id: 5\n", "data: y\n", "\n",
        ]
        frames = list(client.parse_frames(iter(lines)))
        self.assertEqual([f.id for f in frames], [None, 4, 5])
        self.assertEqual(frames[1].data, '{"a":1}')

    def test_launch_ids_are_fresh_and_well_formed(self):
        a, b = client.new_launch_id(), client.new_launch_id()
        self.assertNotEqual(a, b)
        self.assertRegex(a, r"^L-[0-9a-f]{32}$")


class QuietStream(unittest.TestCase):
    def test_a_stream_quiet_past_its_read_timeout_raises_timeout_error(self):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("content-type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"id: 7\nevent: x\ndata: {}\n\n")
                self.wfile.flush()
                threading.Event().wait(1.5)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            key = client.key_from_seed(bytes([1]) * 32)
            node = client.Client(f"http://127.0.0.1:{server.server_port}", "fp:x", key)
            seen = []
            with self.assertRaises(TimeoutError):
                for frame in node.stream("/s", read_timeout=0.3):
                    seen.append(frame.id)
            self.assertEqual(seen, [7])
        finally:
            server.shutdown()


class ReplyIntegers(unittest.TestCase):
    def test_a_u64_in_a_node_reply_is_an_int_through_call(self):
        import http.server
        import threading

        digits = (9007199254740993, 18446744073709551615)

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = ('{"a": %d, "b": %d, "nested": {"c": [%d]}}' % (digits + (digits[0],))).encode()
                self.send_response(200)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            key = client.key_from_seed(bytes([1]) * 32)
            node = client.Client(f"http://127.0.0.1:{server.server_port}", "fp:x", key)
            got = node.call("GET", "/n")
            self.assertIs(type(got["a"]), int)
            self.assertEqual(got["a"], digits[0])
            self.assertIs(type(got["b"]), int)
            self.assertEqual(got["b"], digits[1])
            self.assertIs(type(got["nested"]["c"][0]), int)
            self.assertEqual(got["nested"]["c"][0], digits[0])
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
