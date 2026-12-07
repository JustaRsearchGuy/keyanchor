"""Your own calendar server, end to end over real HTTP: a stand-in OpenTimestamps calendar and a stand-in Esplora
block explorer on 127.0.0.1, real ssh-keygen keys and signatures, the real command line."""
import contextlib
import hashlib
import io
import json
import os
import socketserver
import struct
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

from keyanchor import cli, headers, ots
from keyanchor.store import Store
from tests.test_canon_ots import fake_calendar_answer
from tests.test_flow import HAVE_PQ, _keygen


class _Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, handler: type) -> None:
        super().__init__(("127.0.0.1", 0), handler)
        self.url = f"http://127.0.0.1:{self.server_address[1]}"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def server_bind(self) -> None:  # HTTPServer's own looks up this machine's name in DNS: seconds on some hosts
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "127.0.0.1", self.server_address[1]

    def stop(self) -> None:
        self.shutdown()
        self.server_close()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:  # keep test output clean
        pass

    def reply(self, code: int, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class FakeCalendar(_Server):
    """What an OpenTimestamps calendar server (otsd) answers: POST /digest returns the path from the digest to a
    pending attestation naming this server; GET /timestamp/<commitment> is a 404 while pending, and the path to a
    Bitcoin attestation once `confirm` has put every commitment into one block (a small Merkle tree)."""

    def __init__(self) -> None:
        self.commitments = []  # in arrival order
        self.finished = {}  # commitment -> Timestamp to a Bitcoin attestation
        self.asked = 0  # GET /timestamp requests
        calendar = self

        class Handler(_Handler):
            def do_POST(self) -> None:
                digest = self.rfile.read(int(self.headers["Content-Length"]))
                if self.path != "/digest" or len(digest) > 64:
                    return self.reply(400, b"bad request")
                ts = ots.Timestamp(digest)
                node = ts.add_op((ots.OP_APPEND, struct.pack(">Q", len(calendar.commitments)))).add_op((ots.OP_SHA256, None))
                node.attestations.append(ots.Attestation.pending(calendar.url))
                calendar.commitments.append(node.msg)
                self.reply(200, ots.write_timestamp(ts))

            def do_GET(self) -> None:
                calendar.asked += 1
                commitment = bytes.fromhex(self.path.rsplit("/", 1)[1])
                if commitment in calendar.finished:
                    return self.reply(200, ots.write_timestamp(calendar.finished[commitment]))
                self.reply(404, b"Pending confirmation in Bitcoin blockchain" if commitment in calendar.commitments
                           else b"Not found")

        super().__init__(Handler)

    def confirm(self, height: int) -> bytes:
        """Anchor every commitment so far in block `height`; returns that block's Merkle root."""
        joined = b"".join(self.commitments)
        root = hashlib.sha256(joined).digest()
        for index, commitment in enumerate(self.commitments):
            ts = node = ots.Timestamp(commitment)
            before, after = joined[:32 * index], joined[32 * (index + 1):]
            if before:
                node = node.add_op((ots.OP_PREPEND, before))
            if after:
                node = node.add_op((ots.OP_APPEND, after))
            node.add_op((ots.OP_SHA256, None)).attestations.append(ots.Attestation.bitcoin(height))
            self.finished[commitment] = ts
        return root


class FakeExplorer(_Server):
    """The three Esplora calls keyanchor makes: block hash at a height, block JSON, raw header."""

    def __init__(self) -> None:
        self.blocks = {}  # block hash hex -> 80-byte header
        self.heights = {}  # height -> block hash hex
        explorer = self

        class Handler(_Handler):
            def do_GET(self) -> None:
                parts = self.path.split("/")  # "", "api", "block-height" | "block", ...
                if parts[2] == "block-height" and int(parts[3]) in explorer.heights:
                    return self.reply(200, explorer.heights[int(parts[3])].encode())
                raw = explorer.blocks.get(parts[3]) if parts[2] == "block" else None
                if raw is None:
                    return self.reply(404, b"not found")
                if len(parts) == 5 and parts[4] == "header":
                    return self.reply(200, raw.hex().encode())
                self.reply(200, json.dumps({"merkle_root": headers.merkle_root(raw)[::-1].hex(),
                                            "timestamp": headers.time_of(raw)}).encode())

        super().__init__(Handler)
        self.url += "/api"

    def add_block(self, height: int, root: bytes, block_time: int = 1_800_000_000) -> None:
        raw = struct.pack("<I", 0x20000000) + b"\x00" * 32 + root + struct.pack("<III", block_time, 0x17034219, height)
        block_hash = headers.block_hash(raw)[::-1].hex()
        self.blocks[block_hash] = raw
        self.heights[height] = block_hash


@unittest.skipUnless(HAVE_PQ, "ssh-keygen without final mldsa44-ed25519 keys (needs OpenSSH >= 10.6)")
class OwnCalendarTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store_dir = os.path.join(tmp.name, "store")
        self.bundle = os.path.join(tmp.name, "bundle.json")
        self.classical = _keygen(tmp.name, "classical", "ed25519")
        self.pq = _keygen(tmp.name, "pq", "mldsa44-ed25519")
        self.calendar = FakeCalendar()
        self.explorer = FakeExplorer()
        self.addCleanup(self.calendar.stop)
        self.addCleanup(self.explorer.stop)
        for patch in (mock.patch.object(ots, "DEFAULT_EXPLORER", self.explorer.url),
                      mock.patch.object(ots, "DEFAULT_EXPLORERS", (self.explorer.url,)),
                      mock.patch.dict(os.environ, {"NO_PROXY": "127.0.0.1", "no_proxy": "127.0.0.1"})):
            patch.start()
            self.addCleanup(patch.stop)
        os.environ.pop(cli.CALENDARS_ENV, None)  # restored by the patch.dict above

    def run_cli(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            code = cli.main(["--dir", self.store_dir, *argv])
        return code, out.getvalue()

    def files(self):
        found = {}
        for folder, _, names in os.walk(self.store_dir):
            for name in names:
                with open(os.path.join(folder, name), "rb") as fh:
                    found[os.path.relpath(os.path.join(folder, name), self.store_dir)] = fh.read()
        return found

    def init(self, *extra):
        code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq, *extra)
        self.assertEqual(code, 0, out)
        (address,) = Store(self.store_dir).addresses()
        return address, out

    def confirm(self, height=950_000):
        self.explorer.add_block(height, self.calendar.confirm(height))

    def test_stamp_upgrade_verify_with_your_own_calendar(self):
        address, out = self.init("--calendar", self.calendar.url)
        self.assertIn("1/1 Bitcoin calendars", out)
        proof = ots.read_detached(Store(self.store_dir).load(address).ots)
        self.assertEqual([a.uri() for _, a in proof.all_attestations()], [self.calendar.url])  # replaced the public ones
        explorer = ("--explorer", self.explorer.url)

        before = self.files()
        code, out = self.run_cli("verify", *explorer)
        self.assertEqual(code, 3, out)
        self.assertEqual(self.calendar.asked, 0)  # a calendar nobody named is never contacted
        code, out = self.run_cli("verify", *explorer, "--calendar", self.calendar.url)
        self.assertEqual((code, self.calendar.asked), (3, 1), out)  # asked, still pending

        self.confirm()
        code, out = self.run_cli("verify", *explorer, "--calendar", self.calendar.url)
        self.assertEqual(code, 0, out)
        self.assertIn(f"binding {address[:12]}: finished Bitcoin proof fetched from the calendar", out)
        self.assertIn("the publisher should run `keyanchor upgrade` to store it", out)
        code, out = self.run_cli("verify", *explorer, "--calendar", self.calendar.url, "--format", "json")
        report = json.loads(out)
        self.assertEqual((code, report["overall"], report["proofs_fetched"]), (0, "verified", [address]))
        code, out = self.run_cli("verify", *explorer, "--calendar", self.calendar.url, "--format", "markdown")
        self.assertIn(f"- binding {address[:12]}: finished Bitcoin proof fetched", out)
        code, out = self.run_cli("verify", *explorer, "--calendar", self.calendar.url, "--no-fetch")
        self.assertEqual(code, 3, out)
        self.assertEqual(self.files(), before)  # verify never writes: only upgrade stores the proof

        code, out = self.run_cli("upgrade", "--calendar", self.calendar.url)
        self.assertEqual(code, 0, out)
        self.assertIn("anchored in Bitcoin block 950,000", out)
        self.assertIn("headers/950000.hdr", self.files())
        asked = self.calendar.asked
        code, out = self.run_cli("verify", *explorer, "--format", "json")
        self.assertEqual((code, json.loads(out)["proofs_fetched"]), (0, []))
        self.assertEqual(self.calendar.asked, asked)  # a finished proof needs no calendar

    def test_calendars_from_the_environment(self):
        with mock.patch.dict(os.environ, {cli.CALENDARS_ENV: f" {self.calendar.url}/ , "}):
            address, out = self.init()
            self.assertIn("1/1 Bitcoin calendars", out)
            self.confirm()
            code, out = self.run_cli("verify", "--explorer", self.explorer.url, "--format", "json")
        self.assertEqual((code, json.loads(out)["proofs_fetched"]), (0, [address]))

    def test_verify_fetches_for_a_bundle_and_leaves_it_unchanged(self):
        self.init("--calendar", self.calendar.url)
        self.assertEqual(self.run_cli("bundle", "-o", self.bundle)[0], 0)
        with open(self.bundle, "rb") as fh:
            bundle = fh.read()
        self.confirm()
        code, out = self.run_cli("verify", "--bundle", self.bundle, "--explorer", self.explorer.url,
                                 "--calendar", self.calendar.url)
        self.assertEqual(code, 0, out)
        self.assertIn("finished Bitcoin proof fetched from the calendar", out)
        with open(self.bundle, "rb") as fh:
            self.assertEqual(fh.read(), bundle)

    def test_a_wrong_calendar_url_stops_before_anything_is_signed(self):
        for bad in ("http://ots.example.com", "ots.example.com"):
            code, out = self.run_cli("init", "--classical", self.classical, "--pq", self.pq, "--calendar", bad)
            self.assertEqual(code, 2, out)
            self.assertIn("not a calendar server URL", out)
        self.assertEqual(Store(self.store_dir).addresses(), [])

    def test_apple_python_losing_a_calendar_to_tls_is_explained_once(self):
        self.init("--no-stamp")

        def fake_http(method, url, body=None, accept=""):
            if "a.pool.opentimestamps.org" in url:
                raise ots.TlsError(url, "[SSL: SSLV3_ALERT_HANDSHAKE_FAILURE] sslv3 alert handshake failure")
            return fake_calendar_answer(body, url)

        for version, shown in (("LibreSSL 2.8.3", 1), ("OpenSSL 3.5.0 8 Apr 2025", 0)):
            for address in Store(self.store_dir).addresses():
                path = os.path.join(self.store_dir, "statements", address + ".ots")
                if os.path.exists(path):
                    os.remove(path)
            with mock.patch.object(ots, "_http", fake_http), mock.patch.object(ots.ssl, "OPENSSL_VERSION", version):
                code, out = self.run_cli("stamp")
            self.assertEqual(code, 0, out)
            self.assertIn("3/4 Bitcoin calendars", out)
            self.assertEqual(out.count("Apple's Python cannot use TLS 1.3, so a.pool.opentimestamps.org was skipped; "
                                       "Homebrew's Python fixes it"), shown, out)


if __name__ == "__main__":
    unittest.main()
