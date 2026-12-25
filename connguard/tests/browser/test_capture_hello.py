"""capture_hello.py, the recorder behind tests/fixtures/*_client_hello.hex,
against openssl s_server and s_client on loopback. Skipped without openssl.
Run: python3 -m unittest discover -s tests/browser
"""

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "capture_hello.py")
OPENSSL = shutil.which("openssl")
REQUEST = b"GET / HTTP/1.0\r\n\r\n"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_listening(port, proc, timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"exited with {proc.returncode}")
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"nothing listens on {port}")


@unittest.skipUnless(OPENSSL, "needs openssl")
class CaptureHello(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="capture-hello-")
        key, cert = cls.path("key.pem"), cls.path("cert.pem")
        subprocess.run(
            [OPENSSL, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
             "-nodes", "-subj", "/CN=localhost", "-days", "1", "-keyout", key, "-out", cert],
            check=True, capture_output=True)
        cls.upstream = free_port()
        cls.server = subprocess.Popen(
            [OPENSSL, "s_server", "-accept", f"127.0.0.1:{cls.upstream}", "-cert", cert,
             "-key", key, "-www", "-quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_listening(cls.upstream, cls.server)

    @classmethod
    def tearDownClass(cls):
        cls.server.kill()
        cls.server.wait()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def path(cls, name):
        return os.path.join(cls.tmp, name)

    def capture(self, name, *flags):
        """Start a recorder; returns (port, its JSON-lines file)."""
        port, out = free_port(), self.path(name + ".jsonl")
        proc = subprocess.Popen([sys.executable, SCRIPT, str(port), str(self.upstream), out,
                                 "--label", name, *flags])
        self.addCleanup(proc.wait)
        self.addCleanup(proc.kill)
        wait_listening(port, proc)
        return port, out

    def client(self, port, *flags):
        done = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
             "-ign_eof", *flags],
            input=REQUEST, capture_output=True, timeout=20)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout.decode(errors="replace")

    def lines(self, out):
        with open(out) as f:
            return [json.loads(line) for line in f]

    def test_fresh_and_resumed_hellos(self):
        fixture, session = self.path("fresh.hex"), self.path("session.pem")
        port, out = self.capture("fresh", "--fixture", fixture)
        self.client(port, "-sess_out", session)
        first = self.lines(out)[0]
        self.assertEqual((first["label"], first["single_record"], first["has_psk"]),
                         ("fresh", True, False))
        with open(fixture) as f:
            written = f.read()
        self.assertEqual(written.count("\n"), 1)
        self.assertTrue(written.startswith("16"), written[:10])
        self.assertEqual(written.strip(), first["record_hex"])
        record = bytes.fromhex(written.strip())
        self.assertEqual(5 + int.from_bytes(record[3:5], "big"), len(record))

        self.assertIn("Reused", self.client(port, "-sess_in", session))
        second = self.lines(out)[1]
        self.assertEqual((second["single_record"], second["has_psk"]), (True, True))
        with open(fixture) as f:
            self.assertEqual(f.read(), written, "only the first match is written")

        # --resumed skips fresh hellos and takes the PSK one.
        resumed = self.path("resumed.hex")
        port, out = self.capture("resumed", "--fixture", resumed, "--resumed")
        self.client(port)
        self.assertFalse(os.path.exists(resumed))
        self.client(port, "-sess_in", session)
        with open(resumed) as f:
            self.assertEqual(f.read().strip(), self.lines(out)[1]["record_hex"])

    def test_a_hello_split_over_records_is_flagged_and_never_written(self):
        fixture = self.path("split.hex")
        port, out = self.capture("split", "--fixture", fixture)
        self.client(port, "-max_send_frag", "512")
        line = self.lines(out)[0]
        self.assertFalse(line["single_record"])
        self.assertGreater(len(line["records_until_hello"]), 1)
        self.assertFalse(os.path.exists(fixture))


if __name__ == "__main__":
    unittest.main()
