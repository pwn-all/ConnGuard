"""Headless Firefox driven over Marionette, standard library only.

The binary is $CONNGUARD_TEST_FIREFOX, else target/test-browser/firefox/firefox;
$CONNGUARD_TEST_FIREFOX_LIBS is prepended to its LD_LIBRARY_PATH (a release
tarball on a server image lacks GTK). Tests skip without one; a configured or
found Firefox that does not start fails them.
"""

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from chrome import ROOT

CONFIGURED = os.environ.get("CONNGUARD_TEST_FIREFOX")
BINARY = CONFIGURED or os.path.join(ROOT, "firefox", "firefox")

PREFS = {
    "browser.shell.checkDefaultBrowser": False,
    "browser.startup.homepage_override.mstone": "ignore",
    "browser.tabs.warnOnClose": False,
    "datareporting.policy.dataSubmissionEnabled": False,
    "toolkit.telemetry.reportingpolicy.firstRun": False,
    "app.update.enabled": False,
}


def require():
    """Skip without a Firefox; a configured path that is not there is an error."""
    if not os.path.exists(BINARY):
        if CONFIGURED:
            raise FileNotFoundError(f"CONNGUARD_TEST_FIREFOX={CONFIGURED}: no such file")
        raise unittest.SkipTest("no Firefox: set CONNGUARD_TEST_FIREFOX")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Firefox:
    """One headless Firefox with its own profile and `prefs` (about:config
    values), and one Marionette session on its first tab."""

    def __init__(self, prefs=None):
        require()
        self._profile = tempfile.mkdtemp(prefix="connguard-firefox-")
        port = _free_port()
        with open(os.path.join(self._profile, "user.js"), "w") as f:
            for name, value in {**PREFS, "marionette.port": port, **(prefs or {})}.items():
                f.write(f"user_pref({json.dumps(name)}, {json.dumps(value)});\n")
        env = dict(os.environ, HOME=self._profile)
        libs = os.environ.get("CONNGUARD_TEST_FIREFOX_LIBS")
        if libs:
            env["LD_LIBRARY_PATH"] = ":".join([libs, env.get("LD_LIBRARY_PATH", "")]).rstrip(":")
        stderr = os.path.join(self._profile, "stderr.log")
        try:
            with open(stderr, "wb") as err:
                self.proc = subprocess.Popen(
                    [BINARY, "--headless", "--marionette", "--no-remote", "--profile", self._profile,
                     "-width", "1280", "-height", "900"],
                    env=env, stdout=subprocess.DEVNULL, stderr=err,
                )
        except BaseException:
            shutil.rmtree(self._profile, ignore_errors=True)
            raise
        self._next_id = 0
        self._buf = b""
        deadline = time.monotonic() + 60
        while True:
            try:
                self._sock = socket.create_connection(("127.0.0.1", port), timeout=60)
                break
            except OSError:
                if time.monotonic() > deadline or self.proc.poll() is not None:
                    with open(stderr, "rb") as err:
                        tail = err.read()[-2000:].decode(errors="replace")
                    self.close()
                    raise RuntimeError(f"Firefox did not start ({BINARY}):\n{tail}")
                time.sleep(0.2)
        self._read()
        self.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True}}})

    def _recv(self):
        chunk = self._sock.recv(1 << 16)
        if not chunk:
            raise ConnectionError("Marionette closed")
        return chunk

    def _read(self):
        while b":" not in self._buf:
            self._buf += self._recv()
        size, rest = self._buf.split(b":", 1)
        size = int(size)
        while len(rest) < size:
            rest += self._recv()
        self._buf = rest[size:]
        return json.loads(rest[:size])

    def cmd(self, name, params=None):
        self._next_id += 1
        data = json.dumps([0, self._next_id, name, params or {}]).encode()
        self._sock.sendall(str(len(data)).encode() + b":" + data)
        while True:
            msg = self._read()
            if msg[0] == 1 and msg[1] == self._next_id:
                if msg[2]:
                    raise RuntimeError(f"{name}: {msg[2]}")
                return msg[3]

    def evaluate(self, script):
        """Run `script` (a function body) in the current tab; its return value."""
        return self.cmd("WebDriver:ExecuteScript", {"script": script, "args": []}).get("value")

    def goto(self, url, wait=True):
        self.cmd("WebDriver:Navigate", {"url": url, "pageLoadStrategy": "normal" if wait else "none"})

    def background_tab(self):
        """Open a tab behind the current one and make it the one commands go to."""
        tab = self.cmd("WebDriver:NewWindow", {"type": "tab", "focus": False})["handle"]
        self.cmd("WebDriver:SwitchToWindow", {"handle": tab, "focus": False})
        return tab

    def bring_to_front(self, tab):
        self.cmd("WebDriver:SwitchToWindow", {"handle": tab, "focus": True})

    def wait_for(self, script, timeout=45, interval=0.2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.evaluate(script):
                return
            time.sleep(interval)
        raise TimeoutError(f"timed out waiting for: {script}")

    def close(self):
        try:
            self.cmd("WebDriver:DeleteSession")
        except Exception:  # noqa: BLE001 - closing anyway
            pass
        if hasattr(self, "_sock"):
            self._sock.close()
        self.proc.terminate()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        shutil.rmtree(self._profile, ignore_errors=True)
