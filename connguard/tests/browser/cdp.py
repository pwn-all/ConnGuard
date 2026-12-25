"""Minimal Chrome DevTools Protocol client over --remote-debugging-pipe.

Standard library only: Chrome reads NUL-terminated JSON commands from fd 3 and
writes responses/events to fd 4, so no WebSocket client is needed.
"""

import json
import os
import shutil
import subprocess
import tempfile
import threading
import time


class CdpError(RuntimeError):
    pass


class Browser:
    """One headless Chrome process. Each `page()` gets its own browser context
    (fresh cookies, storage and HTTP cache), so tests do not leak state."""

    def __init__(self, chrome, flags=(), env=None, prefs=None):
        """`prefs` seeds the profile's Preferences, as a user's settings do;
        the fresh contexts of `page()` inherit them."""
        cmd_read, self._cmd_write = os.pipe()
        self._evt_read, evt_write = os.pipe()
        self._profile = tempfile.mkdtemp(prefix="connguard-chrome-")
        if prefs:
            os.makedirs(os.path.join(self._profile, "Default"))
            with open(os.path.join(self._profile, "Default", "Preferences"), "w") as f:
                json.dump(prefs, f)

        def wire_pipe_fds():
            os.dup2(cmd_read, 3)
            os.dup2(evt_write, 4)

        args = [
            chrome,
            "--headless",
            "--no-sandbox",
            "--disable-gpu",
            "--no-first-run",
            "--remote-debugging-pipe",
            f"--user-data-dir={self._profile}",
            *flags,
            "about:blank",
        ]
        self.proc = subprocess.Popen(
            args,
            preexec_fn=wire_pipe_fds,
            pass_fds=(3, 4),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        os.close(cmd_read)
        os.close(evt_write)
        self._next_id = 0
        self._lock = threading.Lock()
        self._replies = {}
        self._cond = threading.Condition()
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        buf = b""
        while True:
            chunk = os.read(self._evt_read, 1 << 16)
            if not chunk:
                break
            buf += chunk
            while b"\0" in buf:
                raw, buf = buf.split(b"\0", 1)
                msg = json.loads(raw)
                if "id" in msg:
                    with self._cond:
                        self._replies[msg["id"]] = msg
                        self._cond.notify_all()
        with self._cond:
            self._replies[None] = {"error": {"message": "browser exited"}}
            self._cond.notify_all()

    def send(self, method, params=None, session=None, timeout=30):
        return self.send_all([(method, params)], session, timeout)[0]

    def send_all(self, calls, session=None, timeout=30):
        """Write every (method, params) before reading any reply, so Chrome
        takes them in order without a round trip between them."""
        ids = []
        with self._lock:
            for method, params in calls:
                self._next_id += 1
                ids.append(self._next_id)
                msg = {"id": self._next_id, "method": method, "params": params or {}}
                if session:
                    msg["sessionId"] = session
                os.write(self._cmd_write, json.dumps(msg).encode() + b"\0")
        deadline = time.monotonic() + timeout
        return [self._reply(method, msg_id, deadline, timeout) for (method, _), msg_id in zip(calls, ids)]

    def _reply(self, method, msg_id, deadline, timeout):
        with self._cond:
            while msg_id not in self._replies and None not in self._replies:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise CdpError(f"{method}: no reply within {timeout}s")
                self._cond.wait(left)
            reply = self._replies.pop(msg_id, None) or self._replies[None]
        if "error" in reply:
            raise CdpError(f"{method}: {reply['error'].get('message')}")
        return reply.get("result", {})

    def page(self, init_script=None, user_agent=None, platform=None, default_context=False, runtime=True):
        """`default_context` opens the page in the browser's own profile instead
        of a fresh context: extensions run only there. A page can tell that
        `runtime` is on."""
        context = None
        params = {"url": "about:blank"}
        if not default_context:
            context = self.send("Target.createBrowserContext")["browserContextId"]
            params["browserContextId"] = context
        target = self.send("Target.createTarget", params)["targetId"]
        session = self.send(
            "Target.attachToTarget", {"targetId": target, "flatten": True}
        )["sessionId"]
        page = Page(self, session, context, target)
        page.send("Page.enable")
        if runtime:
            page.send("Runtime.enable")
        if user_agent:
            override = {"userAgent": user_agent}
            if platform:
                override["platform"] = platform
            page.send("Emulation.setUserAgentOverride", override)
        if init_script:
            page.send("Page.addScriptToEvaluateOnNewDocument", {"source": init_script})
        return page

    def close(self):
        try:
            self.send("Browser.close", timeout=5)
        except CdpError:
            pass
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        os.close(self._cmd_write)
        self._reader.join(timeout=5)
        os.close(self._evt_read)
        shutil.rmtree(self._profile, ignore_errors=True)


class Page:
    def __init__(self, browser, session, context, target=None):
        self.browser = browser
        self.session = session
        self.context = context
        self.target = target

    def send(self, method, params=None, timeout=30):
        return self.browser.send(method, params, session=self.session, timeout=timeout)

    def send_all(self, calls, timeout=30):
        return self.browser.send_all(calls, session=self.session, timeout=timeout)

    def goto(self, url):
        result = self.send("Page.navigate", {"url": url})
        if result.get("errorText"):
            raise CdpError(f"navigation to {url} failed: {result['errorText']}")

    def evaluate(self, expression):
        """Evaluate in the page; promises are awaited, the value returned as JSON."""
        result = self.send(
            "Runtime.evaluate",
            {"expression": expression, "returnByValue": True, "awaitPromise": True},
        )
        if "exceptionDetails" in result:
            raise CdpError(result["exceptionDetails"].get("text", "evaluation failed"))
        return result["result"].get("value")

    def wait_for(self, expression, timeout=45, interval=0.2):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.evaluate(expression):
                return
            time.sleep(interval)
        raise CdpError(f"timed out waiting for: {expression}")

    def close(self):
        if self.context is None:
            self.browser.send("Target.closeTarget", {"targetId": self.target})
        else:
            self.browser.send("Target.disposeBrowserContext", {"browserContextId": self.context})
