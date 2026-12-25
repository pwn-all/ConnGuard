"""Locate (or fetch) the headless Chrome the browser tests run in.

Order: $CONNGUARD_TEST_CHROME, then a previous fetch under
target/test-browser/. `python3 tests/browser/chrome.py --fetch` downloads the
pinned Chrome for Testing there, the headless shell and the full build, and, on
Debian/Ubuntu, unpacks any shared libraries the host lacks next to them
(apt-get download + dpkg-deb; nothing is installed system-wide).
"""

import os
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

CHROME_VERSION = "159.0.8154.112"
# What the tests claim to be: another major than the engine's own is a finding.
MAJOR = CHROME_VERSION.split(".")[0]
CRATE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ROOT = os.path.join(CRATE, "target", "test-browser")
BUILDS = os.path.join(ROOT, CHROME_VERSION)
BINARY = os.path.join(BUILDS, "chrome-headless-shell-linux64", "chrome-headless-shell")
FULL_BINARY = os.path.join(BUILDS, "chrome-linux64", "chrome")
LIBROOT = os.path.join(ROOT, "libroot")
URL = f"https://storage.googleapis.com/chrome-for-testing-public/{CHROME_VERSION}/linux64/"
# Debian 13 packages for the libraries a server image usually lacks.
LIB_PACKAGES = [
    "libatk1.0-0t64", "libatk-bridge2.0-0t64", "libatspi2.0-0t64", "libxcomposite1",
    "libxdamage1", "libxfixes3", "libxrandr2", "libgbm1", "libxkbcommon0",
    "libasound2t64", "libdrm2", "libwayland-server0", "libxi6", "libxtst6",
    "libxshmfence1", "libcups2t64", "libcairo2", "libpango-1.0-0", "libnss3",
]


def _lib_dirs():
    dirs = []
    for base, _, files in os.walk(LIBROOT):
        if any(".so" in f for f in files):
            dirs.append(base)
    return dirs


def chrome():
    """(binary, env) for subprocess, or (None, reason) when unavailable."""
    env = dict(os.environ)
    binary = os.environ.get("CONNGUARD_TEST_CHROME")
    if not binary:
        if not os.path.exists(BINARY):
            return None, "no Chrome: set CONNGUARD_TEST_CHROME or run tests/browser/chrome.py --fetch"
        binary = BINARY
        dirs = _lib_dirs()
        if dirs:
            env["LD_LIBRARY_PATH"] = ":".join(dirs + [env.get("LD_LIBRARY_PATH", "")]).rstrip(":")
    return binary, env


def _missing_libs(env):
    out = subprocess.run(["ldd", BINARY, FULL_BINARY], env=env, capture_output=True, text=True).stdout
    return sorted({line.split()[0] for line in out.splitlines() if "not found" in line})


def fetch():
    os.makedirs(BUILDS, exist_ok=True)
    for binary in (BINARY, FULL_BINARY):
        if os.path.exists(binary):
            continue
        build = os.path.basename(os.path.dirname(binary))
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            archive = os.path.join(tmp, "chrome.zip")
            print(f"downloading {build} {CHROME_VERSION}…")
            urllib.request.urlretrieve(f"{URL}{build}.zip", archive)
            with zipfile.ZipFile(archive) as z:
                z.extractall(tmp)
            # zipfile drops the executable bits.
            for name in (os.path.basename(binary), "chrome_crashpad_handler"):
                path = os.path.join(tmp, build, name)
                if os.path.exists(path):
                    os.chmod(path, 0o755)
            # Moved when complete: an interrupted fetch leaves nothing to be taken for a browser.
            os.rename(os.path.join(tmp, build), os.path.dirname(binary))
    _, env = chrome()
    missing = _missing_libs(env)
    if missing and shutil.which("apt-get") and shutil.which("dpkg-deb"):
        print("unpacking missing shared libraries:", " ".join(missing))
        with tempfile.TemporaryDirectory(dir=ROOT) as debs:
            # A simulated install names them with the dependencies this host lacks.
            # Before Debian 13 and Ubuntu 24.04 their names had no "t64".
            known = subprocess.run(["apt-cache", "pkgnames"], capture_output=True, text=True).stdout.split()
            wanted = [p if p in known else p.replace("t64", "") for p in LIB_PACKAGES]
            plan = subprocess.run(["apt-get", "-s", "install", "--no-install-recommends", *wanted],
                                  capture_output=True, text=True).stdout
            packages = [line.split()[1] for line in plan.splitlines() if line.startswith("Inst ")]
            subprocess.run(["apt-get", "download", *packages], cwd=debs, capture_output=True)
            for deb in os.listdir(debs):
                subprocess.run(["dpkg-deb", "-x", os.path.join(debs, deb), LIBROOT], check=True)
        _, env = chrome()
        missing = _missing_libs(env)
    if missing:
        sys.exit("still missing: " + " ".join(missing))
    print("ready:", BINARY)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fetch"]:
        fetch()
    else:
        binary, info = chrome()
        print(binary or info)
