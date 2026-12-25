#!/usr/bin/env python3
"""Check deployment from a client without logging verification URLs or cookies."""

import argparse
from pathlib import Path
import urllib.error
from urllib.parse import urlsplit
import urllib.request


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def get(opener, url, headers):
    request = urllib.request.Request(url, headers=headers)
    try:
        return opener.open(request, timeout=10)
    except urllib.error.HTTPError as response:
        return response


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    config = dict(line.split("=", 1) for line in (args.bundle / "gate.env").read_text().splitlines())
    site, verifier = config["CG_SITE_ORIGIN"], config["CG_VERIFIER_ORIGIN"]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with get(opener, site + "/api/__connguard-install-check", {"Accept": "application/json"}) as response:
            if response.status != 401:
                raise ValueError("the API did not require verification")
        headers = {"User-Agent": "ConnGuard-Install-Check/1.0", "Accept": "text/html", "Sec-Fetch-Dest": "document"}
        with get(opener, site + "/__connguard/start", headers) as response:
            target = response.headers.get("Location", "")
            parsed = urlsplit(target)
            if (response.status != 303 or f"{parsed.scheme}://{parsed.netloc}" != verifier
                    or parsed.path != "/guard/check" or not parsed.query.startswith("request=")):
                raise ValueError("the site did not start its verifier")
        with get(opener, target, headers) as response:
            if response.status != 200 or b"data-guard-token=" not in response.read(256 * 1024):
                raise ValueError("the verifier did not render the signed check")
    except ValueError as error:
        parser.exit(1, f"FAIL {error}\n")
    except (OSError, urllib.error.URLError):
        parser.exit(1, "FAIL could not establish HTTPS with the site or verifier\n")
    print("PASS unauthenticated API refusal and signed browser-check initialization")


if __name__ == "__main__":
    main()
