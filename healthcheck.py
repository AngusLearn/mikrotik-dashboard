#!/usr/bin/env python3
"""Container healthcheck: passes whether the dashboard serves HTTP or HTTPS.

Docker has no CA for a LAN certificate, and an unauthenticated loopback probe
does not need one: the question here is "is the app answering", not "is this
certificate trusted" — the browser is what checks trust. So the HTTPS attempt
skips verification on purpose, and it is tried first because a TLS-only
dashboard must still report healthy (a plain-HTTP-only check would mark the
container unhealthy and `restart: unless-stopped` would loop it forever).

Any HTTP status below 500 counts as alive: /login answers 200, or 302 to /setup
on a dashboard whose owner has not created the account yet.
"""
import os
import ssl
import sys
import urllib.request
from urllib.error import HTTPError

PORT = os.environ.get("DASH_PORT", "8899")

for scheme in ("https", "http"):
    ctx = ssl._create_unverified_context() if scheme == "https" else None
    try:
        with urllib.request.urlopen(f"{scheme}://127.0.0.1:{PORT}/login",
                                    timeout=4, context=ctx) as r:
            sys.exit(0 if r.status < 500 else 1)
    except HTTPError as e:            # answered, just not with 2xx
        sys.exit(0 if e.code < 500 else 1)
    except Exception:                 # wrong protocol, refused, timeout
        continue

sys.exit(1)
