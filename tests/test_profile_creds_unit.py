"""Whose password is whose when a profile is saved from the browser?

Regression cover for the trap in /api/config: it used to snapshot the FLAT config
into whichever profile was being saved, so after touching two routers, an update
that left the password box blank (exactly what you do when you only want to add a
CA) could graft router A's password onto router B — and a blank username blanked
the profile, retiring its sampler and silently taking that router offline.
run: ./venv/bin/python tests/test_profile_creds_unit.py
"""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

os.environ["DASH_BASE"] = tempfile.mkdtemp(prefix="dash-profcreds-")
(Path(os.environ["DASH_BASE"]) / "static").mkdir()
(Path(os.environ["DASH_BASE"]) / "certs").mkdir()
(Path(os.environ["DASH_BASE"]) / "certs" / "lan-ca.crt").write_text("dummy-anchor")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import server  # noqa: E402

fails = []


def check(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {extra}" if extra else ""))
    if not ok:
        fails.append(name)


class Req:
    def __init__(self, body):
        self._b = body

    async def json(self):
        return self._b


A, B = "10.0.0.1", "10.0.0.2"
PW_A, PW_B = "alpha-pass-1", "beta-2"


def save(**kw):
    return asyncio.run(server.api_config(Req(kw)))


def prof(name):
    return server.load_config()["profiles"].get(name, {})


def secret(name):
    return prof(name).get("password") or ""


save(host=A, user="admin", password=PW_A, tls=True, port=8729)
save(host=B, user="monitor", password=PW_B, port=8728)
check("each router stores its own password",
      secret(A) == PW_A and secret(B) == PW_B)

# the trap itself: "just add a CA" to A, password box left empty as always
save(host=A, user="admin", tls=True, port=8729, tls_ca="lan-ca.crt")
check("adding a CA without retyping the password keeps THIS router's password",
      secret(A) == PW_A, f"len={len(secret(A))}")
check("and the CA is applied", prof(A).get("tls_ca") == "lan-ca.crt")

# the dialog does not have to be told the username again
save(host=A, user="", tls_ca="lan-ca.crt")
check("a blank username does not blank a working profile",
      prof(A).get("user") == "admin", prof(A).get("user"))
check("so its sampler still has credentials to poll with",
      server.RouterMonitor(A).creds(server.load_config()) is not None)

# a brand-new router must not inherit whichever password was saved last
save(host="10.0.0.3", user="fresh")
check("a new router is NOT handed another router's password",
      secret("10.0.0.3") == "", f"len={len(secret('10.0.0.3'))}")
check("the other routers are untouched by that",
      secret(A) == PW_A and secret(B) == PW_B)

# rotating a password still works, because the form does send one then
save(host=A, user="admin", password="rotated-pw")
check("typing a new password still rotates it", secret(A) == "rotated-pw",
      f"len={len(secret(A))}")
check("flat config mirrors the ACTIVE profile, not the last thing typed",
      server.load_config()["password"] == secret(server.load_config()["active"]))

def why(r):
    """Message from a JSONResponse the endpoint rejected with."""
    try:
        return json.loads(r.body)
    except Exception:
        return r if isinstance(r, dict) else {}


lst = server.api_profiles_list()
check("the profile list carries the port, so the edit form can prefill it",
      all("port" in p for p in lst["profiles"]))
check("and never a password", "password" not in json.dumps(lst))

# --- nothing that cannot connect may be created at all -----------------------
# This is what "delete the router, upload the .crt, press Save" used to do: the
# form invented 192.0.2.1 (the documentation example) as the IP and stored an
# inert profile with no username, which the board then showed as an offline
# router that would never connect and never explain itself.
r = save(host="", user="")
check("an empty Save creates no phantom router",
      getattr(r, "status_code", None) == 400
      and "192.0.2.1" not in server.load_config()["profiles"], why(r).get("error"))
r = save(host="192.0.2.1", user="")
check("a router without a username is refused rather than stored looking offline",
      getattr(r, "status_code", None) == 400
      and "192.0.2.1" not in server.load_config()["profiles"], why(r).get("error"))
check("and the message names what is missing", "username" in why(r).get("error", ""))
check("refusing changed nothing else",
      secret(A) == "rotated-pw" and secret(B) == PW_B)

print()
if fails:
    print(f"{len(fails)} FAILED: {', '.join(fails)}")
    sys.exit(1)
print("all profile-credential checks passed")
