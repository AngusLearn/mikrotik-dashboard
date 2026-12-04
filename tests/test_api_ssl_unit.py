# Unit tests for the encrypted router connection (RouterOS api-ssl on 8729):
#   venv/bin/python tests/test_api_ssl_unit.py
#
# Live coverage of "does the router accept us" needs a certificate bound on the
# router (/ip service set api-ssl certificate=...), which a unit test cannot
# create. What IS testable here is the client half: that the profile flag
# reaches librouteros, that the wrapper performs a real TLS handshake against a
# self-signed (untrusted) certificate, and that the API accepts the flag/port.
import asyncio
import hashlib
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

os.environ["DASH_BASE"] = tempfile.mkdtemp(prefix="dash-apissl-test-")
(Path(os.environ["DASH_BASE"]) / "static").mkdir()
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402

fails = []


def check(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {extra}" if extra else ""))
    if not ok:
        fails.append(name)


# ---------------------------------------------------------------- config plumbing
check("tls is a profile key (so it is saved, switched and diffed per profile)",
      "tls" in server._PROFILE_KEYS, str(server._PROFILE_KEYS))
check("tls defaults to off — existing installs keep the plaintext API untouched",
      server.DEFAULT_CONFIG["tls"] is False)
check("port still defaults to the plaintext API port 8728",
      server.DEFAULT_CONFIG["port"] == 8728)

mon = server.RouterMonitor("unit-test-profile")
p_creds = mon.creds({"profiles": {"unit-test-profile": {
    "host": "192.0.2.5", "user": "u", "password": "p", "port": 8729, "tls": True}}})
check("creds() carries tls through to the sampler", p_creds.get("tls") is True)
check("creds() carries the api-ssl port", p_creds.get("port") == 8729)
off_creds = mon.creds({"profiles": {"unit-test-profile": {
    "host": "192.0.2.5", "user": "u", "password": "p", "port": 8728}}})
check("a profile without the flag reads as plaintext (not a broken TLS attempt)",
      not off_creds.get("tls"))
check("changing the flag changes the creds dict -> the sampler reconnects",
      p_creds != off_creds)

# ---------------------------------------------------------------- /api/config
_start_monitor_calls = []
server.start_monitor = lambda name: _start_monitor_calls.append(name)   # no real sampler


class Req:
    def __init__(self, body):
        self._b = body

    async def json(self):
        return self._b


out = asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                         "password": "x", "tls": True, "port": "8729"})))
cfg = server.load_config()
check("/api/config stores tls=true", out.get("ok") and cfg["tls"] is True)
check("/api/config coerces the port to an int (a string would break every poll)",
      cfg["port"] == 8729, repr(cfg["port"]))
check("saving tls reuses _PROFILE_KEYS, so it lands in the named profile too",
      cfg["profiles"]["192.0.2.9"]["tls"] is True)
bad = asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                         "port": "not-a-port"})))
check("/api/config rejects a junk port instead of poisoning the config",
      getattr(bad, "status_code", None) == 400)
check("a junk port did not overwrite the good one",
      server.load_config()["port"] == 8729)
asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api", "tls": False})))
check("tls can be switched back off", server.load_config()["tls"] is False)

# ---------------------------------------------------------------- real handshake
OPENSSL = shutil.which("openssl")
if not OPENSSL:
    print("SKIP handshake checks (no openssl to make a throwaway certificate)")
else:
    d = Path(os.environ["DASH_BASE"])
    crt, key = d / "r.crt", d / "r.key"
    subprocess.run(
        [OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
         "-out", str(crt), "-nodes", "-days", "5", "-subj", "/CN=mikrotik-api"],
        check=True, capture_output=True)

    ctx_srv = server.ssl.SSLContext(server.ssl.PROTOCOL_TLS_SERVER)
    ctx_srv.load_cert_chain(str(crt), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    peer = {}

    def serve_once():
        try:
            raw, _ = srv.accept()
            tls = ctx_srv.wrap_socket(raw, server_side=True)
            tls.recv(16)
            peer["version"] = tls.version()
            tls.close()
        except Exception as e:            # keep the test honest, never hang
            peer["error"] = repr(e)
    threading.Thread(target=serve_once, daemon=True).start()

    wrap = server.router_ssl_wrapper("192.0.2.5")
    cli = socket.create_connection(("127.0.0.1", port), timeout=8)
    tls = wrap(cli)                       # self-signed, untrusted: must still connect
    check("wrapper handshakes with an UNTRUSTED self-signed certificate",
          (tls.version() or "").startswith("TLSv"), tls.version())
    check("certificate was NOT verified (empty getpeercert() is the CERT_NONE signature)",
          tls.getpeercert() == {}, str(tls.getpeercert()))
    tls.sendall(b"probe")
    for _ in range(50):
        if "version" in peer or "error" in peer:
            break
        time.sleep(0.05)
    check("the peer really did complete a TLS session with us",
          peer.get("version", "").startswith("TLSv"), str(peer))

    class FakeApi:
        pass
    expected = hashlib.sha256(tls.getpeercert(True)).hexdigest().upper()

    def node(**attrs):
        n = FakeApi()                       # instance attributes, as real objects have
        for k, v in attrs.items():
            setattr(n, k, v)
        return n

    # the real librouteros 4.2 shape: Api -> protocol -> transport -> sock
    chain = node(protocol=node(transport=node(sock=tls)))
    fp = server.router_ssl_fingerprint(chain)
    check("fingerprint matches the certificate actually presented (real librouteros chain)",
          fp == expected, fp[:24])
    # a differently-named chain must work too: the point is not to hard-code
    odd = node(anything=node(tls_socket=tls))
    check("found through any attribute path, so a librouteros rename cannot blind it",
          server.router_ssl_fingerprint(odd) == expected)
    try:                        # the check that would have caught the original bug
        from librouteros.api import Api
        from librouteros.connections import SocketTransport
        from librouteros.protocol import ApiProtocol
        real = Api(ApiProtocol(SocketTransport(tls), "ASCII"))
        check("works on a genuine librouteros object graph",
              server.router_ssl_fingerprint(real) == expected)
    except Exception as e:
        print("SKIP real librouteros graph check:", e)
    check("fingerprint of a non-TLS connection degrades to a note, not a crash",
          "unavailable" in server.router_ssl_fingerprint(type("A", (), {})()))
    tls.close()
    srv.close()

print()
if fails:
    print(f"{len(fails)} FAILED: {', '.join(fails)}")
    sys.exit(1)
print("all api-ssl checks passed")
