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

# ------------------------------------------- what verification actually proves
# The point of tls_ca, demonstrated rather than asserted: an unverified client is
# satisfied by ANY certificate, so encryption proves nothing about who answered.
# With a CA configured, only the cert that CA issued - and only when it names the
# address being connected to - is accepted.
def make_pki(d):
    """CA + correct leaf (SAN IP:127.0.0.1) + leaf with the wrong name + a rogue
    leaf from an unrelated key, so every failure mode is present."""
    d = Path(d)

    def run(*a):
        subprocess.run([OPENSSL, *a], check=True, capture_output=True)
    run("req", "-x509", "-newkey", "rsa:2048", "-keyout", str(d / "ca.key"),
        "-out", str(d / "ca.crt"), "-nodes", "-days", "5", "-subj", "/CN=test-lan-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign")
    (d / "san_ok.cnf").write_text("subjectAltName=IP:127.0.0.1\n")
    (d / "san_bad.cnf").write_text("subjectAltName=DNS:some-other-router\n")
    for name in ("good", "badname"):
        run("req", "-newkey", "rsa:2048", "-keyout", str(d / f"{name}.key"),
            "-out", str(d / f"{name}.csr"), "-nodes", "-subj", "/CN=mikrotik-api")
        run("x509", "-req", "-in", str(d / f"{name}.csr"), "-CA", str(d / "ca.crt"),
            "-CAkey", str(d / "ca.key"), "-CAcreateserial", "-days", "5",
            "-extfile", str(d / ("san_ok.cnf" if name == "good" else "san_bad.cnf")),
            "-out", str(d / f"{name}.crt"))
    run("req", "-x509", "-newkey", "rsa:2048", "-keyout", str(d / "rogue.key"),
        "-out", str(d / "rogue.crt"), "-nodes", "-days", "5", "-subj",
        "/CN=mikrotik-api", "-addext", "subjectAltName=IP:127.0.0.1")
    return d / "ca.crt"


def serve_tls(cert, key):
    """TLS endpoint that only has to complete the handshake; returns its socket."""
    ctx = server.ssl.SSLContext(server.ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(cert), str(key))
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                raw, _ = srv.accept()
            except OSError:
                return
            try:
                ctx.wrap_socket(raw, server_side=True).close()
            except Exception:
                pass            # a rejected client IS the test succeeding
    threading.Thread(target=loop, daemon=True).start()
    return srv


if OPENSSL:
    pki = Path(os.environ["DASH_BASE"]) / "pki"
    pki.mkdir()
    ca_crt = make_pki(pki)
    servers = {n: serve_tls(pki / f"{n}.crt", pki / f"{n}.key")
               for n in ("good", "badname", "rogue")}

    def try_connect(mode, which):
        """('ok', tls version) or ('refused', short reason)"""
        wrap = (server.router_ssl_wrapper("127.0.0.1") if mode == "plain"
                else server.router_ssl_wrapper("127.0.0.1", str(ca_crt)))
        s = socket.create_connection(("127.0.0.1", servers[which].getsockname()[1]),
                                     timeout=8)
        try:
            t = wrap(s)
            v = t.version()
            t.close()
            return "ok", v
        except Exception as e:
            return "refused", str(e)[:100]

    for which in ("good", "badname", "rogue"):
        r, v = try_connect("plain", which)
        check(f"UNVERIFIED client accepts the {which} certificate (this is the hole)",
              r == "ok", v)
    r, why = try_connect("ca", "good")
    check("VERIFIED client accepts the cert its CA signed, naming this IP",
          r == "ok", why)
    r, why = try_connect("ca", "badname")
    check("VERIFIED client rejects a right-CA cert naming a DIFFERENT host",
          r == "refused" and "mismatch" in why.lower(), why)
    r, why = try_connect("ca", "rogue")
    check("VERIFIED client rejects a look-alike cert from an unrelated key",
          r == "refused" and "certificate verify failed" in why, why)

    try:
        server.resolve_ca_bundle("does-not-exist.crt")
        check("missing tls_ca file is an error", False, "no error raised")
    except server.TLSConfigError as e:
        check("missing tls_ca file fails loudly, with the export hint",
              "export-certificate" in str(e))
    check("tls_ca is a profile key (saved/switched per router)",
          "tls_ca" in server._PROFILE_KEYS)
    check("tls_ca defaults to empty, so encrypt-only stays the shipped default",
          server.DEFAULT_CONFIG["tls_ca"] == "")

    asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                        "tls": True, "tls_ca": "nope.crt"})))
    check("/api/config refuses a tls_ca that does not exist (no silent downgrade)",
          server.load_config().get("tls_ca") != "nope.crt")
    bad_ca = asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                                "tls": False, "tls_ca": str(ca_crt)})))
    check("/api/config rejects tls_ca without tls (verification needs encryption)",
          getattr(bad_ca, "status_code", None) == 400)
    asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                        "tls": True, "tls_ca": str(ca_crt)})))
    check("/api/config accepts a real CA file",
          server.load_config()["tls_ca"] == str(ca_crt))
    for s in servers.values():
        s.close()

print()
if fails:
    print(f"{len(fails)} FAILED: {', '.join(fails)}")
    sys.exit(1)
print("all api-ssl checks passed")
