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
import json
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

    # ------------------------------------------------- uploading it from the browser
    CERTS_DIR = Path(os.environ["DASH_BASE"]) / "certs"
    ca_pem = ca_crt.read_text()
    good_port = servers["good"].getsockname()[1]
    rogue_port = servers["rogue"].getsockname()[1]

    class UpReq:                    # api_ca_upload reads the raw body, like the UI
        def __init__(self, obj):
            self._b = obj

        async def body(self):
            return json.dumps(self._b).encode()

    class RawReq:                   # for the oversize guard: bytes, not JSON
        def __init__(self, raw):
            self._raw = raw

        async def body(self):
            return self._raw

    def why(r):
        """Message from a JSONResponse the endpoint rejected with."""
        try:
            return json.loads(r.body)
        except Exception:
            return r if isinstance(r, dict) else {}

    def anchor_works(fname, which):
        """Connect to the fake router using ONLY the stored file, by name."""
        wrap = server.router_ssl_wrapper("127.0.0.1",
                                         str(CERTS_DIR / fname))
        s = socket.create_connection(("127.0.0.1", servers[which].getsockname()[1]),
                                     timeout=8)
        try:
            wrap(s).close()
            return "ok"
        except Exception as e:
            return str(e)[:60]
        finally:
            s.close()

    up = asyncio.run(server.api_ca_upload(UpReq(
        {"name": "lan-ca.crt", "pem": ca_pem, "host": "127.0.0.1", "port": good_port})))
    ANCHOR = up.get("file", "")
    check("upload installs the CA under data/certs/", up.get("ok")
          and (CERTS_DIR / ANCHOR).is_file(), up.get("error") or ANCHOR)
    check("the stored file is what tls_ca resolves by name",
          server.resolve_ca_bundle(ANCHOR).read_text().strip() == ca_pem.strip())
    check("the uploaded anchor actually verifies the router it was made for",
          anchor_works(ANCHOR, "good") == "ok", anchor_works(ANCHOR, "good"))
    check("the upload says which router it was checked against",
          up.get("match") == "match", f"{up.get('match')} :{up.get('port')}")
    inf = up["certs"][0]
    check("the reply names what was installed (subject, expiry)",
          inf["subject"] == "CN=test-lan-ca" and inf["days_left"] > 0,
          f"{inf['subject']} expires {inf['expires']}")
    check("and its fingerprint, so it can be compared with the router's own",
          len(inf["sha256"]) == 64, inf["sha256"][:16] + "…")

    # a RouterOS export wraps the passphrase-protected PRIVATE KEY in the same
    # file: the key must never reach the disk, the certificate must still work
    # The stored name comes from the CERTIFICATE, not from the filename: RouterOS
    # exports every router's CA as lan-ca.crt, so trusting the filename is exactly
    # how one router's anchor silently replaces another's.
    combo = ca_pem + (pki / "ca.key").read_text()
    up2 = asyncio.run(server.api_ca_upload(UpReq({"name": "lan-ca.crt", "pem": combo})))
    check("the stored name is derived from the certificate, not the filename",
          up2.get("file") == ANCHOR and ANCHOR != "lan-ca.crt"
          and ANCHOR.startswith("test-lan-ca-") and len(ANCHOR) > len("test-lan-ca-.crt"),
          ANCHOR)
    stored = (CERTS_DIR / ANCHOR).read_text()
    check("a RouterOS export (cert + key) stores ONLY the public certificate",
          "PRIVATE KEY" not in stored and "BEGIN CERTIFICATE" in stored)
    check("and it says the key was dropped, rather than swallowing it silently",
          "private key" in (up2.get("note") or ""), up2.get("note"))
    check("the stripped file still works as an anchor",
          anchor_works(ANCHOR, "good") == "ok", anchor_works(ANCHOR, "good"))
    again = asyncio.run(server.api_ca_upload(UpReq({"name": "lan-ca.crt", "pem": ca_pem})))
    check("re-uploading the same certificate lands on the same name (no copies pile up)",
          again.get("file") == ANCHOR and again.get("created") is False, again.get("file"))
    check("and it says so instead of pretending something changed",
          "already installed" in (again.get("note") or ""), again.get("note"))

    # Two DIFFERENT certificates sent under the SAME filename can therefore never
    # collide — the exact shape of the two-router case that broke a live board.
    other_pem = (pki / "rogue.crt").read_text()      # look-alike, unrelated key
    second = asyncio.run(server.api_ca_upload(UpReq({"name": "lan-ca.crt",
                                                     "pem": other_pem})))
    check("a different certificate cannot overwrite an installed anchor",
          second.get("ok") and second.get("file") != ANCHOR, second.get("file"))
    check("both files survive, each holding what it held",
          (CERTS_DIR / ANCHOR).read_text().strip() == ca_pem.strip()
          and "BEGIN CERTIFICATE" in (CERTS_DIR / second["file"]).read_text())

    check("the upload reports which profiles already trust an anchor",
          server.anchors_in_use(ANCHOR) == [], str(server.anchors_in_use(ANCHOR)))
    asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api", "tls": True,
                                       "tls_ca": ANCHOR})))
    check("and 'used_by' names the profile pointing at it",
          server.anchors_in_use(ANCHOR) == ["192.0.2.9"],
          str(server.anchors_in_use(ANCHOR)))
    lst = server.api_ca_list()["anchors"]
    check("the anchor list offers every installed anchor with subject and expiry",
          any(a["file"] == ANCHOR and a["subject"].startswith("CN=")
              and a["days_left"] > 0 and a["used_by"] == ["192.0.2.9"] for a in lst),
          [(a["file"], a["used_by"]) for a in lst])
    check("and hides files in that folder which are not anchors",
          all(a["file"] != "server.crt" for a in lst))

    # A leaf certificate cannot vouch for a router: alone it is refused, and with
    # its CA alongside it is left out instead of sinking the whole upload.
    leaf_pem = (pki / "good.crt").read_text()
    leafonly = asyncio.run(server.api_ca_upload(UpReq({"name": "leaf.crt",
                                                       "pem": leaf_pem})))
    check("a leaf certificate is refused as an anchor (it vouches for nothing)",
          getattr(leafonly, "status_code", None) == 400
          and "leaf" in why(leafonly).get("error", ""), why(leafonly).get("error", "")[:70])
    both = asyncio.run(server.api_ca_upload(UpReq({"name": "ca-plus-leaf.crt",
                                                   "pem": ca_pem + leaf_pem})))
    check("a CA uploaded together with its leaf still installs the CA",
          both.get("ok") and len(both.get("certs", [])) == 1,
          both.get("error") or both.get("certs"))
    check("and it says the leaf was left out, so the stored file is no mystery",
          "leaf" in (both.get("note") or "").lower(), both.get("note"))
    check("the stored file is only the anchor (so it lands on the anchor's own name)",
          both.get("file") == ANCHOR
          and (CERTS_DIR / ANCHOR).read_text().strip() == ca_pem.strip(),
          both.get("file"))
    check("an anchor installed this way is accepted by the config endpoint",
          asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                             "tls": True,
                                             "tls_ca": ANCHOR}))).get("ok"))

    bad = asyncio.run(server.api_ca_upload(UpReq({"name": "x.crt", "pem": "junk"})))
    check("junk is refused with an explanation",
          getattr(bad, "status_code", None) == 400
          and "certificate" in why(bad).get("error", "").lower(),
          why(bad).get("error", "")[:70])
    keyonly = asyncio.run(server.api_ca_upload(UpReq(
        {"name": "x.crt", "pem": (pki / "ca.key").read_text()})))
    check("a bare private key is refused and points at the CA export command",
          getattr(keyonly, "status_code", None) == 400
          and "export-certificate" in why(keyonly).get("error", ""),
          why(keyonly).get("error", "")[:70])
    empty = asyncio.run(server.api_ca_upload(UpReq({"name": "x.crt", "pem": "   "})))
    check("an empty upload is refused", getattr(empty, "status_code", None) == 400)
    notjson = asyncio.run(server.api_ca_upload(RawReq(b"just some bytes, not json")))
    check("a body that is not JSON is refused, not crashed on",
          getattr(notjson, "status_code", None) == 400)
    big = asyncio.run(server.api_ca_upload(RawReq(b"x" * 70000)))
    check("a huge 'CA file' is refused (an upload endpoint needs a ceiling)",
          getattr(big, "status_code", None) == 413)

    # A browser can claim any filename; it no longer decides anything at all.
    trav = asyncio.run(server.api_ca_upload(UpReq(
        {"name": "../../../../etc/evil.crt", "pem": ca_pem})))
    check("a hostile filename changes nothing — the content names the file",
          trav["file"] == ANCHOR and (CERTS_DIR / trav["file"]).resolve()
          .is_relative_to(CERTS_DIR.resolve()), trav["file"])
    check("the uploaded name is usable as tls_ca straight away",
          asyncio.run(server.api_config(Req({"host": "192.0.2.9", "user": "api",
                                             "tls": True,
                                             "tls_ca": trav["file"]}))).get("ok")
          and server.load_config()["tls_ca"] == trav["file"], trav["file"])

    mism = asyncio.run(server.api_ca_upload(UpReq(
        {"name": "wrong-router.crt", "pem": ca_pem, "host": "127.0.0.1",
         "port": rogue_port})))
    check("uploading the WRONG router's CA is caught at once, not in a failed poll",
          mism.get("match") == "mismatch", f"{mism.get('match')} :{mism.get('port')}")
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    free = closed.getsockname()[1]
    closed.close()
    none = asyncio.run(server.api_ca_upload(UpReq(
        {"name": "dark.crt", "pem": ca_pem, "host": "127.0.0.1", "port": free})))
    check("an unreachable router is reported, never guessed at",
          none.get("match") in ("refused", "unreachable"), none.get("match"))
    check("no key material of any kind was written to data/certs/",
          not any("PRIVATE KEY" in p.read_text() for p in CERTS_DIR.iterdir()))

    for s in servers.values():
        s.close()

print()
if fails:
    print(f"{len(fails)} FAILED: {', '.join(fails)}")
    sys.exit(1)
print("all api-ssl checks passed")
