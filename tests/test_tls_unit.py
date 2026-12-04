# Unit tests for the HTTPS/TLS layer (no router, no running server needed):
#   venv/bin/python tests/test_tls_unit.py
#
# Covers certificate selection (fail-closed: a half-configured TLS setup must
# never fall back to plaintext) and the SSLContext handed to uvicorn. Live
# handshake verification — "is this connection actually post-quantum" — is
# scripts/make-tls.sh check's job, because it needs a real client hello.
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ["DASH_BASE"] = tempfile.mkdtemp(prefix="dash-tls-test-")
(Path(os.environ["DASH_BASE"]) / "static").mkdir()
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import server  # noqa: E402

fails = []


def check(name, ok, extra=""):
    print(("PASS " if ok else "FAIL ") + name + (f"  {extra}" if extra else ""))
    if not ok:
        fails.append(name)


def raises(name, fn, needle=""):
    try:
        fn()
    except server.TLSConfigError as e:
        check(name, needle in str(e), str(e))
    except Exception as e:            # wrong exception type still fails loudly
        check(name, False, f"wrong error {type(e).__name__}: {e}")
    else:
        check(name, False, "no error raised")


OPENSSL = shutil.which("openssl")
if not OPENSSL:
    print("SKIP: this test makes a throwaway certificate, it needs openssl")
    sys.exit(0)

BASE = Path(os.environ["DASH_BASE"])
CERTS = BASE / "certs"
CERTS.mkdir()

# ---------------------------------------------------------------- no config
for k in ("DASH_TLS_CERT", "DASH_TLS_KEY", "DASH_TLS_DISABLE"):
    os.environ.pop(k, None)
check("no cert configured -> plain HTTP", server.resolve_tls() is None)

# ---------------------------------------------------------------- CLI pair
cli_dir = BASE / "cli"
cli_dir.mkdir()
subprocess.run(                           # rsa:2048 — works on OpenSSL 1.1..4.x
    [OPENSSL, "req", "-x509", "-newkey", "rsa:2048", "-keyout",
     str(cli_dir / "s.key"), "-out", str(cli_dir / "s.crt"), "-nodes",
     "-days", "5", "-subj", "/CN=tls-test",
     "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
    check=True, capture_output=True)
crt, key = cli_dir / "s.crt", cli_dir / "s.key"

check("CLI pair resolves", server.resolve_tls(str(crt), str(key)) == (crt, key))
raises("CLI cert without key is an error", lambda: server.resolve_tls(str(crt), None),
       "must be given together")
raises("CLI key without cert is an error", lambda: server.resolve_tls(None, str(key)),
       "must be given together")
raises("missing file is an error",
       lambda: server.resolve_tls(str(BASE / "nope.crt"), str(key)), "does not exist")

# ---------------------------------------------------------------- env pair
os.environ["DASH_TLS_CERT"], os.environ["DASH_TLS_KEY"] = str(crt), str(key)
check("env pair resolves", server.resolve_tls() == (crt, key))
os.environ.pop("DASH_TLS_KEY")
raises("env pair half-set is an error", server.resolve_tls, "must be set together")
os.environ.pop("DASH_TLS_CERT")

# ---------------------------------------------------------------- auto-detect
shutil.copy(crt, CERTS / "server.crt")
shutil.copy(key, CERTS / "server.key")
check("auto-detected $DASH_BASE/certs wins",
      server.resolve_tls() == (CERTS / "server.crt", CERTS / "server.key"))
(CERTS / "server.key").unlink()
raises("half auto-detected pair is an error", server.resolve_tls, "incomplete")
shutil.copy(key, CERTS / "server.key")

# ---------------------------------------------------------------- overrides
check("--no-tls beats a valid pair", server.resolve_tls(disable=True) is None)
os.environ["DASH_TLS_DISABLE"] = "1"
check("DASH_TLS_DISABLE=1 beats a valid pair", server.resolve_tls() is None)
os.environ["DASH_TLS_DISABLE"] = "0"
check("DASH_TLS_DISABLE=0 does not disable", server.resolve_tls() is not None)
os.environ["DASH_TLS_DISABLE"] = "false"
check("DASH_TLS_DISABLE=false does not disable", server.resolve_tls() is not None)
os.environ.pop("DASH_TLS_DISABLE")

# ---------------------------------------------------------------- the context
kw = server.ssl_kwargs(crt, key)
ctx = kw["ssl_context_factory"](None, None)
check("ssl_kwargs gives uvicorn an ssl_context_factory",
      set(kw) == {"ssl_context_factory"} and callable(kw["ssl_context_factory"]))
check("protocol floor defaults to TLS 1.2",
      int(ctx.minimum_version) == int(server.ssl.TLSVersion.TLSv1_2))
ctx13 = server.ssl_kwargs(crt, key, "1.3")["ssl_context_factory"](None, None)
check("protocol floor can be raised to TLS 1.3",
      int(ctx13.minimum_version) == int(server.ssl.TLSVersion.TLSv1_3))
other_key = cli_dir / "other.key"
subprocess.run([OPENSSL, "genpkey", "-algorithm", "RSA", "-out", str(other_key)],
               check=True, capture_output=True)
raises("key/cert mismatch fails closed",
       lambda: server.ssl_kwargs(crt, other_key), "cannot load")
# The PQC claim is a property of the TLS library, so assert it where it lives:
# OpenSSL >= 3.5 ships X25519MLKEM768 (X25519 + ML-KEM-768) enabled by default,
# and nothing above touches the curve/group list, so it stays offered.
check("TLS library new enough to offer post-quantum key exchange by default",
      server.ssl.OPENSSL_VERSION_INFO >= (3, 5), server.ssl.OPENSSL_VERSION)
names = server.cert_summary(crt)
check("cert_summary shows the SAN and an expiry",
      "localhost" in names and "expires" in names, names)

print()
if fails:
    print(f"{len(fails)} FAILED: {', '.join(fails)}")
    sys.exit(1)
print("all TLS checks passed")
