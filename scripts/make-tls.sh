#!/usr/bin/env bash
# make-tls.sh — HTTPS certificates for the MikroTik LAN Monitor dashboard.
#
# The dashboard serves TLS itself (server.py), so it only needs two files:
#   server.key  private key            -> stays on the dashboard host, mode 600
#   server.crt  the certificate        -> what the browser sees
# server.py auto-loads $DASH_BASE/certs/server.{crt,key}; in Docker that is
# ./data/certs/ inside the compose folder (already a volume, nothing to remap).
#
#   ./scripts/make-tls.sh selfsigned     one cert, accept-the-warning on each browser
#   ./scripts/make-tls.sh ca             make a private CA once (your own root)
#   ./scripts/make-tls.sh leaf           cert signed by that CA (clean padlock)
#   ./scripts/make-tls.sh check          probe a running dashboard: TLS version,
#                                        cipher, PQC group, expiry, trust verdict
#   ./scripts/make-tls.sh trust          how to tell your OS/browser to trust ca.crt
#
# The dashboard is reached by LAN IP most of the time, so the certificate must
# list those names as subjectAltName (SAN) — CN alone is ignored by browsers.
# --host/--ip add entries; the machine's own non-loopback IPv4 is picked up too.
set -euo pipefail

# where the app looks: $DASH_BASE/certs. Docker sets DASH_BASE=/data; on macOS
# there is no /data, so the local default is a folder in $HOME instead.
if [ -n "${DASH_BASE:-}" ]; then DIR="$DASH_BASE/certs"
elif [ "$(uname)" = Darwin ]; then DIR="$HOME/mikrotik-dash-data/certs"
else DIR="data/certs"; fi
HOSTS=()
IPS=()
LEAF_DAYS=825          # browser lifetime caps: long-lived private certs must stay under ~27 months
CA_DAYS=3650
FORCE=0
CHECK_HOST="127.0.0.1"
CHECK_PORT=8899
CA_FILE=""

usage() {
  awk 'NR>1{if(/^#/){sub(/^# ?/,"");print}else exit}' "$0"
  cat <<EOF

options
  --dir PATH      where to write/read certificates   (default: $DIR)
  --host NAME     SAN DNS name, repeatable
  --ip ADDR       SAN IP address, repeatable
  --days N        leaf validity (default: $LEAF_DAYS)
  --force         overwrite existing files
  --host H        (check) host to probe             (default: $CHECK_HOST)
  --port N        port to probe / the dashboard port (default: $CHECK_PORT)
  --ca FILE       (check) verify the chain against this CA cert
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    selfsigned | ca | leaf | check | trust) MODE="$1"; shift ;;
    --dir)  DIR="$2"; shift 2 ;;
    --host) HOSTS+=("$2"); shift 2 ;;
    --ip)   IPS+=("$2"); shift 2 ;;
    --days) LEAF_DAYS="$2"; shift 2 ;;
    --ca)   CA_FILE="$2"; shift 2 ;;
    --port) CHECK_PORT="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; usage; exit 2 ;;
  esac
done
# "check --host example.com --port 8899" reuses --host for the target host
if [ "${MODE:-selfsigned}" = check ] && [ ${#HOSTS[@]} -gt 0 ]; then
  CHECK_HOST="${HOSTS[0]}"; HOSTS=()
fi
command -v openssl >/dev/null || { echo "need openssl on PATH" >&2; exit 1; }
MODE="${MODE:-selfsigned}"

# ---------------------------------------------------------------- names
detect_ip() {   # first routable IPv4 of this box — the SAN entry people forget
  local a=""
  a="$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -Ev '^$|^127\.' | head -1)" || true
  [ -n "$a" ] || a="$(ip -4 -o addr show scope global 2>/dev/null \
                    | awk '{sub(/\/.*/,"",$4); print $4}' | head -1)" || true
  [ -n "$a" ] || a="$(python3 -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.connect(("10.255.255.255",1)); print(s.getsockname()[0])' 2>/dev/null)" || true
  printf '%s' "$a"
}
if [ ${#IPS[@]} -eq 0 ]; then
  auto_ip="$(detect_ip)"
  [ -n "$auto_ip" ] && IPS+=("$auto_ip")
fi
san="DNS:localhost,IP:127.0.0.1"
for h in ${HOSTS[@]+"${HOSTS[@]}"}; do san="$san,DNS:$h"; done
for a in ${IPS[@]+"${IPS[@]}"}; do san="$san,IP:$a"; done

mkdir -p "$DIR"
umask 077
CA_KEY="$DIR/ca.key"; CA_CRT="$DIR/ca.crt"
KEY="$DIR/server.key"; CRT="$DIR/server.crt"
guard() {   # refuses to clobber; must not leak a false status (set -e would kill it)
  if [ -e "$1" ] && [ "$FORCE" -eq 0 ]; then
    echo "$1 already exists (use --force to replace)"
    exit 1
  fi
  return 0
}

ext() {   # extension file for `openssl x509 -req -extfile`
  printf '%s\n' \
    "basicConstraints = CA:FALSE" \
    "keyUsage = critical, digitalSignature, keyEncipherment" \
    "extendedKeyUsage = serverAuth" \
    "subjectAltName = $san" \
    "subjectKeyIdentifier = hash" \
    "authorityKeyIdentifier = keyid,issuer"
}

new_key() {
  # X25519 vs RSA: an EC P-256 key keeps the handshake small; the post-quantum
  # part of the handshake is the key EXCHANGE (ML-KEM), which OpenSSL adds on top
  # of whatever this key says — so the signing key choice is not a PQC tradeoff.
  openssl ecparam -name prime256v1 -genkey -noout -out "$KEY" 2>/dev/null
  chmod 600 "$KEY"
}

make_ca() {
  guard "$CA_CRT"
  echo "==> private CA -> $CA_CRT ($CA_DAYS days)"
  openssl ecparam -name prime256v1 -genkey -noout -out "$CA_KEY" 2>/dev/null
  chmod 600 "$CA_KEY"
  openssl req -x509 -new -key "$CA_KEY" -sha256 -days "$CA_DAYS" \
    -subj "/O=mikrotik-dashboard/CN=MikroTik dashboard LAN CA" \
    -addext "basicConstraints = critical,CA:TRUE,pathlen:0" \
    -addext "keyUsage = critical,keyCertSign,cRLSign" \
    -out "$CA_CRT"
  chmod 644 "$CA_CRT"
  echo "    public part (ca.crt) is what you import on each client — see: $0 trust"
}

# ---------------------------------------------------------------- modes
case "$MODE" in
selfsigned)
  guard "$CRT"
  echo "==> self-signed cert -> $CRT ($LEAF_DAYS days)  SAN: $san"
  new_key
  openssl req -x509 -new -key "$KEY" -sha256 -days "$LEAF_DAYS" \
    -subj "/CN=${HOSTS[0]:-${IPS[0]:-mikrotik-dashboard}}" \
    -addext "basicConstraints = CA:FALSE" \
    -addext "keyUsage = critical, digitalSignature, keyEncipherment" \
    -addext "extendedKeyUsage = serverAuth" \
    -addext "subjectAltName = $san" -out "$CRT"
  chmod 644 "$CRT"
  echo "    encrypted + post-quantum, but untrusted: every browser/device shows a"
  echo "    warning once, and again whenever this cert is regenerated."
  echo "    For a real padlock on every device: $0 ca && $0 leaf"
  ;;

ca)
  make_ca
  ;;

leaf)
  [ -f "$CA_KEY" ] || { echo "no CA in $DIR — run: $0 ca" >&2; exit 1; }
  guard "$CRT"
  echo "==> cert signed by your CA -> $CRT ($LEAF_DAYS days)  SAN: $san"
  new_key
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  printf '%s\n' "basicConstraints = CA:FALSE" \
                "keyUsage = critical, digitalSignature, keyEncipherment" \
                "extendedKeyUsage = serverAuth" \
                "subjectAltName = $san" > "$tmp/leaf.cnf"
  openssl req -new -key "$KEY" -subj "/CN=${HOSTS[0]:-${IPS[0]:-mikrotik-dashboard}}" \
    -out "$tmp/leaf.csr"
  openssl x509 -req -in "$tmp/leaf.csr" -CA "$CA_CRT" -CAkey "$CA_KEY" \
    -CAcreateserial -days "$LEAF_DAYS" -sha256 \
    -extfile "$tmp/leaf.cnf" -out "$CRT" 2>/dev/null
  chmod 644 "$CRT"
  echo "    verify locally: openssl verify -CAfile $CA_CRT $CRT"
  ;;

check)
  echo "==> probing https://${CHECK_HOST}:${CHECK_PORT}"
  set -- -connect "${CHECK_HOST}:${CHECK_PORT}" -servername "${CHECK_HOST}"
  [ -n "$CA_FILE" ] && set -- "$@" -CAfile "$CA_FILE"
  # the group the server actually picked is the proof the key exchange is
  # post-quantum — a fact read out of the handshake, not a claim in a README
  out="$(echo | openssl s_client "$@" 2>&1 || true)"
  say() { printf '%-26s %s\n' "$1" "$(printf '%s\n' "$out" | grep -m1 -iE "$2" \
            | sed 's/^[[:space:]]*//' || true)"; }
  say "protocol"      "^Protocol|^Protocol[[:space:]]*:"
  say "cipher"        "Cipher is|^Cipher[[:space:]]*:"
  say "TLS1.3 group"  "Negotiated TLS1.3 group|Server public key"
  say "cert issuer"   "^issuer=|^issuer[[:space:]]*:"
  say "cert subject"  "^subject=|^subject[[:space:]]*:"
  say "cert verify"   "Verify return code"
  if printf '%s' "$out" | grep -qiE "MLKEM|ML-KEM"; then
    echo "post-quantum               YES — hybrid ML-KEM key exchange in use"
  else
    echo "post-quantum               NO — classical group only. The server needs"
    echo "                             OpenSSL >= 3.5 (python:3.12-slim on trixie)"
    echo "                             or Caddy >= 2.10 to offer X25519MLKEM768."
  fi
  exp="$(printf '%s' "$out" | openssl x509 -noout -enddate -checkend 2592000 2>/dev/null || true)"
  [ -n "$exp" ] && printf '%-26s %s\n' "cert expiry" "$exp"
  printf '%s\n' "$out" | grep -qiE "verify return code: 0" \
    || echo "                             (import ca.crt on this client, or pass --ca $DIR/ca.crt)"
  ;;

trust)
  cat <<EOF
Your root of trust is $CA_CRT.

Only the PUBLIC half (ca.crt) is ever copied to a client. ca.key never leaves
$DIR; if it leaks, anyone can mint trusted certs for your LAN.

linux   sudo cp "$CA_CRT" /usr/local/share/ca-certificates/mikrotik-dash.crt
        sudo update-ca-certificates
        (Firefox keeps its own store: Settings ▸ Privacy ▸ Certificates ▸
         Import and tick "trust this website for identifying websites")
windows certutil -addstore -f Root "$CA_CRT"        (elevated prompt), or
        double-click ca.crt ▸ Install Certificate ▸ Local Machine ▸
        "Place all certificates in ▸ Trusted Root Certification Authorities"
macos   sudo security add-trusted-cert -d -r trustRoot \\
          -k /Library/Keychains/System.keychain "$CA_CRT"
android Settings ▸ Security ▸ More security settings ▸ Encryption & credentials
        ▸ Install a certificate ▸ CA certificate ▸ copy ca.crt to the device
        (per-user trust: apps may ignore user CAs; browsers do not)
curl    curl --cacert "$CA_CRT" https://<host>:<port>/login
        (the container healthcheck does not need any of this — it skips verify)

One import per device, then every leaf you sign later is accepted — that is the
whole point of a CA versus a self-signed cert.
EOF
  ;;
esac

case "$MODE" in check | trust) exit 0 ;; esac
echo
echo "dashboard side: $CRT + $KEY  (server.py loads them from \$DASH_BASE/certs/)"
echo "run:            python server.py --port 8899     # auto-picks them up"
echo "test:           curl -v --cacert $CA_CRT https://localhost:8899/login"
