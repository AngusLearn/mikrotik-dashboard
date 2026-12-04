Feature release. Multi-arch images (`amd64` + `arm64`) are published on Docker Hub as `anguslearn/mikrotik-dashboard:v1.1.0` (and `:latest`).

This one is about the second half of the story: the browser leg used to be cleartext HTTP and the router leg still is by default. Both are now encryptable **without a reverse proxy**, and the router leg can now prove *which* router answered.

### HTTPS, terminated by the app itself
- `server.py` serves TLS directly: it auto-loads `$DASH_BASE/certs/server.crt` + `server.key` (in Docker, `./data/certs/`, already a volume). Around it: `--tls-cert/--tls-key`, `DASH_TLS_CERT`/`DASH_TLS_KEY`, `--no-tls`/`DASH_TLS_DISABLE=1`, `--tls-min-version 1.2|1.3`.
- **Post-quantum key exchange included.** No curve or cipher list is overridden, so OpenSSL ≥ 3.5 keeps offering the hybrid `X25519MLKEM768` group — measured on a running instance (`Negotiated TLS1.3 group: X25519MLKEM768`), not assumed.
- **Fails closed**: a half-set pair, an unreadable file, or a key/cert mismatch aborts startup instead of quietly serving plaintext. The session cookie gets `Secure` with no proxy involved.
- Startup logs the served SAN and days to expiry, and warns under 30 days.
- New `scripts/make-tls.sh`: `selfsigned` (one cert, browser warnings) or `ca` + `leaf` (your own root, imported once per client, leaf renewed for ~zero client work). SAN auto-includes the host's own IP, because browsers ignore the CN. Plus `check` (protocol / cipher / group / expiry / verdict) and `trust` (per-OS import commands).
- The container healthcheck is now TLS-aware (it was http-only, which would have restart-looped a TLS-only container).

### Encrypted router leg (`api-ssl`) with real identity
- Tick **encrypted** on a profile to talk to RouterOS on 8729 instead of cleartext 8728. Encrypted alone still proves nothing about who answered.
- Set a **trust anchor** and the connection is refused unless the router presents a certificate signed by that CA whose `subjectAltName` names the address you connect to — so a machine that is not your router cannot take the session. Verification failures say what to fix and never drop back to unverified.
- Honest limit, stated once: RouterOS `api-ssl` is TLS 1.2 at most, so unlike the browser leg that leg gets no post-quantum group. It is a RouterOS capability, not a setting here.

### Router trust anchors install from the browser
- **upload CA** takes the `.crt` that `/certificate export-certificate` wrote on the router. Private keys in the file are stripped and reported; a leaf certificate is refused as an anchor; a CA uploaded together with its leaf still installs.
- Anchors are stored under a name derived from the **certificate**, `<CN>-<sha256>.crt`, not your filename — RouterOS exports every router's CA as `lan-ca.crt`, so filename-based storage lets one router's upload silently overwrite another's anchor.
- The CA field is a dropdown listing each installed anchor with subject, expiry, and which profiles already trust it.

### Profiles stopped being able to lose their own credentials
- An existing profile keeps its own password when you save the form blank; a new profile can never inherit another router's password; an empty Save can no longer create a phantom router.
- Per-row **edit** prefills host/user/port/tls/anchor from the server (passwords never leave the server), so adding a certificate to a saved router involves no retyping.

### Upgrade
- **Nothing to change in your compose file.** HTTPS only turns on once certificate files exist; `DASH_TLS_DISABLE=1` forces HTTP.
- To use `api-ssl`, the router needs a certificate issued with `subject-alt-name=IP:<the address you connect to>` — a common-name alone will not verify.
- Previously hand-named anchor files keep working by name; nothing is renamed under you.

```bash
curl -O https://raw.githubusercontent.com/AngusLearn/mikrotik-dashboard/main/docker-compose.public.yml
mkdir -p data && docker compose -f docker-compose.public.yml up -d
# → http://localhost:8899   (or https:// once data/certs/ holds a cert)
```

Full dated history in [CHANGELOG.md](CHANGELOG.md).
