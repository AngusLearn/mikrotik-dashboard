# MikroTik LAN Monitor

![Dashboard demo — all names, MACs, IPs and ports in this screenshot are synthetic](docs/screenshot.png)

Live per-device traffic dashboard for a MikroTik router (RouterOS v6/v7).
Dark web UI with: live download/upload charts, per-device real-time speed,
cumulative totals, 15m–24h history, search/sort, sparklines, and optional
one-click internet pause/resume per device (off by default). When the router is
too busy to answer (heavy downloads), the dashboard keeps the last known data
on screen with an amber "router busy" note instead of going blank, reconnects
by itself and recovers without any manual refresh. **Devices online** counts
only devices *present right now* (live ARP entry, WiFi association, MikroTik
neighbor beacon or traffic) — a powered-off device with a fresh DHCP lease is
listed but no longer counted online. Device names come
from DHCP leases and ARP, with **MikroTik Neighbor Discovery** identity as a
fallback — so Mikrotik APs/switches without DHCP leases still show by their
router identity, together with their **board name** (the CLI `BOARD` column,
e.g. `RB962UiGS-5HacT2HnT`) and **RouterOS firmware
version** (e.g. `RouterOS 7.24.5` in the row, the detail panel **and the network
map node**); the same box
seen under several MACs (radio vs bridge) is merged into one device. Click a device and
a **detail panel** docks beside the network map (stacks below it on narrow
screens, grows to the map's height and your screen height; close with ✕ or **Esc**): its 1-hour chart, identity, and pause/resume.
The panel's **Live flows** list
shows who it is talking to right now (per remote IP: rate, service, conns,
reverse-DNS name) with a separate **Accessing you** tab for inbound callers.
In the network map, devices stay ordered
busiest-first and **glide to their new row** when the traffic order changes
(~0.4 s; nothing jumps, and it stays still if your OS asks for reduced motion).
The map header's **⇅ Speed / ⇅ IP** button switches device ordering between
live rate (default) and ascending IP address; the choice is remembered per
browser and applies inside each network/port group.
Below the map, **traffic analytics** panels give an ntopng-style overview:
active-flows & active-hosts history (1h/6h/24h), exact traffic volume +
protocol distribution for the range, top ports by traffic, and a live
**Top conversations** table of every local ⇄ remote conversation right now.
The header cards also surface the router's own **hardware sensors**
(temperature/voltage from `/system/health`, on boards that expose them) and
**DHCP lease usage** (leases in use / total pool from `/ip/pool`, amber when
any pool runs over 90% full).

## Files
| file | purpose |
|---|---|
| `server.py` | backend (Python + FastAPI, talks RouterOS API on port 8728) |
| `static/` | dashboard UI (works fully offline, Chart.js bundled) |
| `config.json` | your router address + login — **created when you save credentials in the web UI** (stored chmod 600) |
| `auth.json` | web login password (hash only) — **only exists if you enabled login**, chmod 600 |
| `history.db` | traffic history (SQLite, auto-pruned after `retention_hours`) |
| `certs/server.crt` + `certs/server.key` | HTTPS certificate (under `$DASH_BASE`, i.e. `data/certs/` in Docker) — present means https, absent means http |
| `scripts/make-tls.sh` | makes those certificates (private CA or self-signed) and probes a running dashboard for its TLS/PQC verdict |
| `healthcheck.py` | container healthcheck, works over http or https |
| `start.bat` | Windows one-click launcher |

## Quick start
1. Install Python from python.org if you don't have it (tick **"Add python.exe to PATH"**).
2. Double-click `start.bat`. Your browser opens http://localhost:8899
   (Windows may ask once to allow Python on private networks → Allow).
3. The dashboard shows an orange banner → click **Enter credentials** and fill:
   - Router IP: `192.168.88.1` is the MikroTik factory default; many networks
     use `192.0.2.1` / `198.51.100.1` instead — whatever Winbox shows top-left
   - Username / password — see below for the recommended safe way.

Switching to a different router (or a different router account) is done in
the browser too: header **⚙ Router** opens the **Router profiles** dialog —
saved routers are listed with the active one marked *connected*; **Switch**
on any other row reconnects instantly with its stored password (no retyping).
New routers or changed credentials go in the separate **Add / update router**
form below (**Save & connect** stores them under the router's IP); **Delete**
removes a profile (deleting the active one brings back the Enter-credentials
banner). Close with ✕ or Esc. Your dashboard login and history stay untouched
either way, and no restart is needed. Each profile keeps **its own traffic
history** (`history-<profile>.db`) — charts never mix two routers' data.

## Running in Docker (e.g. a Raspberry Pi)

Fastest path on any SBC/NAS — pulls the published image, port 8899 pre-mapped:

```bash
curl -O https://raw.githubusercontent.com/AngusLearn/mikrotik-dashboard/main/docker-compose.public.yml
mkdir -p data
docker compose -f docker-compose.public.yml up -d
```

Measured footprint: ~50-60 MB RAM, a few % CPU, image 141 MB (mostly the
Python base). Runs fine on a Pi Zero 2 W; any 64-bit Pi OS works
(`librouteros` is pure Python, `pydantic` ships arm64 wheels).

```bash
git clone <this repo> && cd mikrotik-dashboard
mkdir -p data
docker compose up -d --build        # or: podman-compose up -d --build
# open http://<pi-ip>:8899 -> first-run setup wizard sets the login password,
# then add your routers in the UI. To reuse an existing install instead,
# copy config.json + auth.json into data/ before starting.
```

All state (config, login, per-profile history) lives in `./data` (mounted at
`/data`, `$DASH_BASE`); the image itself is disposable. Charts/JS are vendored,
so the browser needs no internet; vendor-name lookups (OUI) download once when
the container has internet and are skipped gracefully offline. On a Pi, consider
`interval_seconds: 30` and a modest `retention_hours` to keep SD-card writes low.

## HTTPS (worth the 3 minutes — and it is post-quantum by default)

Served over plain HTTP, the dashboard is a cleartext window onto your LAN: the
login password, the session cookie, and every page (device names, MACs, IPs,
connections). Anyone tapping the same LAN — or a wifi neighbour — reads it.
`server.py` can terminate TLS itself, so no nginx/Caddy is needed.

Bonus, at no extra effort: with OpenSSL ≥ 3.5 (the `python:3.12-slim` image on
Debian trixie, and any distro shipped in 2026) the TLS 1.3 key exchange uses the
hybrid **X25519MLKEM768** group (X25519 + ML-KEM-768). That is the post-quantum
key exchange the December 2026 NSA/NIST advisories tell everyone to turn on —
you get it by turning on https, with no cipher tuning. Prove it, not believe it:

```bash
bash scripts/make-tls.sh check --host <dashboard-ip> --port 8899
# TLS1.3 group   Negotiated TLS1.3 group: X25519MLKEM768
# post-quantum   YES — hybrid ML-KEM key exchange in use
```

### Enabling it

The app looks for `certs/server.crt` + `certs/server.key` under `$DASH_BASE` —
in Docker that is `./data/certs/` in the compose folder, already a volume, so
there is nothing to remap. Put the files there and restart; the startup log says
which certificate is live and when it expires.

```bash
bash scripts/make-tls.sh selfsigned     # 1 command, warnings in browsers
# — or, once per LAN, then a clean padlock on every device:
bash scripts/make-tls.sh ca             # your own root CA (one time)
bash scripts/make-tls.sh leaf           # a cert signed by it, for this host
```

Both routes auto-include `localhost`, `127.0.0.1` and this machine's own IP as
SAN entries; the dashboard is usually reached by IP and browsers ignore the CN,
so extra names need `--host dash.home --ip 192.168.88.20`. Then reach it without
a port number by publishing 443 in the compose file: `- "443:8899"` →
`https://<host>/`. (Never `443:443` — nothing inside the container listens on
443, and a published port is not encryption: a port is a door number, the
certificate is the lock.)

Other switches: `--tls-cert/--tls-key` for other paths, `DASH_TLS_CERT` /
`DASH_TLS_KEY` for the same in Docker, `DASH_TLS_DISABLE=1` or `--no-tls` to go
back to HTTP, `--tls-min-version 1.3` to refuse legacy clients. A half-configured
setup (cert without key, unreadable file, mismatched pair) aborts startup instead
of quietly serving plaintext. Once TLS is on, the session cookie automatically
gets its `Secure` flag.

### Self-signed vs your own CA — the part people skip

A certificate is only useful if something vouches for it. The two routes differ
in *who does the vouching and how often*:

- **Self-signed**: the cert vouches for itself, so trust is granted per cert, per
  browser. You click through a warning on every device, and again after every
  reissue (the warning is the browser correctly saying "nobody told me this key
  belongs to 192.168.88.20"). Fine for one laptop, annoying for a household.
- **Private CA**: you make a root key once and keep it on the dashboard host.
  Each client is told *once* to trust that root. From then on any cert the root
  signs is accepted — so renewing (every ~27 months) means re-running `leaf` and
  restarting the app: no client is touched again. This is exactly what a public
  CA does for `github.com`; you are the CA for your own LAN, which is also why
  nothing about it needs a domain or the internet.

Rules of the route: only `ca.crt` (the public half) is ever copied to a client.
`ca.key` never leaves the dashboard folder — if it leaks, anyone can mint
certificates your whole LAN trusts. `ca.crt` is public by design: it contains no
secret, and an attacker seeing it learns nothing they can exploit.

How to import the root on each client: `bash scripts/make-tls.sh trust` prints
the commands for Linux (incl. Firefox's separate store), Windows, macOS and
Android. Test without importing anything first:
`curl --cacert data/certs/ca.crt https://localhost:8899/login`.

### What https here does *not* cover

The dashboard → router leg is still plaintext: RouterOS API on 8728 sends the
router password in the clear on your LAN. That is the bigger fish, and it is
fixed on the router: enable `/ip service set api-ssl disabled=no` (port 8729)
and use TLS there too. HTTPS on the browser side and the router side are
independent halves of the same path.

## Encrypted router connection (`api-ssl`, port 8729)

HTTPS on the browser side does not protect the second half of the path: by
default the dashboard talks to RouterOS over the **plaintext** API on 8728, so
the router login and every reading cross your LAN in the clear. RouterOS also
has `api-ssl` (TLS, normally port 8729) — this dashboard can use it.

**1. Router side, once per router (admin, e.g. Winbox terminal).** RouterOS will
not self-sign a server certificate, so make a small CA first and sign with it —
and put the address the dashboard connects to in the SAN (that is what a
verifying client checks; harmless if you never enable verification). Every example
here uses `192.168.88.1`, RouterOS's factory default — substitute the address your
dashboard actually connects to, since a SAN is a claim about one specific address:

```
/certificate add name=lan-ca common-name=lan-ca key-usage=key-cert-sign,crl-sign key-size=2048 days-valid=3650
/certificate sign lan-ca
:delay 5
/certificate add name=api-cert common-name=mikrotik-api subject-alt-name=IP:192.168.88.1 key-size=2048 days-valid=3650 key-usage=tls-server
/certificate sign api-cert ca=lan-ca
:delay 5
/ip service set api-ssl certificate=api-cert
/ip service set api-ssl disabled=yes; :delay 1; /ip service set api-ssl disabled=no
```

Signing is asynchronous: signing the leaf before the CA is ready, or setting the
service too early, gives `input does not match any value of ...` — wait and
repeat that one line.

Without a bound certificate `api-ssl` offers only anonymous-DH cipher suites —
encrypted but unauthenticated, and refused by every modern client, so the
handshake simply fails. Check it from the dashboard host before enabling it
here:

```bash
echo | openssl s_client -connect <router-ip>:8729 2>/dev/null | grep -E "Cipher is|subject="
#   ECDHE-RSA-... + a subject  → ready
#   Cipher is (NONE)           → no certificate bound yet
```

**2. Dashboard side:** **⚙ Router** → *Add / update router* → re-enter the
router IP and tick **encrypted (api-ssl)**. The port fills in as 8729; leave the
password blank to keep the stored one. The switch is per profile, so one router
can be on TLS while another stays on 8728, and existing profiles are untouched
until you tick it. Connected profiles show 🔒 api-ssl in the list, and the log
records each connection:

```
encrypted api-ssl to 192.168.88.1:8729 (certificate NOT verified, sha256 9A2B…)
```

**3. Optional — close the plaintext door:** once the log shows the 🔒 connection
working, `/ip service set api disabled=yes` stops 8728 entirely (Winbox on 8291
keeps working; anything else you run against the API on 8728 would need
updating).

Two modes, and the difference is **authentication, not encryption**:

* **encrypted (no CA file)** — the session is encrypted, so a passive tap can no
  longer read the router password, but nothing proves *which* machine answered.
  An attacker with a position on your LAN could still impersonate a router. The
  logged `sha256` is your manual check: note it once, and a different one in the
  log means something else answered.
* **encrypted + CA file (`tls_ca`)** — the router must present a certificate
  signed by that CA **and** naming the IP you connect to. Otherwise the connection
  is refused outright, so a look-alike machine cannot take the session.

To get the second mode, the router's certificate must name the address you
connect to (browsers and Python ignore the common-name and read the SAN):

```
# on the router — note the SAN; use the exact IP the dashboard connects to
/ip service set api-ssl certificate=none
/certificate remove api-cert
/certificate add name=api-cert common-name=mikrotik-api subject-alt-name=IP:192.168.88.1 \
               key-size=2048 days-valid=3650 key-usage=tls-server
/certificate sign api-cert ca=lan-ca
:delay 5
/ip service set api-ssl certificate=api-cert
/certificate export-certificate lan-ca      # writes lan-ca.crt (public CA cert)
```

Then in **⚙ Router**, press **edit** on that router's row: host and username come
back filled in (the password never leaves the server), so press **upload CA** and
pick the `lan-ca.crt`. The dashboard stores it under `data/certs/`, tells you what
it is (`CN=lan-ca`, expiry, fingerprint) and — the router's IP already being in the
form — connects to it right there to confirm this really is the CA behind that
address. Then **Save & connect**, still without typing a password: an existing
profile keeps its own. Afterwards the **certificate** dropdown lists every installed
anchor by subject, expiry and which routers already trust it, so switching a router
onto it is a choice, not a filename to remember. The row then shows 🔒 verified and
the log says:

```
encrypted api-ssl to 192.168.88.1:8729 (VERIFIED against lan-ca-0a1b2c3d4e5f.crt; sha256 0447…)
```

A missing CA file, a certificate from another CA, or a name mismatch all fail
closed with a message saying what to fix — the connection never quietly drops
back to unverified. Note one limit either way: this leg is TLS 1.2 (RouterOS does
not offer 1.3), so unlike the browser leg it gets no post-quantum key exchange.

About that upload button, since it writes a file on the server:

* Only `CERTIFICATE` blocks are stored. A RouterOS export wraps the
  passphrase-encrypted **private key** in the same `.crt`; the key is dropped and
  the reply says so. The dashboard can therefore *verify* a router but can never
  *impersonate* one — it never holds router key material.
* A leaf certificate is not accepted as an anchor (it vouches for nothing); if you
  upload the CA and its leaf together, the CA is kept and the leaf is ignored,
  with a note saying which.
* **The stored filename comes from the certificate, not from your filename.**
  RouterOS exports every router's CA as `lan-ca.crt`, so a name taken from the
  upload would collide the moment a second router is added — and one upload would
  silently replace another router's anchor. Stored names are
  `<CN>-<sha256 of the certificate>.crt`, so different certificates can never
  overwrite each other, and re-uploading the same one is a no-op that says so.
  Tip: export with a distinct name per router anyway —
  `/certificate export-certificate lan-ca file-name=lan-ca-router1` — it makes the
  download easier to recognise.
* Filenames cannot put a file anywhere outside `data/certs/` (they are derived from
  content, and the browser's suggestion is cleaned regardless), and the endpoint has
  a size ceiling. It sits behind the same login gate as every other `/api/` route.
* **No router details are needed to install one**: a CA is public material, not a
  credential, so the upload works before any router is configured. What *is* tied
  to a router is the profile: saving one without typing a password keeps **that
  router's** stored password instead of whichever one was saved last, so it is
  impossible to graft one router's password onto another by leaving a box blank.

## ⚠️ Persist your settings: `/data` must be a stable bind mount

Everything the dashboard stores — the webUI login, router profiles, and all
history — lives in the container's `/data`. Run **without** a `-v` mount (or
with an *anonymous* volume) and every container recreate (Portainer
"recreate", image updates) deletes the setup: you re-enter the webUI password
and all router credentials. Always bind one fixed host folder:

```bash
mkdir -p /home/me/mtdash-data          # pick any path, then never change it
# docker run:  -v /home/me/mtdash-data:/data
# compose:     volumes: [ /home/me/mtdash-data:/data ]
```

Portainer users: prefer a **Stack** with the compose file; for a hand-built
container use volume type **bind** with host path → `/data`. Verify after any
recreate: `docker inspect -f '{{json .Mounts}}' mikrotik-dashboard` must list
your host path mounted at `/data`. The folder grows `auth.json`, `config.json`
and `history-*.db` — back it up and the entire setup restores on any host.

## WiFi / AP monitoring

When the monitored device is an access point (or has WiFi enabled), the
dashboard shows its wireless clients: the header counts associated stations,
device rows and map nodes carry a `📶 SSID −signal dBm` line, and the device
panel shows SSID, band, radio chipset, live signal, PHY link rate and online
time. Switch to your AP's profile (⚙ Router) to see who is connected over
WiFi and how. Works with both RouterOS WiFi stacks.

## Recommended: create a read-only router login (do this once in Winbox)
Don't give the dashboard your admin account. RouterOS supports read-only users
(details: [Users](https://manual.mikrotik.com/docs/cli-reference/user.md),
[group policies](https://manual.mikrotik.com/docs/cli-reference/user/group.md)):
1. Winbox → **Users** tab → click **Groups** → `+`
   - Name: `monitor`
   - Policies: tick **read** and **test** only. OK.
2. **Users** tab → `+`
   - Name: `monitor` (or whatever you like), Password: any.
   - Group: `monitor`. OK.
That user can see everything but cannot change router settings — worst case
if the password ever leaks, nobody can touch your router config.

## Router side checklist (usually nothing to do)
- API service must be enabled: Winbox → **IP → Services** → `api` (port 8728) should
  be present ([/ip/service reference](https://manual.mikrotik.com/docs/cli-reference/ip/service.md)).
  It is enabled by default on most setups.
- Ports used: dashboard listens on `8899` on your PC; router API `8728`.

## Login password (Pi-hole style — the dashboard is never served unauthenticated)
**First time**: open the dashboard and a **setup wizard** asks you to create the
login password (min 8 chars, typed twice). Whoever reaches the wizard first on
a shared LAN claims the account — start fresh installs promptly; the server logs
the IP that completed setup. For Docker: expose the port only after the first
boot, or set the password non-interactively before serving (see below).

**Forgot it?** Run on the machine hosting the dashboard:

```bash
venv/bin/python server.py --passwd         # RESET the password (works while running)
venv/bin/python server.py --passwd-stdin   # non-interactive (echo pw | ...)
venv/bin/python server.py --no-passwd      # remove account -> wizard runs again next visit
```

`--passwd` is the `pihole -a -p` equivalent: console access is the proof of
ownership; it revokes all sessions and clears lockouts. Only a PBKDF2-SHA256
hash (240k iterations, random salt) is stored in `auth.json`; browsers get an
HttpOnly session cookie valid 12 h of activity (sessions survive restarts), and
10 wrong passwords lock an IP out for 5 minutes (also restart-proof). Corrupt
`auth.json` fails CLOSED — the gate never opens by accident.
For containers: keep `config.json`, `auth.json` and `history.db` on a mounted
volume (the app honors `DASH_BASE` to relocate them and `--port` to move
the listen port). The automated browser suites authenticate automatically with
`DASH_TEST_PW` (default `pytest-dash-12345`) — export it if you set your own.

## config.json (auto-created by the web UI, or edit by hand)
```json
{
  "host": "192.0.2.1",
  "port": 8728,
  "user": "monitor",
  "password": "your-monitor-password",
  "interval_seconds": 3,
  "retention_hours": 48,
  "allow_control": false
}
```
- `interval_seconds` — sampling rate (3 s is fine for a home router)
- `retention_hours` — how long history charts go back
- `allow_control` — `true` enables the red **Pause internet / Resume** buttons
  (adds one firewall rule `mikrotik-dash` + address-list `DASH_BLOCKED`;
  fully removed again when you set it back to false and delete the rule).

## How per-device traffic is measured
- WAN totals: exact, from router interface byte counters.
- Per device: live estimate aggregated from the router's connection table
  (per-session rates), accumulated over time into per-device totals.
  No router config changes needed. For bit-exact per-device accounting the
  usual suggestion is [Torch/Traffic
  Flow](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/torch.md)
  — deliberately **not** on the roadmap: Traffic Flow does not see
  hardware-offloaded traffic (per [Traffic
  Flow](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/traffic-flow.md),
  L3HW-forwarded packets bypass it entirely, which kills it on
  switch-chip-offloaded bridges — exactly the common home-router case), and
  enabling it requires write access to the router, against this dashboard's
  read-only design.

## The Live flows list — what it can and cannot tell you
Click any device: the detail panel lists the remote IPs it currently has connections
to, with rate, service (`HTTPS:443`, `QUIC:443`, `WireGuard:51820`…), connection count and
a name. `Accessing you` shows only the ones that *initiated* toward the device
(port-forwards show up here). Two honest limits:

- **Current connections only.** It reads the router's live connection table, so
  a connection that started and finished between two polls is invisible, and
  entries disappear after their protocol timeout. It answers "what is it
  talking to *now*", not "what did it touch at 03:00" (that would need Torch /
  NetFlow on the router).
- **IPs and ports only, names added afterwards.** There are no domain names in
  the connection table. Names come from the router's DNS cache when it happens
  to have the answer, otherwise from reverse DNS. No ASN or country data is
  shown: RouterOS does not ship an IP-geo database for the API.

## Data & privacy
Everything runs on your LAN. The only external download (once, optional) is
the Wireshark MAC-vendor list for showing device vendors; the dashboard works
without internet. One exception worth knowing: naming peers uses **reverse DNS**
queries (your configured resolver sees the remote IPs being looked up), and
they only run for devices whose detail panel you actually open. If you would rather
nothing leave the network, that lookup can be switched off — say the word.
