# GEMINI.md - PiKVM HTTPS & Certificate Authority Manager (`pikvm-https-cert`)

## What It Is
`pikvm-https-cert` (`kvmd-certmgr`) is a native drop-in PiKVM Extra Plugin that provides a web UI and REST daemon for generating, managing, replacing, and downloading a personalized Root Certificate Authority (CA) and X.509 Server TLS Certificate on PiKVM devices.

## What It Depends On
- **Runtime**: Python 3.10+, `aiohttp` (included in PiKVM OS), `openssl` CLI (included in PiKVM OS).
- **PiKVM Services**:
  - `kvmd.service` (`ExtrasInfoSubmanager` reads `/usr/share/kvmd/extras/https/manifest.yaml` to display the **HTTPS / SSL** tile on the main index page at `place: 25`).
  - `kvmd-nginx.service` (includes `/usr/share/kvmd/extras/https/nginx.ctx-server.conf` to proxy `/extras/https/api/*` over Unix socket `/run/kvmd/certmgr.sock` behind PiKVM's `auth_request /auth_check`).
  - `rw` / `ro` PiKVM helper scripts for atomic read-write filesystem toggling.

## What Depends On It
- `/etc/kvmd/nginx/ssl/server.crt` and `/etc/kvmd/nginx/ssl/server.key` (consumed by `kvmd-nginx` via `/etc/kvmd/nginx/ssl.conf`).
- `/usr/share/kvmd/web/extras/ca.crt` and `/extras/https/api/ca.crt` (downloaded by administrators to import into client OS/browser trust stores).

## Behavioral Contracts & Security Invariants
- **Strict Input Sanitization**: All Distinguished Name (DN) fields and Subject Alternative Name (SAN) DNS/IP entries in `kvmd_certmgr/cert_engine.py` are validated against strict regexes and `ipaddress.ip_address` before constructing ephemeral OpenSSL configuration files.
- **High-Friction CA Replacement**: Once `/etc/kvmd/ssl-ca/CAPrivate.pem` exists, `POST /ca/generate` returns HTTP `409 Conflict`. Rotating the Root CA requires `POST /ca/replace` with `acknowledged=true` and `confirmation_phrase="REPLACE CA"`.
- **Filesystem Safety**: Private keys (`CAPrivate.key`, `server.key`) are written with `0600` permissions inside `/etc/kvmd/ssl-ca` (`0700`) and `/etc/kvmd/nginx/ssl`, wrapped in `rw` / `ro` guards.
