#!/bin/bash
# Install PiKVM HTTPS & Certificate Authority Plugin (kvmd-certmgr)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v rw >/dev/null 2>&1 && awk '$2=="/" && $4~/(^|,)ro(,|$)/{f=1} END{exit !f}' /proc/mounts; then
    rw
    trap 'ro || true' EXIT
fi

echo "[*] Installing kvmd_certmgr Python module to /usr/share/kvmd/certmgr..."
mkdir -p /usr/share/kvmd/certmgr/kvmd_certmgr
cp -r "${SCRIPT_DIR}/kvmd_certmgr/"*.py /usr/share/kvmd/certmgr/kvmd_certmgr/

echo "[*] Installing PiKVM Extra manifest & nginx context to /usr/share/kvmd/extras/https..."
mkdir -p /usr/share/kvmd/extras/https
cp "${SCRIPT_DIR}/extras/https/manifest.yaml" /usr/share/kvmd/extras/https/manifest.yaml
cp "${SCRIPT_DIR}/extras/https/nginx.ctx-server.conf" /usr/share/kvmd/extras/https/nginx.ctx-server.conf

echo "[*] Installing Web UI assets to /usr/share/kvmd/web/extras/https..."
mkdir -p /usr/share/kvmd/web/extras/https
cp "${SCRIPT_DIR}/web/extras/https/index.html" /usr/share/kvmd/web/extras/https/index.html
cp "${SCRIPT_DIR}/web/extras/https/https.css" /usr/share/kvmd/web/extras/https/https.css
cp "${SCRIPT_DIR}/web/extras/https/https.js" /usr/share/kvmd/web/extras/https/https.js
cp "${SCRIPT_DIR}/web/extras/https/ssl.svg" /usr/share/kvmd/web/extras/https/ssl.svg

echo "[*] Creating /etc/kvmd/ssl-ca storage directory..."
mkdir -p /etc/kvmd/ssl-ca
chmod 700 /etc/kvmd/ssl-ca

echo "[*] Installing and enabling kvmd-certmgr.service..."
cp "${SCRIPT_DIR}/systemd/kvmd-certmgr.service" /usr/lib/systemd/system/kvmd-certmgr.service
systemctl daemon-reload
rm -f /run/kvmd/certmgr.sock
systemctl enable --now kvmd-certmgr.service
systemctl restart kvmd-certmgr.service

echo "[*] Regenerating nginx config and reloading kvmd-nginx.service..."
if [ -x /usr/bin/kvmd-nginx-mkconf ]; then
    /usr/bin/kvmd-nginx-mkconf /etc/kvmd/nginx/nginx.conf.mako /run/kvmd/nginx.conf
fi
systemctl reload-or-restart kvmd-nginx.service

echo "[+] PiKVM HTTPS & CA Plugin installed successfully!"
