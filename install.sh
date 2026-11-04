#!/bin/bash
# Install PiKVM HTTPS & Certificate Authority Plugin (kvmd-certmgr-thirdparty)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if command -v rw >/dev/null 2>&1 && awk '$2=="/" && $4~/(^|,)ro(,|$)/{f=1} END{exit !f}' /proc/mounts; then
    rw
    trap 'ro || true' EXIT
fi

echo "[*] Building and installing kvmd_certmgr Python package..."
cd "${SCRIPT_DIR}"
python -m build --wheel --no-isolation
python -m installer dist/*.whl

echo "[*] Installing PiKVM Extra manifest & nginx context to /usr/share/kvmd/extras/certmgr..."
mkdir -p /usr/share/kvmd/extras/certmgr
cp "${SCRIPT_DIR}/extras/certmgr/manifest.yaml" /usr/share/kvmd/extras/certmgr/manifest.yaml
cp "${SCRIPT_DIR}/extras/certmgr/nginx.ctx-server.conf" /usr/share/kvmd/extras/certmgr/nginx.ctx-server.conf

echo "[*] Installing Web UI assets to /usr/share/kvmd/web/extras/certmgr..."
mkdir -p /usr/share/kvmd/web/extras/certmgr
cp "${SCRIPT_DIR}/web/extras/certmgr/index.html" /usr/share/kvmd/web/extras/certmgr/index.html
cp "${SCRIPT_DIR}/web/extras/certmgr/certmgr.css" /usr/share/kvmd/web/extras/certmgr/certmgr.css
cp "${SCRIPT_DIR}/web/extras/certmgr/certmgr.js" /usr/share/kvmd/web/extras/certmgr/certmgr.js
cp "${SCRIPT_DIR}/web/extras/certmgr/ssl.svg" /usr/share/kvmd/web/extras/certmgr/ssl.svg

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
