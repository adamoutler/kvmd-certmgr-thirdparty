#!/bin/bash
# Uninstall PiKVM HTTPS & Certificate Authority Plugin (kvmd-certmgr)
set -euo pipefail

if command -v rw >/dev/null 2>&1; then
    rw
    trap 'ro || true' EXIT
fi

systemctl disable --now kvmd-certmgr.service 2>/dev/null || true
rm -f /usr/lib/systemd/system/kvmd-certmgr.service
rm -rf /usr/share/kvmd/certmgr
rm -rf /usr/share/kvmd/extras/https
rm -rf /usr/share/kvmd/web/extras/https
systemctl daemon-reload
systemctl restart kvmd-nginx.service

echo "[+] PiKVM HTTPS & CA Plugin removed (existing certificates in /etc/kvmd/ssl-ca and /etc/kvmd/nginx/ssl were preserved)."
