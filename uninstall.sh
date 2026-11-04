#!/bin/bash
# Uninstall PiKVM HTTPS & Certificate Authority Plugin (kvmd-certmgr-thirdparty)
set -euo pipefail

if command -v rw >/dev/null 2>&1; then
    rw
    trap 'ro || true' EXIT
fi

systemctl disable --now kvmd-certmgr.service 2>/dev/null || true
rm -f /usr/lib/systemd/system/kvmd-certmgr.service
rm -f /usr/bin/kvmd-certmgr
rm -rf /usr/lib/python*/site-packages/kvmd_certmgr*
rm -rf /usr/share/kvmd/extras/certmgr
rm -rf /usr/share/kvmd/web/extras/certmgr
systemctl daemon-reload
systemctl restart kvmd-nginx.service

echo "[+] PiKVM HTTPS & CA Plugin removed (existing certificates in /etc/kvmd/nginx/ssl were preserved)."
