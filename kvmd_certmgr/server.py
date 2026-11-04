"""
aiohttp REST Daemon for PiKVM HTTPS & Certificate Authority Plugin.

Listens on a local Unix domain socket (`/run/kvmd-certmgr/certmgr.sock` by default)
with mode `0660` (`root:kvmd-nginx`) behind `kvmd-nginx`, which enforces PiKVM's
native `auth_request /auth_check`. Also enforces `SO_PEERCRED` UID validation
and CSRF protection headers (`X-KVMD-CertMgr: 1` + `Content-Type: application/json`).
"""

from __future__ import annotations

import argparse
import asyncio
import grp
import logging
import os
import pwd
import socket
import struct
import subprocess
from typing import Awaitable, Callable

from aiohttp import web

from .cert_engine import CaAlreadyExistsError
from .cert_engine import CaMissingError
from .cert_engine import CertManager
from .cert_engine import CertValidationError

logger = logging.getLogger("kvmd_certmgr")


def _get_allowed_peer_uids() -> set[int]:
    """Return the set of local UIDs allowed to connect over the Unix socket."""
    allowed = {0, os.geteuid()}
    for username in ("kvmd-nginx",):
        try:
            allowed.add(pwd.getpwnam(username).pw_uid)
        except KeyError:
            pass
    return allowed


def default_nginx_reloader() -> None:
    """Reload or restart kvmd-nginx.service after installing new SSL certificates."""
    try:
        subprocess.run(["systemctl", "reload-or-restart", "kvmd-nginx.service"], check=False, timeout=15)
    except Exception as exc:
        logger.error("Failed to reload kvmd-nginx.service: %s", exc)


class CertServerApp:
    """HTTP API wrapper around CertManager."""

    def __init__(
        self,
        manager: CertManager,
        nginx_reload_fn: Callable[[], None] = default_nginx_reloader,
        reload_delay_sec: float = 0.8,
        allowed_uids: set[int] | None = None,
    ) -> None:
        self.manager = manager
        self.nginx_reload_fn = nginx_reload_fn
        self.reload_delay_sec = reload_delay_sec
        self.allowed_uids = allowed_uids if allowed_uids is not None else _get_allowed_peer_uids()
        self._lock = asyncio.Lock()

    @web.middleware
    async def _security_middleware(
        self,
        request: web.Request,
        handler: Callable[[web.Request], Awaitable[web.StreamResponse]],
    ) -> web.StreamResponse:
        # 1. Verify SO_PEERCRED on AF_UNIX sockets so unprivileged local users (e.g., kvmd-webterm) are rejected
        transport = request.transport
        if transport is not None:
            sock = transport.get_extra_info("socket")
            if sock is not None and getattr(sock, "family", None) == socket.AF_UNIX and hasattr(socket, "SO_PEERCRED"):
                try:
                    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
                    _pid, uid, _gid = struct.unpack("3i", creds)
                    if uid not in self.allowed_uids:
                        logger.warning("Rejected Unix socket connection from unauthorized UID=%d", uid)
                        return web.json_response(
                            {"ok": False, "error": "Forbidden: unauthorized local socket peer UID."},
                            status=403,
                        )
                except OSError:
                    pass

        # 2. Enforce CSRF protection on all state-changing POST requests
        if request.method == "POST":
            if request.headers.get("X-KVMD-CertMgr") != "1":
                return web.json_response(
                    {"ok": False, "error": "Forbidden: missing X-KVMD-CertMgr CSRF protection header."},
                    status=403,
                )
            ctype = request.headers.get("Content-Type", "")
            if not ctype.lower().startswith("application/json"):
                return web.json_response(
                    {"ok": False, "error": "Unsupported Media Type: Content-Type must be application/json."},
                    status=415,
                )
            sec_fetch_site = request.headers.get("Sec-Fetch-Site", "").lower()
            if sec_fetch_site and sec_fetch_site not in ("same-origin", "none"):
                return web.json_response(
                    {"ok": False, "error": "Forbidden: cross-site request blocked."},
                    status=403,
                )

        resp = await handler(request)
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Content-Security-Policy", "frame-ancestors 'none'")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        return resp

    def create_app(self) -> web.Application:
        app = web.Application(middlewares=[self._security_middleware])
        app.add_routes(
            [
                web.get("/status", self.handle_status),
                web.post("/config", self.handle_save_config),
                web.post("/ca/generate", self.handle_generate_ca),
                web.post("/ca/replace", self.handle_replace_ca),
                web.post("/ca/export", self.handle_export_ca),
                web.post("/ca/import", self.handle_import_ca),
                web.post("/ca/pull", self.handle_pull_ca),
                web.post("/server/generate", self.handle_replace_server_cert),
                web.post("/server/import", self.handle_import_server_cert),
                web.get("/server.crt", self.handle_download_server_crt),
                web.get("/ca.crt", self.handle_download_ca_crt),
                web.get("/ca.der", self.handle_download_ca_der),
                web.get("/ca.pem", self.handle_download_ca_pem),
            ]
        )
        return app

    def _schedule_nginx_reload(self) -> None:
        loop = asyncio.get_running_loop()
        loop.call_later(self.reload_delay_sec, self.nginx_reload_fn)

    async def handle_status(self, _request: web.Request) -> web.Response:
        status = await asyncio.to_thread(self.manager.get_status)
        return web.json_response({"ok": True, "result": status})

    async def handle_save_config(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)
            try:
                cfg = await asyncio.to_thread(self.manager.save_config, payload)
                status = await asyncio.to_thread(self.manager.get_status)
                return web.json_response({"ok": True, "result": status, "saved_config": cfg.to_dict()})
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def handle_generate_ca(self, request: web.Request) -> web.Response:
        async with self._lock:
            payload = None
            if request.can_read_body:
                try:
                    raw = await request.text()
                    if raw.strip():
                        payload = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)

            config_data = payload.get("config") if isinstance(payload, dict) and "config" in payload else payload
            try:
                status = await asyncio.to_thread(
                    self.manager.generate_ca,
                    config_data,
                    False,
                    "",
                )
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CaAlreadyExistsError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=409)
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error generating CA")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_replace_ca(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)

            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "JSON object required."}, status=400)

            acknowledged = bool(payload.get("acknowledged", False))
            if not acknowledged:
                return web.json_response(
                    {
                        "ok": False,
                        "error": "You must explicitly acknowledge that replacing the Root CA invalidates existing client trust.",
                    },
                    status=400,
                )

            confirmation_phrase = str(payload.get("confirmation_phrase", ""))
            config_data = payload.get("config")

            try:
                status = await asyncio.to_thread(
                    self.manager.generate_ca,
                    config_data,
                    True,
                    confirmation_phrase,
                )
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error replacing CA")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_export_ca(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)
            confirmation_phrase = str(payload.get("confirmation_phrase", "")) if isinstance(payload, dict) else ""
            try:
                bundle = await asyncio.to_thread(self.manager.export_ca_bundle, confirmation_phrase)
                return web.json_response({"ok": True, "result": bundle})
            except CaMissingError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=404)
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)

    async def handle_import_ca(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "JSON object required."}, status=400)

            try:
                status = await asyncio.to_thread(
                    self.manager.import_ca_bundle,
                    str(payload.get("ca_pem", "")),
                    str(payload.get("ca_key", "")),
                    bool(payload.get("replace_existing", False)),
                    str(payload.get("confirmation_phrase", "")),
                    payload.get("config"),
                )
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CaAlreadyExistsError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=409)
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error importing CA bundle")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_pull_ca(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "JSON object required."}, status=400)

            try:
                status = await asyncio.to_thread(
                    self.manager.pull_ca_from_peer,
                    str(payload.get("peer_host", "")),
                    str(payload.get("username", "admin")),
                    str(payload.get("password", "")),
                    bool(payload.get("replace_existing", False)),
                    str(payload.get("confirmation_phrase", "")),
                    str(payload.get("expected_fingerprint", "")),
                )
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CaAlreadyExistsError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=409)
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error pulling CA from peer")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_replace_server_cert(self, request: web.Request) -> web.Response:
        async with self._lock:
            payload = None
            if request.can_read_body:
                try:
                    raw = await request.text()
                    if raw.strip():
                        payload = await request.json()
                except Exception:
                    return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)

            config_data = payload.get("config") if isinstance(payload, dict) and "config" in payload else payload
            try:
                status = await asyncio.to_thread(self.manager.generate_server_cert, config_data)
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CaMissingError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=409)
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error generating server certificate")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_import_server_cert(self, request: web.Request) -> web.Response:
        async with self._lock:
            try:
                payload = await request.json()
            except Exception:
                return web.json_response({"ok": False, "error": "Invalid JSON body."}, status=400)
            if not isinstance(payload, dict):
                return web.json_response({"ok": False, "error": "JSON object required."}, status=400)
            try:
                status = await asyncio.to_thread(
                    self.manager.import_server_bundle,
                    str(payload.get("server_crt", "")),
                    str(payload.get("server_key", "")),
                )
                self._schedule_nginx_reload()
                return web.json_response({"ok": True, "result": status})
            except CertValidationError as exc:
                return web.json_response({"ok": False, "error": str(exc)}, status=400)
            except Exception:
                logger.exception("Error importing server certificate")
                return web.json_response({"ok": False, "error": "Internal certificate engine error."}, status=500)

    async def handle_download_server_crt(self, _request: web.Request) -> web.StreamResponse:
        if not os.path.isfile(self.manager.server_crt_path):
            return web.json_response(
                {"ok": False, "error": "Server TLS certificate not found."},
                status=404,
            )
        cfg = await asyncio.to_thread(self.manager.load_config)
        safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in cfg.server_common_name)
        filename = f"PiKVM-Server-{safe_host}.crt"
        with open(self.manager.server_crt_path, "rb") as f:
            data = f.read()
        return web.Response(
            body=data,
            content_type="application/x-pem-file",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def handle_download_ca_crt(self, _request: web.Request) -> web.StreamResponse:
        if not os.path.isfile(self.manager.ca_pem_path):
            return web.json_response(
                {"ok": False, "error": "Root CA certificate has not been generated yet."},
                status=404,
            )
        cfg = await asyncio.to_thread(self.manager.load_config)
        safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in cfg.server_common_name)
        filename = f"PiKVM-CA-{safe_host}.crt"
        with open(self.manager.ca_pem_path, "rb") as f:
            data = f.read()
        return web.Response(
            body=data,
            content_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def handle_download_ca_der(self, _request: web.Request) -> web.StreamResponse:
        if not os.path.isfile(self.manager.ca_der_path):
            return web.json_response(
                {"ok": False, "error": "Root CA certificate has not been generated yet."},
                status=404,
            )
        cfg = await asyncio.to_thread(self.manager.load_config)
        safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in cfg.server_common_name)
        filename = f"PiKVM-CA-{safe_host}.der"
        with open(self.manager.ca_der_path, "rb") as f:
            data = f.read()
        return web.Response(
            body=data,
            content_type="application/x-x509-ca-cert",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    async def handle_download_ca_pem(self, _request: web.Request) -> web.StreamResponse:
        if not os.path.isfile(self.manager.ca_pem_path):
            return web.json_response(
                {"ok": False, "error": "Root CA certificate has not been generated yet."},
                status=404,
            )
        cfg = await asyncio.to_thread(self.manager.load_config)
        safe_host = "".join(c if c.isalnum() or c in "-_" else "_" for c in cfg.server_common_name)
        filename = f"PiKVM-CA-{safe_host}.pem"
        with open(self.manager.ca_pem_path, "rb") as f:
            data = f.read()
        return web.Response(
            body=data,
            content_type="application/x-pem-file",
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )


def _secure_socket_permissions(socket_path: str, group_name: str = "kvmd-nginx") -> None:
    """Lock down Unix socket and its directory to `0660`/`0750` owned by `root:kvmd-nginx`."""
    sock_dir = os.path.dirname(socket_path)
    os.chmod(socket_path, 0o660)
    try:
        gid = grp.getgrnam(group_name).gr_gid
        if os.geteuid() == 0:
            os.chown(sock_dir, 0, gid)
            os.chmod(sock_dir, 0o750)
            os.chown(socket_path, 0, gid)
    except KeyError:
        pass


async def _run_unix_server(app: web.Application, socket_path: str) -> None:
    sock_dir = os.path.dirname(socket_path)
    os.makedirs(sock_dir, mode=0o750, exist_ok=True)
    if os.path.exists(socket_path):
        os.unlink(socket_path)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.UnixSite(runner, socket_path)
    await site.start()
    _secure_socket_permissions(socket_path)
    logger.info("kvmd-certmgr listening on unix:%s (mode 0660)", socket_path)

    stop_event = asyncio.Event()
    try:
        await stop_event.wait()
    finally:
        await runner.cleanup()


def main() -> None:
    parser = argparse.ArgumentParser(description="PiKVM HTTPS & CA Certificate Manager Daemon")
    parser.add_argument("--unix", default="/run/kvmd-certmgr/certmgr.sock", help="Unix socket path")
    parser.add_argument("--ca-dir", default="/etc/kvmd/ssl-ca", help="Directory for Root CA storage")
    parser.add_argument("--nginx-ssl-dir", default="/etc/kvmd/nginx/ssl", help="Directory for Nginx server SSL")
    parser.add_argument(
        "--web-ca-path",
        default="/usr/share/kvmd/web/extras/ca.crt",
        help="Public web path for ca.crt compatibility",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s [%(name)s] %(message)s")
    manager = CertManager(
        ca_dir=args.ca_dir,
        nginx_ssl_dir=args.nginx_ssl_dir,
        web_ca_path=args.web_ca_path,
        use_rw_ro=True,
    )
    server_app = CertServerApp(manager=manager)
    asyncio.run(_run_unix_server(server_app.create_app(), args.unix))


if __name__ == "__main__":
    main()
