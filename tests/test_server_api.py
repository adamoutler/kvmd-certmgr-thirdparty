"""Integration tests for kvmd_certmgr.server aiohttp endpoints."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from aiohttp.test_utils import TestClient, TestServer

from kvmd_certmgr.cert_engine import CA_EXPORT_CONFIRMATION_PHRASE, CA_REPLACE_CONFIRMATION_PHRASE, CertManager
from kvmd_certmgr.server import CertServerApp, _secure_socket_permissions


CSRF_HEADERS = {"X-KVMD-CertMgr": "1"}


def test_server_api_endpoints(tmp_path: Path) -> None:
    asyncio.run(_run_server_api_endpoints(tmp_path))


def test_secure_socket_permissions(tmp_path: Path) -> None:
    sock_file = tmp_path / "certmgr.sock"
    sock_file.write_text("", encoding="utf-8")
    os.chmod(sock_file, 0o666)
    _secure_socket_permissions(str(sock_file), group_name="nonexistent_group_for_test")
    assert (os.stat(sock_file).st_mode & 0o777) == 0o660


async def _run_server_api_endpoints(tmp_path: Path) -> None:
    reload_calls: list[int] = []
    mgr = CertManager(
        ca_dir=str(tmp_path / "ca"),
        nginx_ssl_dir=str(tmp_path / "nginx"),
        web_ca_path=str(tmp_path / "web" / "ca.crt"),
        use_rw_ro=False,
    )
    server_app = CertServerApp(
        manager=mgr,
        nginx_reload_fn=lambda: reload_calls.append(1),
        reload_delay_sec=0.01,
    )

    async with TestClient(TestServer(server_app.create_app())) as client:
        # 1. GET /status + security headers check
        resp = await client.get("/status")
        assert resp.status == 200
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        body = await resp.json()
        assert body["ok"] is True
        assert body["result"]["ca"]["exists"] is False

        # 1b. CSRF protection checks on POST
        resp_no_csrf = await client.post("/config", json={})
        assert resp_no_csrf.status == 403

        resp_cross_site = await client.post(
            "/config",
            json={},
            headers={"X-KVMD-CertMgr": "1", "Sec-Fetch-Site": "cross-site"},
        )
        assert resp_cross_site.status == 403

        resp_text_plain = await client.post(
            "/config",
            data="{}",
            headers={"X-KVMD-CertMgr": "1", "Content-Type": "text/plain"},
        )
        assert resp_text_plain.status == 415

        # 2. Download before CA generated -> 404
        resp_dl = await client.get("/ca.crt")
        assert resp_dl.status == 404

        # 3. POST /server/generate before CA exists -> 409
        resp_srv_early = await client.post("/server/generate", json={}, headers=CSRF_HEADERS)
        assert resp_srv_early.status == 409

        # 4. POST /config saves personalized info
        cfg_payload = {
            "country": "US",
            "state": "State",
            "locality": "City",
            "organization": "PiKVM",
            "organizational_unit": "KVM Over IP",
            "ca_common_name": "PiKVM Root CA",
            "server_common_name": "pikvm.local",
            "email": "admin@example.com",
            "dns_names": "pikvm, pikvm.local",
            "ip_addresses": "192.168.1.10",
        }
        resp_cfg = await client.post("/config", json=cfg_payload, headers=CSRF_HEADERS)
        assert resp_cfg.status == 200
        assert (await resp_cfg.json())["ok"] is True

        # 5. POST /ca/generate creates CA and Server cert
        resp_gen = await client.post("/ca/generate", json={"config": cfg_payload}, headers=CSRF_HEADERS)
        assert resp_gen.status == 200
        gen_data = await resp_gen.json()
        assert gen_data["ok"] is True
        assert gen_data["result"]["ca"]["exists"] is True
        assert gen_data["result"]["server"]["exists"] is True

        # 6. POST /ca/generate a second time returns 409 Conflict
        resp_gen_dup = await client.post("/ca/generate", json={}, headers=CSRF_HEADERS)
        assert resp_gen_dup.status == 409

        # 7. POST /ca/replace without acknowledgment or phrase fails with 400
        resp_rep_no_ack = await client.post(
            "/ca/replace",
            json={"acknowledged": False, "confirmation_phrase": CA_REPLACE_CONFIRMATION_PHRASE},
            headers=CSRF_HEADERS,
        )
        assert resp_rep_no_ack.status == 400

        resp_rep_bad_phrase = await client.post(
            "/ca/replace",
            json={"acknowledged": True, "confirmation_phrase": "NOPE"},
            headers=CSRF_HEADERS,
        )
        assert resp_rep_bad_phrase.status == 400

        # 8. POST /server/generate replaces server cert
        resp_srv = await client.post("/server/generate", json={"config": cfg_payload}, headers=CSRF_HEADERS)
        assert resp_srv.status == 200

        # 9. GET /ca.crt and /ca.pem download certificates
        resp_der = await client.get("/ca.crt")
        assert resp_der.status == 200
        assert "Attachment" in resp_der.headers.get("Content-Disposition", "") or "attachment" in resp_der.headers.get("Content-Disposition", "")
        der_bytes = await resp_der.read()
        assert len(der_bytes) > 200

        resp_pem = await client.get("/ca.pem")
        assert resp_pem.status == 200
        pem_text = await resp_pem.text()
        assert "BEGIN CERTIFICATE" in pem_text

        # 10. POST /ca/replace with valid friction fields succeeds
        resp_rep_ok = await client.post(
            "/ca/replace",
            json={
                "acknowledged": True,
                "confirmation_phrase": CA_REPLACE_CONFIRMATION_PHRASE,
                "config": cfg_payload,
            },
            headers=CSRF_HEADERS,
        )
        assert resp_rep_ok.status == 200

        # 11. POST /ca/export and POST /ca/import
        resp_exp_bad = await client.post("/ca/export", json={"confirmation_phrase": "NO"}, headers=CSRF_HEADERS)
        assert resp_exp_bad.status == 400

        resp_exp_ok = await client.post(
            "/ca/export",
            json={"confirmation_phrase": CA_EXPORT_CONFIRMATION_PHRASE},
            headers=CSRF_HEADERS,
        )
        assert resp_exp_ok.status == 200
        bundle = (await resp_exp_ok.json())["result"]

        # Import without replace_existing on existing CA returns 409
        resp_imp_409 = await client.post(
            "/ca/import",
            json={"ca_pem": bundle["ca_pem"], "ca_key": bundle["ca_key"], "replace_existing": False},
            headers=CSRF_HEADERS,
        )
        assert resp_imp_409.status == 409

        # Import with replace_existing=True and confirmation phrase succeeds
        resp_imp_ok = await client.post(
            "/ca/import",
            json={
                "ca_pem": bundle["ca_pem"],
                "ca_key": bundle["ca_key"],
                "replace_existing": True,
                "confirmation_phrase": CA_REPLACE_CONFIRMATION_PHRASE,
            },
            headers=CSRF_HEADERS,
        )
        assert resp_imp_ok.status == 200
        imp_res = (await resp_imp_ok.json())["result"]
        assert imp_res["ca"]["state"] == "VALID"
        assert imp_res["server"]["state"] == "VALID"
        assert imp_res["server"]["signed_by_ca"] is True
        assert imp_res["ca"]["days_remaining"] == 3650
        assert imp_res["server"]["days_remaining"] == 365

        # 12. GET /server.crt and POST /server/import
        resp_srv_dl = await client.get("/server.crt")
        assert resp_srv_dl.status == 200
        srv_crt_text = await resp_srv_dl.text()
        assert "BEGIN CERTIFICATE" in srv_crt_text
        with open(mgr.server_key_path, "r", encoding="utf-8") as f:
            srv_key_text = f.read()

        resp_srv_imp = await client.post(
            "/server/import",
            json={"server_crt": srv_crt_text, "server_key": srv_key_text},
            headers=CSRF_HEADERS,
        )
        assert resp_srv_imp.status == 200
