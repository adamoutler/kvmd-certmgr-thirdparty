"""Unit tests for kvmd_certmgr.cert_engine."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import pytest

from kvmd_certmgr.cert_engine import (
    CA_EXPORT_CONFIRMATION_PHRASE,
    CA_REPLACE_CONFIRMATION_PHRASE,
    CaAlreadyExistsError,
    CaMissingError,
    CertConfig,
    CertManager,
    CertValidationError,
    detect_system_defaults,
)


def test_cert_config_validation_success() -> None:
    cfg = CertConfig.from_dict(
        {
            "country": "us",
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
    )
    assert cfg.country == "US"
    assert "localhost" in cfg.dns_names
    assert "pikvm" in cfg.dns_names
    assert "pikvm.local" in cfg.dns_names
    assert "127.0.0.1" in cfg.ip_addresses
    assert "192.168.1.10" in cfg.ip_addresses


@pytest.mark.parametrize(
    "bad_payload,expected_msg",
    [
        ({"country": "USA"}, "must be a 2-letter ISO code"),
        ({"state": ""}, "cannot be empty"),
        ({"organization": "Bad\nInjection=true"}, "contains invalid characters"),
        ({"dns_names": "invalid_hostname!"}, "Invalid DNS name in SAN"),
        ({"ip_addresses": "999.999.999.999"}, "Invalid IP address in SAN"),
        ({"ca_days": 0}, "ca_days must be between"),
        ({"server_days": 900}, "server_days must be between"),
    ],
)
def test_cert_config_validation_failures(bad_payload: dict, expected_msg: str) -> None:
    with pytest.raises(CertValidationError, match=expected_msg):
        CertConfig.from_dict(bad_payload)


def test_detect_system_defaults() -> None:
    host, ips = detect_system_defaults()
    assert isinstance(host, str) and len(host) > 0
    assert isinstance(ips, list) and len(ips) >= 1


def test_full_ca_and_server_lifecycle(tmp_path: Path) -> None:
    ca_dir = tmp_path / "ssl-ca"
    nginx_dir = tmp_path / "nginx-ssl"
    web_ca = tmp_path / "web" / "ca.crt"

    mgr = CertManager(
        ca_dir=str(ca_dir),
        nginx_ssl_dir=str(nginx_dir),
        web_ca_path=str(web_ca),
        use_rw_ro=False,
    )

    # 1. Initial status: no CA
    initial = mgr.get_status()
    assert initial["ca"]["exists"] is False
    assert initial["server"]["exists"] is False

    # 2. Attempting to generate server cert before CA raises CaMissingError
    with pytest.raises(CaMissingError):
        mgr.generate_server_cert()

    # 3. Generate CA (which also generates initial Server cert)
    status = mgr.generate_ca(
        config_data={
            "country": "US",
            "state": "State",
            "locality": "City",
            "organization": "PiKVM Test",
            "organizational_unit": "Unit Testing",
            "ca_common_name": "Test PiKVM Root CA",
            "server_common_name": "pikvm-test.local",
            "email": "admin@example.com",
            "dns_names": ["pikvm-test.local"],
            "ip_addresses": ["192.168.1.10"],
        }
    )
    assert status["ca"]["exists"] is True
    assert status["server"]["exists"] is True
    assert "Test PiKVM Root CA" in status["ca"]["subject"]
    assert "pikvm-test" in status["server"]["subject"]
    assert any("192.168.1.10" in san for san in status["server"]["sans"])
    assert web_ca.is_file()
    assert (os.stat(mgr.ca_key_path).st_mode & 0o777) == 0o600
    assert (os.stat(mgr.server_key_path).st_mode & 0o777) == 0o600

    # Verify OpenSSL chain validation: server.crt is signed by CAPrivate.pem
    verify_out = subprocess.check_output(
        ["openssl", "verify", "-CAfile", mgr.ca_pem_path, mgr.server_crt_path],
        text=True,
    )
    assert "OK" in verify_out

    first_ca_fp = status["ca"]["fingerprint_sha256"]
    first_srv_fp = status["server"]["fingerprint_sha256"]

    # 4. Calling generate_ca again without replace_existing raises CaAlreadyExistsError
    with pytest.raises(CaAlreadyExistsError):
        mgr.generate_ca()

    # 5. Calling generate_ca with replace_existing=True but wrong phrase raises CertValidationError
    with pytest.raises(CertValidationError, match="Confirmation phrase mismatch"):
        mgr.generate_ca(replace_existing=True, confirmation_phrase="wrong")

    # 6. Replace Server Cert keeps same Root CA fingerprint but rotates Server Cert and updates SANs
    srv_status = mgr.generate_server_cert(
        config_data={
            "country": "US",
            "state": "State",
            "locality": "City",
            "organization": "PiKVM Test",
            "organizational_unit": "Unit Testing",
            "ca_common_name": "Test PiKVM Root CA",
            "server_common_name": "pikvm.local",
            "email": "admin@example.com",
            "dns_names": "pikvm.local, kvm.home.arpa",
            "ip_addresses": "192.168.1.10, 10.0.0.5",
        }
    )
    assert srv_status["ca"]["fingerprint_sha256"] == first_ca_fp
    assert srv_status["server"]["fingerprint_sha256"] != first_srv_fp
    assert any("kvm.home.arpa" in san for san in srv_status["server"]["sans"])

    # Verify new server cert still chains to existing CA
    verify_out_2 = subprocess.check_output(
        ["openssl", "verify", "-CAfile", mgr.ca_pem_path, mgr.server_crt_path],
        text=True,
    )
    assert "OK" in verify_out_2

    # 6b. Verify Root CA nameConstraints block public internet domains (.com) and public IPs (8.8.8.8)
    with pytest.raises(CertValidationError, match="violates Root CA constraints"):
        mgr.generate_server_cert(
            config_data={
                "country": "US",
                "state": "State",
                "locality": "City",
                "organization": "PiKVM Test",
                "organizational_unit": "Unit Testing",
                "ca_common_name": "Test PiKVM Root CA",
                "server_common_name": "www.google.com",
                "email": "admin@example.com",
                "dns_names": "www.google.com",
                "ip_addresses": "192.168.1.10",
            }
        )

    with pytest.raises(CertValidationError, match="violates Root CA constraints"):
        mgr.generate_server_cert(
            config_data={
                "country": "US",
                "state": "State",
                "locality": "City",
                "organization": "PiKVM Test",
                "organizational_unit": "Unit Testing",
                "ca_common_name": "Test PiKVM Root CA",
                "server_common_name": "pikvm.local",
                "email": "admin@example.com",
                "dns_names": "pikvm.local",
                "ip_addresses": "8.8.8.8",
            }
        )

    # 7. Replace CA with valid confirmation phrase rotates Root CA
    replaced = mgr.generate_ca(
        replace_existing=True,
        confirmation_phrase=CA_REPLACE_CONFIRMATION_PHRASE,
    )
    assert replaced["ca"]["fingerprint_sha256"] != first_ca_fp

    # 8. Export CA bundle from device 1 and import/pull onto device 2
    with pytest.raises(CertValidationError, match="Confirmation phrase mismatch"):
        mgr.export_ca_bundle("WRONG")

    bundle = mgr.export_ca_bundle(CA_EXPORT_CONFIRMATION_PHRASE)
    assert "BEGIN CERTIFICATE" in bundle["ca_pem"]
    assert "PRIVATE KEY" in bundle["ca_key"]

    mgr2 = CertManager(
        ca_dir=str(tmp_path / "ssl-ca-2"),
        nginx_ssl_dir=str(tmp_path / "nginx-ssl-2"),
        web_ca_path=str(tmp_path / "web-2" / "ca.crt"),
        use_rw_ro=False,
    )
    mgr2.save_config(
        {
            "country": "US",
            "state": "State",
            "locality": "City",
            "organization": "PiKVM Fleet",
            "organizational_unit": "Unit Testing",
            "ca_common_name": "Shared Fleet CA",
            "server_common_name": "pikvm-2",
            "email": "admin@example.com",
            "dns_names": ["pikvm-2.local"],
            "ip_addresses": ["192.168.1.11"],
        }
    )
    imp_status = mgr2.import_ca_bundle(
        ca_pem=bundle["ca_pem"],
        ca_key=bundle["ca_key"],
    )
    # Both devices now share the exact same Root CA fingerprint!
    assert imp_status["ca"]["fingerprint_sha256"] == replaced["ca"]["fingerprint_sha256"]
    # And device 2 signed its own Server Certificate (pikvm-2 / 192.168.1.11) chained to the shared Root CA
    assert "pikvm-2" in imp_status["server"]["subject"]
    verify_fleet = subprocess.check_output(
        ["openssl", "verify", "-CAfile", mgr.ca_pem_path, mgr2.server_crt_path],
        text=True,
    )
    assert "OK" in verify_fleet

    # Test pull_ca_from_peer using mock opener
    import io, json
    class _DummyResp(io.BytesIO):
        def __enter__(self): return self
        def __exit__(self, *args): pass

    mgr3 = CertManager(
        ca_dir=str(tmp_path / "ssl-ca-3"),
        nginx_ssl_dir=str(tmp_path / "nginx-ssl-3"),
        web_ca_path=str(tmp_path / "web-3" / "ca.crt"),
        use_rw_ro=False,
    )
    pulled = mgr3.pull_ca_from_peer(
        peer_host="192.168.1.10",
        username="admin",
        password="testpassword",
        opener=lambda _req: _DummyResp(json.dumps({"ok": True, "result": bundle}).encode("utf-8")),
    )
    assert pulled["ca"]["fingerprint_sha256"] == replaced["ca"]["fingerprint_sha256"]

    # 9. Verify pull_ca_from_peer pre-flight checks happen BEFORE network connection
    network_called = False
    def _fail_opener(_req):
        nonlocal network_called
        network_called = True
        raise AssertionError("Network should not be contacted before local pre-flight checks")

    with pytest.raises(CaAlreadyExistsError):
        mgr3.pull_ca_from_peer(
            peer_host="192.168.1.10",
            username="admin",
            password="testpassword",
            replace_existing=False,
            opener=_fail_opener,
        )
    assert network_called is False

    # 10. Verify pull_ca_from_peer rejects plaintext http:// and SSRF paths
    with pytest.raises(CertValidationError, match="Cleartext HTTP is not permitted"):
        mgr3.pull_ca_from_peer(
            peer_host="http://192.168.1.10",
            username="admin",
            password="testpassword",
            replace_existing=True,
            confirmation_phrase=CA_REPLACE_CONFIRMATION_PHRASE,
            opener=_fail_opener,
        )

    with pytest.raises(CertValidationError, match="Invalid peer host"):
        mgr3.pull_ca_from_peer(
            peer_host="192.168.1.10/evil/path#",
            username="admin",
            password="testpassword",
            replace_existing=True,
            confirmation_phrase=CA_REPLACE_CONFIRMATION_PHRASE,
            opener=_fail_opener,
        )

    # 11. Verify pull_ca_from_peer expected_fingerprint pinning
    with pytest.raises(CertValidationError, match="fingerprint mismatch"):
        mgr3.pull_ca_from_peer(
            peer_host="192.168.1.10",
            username="admin",
            password="testpassword",
            replace_existing=True,
            confirmation_phrase=CA_REPLACE_CONFIRMATION_PHRASE,
            expected_fingerprint="00:" * 31 + "00",
            opener=lambda _req: _DummyResp(json.dumps({"ok": True, "result": bundle}).encode("utf-8")),
        )
