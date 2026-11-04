"""
X.509 Certificate Authority and Server Certificate Engine for PiKVM.

Behavioral Contracts & Security Invariants:
- All Distinguished Name (DN) fields and Subject Alternative Name (SAN) inputs
  are strictly validated and sanitized to prevent OpenSSL config injection or
  command injection.
- Root CA uses 4096-bit RSA, SHA-256, and strict v3_ca extensions
  (basicConstraints=critical,CA:TRUE; keyUsage=critical,digitalSignature,cRLSign,keyCertSign).
- Server leaf certificates use 2048-bit RSA, SHA-256, 397-day validity (modern
  CA/Browser Forum SC-31 maximum), and strict server_ext extensions
  (basicConstraints=critical,CA:FALSE; keyUsage=critical,digitalSignature,keyEncipherment;
  extendedKeyUsage=serverAuth; subjectAltName).
- Private keys are created with 0o600 permissions inside a 0o700 directory.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from dataclasses import dataclass
from dataclasses import field
from datetime import datetime, timezone
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import base64
from typing import Any, Callable, Iterator

# Required confirmation phrase to replace an existing Root CA
CA_REPLACE_CONFIRMATION_PHRASE = "REPLACE CA"
CA_EXPORT_CONFIRMATION_PHRASE = "EXPORT CA"

# Safe character regex for Distinguished Name fields (no newlines, no config control chars)
_SAFE_DN_RE = re.compile(r"^[a-zA-Z0-9 .,\-_@()'/:+]{1,128}$")
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$")
_HOSTNAME_RE = re.compile(
    r"^(?:\*\.)?[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$"
)
_PEER_TARGET_RE = re.compile(r"^[a-zA-Z0-9.\-]+(?::[0-9]{1,5})?$")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Disallow HTTP redirects during peer CA pull to prevent credential forwarding."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        raise CertValidationError(f"Peer HTTP redirect ({code}) is not permitted.")


def _is_root_fs_readonly(mounts_path: str = "/proc/mounts") -> bool:
    """Return True if `/` is currently mounted read-only."""
    try:
        with open(mounts_path, "r", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[1] == "/":
                    opts = parts[3].split(",")
                    return "ro" in opts
    except Exception:
        pass
    return True


def _copy_file_atomic(src: str, dst: str, mode: int) -> None:
    """Atomically write `src` to `dst` created directly with `mode` permissions (no race window)."""
    tmp_dst = f"{dst}.tmp.{os.getpid()}"
    with open(src, "rb") as f_in:
        data = f_in.read()
    fd = os.open(tmp_dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, data)
    finally:
        os.close(fd)
    os.replace(tmp_dst, dst)


class CertValidationError(ValueError):
    """Raised when user-supplied certificate parameters fail validation."""


class CaAlreadyExistsError(RuntimeError):
    """Raised when attempting to generate a CA when one already exists without replacement confirmation."""


class CaMissingError(RuntimeError):
    """Raised when attempting to sign a server certificate before a Root CA exists."""


@dataclass
class CertConfig:
    """Personalized certificate configuration fields."""

    country: str = "US"
    state: str = "State"
    locality: str = "City"
    organization: str = "PiKVM"
    organizational_unit: str = "KVM Over IP"
    ca_common_name: str = "PiKVM Root CA"
    server_common_name: str = "pikvm.local"
    email: str = "admin@example.com"
    dns_names: list[str] = field(default_factory=lambda: ["localhost", "pikvm", "pikvm.local"])
    ip_addresses: list[str] = field(default_factory=lambda: ["127.0.0.1"])
    ca_days: int = 3650
    server_days: int = 365

    @classmethod
    def from_dict(cls, data: dict[str, Any], default_host: str = "pikvm", default_ip: str = "127.0.0.1") -> "CertConfig":
        """Parse and validate a dictionary into a CertConfig instance."""
        country = str(data.get("country", "US")).strip().upper()
        if not _COUNTRY_RE.match(country):
            raise CertValidationError("Country (C) must be a 2-letter ISO code (e.g., US).")

        state = _validate_dn_field("State/Province (ST)", data.get("state", "State"))
        locality = _validate_dn_field("Locality/City (L)", data.get("locality", "City"))
        organization = _validate_dn_field("Organization (O)", data.get("organization", "PiKVM"))
        organizational_unit = _validate_dn_field(
            "Organizational Unit (OU)", data.get("organizational_unit", "KVM Over IP")
        )
        ca_common_name = _validate_dn_field(
            "CA Common Name", data.get("ca_common_name", "PiKVM Root CA")
        )
        server_common_name = _validate_dn_field(
            "Server Common Name (CN)", data.get("server_common_name", "pikvm.local")
        )
        email = _validate_dn_field("Email Address", data.get("email", "admin@example.com"))

        raw_dns = data.get("dns_names", ["localhost", "pikvm", "pikvm.local"])
        if isinstance(raw_dns, str):
            dns_list = [item.strip() for item in re.split(r"[,;\s]+", raw_dns) if item.strip()]
        elif isinstance(raw_dns, list):
            dns_list = [str(item).strip() for item in raw_dns if str(item).strip()]
        else:
            raise CertValidationError("dns_names must be a list or comma-separated string.")

        validated_dns: list[str] = ["localhost"]
        for d in dns_list:
            if not _HOSTNAME_RE.match(d) or len(d) > 253:
                raise CertValidationError(f"Invalid DNS name in SAN: {d!r}")
            if d not in validated_dns:
                validated_dns.append(d)

        raw_ips = data.get("ip_addresses", [default_ip])
        if isinstance(raw_ips, str):
            ip_list = [item.strip() for item in re.split(r"[,;\s]+", raw_ips) if item.strip()]
        elif isinstance(raw_ips, list):
            ip_list = [str(item).strip() for item in raw_ips if str(item).strip()]
        else:
            raise CertValidationError("ip_addresses must be a list or comma-separated string.")

        validated_ips: list[str] = ["127.0.0.1"]
        for ip_str in ip_list:
            try:
                ip_obj = ipaddress.ip_address(ip_str)
                normalized = str(ip_obj)
            except ValueError as exc:
                raise CertValidationError(f"Invalid IP address in SAN: {ip_str!r}") from exc
            if normalized not in validated_ips:
                validated_ips.append(normalized)

        ca_days = int(data.get("ca_days", 3650))
        server_days = int(data.get("server_days", 365))
        if not (1 <= ca_days <= 7300):
            raise CertValidationError("ca_days must be between 1 and 7300.")
        if not (1 <= server_days <= 825):
            raise CertValidationError("server_days must be between 1 and 825.")

        return cls(
            country=country,
            state=state,
            locality=locality,
            organization=organization,
            organizational_unit=organizational_unit,
            ca_common_name=ca_common_name,
            server_common_name=server_common_name,
            email=email,
            dns_names=validated_dns,
            ip_addresses=validated_ips,
            ca_days=ca_days,
            server_days=server_days,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_dn_field(label: str, value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        raise CertValidationError(f"{label} cannot be empty.")
    if not _SAFE_DN_RE.match(text):
        raise CertValidationError(
            f"{label} contains invalid characters or exceeds 128 characters."
        )
    return text


def detect_system_defaults() -> tuple[str, list[str]]:
    """Detect system hostname and primary non-loopback IPv4 address(es)."""
    hostname = socket.gethostname() or "pikvm"
    ips: list[str] = []
    try:
        out = subprocess.check_output(["ip", "-4", "-o", "addr", "show"], text=True, timeout=3)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and parts[1] != "lo":
                ip_cidr = parts[3]
                ip_only = ip_cidr.split("/")[0]
                if ip_only and ip_only not in ips and not ip_only.startswith("127."):
                    ips.append(ip_only)
    except Exception:
        pass
    if not ips:
        ips.append("127.0.0.1")
    return hostname, ips


class CertManager:
    """Manages PiKVM Root CA, Server TLS certificates, and personalized config."""

    def __init__(
        self,
        ca_dir: str = "/etc/kvmd/ssl-ca",
        nginx_ssl_dir: str = "/etc/kvmd/nginx/ssl",
        web_ca_path: str = "/usr/share/kvmd/web/extras/ca.crt",
        use_rw_ro: bool = True,
    ) -> None:
        self.ca_dir = ca_dir
        self.nginx_ssl_dir = nginx_ssl_dir
        self.web_ca_path = web_ca_path
        self.use_rw_ro = use_rw_ro

    @property
    def config_path(self) -> str:
        return os.path.join(self.ca_dir, "config.json")

    @property
    def ca_key_path(self) -> str:
        return os.path.join(self.ca_dir, "CAPrivate.key")

    @property
    def ca_pem_path(self) -> str:
        return os.path.join(self.ca_dir, "CAPrivate.pem")

    @property
    def ca_der_path(self) -> str:
        return os.path.join(self.ca_dir, "ca.der")

    @property
    def ca_crt_path(self) -> str:
        return os.path.join(self.ca_dir, "ca.crt")

    @property
    def server_key_path(self) -> str:
        return os.path.join(self.nginx_ssl_dir, "server.key")

    @property
    def server_crt_path(self) -> str:
        return os.path.join(self.nginx_ssl_dir, "server.crt")

    @contextmanager
    def _writable_fs(self) -> Iterator[None]:
        """
        Toggle PiKVM read-write filesystem if `rw`/`ro` binaries exist and `/` is currently `ro`.
        Preserves read-write state if an administrator already unlocked `/` prior to this call.
        """
        toggled = False
        if self.use_rw_ro and shutil.which("rw") and os.geteuid() == 0 and _is_root_fs_readonly():
            subprocess.run(["rw"], check=False, timeout=10)
            toggled = True
        try:
            yield
        finally:
            if toggled and shutil.which("ro"):
                subprocess.run(["ro"], check=False, timeout=10)

    def ca_exists(self) -> bool:
        return os.path.isfile(self.ca_key_path) and os.path.isfile(self.ca_pem_path)

    def load_config(self) -> CertConfig:
        hostname, ips = detect_system_defaults()
        default_ip = ips[0] if ips else "127.0.0.1"
        if os.path.isfile(self.config_path):
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    raw = json.load(f)
                return CertConfig.from_dict(raw, default_host=hostname, default_ip=default_ip)
            except Exception:
                pass
        dns_defaults = ["localhost", "pikvm", "pikvm.local"]
        if hostname and hostname not in dns_defaults:
            dns_defaults.append(hostname)
            if "." not in hostname and f"{hostname}.local" not in dns_defaults:
                dns_defaults.append(f"{hostname}.local")
        return CertConfig(
            country="US",
            state="State",
            locality="City",
            organization="PiKVM",
            organizational_unit="KVM Over IP",
            ca_common_name="PiKVM Root CA",
            server_common_name="pikvm.local",
            email="admin@example.com",
            dns_names=dns_defaults,
            ip_addresses=["127.0.0.1"] + [ip for ip in ips if ip != "127.0.0.1"],
        )

    def save_config(self, config_data: dict[str, Any]) -> CertConfig:
        hostname, ips = detect_system_defaults()
        default_ip = ips[0] if ips else "127.0.0.1"
        cfg = CertConfig.from_dict(config_data, default_host=hostname, default_ip=default_ip)
        with self._writable_fs():
            os.makedirs(self.ca_dir, mode=0o700, exist_ok=True)
            tmp_path = f"{self.config_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(cfg.to_dict(), f, indent=2)
            os.chmod(tmp_path, 0o600)
            os.replace(tmp_path, self.config_path)
        return cfg

    def inspect_cert(self, cert_path: str) -> dict[str, Any]:
        """Return parsed X.509 metadata for a PEM certificate file."""
        if not os.path.isfile(cert_path):
            return {"exists": False}
        try:
            out = subprocess.check_output(
                [
                    "openssl",
                    "x509",
                    "-in",
                    cert_path,
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-serial",
                    "-fingerprint",
                    "-sha256",
                    "-ext",
                    "subjectAltName",
                ],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            info: dict[str, Any] = {"exists": True, "sans": []}
            for line in out.splitlines():
                line_s = line.strip()
                if line_s.startswith("subject="):
                    info["subject"] = line_s[len("subject=") :].strip()
                elif line_s.startswith("issuer="):
                    info["issuer"] = line_s[len("issuer=") :].strip()
                elif line_s.startswith("notBefore="):
                    info["not_before"] = line_s[len("notBefore=") :].strip()
                elif line_s.startswith("notAfter="):
                    info["not_after"] = line_s[len("notAfter=") :].strip()
                elif line_s.startswith("serial="):
                    info["serial"] = line_s[len("serial=") :].strip()
                elif "Fingerprint=" in line_s:
                    info["fingerprint_sha256"] = line_s.split("Fingerprint=", 1)[1].strip()
                elif "DNS:" in line_s or "IP Address:" in line_s:
                    parts = [p.strip() for p in line_s.split(",") if p.strip()]
                    info["sans"].extend(parts)

            # Extract Common Name (CN) via multiline subject output to prevent O="CN=Fake" spoofing
            subj = info.get("subject", "")
            cn_val = subj
            try:
                ml_subj = subprocess.check_output(
                    ["openssl", "x509", "-in", cert_path, "-noout", "-subject", "-nameopt", "multiline"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                for ml_line in ml_subj.splitlines():
                    s_line = ml_line.strip()
                    if s_line.startswith("commonName") and "=" in s_line:
                        cn_val = s_line.split("=", 1)[1].strip()
                        break
            except Exception:
                cn_match = re.search(r"(?:^|,\s*|/)CN\s*=\s*([^,/]+)", subj)
                if cn_match:
                    cn_val = cn_match.group(1).strip()
            info["common_name"] = cn_val

            # Calculate validity state & days remaining (round up partial days so a fresh 365d cert shows 365d)
            info["state"] = "VALID"
            not_after_str = info.get("not_after", "")
            if not_after_str:
                try:
                    import math
                    clean_dt = re.sub(r"\s+", " ", not_after_str.replace("GMT", "").strip())
                    exp_dt = datetime.strptime(clean_dt, "%b %d %H:%M:%S %Y").replace(tzinfo=timezone.utc)
                    now_dt = datetime.now(timezone.utc)
                    days_rem = int(math.ceil((exp_dt - now_dt).total_seconds() / 86400.0))
                    info["days_remaining"] = days_rem
                    if exp_dt <= now_dt:
                        info["state"] = "EXPIRED"
                    elif days_rem <= 30:
                        info["state"] = "EXPIRING SOON"
                    else:
                        info["state"] = "VALID"
                except Exception:
                    pass
            return info
        except Exception as exc:
            return {"exists": True, "state": "INVALID", "error": str(exc)}

    def get_status(self) -> dict[str, Any]:
        """Return complete status of Personalized Info, CA Certificate, and Server Certificate."""
        cfg = self.load_config()
        ca_info = self.inspect_cert(self.ca_pem_path)
        ca_info["exists"] = self.ca_exists()
        if not ca_info["exists"]:
            ca_info["state"] = "MISSING"
        server_info = self.inspect_cert(self.server_crt_path)
        if not server_info.get("exists"):
            server_info["state"] = "MISSING"
        elif ca_info["exists"] and server_info.get("state") in ("VALID", "EXPIRING SOON"):
            # Verify whether server.crt is signed by the current Root CA
            res = subprocess.run(
                ["openssl", "verify", "-CAfile", self.ca_pem_path, self.server_crt_path],
                capture_output=True,
                text=True,
                timeout=5,
            )
            server_info["signed_by_ca"] = (res.returncode == 0)
            if res.returncode != 0:
                server_info["state"] = "UNTRUSTED / SELF-SIGNED"
        return {
            "config": cfg.to_dict(),
            "ca": ca_info,
            "server": server_info,
            "ca_replace_phrase": CA_REPLACE_CONFIRMATION_PHRASE,
            "ca_export_phrase": CA_EXPORT_CONFIRMATION_PHRASE,
        }

    def export_ca_bundle(self, confirmation_phrase: str = "") -> dict[str, Any]:
        """
        Export the Root CA certificate and private key bundle for fleet duplication.
        Requires `confirmation_phrase == CA_EXPORT_CONFIRMATION_PHRASE` ("EXPORT CA").
        """
        if not self.ca_exists():
            raise CaMissingError("No Root CA exists to export.")
        if confirmation_phrase.strip() != CA_EXPORT_CONFIRMATION_PHRASE:
            raise CertValidationError(
                f"Confirmation phrase mismatch. You must type '{CA_EXPORT_CONFIRMATION_PHRASE}' to export the Root CA private key."
            )
        with open(self.ca_pem_path, "r", encoding="utf-8") as f:
            ca_pem = f.read()
        with open(self.ca_key_path, "r", encoding="utf-8") as f:
            ca_key = f.read()
        ca_info = self.inspect_cert(self.ca_pem_path)
        return {
            "format": "pikvm-ca-bundle-v1",
            "ca_pem": ca_pem,
            "ca_key": ca_key,
            "ca_info": ca_info,
        }

    def import_ca_bundle(
        self,
        ca_pem: str,
        ca_key: str,
        replace_existing: bool = False,
        confirmation_phrase: str = "",
        config_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Validate and install a Root CA certificate + private key pair from another PiKVM,
        then immediately sign a new local Server TLS Certificate for this PiKVM.
        """
        if self.ca_exists():
            if not replace_existing:
                raise CaAlreadyExistsError(
                    "A Root CA already exists on this device. Enable overwrite and provide confirmation phrase."
                )
            if confirmation_phrase.strip() != CA_REPLACE_CONFIRMATION_PHRASE:
                raise CertValidationError(
                    f"Confirmation phrase mismatch. You must type '{CA_REPLACE_CONFIRMATION_PHRASE}' to overwrite the existing Root CA."
                )

        ca_pem_clean = str(ca_pem or "").strip()
        ca_key_clean = str(ca_key or "").strip()
        if "BEGIN CERTIFICATE" not in ca_pem_clean or "PRIVATE KEY" not in ca_key_clean:
            raise CertValidationError("Invalid CA bundle: both PEM certificate and PEM private key are required.")

        if config_data is not None:
            self.save_config(config_data)

        with tempfile.TemporaryDirectory(prefix="pikvm_ca_imp_") as tmpdir:
            tmp_pem = os.path.join(tmpdir, "CAPrivate.pem")
            tmp_key = os.path.join(tmpdir, "CAPrivate.key")
            tmp_der = os.path.join(tmpdir, "ca.crt")

            with open(tmp_pem, "w", encoding="utf-8") as f:
                f.write(ca_pem_clean + "\n")
            with open(tmp_key, "w", encoding="utf-8") as f:
                f.write(ca_key_clean + "\n")
            os.chmod(tmp_key, 0o600)

            # Verify certificate and private key match (public key digest comparison)
            try:
                cert_pub = subprocess.check_output(
                    ["openssl", "x509", "-in", tmp_pem, "-pubkey", "-noout"],
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).strip()
                key_pub = subprocess.check_output(
                    ["openssl", "pkey", "-in", tmp_key, "-pubout"],
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).strip()
            except subprocess.CalledProcessError as exc:
                raise CertValidationError("Failed to parse imported CA certificate or private key.") from exc

            if cert_pub != key_pub:
                raise CertValidationError("Imported CA certificate and private key do not match!")

            # Verify CA:TRUE basicConstraint is present
            ext_out = subprocess.check_output(
                ["openssl", "x509", "-in", tmp_pem, "-noout", "-ext", "basicConstraints"],
                text=True,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            if "CA:TRUE" not in ext_out:
                raise CertValidationError("Imported certificate is not a valid Root CA (missing CA:TRUE).")

            subprocess.run(
                ["openssl", "x509", "-outform", "der", "-in", tmp_pem, "-out", tmp_der],
                check=True,
                capture_output=True,
                timeout=10,
            )

            with self._writable_fs():
                os.makedirs(self.ca_dir, mode=0o700, exist_ok=True)
                _copy_file_atomic(tmp_key, self.ca_key_path, 0o600)
                _copy_file_atomic(tmp_pem, self.ca_pem_path, 0o644)
                _copy_file_atomic(tmp_pem, self.ca_crt_path, 0o644)
                _copy_file_atomic(tmp_der, self.ca_der_path, 0o644)

                if self.web_ca_path:
                    os.makedirs(os.path.dirname(self.web_ca_path), exist_ok=True)
                    _copy_file_atomic(tmp_pem, self.web_ca_path, 0o644)

        # Sign a new Server TLS certificate for this PiKVM using the imported Root CA
        self.generate_server_cert(config_data=None)
        return self.get_status()

    def pull_ca_from_peer(
        self,
        peer_host: str,
        username: str,
        password: str,
        replace_existing: bool = False,
        confirmation_phrase: str = "",
        expected_fingerprint: str = "",
        opener: Callable[..., Any] | None = None,
    ) -> dict[str, Any]:
        """
        Pull the Root CA bundle directly from another PiKVM running `extras/https`,
        install it locally, and sign this device's Server TLS Certificate.
        """
        # 1. Pre-flight overwrite & phrase validation BEFORE any outbound network request (prevents SSRF)
        if self.ca_exists():
            if not replace_existing:
                raise CaAlreadyExistsError(
                    "A Root CA already exists on this device. Enable overwrite and provide confirmation phrase."
                )
            if confirmation_phrase.strip() != CA_REPLACE_CONFIRMATION_PHRASE:
                raise CertValidationError(
                    f"Confirmation phrase mismatch. You must type '{CA_REPLACE_CONFIRMATION_PHRASE}' to overwrite the existing Root CA."
                )

        host_clean = str(peer_host or "").strip()
        if not host_clean:
            raise CertValidationError("Peer PiKVM host/IP cannot be empty.")
        if host_clean.lower().startswith("http://"):
            raise CertValidationError("Cleartext HTTP is not permitted for peer CA sync; HTTPS is required.")
        if host_clean.lower().startswith("https://"):
            target_authority = host_clean[len("https://") :].rstrip("/")
        else:
            target_authority = host_clean.rstrip("/")

        if not _PEER_TARGET_RE.match(target_authority):
            raise CertValidationError(f"Invalid peer host/IP format: {peer_host!r}")

        base_url = f"https://{target_authority}"
        parsed = urllib.parse.urlparse(base_url)
        if not parsed.hostname:
            raise CertValidationError(f"Invalid peer host URL: {peer_host!r}")

        export_url = f"{base_url}/extras/https/api/ca/export"
        body_bytes = json.dumps({"confirmation_phrase": CA_EXPORT_CONFIRMATION_PHRASE}).encode("utf-8")
        auth_raw = f"{username}:{password}".encode("utf-8")
        auth_hdr = "Basic " + base64.b64encode(auth_raw).decode("ascii")

        req = urllib.request.Request(
            export_url,
            data=body_bytes,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-KVMD-CertMgr": "1",
                "Authorization": auth_hdr,
            },
        )

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        def _default_open(r: urllib.request.Request) -> Any:
            https_handler = urllib.request.HTTPSHandler(context=ssl_ctx)
            custom_opener = urllib.request.build_opener(https_handler, _NoRedirectHandler())
            return custom_opener.open(r, timeout=15)

        open_fn = opener or _default_open
        try:
            with open_fn(req) as resp:
                resp_data = json.loads(resp.read().decode("utf-8"))
        except CertValidationError:
            raise
        except urllib.error.HTTPError as exc:
            raise CertValidationError(
                f"Peer PiKVM ({parsed.hostname}) rejected request with HTTP {exc.code}."
            ) from exc
        except Exception as exc:
            raise CertValidationError(f"Failed to connect to peer PiKVM ({parsed.hostname}).") from exc

        if not resp_data.get("ok") or "result" not in resp_data:
            raise CertValidationError("Peer PiKVM rejected CA export request.")

        bundle = resp_data["result"]
        ca_pem = str(bundle.get("ca_pem", ""))

        # Optional SHA-256 fingerprint pinning check
        exp_fp_clean = re.sub(r"[^0-9A-Fa-f]", "", str(expected_fingerprint or "")).upper()
        if exp_fp_clean:
            if len(exp_fp_clean) != 64:
                raise CertValidationError("Expected CA SHA-256 fingerprint must be 64 hex characters.")
            try:
                fp_out = subprocess.check_output(
                    ["openssl", "x509", "-noout", "-fingerprint", "-sha256"],
                    input=ca_pem,
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                )
                actual_fp = re.sub(r"[^0-9A-Fa-f]", "", fp_out.split("=", 1)[-1]).upper()
            except Exception as exc:
                raise CertValidationError("Failed to compute SHA-256 fingerprint of peer CA.") from exc
            if actual_fp != exp_fp_clean:
                raise CertValidationError(
                    f"Peer CA SHA-256 fingerprint mismatch! Expected {exp_fp_clean[:16]}..., got {actual_fp[:16]}..."
                )

        return self.import_ca_bundle(
            ca_pem=ca_pem,
            ca_key=bundle.get("ca_key", ""),
            replace_existing=replace_existing,
            confirmation_phrase=confirmation_phrase,
        )

    def import_server_bundle(self, server_crt: str, server_key: str) -> dict[str, Any]:
        """
        Validate and install a manually uploaded Server TLS Certificate (.crt/.pem) and Private Key (.key).
        """
        crt_clean = str(server_crt or "").strip()
        key_clean = str(server_key or "").strip()
        if "BEGIN CERTIFICATE" not in crt_clean or "PRIVATE KEY" not in key_clean:
            raise CertValidationError("Both a PEM Server Certificate and PEM Private Key are required.")

        with tempfile.TemporaryDirectory(prefix="pikvm_srv_imp_") as tmpdir:
            tmp_crt = os.path.join(tmpdir, "server.crt")
            tmp_key = os.path.join(tmpdir, "server.key")
            with open(tmp_crt, "w", encoding="utf-8") as f:
                f.write(crt_clean + "\n")
            with open(tmp_key, "w", encoding="utf-8") as f:
                f.write(key_clean + "\n")
            os.chmod(tmp_key, 0o600)

            try:
                cert_pub = subprocess.check_output(
                    ["openssl", "x509", "-in", tmp_crt, "-pubkey", "-noout"],
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).strip()
                key_pub = subprocess.check_output(
                    ["openssl", "pkey", "-in", tmp_key, "-pubout"],
                    text=True,
                    stderr=subprocess.PIPE,
                    timeout=5,
                ).strip()
            except subprocess.CalledProcessError as exc:
                raise CertValidationError("Failed to parse uploaded Server certificate or private key.") from exc

            if cert_pub != key_pub:
                raise CertValidationError("Uploaded Server certificate and private key do not match!")

            with self._writable_fs():
                os.makedirs(self.nginx_ssl_dir, mode=0o755, exist_ok=True)
                _copy_file_atomic(tmp_key, self.server_key_path, 0o600)
                _copy_file_atomic(tmp_crt, self.server_crt_path, 0o644)

        return self.get_status()

    def generate_ca(
        self,
        config_data: dict[str, Any] | None = None,
        replace_existing: bool = False,
        confirmation_phrase: str = "",
    ) -> dict[str, Any]:
        """
        Generate a new Root CA and immediately sign/install a matching Server Certificate.

        If a CA already exists, `replace_existing` must be True and `confirmation_phrase`
        must exactly match `CA_REPLACE_CONFIRMATION_PHRASE` ("REPLACE CA").
        """
        if self.ca_exists():
            if not replace_existing:
                raise CaAlreadyExistsError(
                    "A Root CA certificate already exists. Use the Replace CA workflow with explicit confirmation."
                )
            if confirmation_phrase.strip() != CA_REPLACE_CONFIRMATION_PHRASE:
                raise CertValidationError(
                    f"Confirmation phrase mismatch. You must type '{CA_REPLACE_CONFIRMATION_PHRASE}' to replace the Root CA."
                )

        cfg = self.save_config(config_data) if config_data is not None else self.load_config()

        with tempfile.TemporaryDirectory(prefix="pikvm_ca_") as tmpdir:
            ca_cnf = os.path.join(tmpdir, "openssl.ca.cnf")
            ca_key = os.path.join(tmpdir, "CAPrivate.key")
            ca_pem = os.path.join(tmpdir, "CAPrivate.pem")
            ca_der = os.path.join(tmpdir, "ca.crt")

            with open(ca_cnf, "w", encoding="utf-8") as f:
                f.write(_build_ca_openssl_cnf(cfg))

            subprocess.run(
                ["openssl", "genrsa", "-out", ca_key, "4096"],
                check=True,
                capture_output=True,
                timeout=30,
            )
            os.chmod(ca_key, 0o600)

            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-new",
                    "-nodes",
                    "-config",
                    ca_cnf,
                    "-key",
                    ca_key,
                    "-sha256",
                    "-days",
                    str(cfg.ca_days),
                    "-extensions",
                    "v3_ca",
                    "-out",
                    ca_pem,
                ],
                check=True,
                capture_output=True,
                timeout=20,
            )

            subprocess.run(
                ["openssl", "x509", "-outform", "der", "-in", ca_pem, "-out", ca_der],
                check=True,
                capture_output=True,
                timeout=10,
            )

            with self._writable_fs():
                os.makedirs(self.ca_dir, mode=0o700, exist_ok=True)
                _copy_file_atomic(ca_key, self.ca_key_path, 0o600)
                _copy_file_atomic(ca_pem, self.ca_pem_path, 0o644)
                _copy_file_atomic(ca_pem, self.ca_crt_path, 0o644)
                _copy_file_atomic(ca_der, self.ca_der_path, 0o644)

                if self.web_ca_path:
                    os.makedirs(os.path.dirname(self.web_ca_path), exist_ok=True)
                    _copy_file_atomic(ca_pem, self.web_ca_path, 0o644)

        # Immediately sign and install a new Server Certificate chained to the new Root CA
        self.generate_server_cert(config_data=None)
        return self.get_status()

    def generate_server_cert(self, config_data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Generate a new Server key + CSR and sign it with the existing Root CA."""
        if not self.ca_exists():
            raise CaMissingError("Cannot generate a Server Certificate before generating a Root CA.")

        if config_data is not None:
            hostname, ips = detect_system_defaults()
            default_ip = ips[0] if ips else "127.0.0.1"
            cfg = CertConfig.from_dict(config_data, default_host=hostname, default_ip=default_ip)
        else:
            cfg = self.load_config()

        with tempfile.TemporaryDirectory(prefix="pikvm_srv_") as tmpdir:
            srv_cnf = os.path.join(tmpdir, "openssl.server.cnf")
            ext_cnf = os.path.join(tmpdir, "openssl.ss.cnf")
            srv_key = os.path.join(tmpdir, "server.key")
            srv_csr = os.path.join(tmpdir, "server.csr")
            srv_crt = os.path.join(tmpdir, "server.crt")
            srl_file = os.path.join(tmpdir, "ca.srl")

            with open(srv_cnf, "w", encoding="utf-8") as f:
                f.write(_build_server_openssl_cnf(cfg))
            with open(ext_cnf, "w", encoding="utf-8") as f:
                f.write(_build_server_ext_cnf(cfg))

            subprocess.run(
                ["openssl", "genrsa", "-out", srv_key, "2048"],
                check=True,
                capture_output=True,
                timeout=20,
            )
            os.chmod(srv_key, 0o600)

            subprocess.run(
                ["openssl", "req", "-new", "-config", srv_cnf, "-key", srv_key, "-out", srv_csr],
                check=True,
                capture_output=True,
                timeout=15,
            )

            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-req",
                    "-in",
                    srv_csr,
                    "-CA",
                    self.ca_pem_path,
                    "-CAkey",
                    self.ca_key_path,
                    "-CAserial",
                    srl_file,
                    "-CAcreateserial",
                    "-extfile",
                    ext_cnf,
                    "-out",
                    srv_crt,
                    "-days",
                    str(cfg.server_days),
                    "-sha256",
                ],
                check=True,
                capture_output=True,
                timeout=15,
            )

            # Verify the signed Server Certificate against the Root CA (enforces X.509 nameConstraints)
            verify_res = subprocess.run(
                ["openssl", "verify", "-CAfile", self.ca_pem_path, srv_crt],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if verify_res.returncode != 0:
                err_detail = (verify_res.stderr or verify_res.stdout or "chain verification failed").strip()
                raise CertValidationError(
                    f"Generated Server Certificate violates Root CA constraints ({err_detail})."
                )

            # Build fullchain (leaf server cert followed by Root CA cert) so nginx sends
            # the complete certificate hierarchy during the TLS handshake.
            with open(srv_crt, "r", encoding="utf-8") as f_srv, open(self.ca_pem_path, "r", encoding="utf-8") as f_ca:
                fullchain_pem = f_srv.read().strip() + "\n" + f_ca.read().strip() + "\n"
            with open(srv_crt, "w", encoding="utf-8") as f_out:
                f_out.write(fullchain_pem)

            if config_data is not None:
                self.save_config(config_data)

            with self._writable_fs():
                os.makedirs(self.nginx_ssl_dir, mode=0o755, exist_ok=True)
                _copy_file_atomic(srv_key, self.server_key_path, 0o600)
                _copy_file_atomic(srv_crt, self.server_crt_path, 0o644)

        return self.get_status()


def _build_name_constraints_value(cfg: CertConfig) -> str:
    """
    Construct X.509 nameConstraints for the Root CA:
    - Restricts IP SANs strictly to private/local ranges (RFC1918, loopback, link-local, Tailscale CGNAT,
      plus any explicit IP in `cfg.ip_addresses`), preventing public IP impersonation.
    - Excludes public internet TLDs (.com, .net, .org, .io, .gov, .edu, .mil, .bank, etc.) unless
      explicitly configured in `cfg.dns_names`, while allowing any fleet single-label hostname
      (`pikvm`, `pikvm-office`, `pikvm-2`) and `.local`/`.lan`/`.internal`/`.home.arpa` domains.
    """
    constraints: list[str] = [
        "permitted;IP:127.0.0.0/255.0.0.0",
        "permitted;IP:10.0.0.0/255.0.0.0",
        "permitted;IP:172.16.0.0/255.240.0.0",
        "permitted;IP:192.168.0.0/255.255.0.0",
        "permitted;IP:100.64.0.0/255.192.0.0",
        "permitted;IP:169.254.0.0/255.255.0.0",
    ]
    for ip_str in cfg.ip_addresses:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.version == 4:
                entry = f"permitted;IP:{ip_obj}/255.255.255.255"
            else:
                entry = f"permitted;IP:{ip_obj}/ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
            if entry not in constraints:
                constraints.append(entry)
        except ValueError:
            pass

    configured_tlds: set[str] = set()
    for dns in cfg.dns_names:
        if "." in dns:
            tld = "." + dns.rsplit(".", 1)[-1].lower()
            configured_tlds.add(tld)

    public_tlds = [
        ".com", ".net", ".org", ".edu", ".gov", ".mil", ".int",
        ".io", ".co", ".ai", ".app", ".dev", ".cloud", ".bank",
        ".xyz", ".info", ".biz", ".me", ".us", ".uk", ".ca",
        ".de", ".jp", ".fr", ".au", ".ru", ".cn", ".br", ".in",
    ]
    for tld in public_tlds:
        if tld not in configured_tlds:
            constraints.append(f"excluded;DNS:{tld}")

    return "critical, " + ", ".join(constraints)


def _build_ca_openssl_cnf(cfg: CertConfig) -> str:
    nc_val = _build_name_constraints_value(cfg)
    return f"""[ req ]
prompt                 = no
string_mask            = default
distinguished_name     = req_dn
default_bits           = 4096
x509_extensions        = v3_ca

[ req_dn ]
countryName            = {cfg.country}
stateOrProvinceName    = {cfg.state}
localityName           = {cfg.locality}
organizationName       = {cfg.organization}
organizationalUnitName = {cfg.organizational_unit}
commonName             = {cfg.ca_common_name}
emailAddress           = {cfg.email}

[ v3_ca ]
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints       = critical, CA:TRUE
keyUsage               = critical, digitalSignature, cRLSign, keyCertSign
nameConstraints        = {nc_val}
"""


def _build_alt_names_section(cfg: CertConfig) -> str:
    lines = ["[ alt_names ]"]
    for idx, dns in enumerate(cfg.dns_names, start=1):
        lines.append(f"DNS.{idx} = {dns}")
    for idx, ip in enumerate(cfg.ip_addresses, start=1):
        lines.append(f"IP.{idx} = {ip}")
    return "\n".join(lines) + "\n"


def _build_server_openssl_cnf(cfg: CertConfig) -> str:
    alt_names = _build_alt_names_section(cfg)
    return f"""[ req ]
distinguished_name     = req_distinguished_name
prompt                 = no
req_extensions         = req_ext

[ req_distinguished_name ]
C                      = {cfg.country}
ST                     = {cfg.state}
L                      = {cfg.locality}
O                      = {cfg.organization}
OU                     = {cfg.organizational_unit}
CN                     = {cfg.server_common_name}
emailAddress           = {cfg.email}

[ req_ext ]
subjectAltName         = @alt_names

{alt_names}"""


def _build_server_ext_cnf(cfg: CertConfig) -> str:
    alt_names = _build_alt_names_section(cfg)
    return f"""basicConstraints       = critical, CA:FALSE
keyUsage               = critical, digitalSignature, keyEncipherment
extendedKeyUsage       = serverAuth
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid,issuer:always
subjectAltName         = @alt_names

{alt_names}"""
