"""Test fixtures: a throw-away self-signed HTTPS server (+ plain HTTP redirector) on localhost, and a DEV environment
that lets the scanner reach 127.0.0.1 (the SSRF guard stays ON in the dedicated test)."""
import datetime
import http.server
import ipaddress
import os
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _make_cert(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=90))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
            .sign(key, hashes.SHA256()))
    cp, kp = tmp_path / "cert.pem", tmp_path / "key.pem"
    cp.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    kp.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
    return str(cp), str(kp)


STRONG = {"Strict-Transport-Security": "max-age=31536000; includeSubDomains", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
          "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=()",
          "Server": "nginx", "Set-Cookie": "sid=abc; Secure; HttpOnly; SameSite=Lax"}
WEAK = {"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3", "Set-Cookie": "sid=abc; Path=/"}


class Site:
    def __init__(self, tmp_path):
        self.cert, self.key = _make_cert(tmp_path)
        self.headers = dict(WEAK)
        self.token = "hisn-test-token"
        self.serve_token = False
        site = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                if self.path.startswith("/.well-known/hisn-verify.txt"):
                    if site.serve_token:
                        body = site.token.encode(); self.send_response(200)
                    else:
                        body = b"nope"; self.send_response(404)
                else:
                    body = b"<html>ok</html>"; self.send_response(200)
                for k, v in site.headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

        self.https = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(self.cert, self.key)
        self.https.socket = ctx.wrap_socket(self.https.socket, server_side=True)
        self.https_port = self.https.server_address[1]

        class R(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_GET(self):
                if site.http_redirects:
                    self.send_response(301); self.send_header("Location", f"https://localhost:{site.https_port}/")
                else:
                    self.send_response(200)
                self.send_header("Content-Length", "0"); self.end_headers()
        self.http_redirects = True
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", 0), R)
        self.http_port = self.http.server_address[1]
        for srv in (self.https, self.http):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def close(self):
        for srv in (self.https, self.http):
            srv.shutdown(); srv.server_close()


@pytest.fixture
def site(tmp_path):
    s = Site(tmp_path)
    yield s
    s.close()


@pytest.fixture
def dev_env(monkeypatch, tmp_path, site):
    monkeypatch.setenv("HISN_DEV_ALLOW_PRIVATE", "1")
    monkeypatch.setenv("HISN_DEV_CA_FILE", site.cert)
    monkeypatch.setenv("HISN_DEV_HTTPS_PORT", str(site.https_port))
    monkeypatch.setenv("HISN_DEV_HTTP_PORT", str(site.http_port))
    monkeypatch.setenv("HISN_DB", str(tmp_path / "t.sqlite3"))
    monkeypatch.setenv("HISN_MODEL", os.path.join(ROOT, "data", "phish_model.joblib"))
    monkeypatch.setenv("HISN_DNS_TIMEOUT", "1")
    monkeypatch.setenv("HISN_NET_TIMEOUT", "3")
    from app.config import get_settings
    return get_settings()


GOOD_DNS = {"example.dz": ["v=spf1 include:_spf.google.com -all"], "_dmarc.example.dz": ["v=DMARC1; p=reject; rua=mailto:d@example.dz"],
            "google._domainkey.example.dz": ["v=DKIM1; k=rsa; p=MIGf..."]}


def make_dns(table):
    """Fake DNS: returns the records in `table`, [] otherwise (never touches the network)."""
    def fn(name, timeout=1.0):
        return list(table.get(name, []))
    return fn
