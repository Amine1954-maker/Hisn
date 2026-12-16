"""Network safety layer: domain validation, SSRF guard and connections pinned to a vetted IP.

Why: HISN connects to hosts chosen by users. Without a guard an attacker could make the server probe
internal addresses (127.0.0.1, 10.x, cloud metadata 169.254.169.254...). We therefore
  1. validate the hostname syntax,
  2. resolve it ourselves and refuse non-public addresses,
  3. connect to the IP we vetted (not re-resolving), keeping the hostname for SNI / Host header (no DNS rebinding)."""
import warnings
import http.client
import ipaddress
import re
import socket
import ssl
from dataclasses import dataclass, field

USER_AGENT = "HISN-Scanner/0.1 (passive security check requested by the domain owner)"
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


class BlockedTarget(Exception):
    """Raised when a hostname resolves to a non-public address."""


def validate_domain(raw: str, dev: bool = False) -> str:
    """Return a normalised ASCII hostname or raise ValueError. Accepts 'https://exemple.dz/' and cleans it."""
    if not isinstance(raw, str):
        raise ValueError("domaine invalide")
    d = raw.strip().lower()
    d = re.sub(r"^[a-z]+://", "", d)
    d = d.split("/")[0].split("?")[0].split("#")[0].rstrip(".")
    if not d or ":" in d or "@" in d or " " in d:
        raise ValueError("Saisissez uniquement un nom de domaine (ex. exemple.dz), sans port ni identifiants.")
    try:
        d = d.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("nom de domaine invalide")
    if len(d) > 253:
        raise ValueError("nom de domaine trop long")
    labels = d.split(".")
    if not all(_LABEL.match(l) for l in labels):
        raise ValueError("nom de domaine invalide")
    try:
        ipaddress.ip_address(d)
        raise ValueError("Les adresses IP ne sont pas acceptées : utilisez un nom de domaine.")
    except ValueError as e:
        if "adresses IP" in str(e):
            raise
    if len(labels) < 2 and not (dev and d == "localhost"):
        raise ValueError("nom de domaine incomplet (ex. exemple.dz)")
    return d


def resolve_public(host: str, allow_private: bool = False) -> list[str]:
    """Resolve host -> IPs (IPv4 first). Refuse unless every address is globally routable."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise LookupError(f"résolution DNS impossible pour {host}") from e
    ips: list[str] = []
    for fam, _, _, _, sa in infos:
        ip = sa[0].split("%")[0]
        if ip not in ips:
            ips.append(ip)
    if not ips:
        raise LookupError(f"aucune adresse pour {host}")
    if not allow_private:
        for ip in ips:
            if not ipaddress.ip_address(ip).is_global:
                raise BlockedTarget(f"{host} pointe vers une adresse non publique ({ip}) : analyse refusée")
    ips.sort(key=lambda i: ":" in i)  # IPv4 first
    return ips


def _connect_any(ips: list[str], port: int, timeout: float) -> socket.socket:
    last: Exception | None = None
    for ip in ips:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as e:
            last = e
    raise last or OSError("connexion impossible")


class PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, ips, port, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ips = ips

    def connect(self):
        self.sock = _connect_any(self._ips, self.port, self.timeout)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, ips, port, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ips = ips

    def connect(self):
        raw = _connect_any(self._ips, self.port, self.timeout)
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)


@dataclass
class FetchResult:
    status: int
    headers: list[tuple[str, str]]
    scheme: str
    host: str
    tls_version: str | None = None
    cipher: str | None = None
    cert_der: bytes | None = None
    verified: bool | None = None
    verify_error: str | None = None

    def header(self, name: str) -> str | None:
        n = name.lower()
        for k, v in self.headers:
            if k.lower() == n:
                return v
        return None

    def header_all(self, name: str) -> list[str]:
        n = name.lower()
        return [v for k, v in self.headers if k.lower() == n]


def make_context(verify: bool, ca_file: str | None = None) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ca_file) if verify else ssl._create_unverified_context()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1  # we want to *observe*, not refuse; modern servers negotiate 1.2+
    return ctx


def fetch(host: str, ips: list[str], scheme: str, port: int, timeout: float, ca_file: str | None = None,
          path: str = "/") -> FetchResult:
    """One GET request (headers only are read). For HTTPS, tries a verified handshake first and falls back to an
    unverified one so we can still analyse a site whose certificate is broken (and report that)."""
    headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
    if scheme == "http":
        conn = PinnedHTTPConnection(host, ips, port, timeout)
        try:
            conn.request("GET", path, headers=headers)
            r = conn.getresponse()
            return FetchResult(r.status, r.getheaders(), "http", host)
        finally:
            conn.close()
    verified, verify_error = True, None
    for verify in (True, False):
        conn = PinnedHTTPSConnection(host, ips, port, timeout, make_context(verify, ca_file))
        try:
            conn.connect()
            sock = conn.sock  # read TLS facts now: http.client drops the socket once the response is consumed
            tls, cipher, der = sock.version(), (sock.cipher() or [None])[0], sock.getpeercert(binary_form=True)
            conn.request("GET", path, headers=headers)
            r = conn.getresponse()
            return FetchResult(r.status, r.getheaders(), "https", host, tls, cipher, der, verified, verify_error)
        except ssl.SSLCertVerificationError as e:
            if not verify:
                raise
            verified, verify_error = False, e.verify_message or str(e)
        except ssl.SSLError as e:
            if verify and "CERTIFICATE_VERIFY_FAILED" in str(e):
                verified, verify_error = False, str(e)
            else:
                raise
        finally:
            conn.close()
    raise ssl.SSLError("handshake impossible")
