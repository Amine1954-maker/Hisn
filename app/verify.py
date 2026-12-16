"""Proof of domain ownership: the user must publish a secret token before any scan is allowed.
Two methods (either is enough):
  1. DNS TXT record   _hisn-verify.<domain>  =  <token>
  2. File             http(s)://<domain>/.well-known/hisn-verify.txt  containing <token>"""
import time

from . import dnsutil, netsafe
from .config import Settings

PATH = "/.well-known/hisn-verify.txt"


def instructions(domain: str, token: str) -> dict:
    return {
        "dns": {"type": "TXT", "name": f"_hisn-verify.{domain}", "value": token},
        "file": {"url": f"https://{domain}{PATH}", "content": token},
    }


def _read_file(domain: str, ips: list[str], scheme: str, port: int, s: Settings) -> str | None:
    """Fetch the token file directly (no redirects followed, body capped at 4 KB)."""
    headers = {"User-Agent": netsafe.USER_AGENT, "Connection": "close"}
    if scheme == "http":
        conn = netsafe.PinnedHTTPConnection(domain, ips, port, s.net_timeout)
    else:
        conn = netsafe.PinnedHTTPSConnection(domain, ips, port, s.net_timeout, netsafe.make_context(True, s.ca_file))
    try:
        conn.request("GET", PATH, headers=headers)
        resp = conn.getresponse()
        return resp.read(4096).decode("utf-8", "ignore") if resp.status == 200 else None
    finally:
        conn.close()


def check_ownership(domain: str, token: str, s: Settings, dns_fn=None) -> tuple[bool, str]:
    """Return (verified, method) or (False, reason)."""
    dns_fn = dns_fn or dnsutil.txt_records
    try:
        if any(token in r for r in dns_fn(f"_hisn-verify.{domain}", s.dns_timeout)):
            return True, "dns"
    except dnsutil.DNSError:
        pass
    try:
        ips = netsafe.resolve_public(domain, s.allow_private)
    except (LookupError, netsafe.BlockedTarget) as e:
        return False, str(e)
    for scheme, port in (("https", s.https_port), ("http", s.http_port)):
        try:
            body = _read_file(domain, ips, scheme, port, s)
        except Exception:
            continue
        if body and token in body:
            return True, "file"
    return False, "token introuvable (enregistrement DNS TXT ou fichier .well-known)"


def is_fresh(verified_at: float | None, s: Settings) -> bool:
    return bool(verified_at) and (time.time() - verified_at) < s.verification_ttl_days * 86400
