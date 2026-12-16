"""HISN Scan : diagnostic externe, passif et non intrusif d'un domaine DONT LA PROPRIÉTÉ A ÉTÉ PROUVÉE.

What it does (and only this): one HTTPS GET + one HTTP GET on '/', a TLS handshake, a handful of DNS TXT lookups
and a TCP *connect* (no payload) on a short list of well-known risky ports. No crawling, no brute force, no exploit."""
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from cryptography import x509

from . import dnsutil, netsafe
from .catalog import CATALOG, CATEGORY, LEVELS
from .config import Settings

# id: (category, max points)
WEIGHTS = {
    "https_available": ("https", 8), "http_redirect": ("https", 5), "cert_valid": ("https", 8),
    "cert_expiry": ("https", 4), "tls_version": ("https", 5),
    "hsts": ("headers", 7), "csp": ("headers", 6), "frame": ("headers", 4), "nosniff": ("headers", 3),
    "referrer": ("headers", 3), "permissions": ("headers", 2),
    "cookies": ("web", 5), "disclosure": ("web", 5),
    "spf": ("email", 7), "dmarc": ("email", 8), "dkim": ("email", 5),
    "ports": ("exposure", 15),
}
assert sum(m for _, m in WEIGHTS.values()) == 100

DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "mail", "dkim", "s1", "s2", "smtp", "zoho"]
# port -> (service, high_risk)
RISKY_PORTS = {21: ("FTP", True), 23: ("Telnet", True), 445: ("SMB", True), 1433: ("MSSQL", True),
               3306: ("MySQL", True), 3389: ("RDP", True), 5432: ("PostgreSQL", True), 5900: ("VNC", True),
               6379: ("Redis", True), 9200: ("Elasticsearch", True), 11211: ("Memcached", True),
               27017: ("MongoDB", True), 2375: ("Docker API", True), 22: ("SSH", False), 8080: ("HTTP alternatif", False)}


@dataclass
class Check:
    id: str
    status: str                 # pass | warn | fail | skipped
    ratio: float = 0.0          # share of the max points earned (pass=1)
    detail: str = ""
    extra: dict = field(default_factory=dict)

    @property
    def category(self): return WEIGHTS[self.id][0]
    @property
    def max_points(self): return WEIGHTS[self.id][1]
    @property
    def points(self): return 0.0 if self.status == "skipped" else self.max_points * self.ratio


def P(i, d="", **x): return Check(i, "pass", 1.0, d, x)
def W(i, ratio, d="", **x): return Check(i, "warn", ratio, d, x)
def F(i, d="", **x): return Check(i, "fail", 0.0, d, x)
def S(i, d=""): return Check(i, "skipped", 0.0, d)


# ───────────────────────── scoring ─────────────────────────
def score_checks(checks: list[Check]) -> dict:
    earned = sum(c.points for c in checks)
    possible = sum(c.max_points for c in checks if c.status != "skipped")
    score = round(100 * earned / possible) if possible else 0
    level = "good" if score >= 80 else "improve" if score >= 55 else "critical"
    findings = []
    for c in checks:
        t_fr, t_ar, fix_fr, fix_ar = CATALOG[c.id]
        lost = c.max_points - c.points if c.status != "skipped" else 0
        sev = None if c.status in ("pass", "skipped") else ("high" if lost >= 6 else "medium" if lost >= 3 else "low")
        findings.append({
            "id": c.id, "category": c.category, "status": c.status, "severity": sev,
            "points": round(c.points, 1), "max": c.max_points, "detail": c.detail,
            "title": {"fr": t_fr, "ar": t_ar},
            "advice": {"fr": fix_fr, "ar": fix_ar} if c.status in ("warn", "fail") else None,
            **({"extra": c.extra} if c.extra else {}),
        })
    order = {"fail": 0, "warn": 1, "pass": 2, "skipped": 3}
    findings.sort(key=lambda f: (order[f["status"]], -(f["max"] - f["points"])))
    cats = {}
    for c in checks:
        d = cats.setdefault(c.category, {"earned": 0.0, "possible": 0})
        if c.status != "skipped":
            d["earned"] += c.points; d["possible"] += c.max_points
    categories = [{"id": k, "title": {"fr": CATEGORY[k][0], "ar": CATEGORY[k][1]},
                   "score": round(100 * v["earned"] / v["possible"]) if v["possible"] else None} for k, v in cats.items()]
    return {"score": score, "level": level, "level_label": {"fr": LEVELS[level][0], "ar": LEVELS[level][1]},
            "categories": categories, "findings": findings,
            "summary": {"fail": sum(c.status == "fail" for c in checks), "warn": sum(c.status == "warn" for c in checks),
                        "pass": sum(c.status == "pass" for c in checks), "skipped": sum(c.status == "skipped" for c in checks)}}


# ───────────────────────── individual checks ─────────────────────────
def _hsts(h: str | None):
    if not h:
        return F("hsts", "absent")
    m = re.search(r"max-age=(\d+)", h, re.I)
    age = int(m.group(1)) if m else 0
    return P("hsts", f"max-age={age}") if age >= 15552000 else W("hsts", 0.5, f"max-age={age} (< 180 j)")


def _csp(h: str | None):
    if not h:
        return F("csp", "absent")
    weak = re.search(r"script-src[^;]*'unsafe-(inline|eval)'", h, re.I) or (
        "default-src" in h.lower() and "script-src" not in h.lower() and re.search(r"default-src[^;]*'unsafe-inline'", h, re.I))
    return W("csp", 0.5, "présente mais permissive (unsafe-inline/eval)") if weak else P("csp", "présente")


def _frame(xfo: str | None, csp: str | None):
    if xfo and xfo.strip().upper().split(";")[0] in ("DENY", "SAMEORIGIN"):
        return P("frame", f"X-Frame-Options: {xfo.strip()}")
    if csp and "frame-ancestors" in csp.lower():
        return P("frame", "CSP frame-ancestors")
    return F("frame", "absent")


def _cookies(set_cookies: list[str]):
    if not set_cookies:
        return P("cookies", "aucun cookie sur la page d'accueil")
    no_secure = no_http = no_same = 0
    for c in set_cookies:
        low = c.lower()
        no_secure += "secure" not in [a.strip().split("=")[0] for a in low.split(";")[1:]]
        no_http += "httponly" not in [a.strip().split("=")[0] for a in low.split(";")[1:]]
        no_same += "samesite" not in [a.strip().split("=")[0] for a in low.split(";")[1:]]
    n = len(set_cookies)
    if no_secure:
        return F("cookies", f"{no_secure}/{n} sans Secure")
    if no_http or no_same:
        return W("cookies", 0.5, f"{no_http}/{n} sans HttpOnly, {no_same}/{n} sans SameSite")
    return P("cookies", f"{n} cookie(s) conformes")


def _disclosure(server: str | None, powered: str | None):
    bad = []
    if server and re.search(r"\d+\.\d+", server):
        bad.append(f"Server: {server}")
    if powered:
        bad.append(f"X-Powered-By: {powered}")
    if len(bad) == 2:
        return F("disclosure", "; ".join(bad))
    if bad:
        return W("disclosure", 0.5, bad[0])
    return P("disclosure", server or "")


def _cert_checks(res: netsafe.FetchResult):
    out = []
    if res.verified:
        out.append(P("cert_valid", "chaîne et nom de domaine valides"))
    else:
        out.append(F("cert_valid", res.verify_error or "certificat non vérifié"))
    try:
        cert = x509.load_der_x509_certificate(res.cert_der)
        na = cert.not_valid_after_utc
        days = (na - datetime.now(timezone.utc)).days
        d = f"expire le {na:%Y-%m-%d} ({days} j)"
        out.append(F("cert_expiry", d, days=days) if days < 7 else W("cert_expiry", 0.5, d, days=days) if days < 21 else P("cert_expiry", d, days=days))
    except Exception:
        out.append(S("cert_expiry", "certificat illisible"))
    v = res.tls_version or ""
    out.append(P("tls_version", v) if v in ("TLSv1.2", "TLSv1.3") else F("tls_version", v or "inconnu"))
    return out


def _spf(recs: list[str]):
    spf = [r for r in recs if r.lower().startswith("v=spf1")]
    if not spf:
        return F("spf", "absent")
    if len(spf) > 1:
        return F("spf", "plusieurs enregistrements SPF (invalide)")
    r = spf[0].lower()
    if "redirect=" in r or re.search(r"\s-all\b", r):
        return P("spf", spf[0][:80])
    if re.search(r"\s~all\b", r):
        return W("spf", 0.7, "~all (échec « souple »)")
    return F("spf", "politique trop permissive (?all / +all / sans all)")


def _dmarc(recs: list[str]):
    d = [r for r in recs if r.lower().replace(" ", "").startswith("v=dmarc1")]
    if not d:
        return F("dmarc", "absent")
    m = re.search(r"\bp=(\w+)", d[0].replace(" ", ""), re.I)
    pol = (m.group(1).lower() if m else "none")
    if pol in ("reject", "quarantine"):
        return P("dmarc", f"p={pol}")
    return W("dmarc", 0.4, "p=none (surveillance seulement)")


def _scan_port(ip: str, port: int, timeout: float = 1.5) -> bool:
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False


def _ports(ip: str):
    with ThreadPoolExecutor(max_workers=10) as ex:
        results = dict(zip(RISKY_PORTS, ex.map(lambda p: _scan_port(ip, p), RISKY_PORTS)))
    opened = [p for p, ok in results.items() if ok]
    high = [p for p in opened if RISKY_PORTS[p][1]]
    low = [p for p in opened if not RISKY_PORTS[p][1]]
    label = ", ".join(f"{p}/{RISKY_PORTS[p][0]}" for p in opened)
    if high:
        return F("ports", label, open=opened)
    if low:
        return W("ports", 0.8, label, open=opened)
    return P("ports", "aucun port sensible ouvert", open=[])


# ───────────────────────── orchestration ─────────────────────────
def _same_site(a: str, b: str) -> bool:
    strip = lambda h: h[4:] if h.startswith("www.") else h
    return strip(a) == strip(b)


def run_scan(domain: str, s: Settings, dns_fn=None) -> dict:
    t0 = time.time()
    dns_fn = dns_fn or dnsutil.txt_records
    checks: list[Check] = []
    notes: list[str] = []

    # ── network entry point (SSRF guard) ──
    ips: list[str] = []
    try:
        ips = netsafe.resolve_public(domain, s.allow_private)
    except netsafe.BlockedTarget:
        raise
    except LookupError:
        notes.append("no_address")

    # ── web ──
    https_res = None
    http_up = False
    http_redirects = False
    https_err = None
    if ips:
        try:
            https_res = netsafe.fetch(domain, ips, "https", s.https_port, s.net_timeout, s.ca_file)
            hops = 0
            while https_res.status in (301, 302, 303, 307, 308) and hops < 3:
                loc = https_res.header("location")
                if not loc:
                    break
                u = urlsplit(loc)
                if u.scheme != "https" or not u.hostname or not _same_site(u.hostname.lower(), domain):
                    break
                nxt_host = u.hostname.lower()
                try:
                    nxt_ips = netsafe.resolve_public(nxt_host, s.allow_private)
                    nxt = netsafe.fetch(nxt_host, nxt_ips, "https", s.https_port if u.port is None else u.port,
                                        s.net_timeout, s.ca_file, (u.path or "/") + (f"?{u.query}" if u.query else ""))
                except Exception:
                    break
                https_res, hops = nxt, hops + 1
        except Exception as e:
            https_err = f"{type(e).__name__}: {e}"
        try:
            r = netsafe.fetch(domain, ips, "http", s.http_port, s.net_timeout)
            http_up = True
            loc = r.header("location") or ""
            http_redirects = r.status in (301, 302, 307, 308) and loc.lower().startswith("https://")
        except Exception:
            http_up = False

    web_present = bool(https_res) or http_up
    if not web_present:
        for cid in ("https_available", "http_redirect", "cert_valid", "cert_expiry", "tls_version", "hsts", "csp", "frame",
                    "nosniff", "referrer", "permissions", "cookies", "disclosure"):
            checks.append(S(cid, "aucun site web détecté sur ce domaine"))
        notes.append("no_website")
    else:
        if https_res:
            checks.append(P("https_available", f"HTTP {https_res.status}"))
            checks.append(P("http_redirect", "port 80 fermé") if not http_up else
                          P("http_redirect", "redirige vers HTTPS") if http_redirects else F("http_redirect", "le site répond aussi en clair"))
            checks += _cert_checks(https_res)
            h = https_res.header
            checks += [_hsts(h("strict-transport-security")), _csp(h("content-security-policy")),
                       _frame(h("x-frame-options"), h("content-security-policy")),
                       P("nosniff", "nosniff") if (h("x-content-type-options") or "").lower() == "nosniff" else F("nosniff", "absent"),
                       P("referrer", h("referrer-policy")) if h("referrer-policy") else F("referrer", "absent"),
                       P("permissions", "présente") if (h("permissions-policy") or h("feature-policy")) else F("permissions", "absent"),
                       _cookies(https_res.header_all("set-cookie")), _disclosure(h("server"), h("x-powered-by"))]
        else:
            checks.append(F("https_available", https_err or "HTTPS indisponible"))
            for cid in ("http_redirect", "cert_valid", "cert_expiry", "tls_version", "hsts", "csp", "frame", "nosniff",
                        "referrer", "permissions", "cookies", "disclosure"):
                checks.append(F(cid, "HTTPS indisponible") if cid in ("http_redirect", "cert_valid", "tls_version", "hsts") else S(cid, "HTTPS indisponible"))

    # ── e-mail (DNS) ──
    def txt(name):
        try:
            return dns_fn(name, s.dns_timeout)
        except dnsutil.DNSError:
            return None

    root = txt(domain)
    dmarc = txt(f"_dmarc.{domain}")
    checks.append(S("spf", "DNS indisponible") if root is None else _spf(root))
    checks.append(S("dmarc", "DNS indisponible") if dmarc is None else _dmarc(dmarc))
    with ThreadPoolExecutor(max_workers=6) as ex:
        found = list(ex.map(lambda sel: txt(f"{sel}._domainkey.{domain}"), DKIM_SELECTORS))
    if all(f is None for f in found):
        checks.append(S("dkim", "DNS indisponible"))
    else:
        hit = [sel for sel, f in zip(DKIM_SELECTORS, found) if f and any(("p=" in r or "v=dkim1" in r.lower()) for r in f)]
        checks.append(P("dkim", f"sélecteur « {hit[0]} »") if hit else
                      W("dkim", 0.5, "aucun sélecteur courant trouvé (non vérifiable)"))

    # ── ports ──
    checks.append(_ports(ips[0]) if ips else S("ports", "domaine sans adresse IP"))

    res = score_checks(checks)
    res.update({"domain": domain, "ip": ips[0] if ips else None, "notes": notes,
                "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "duration_s": round(time.time() - t0, 1), "scanner": "HISN Scan v0.1 (passif)"})
    return res
