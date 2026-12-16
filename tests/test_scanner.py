import pytest
from app import netsafe, scanner
from tests.conftest import GOOD_DNS, STRONG, make_dns


def by_id(res):
    return {f["id"]: f for f in res["findings"]}


def test_weak_site_is_flagged(site, dev_env):
    site.headers = {"Server": "Apache/2.4.41 (Ubuntu)", "X-Powered-By": "PHP/7.4.3", "Set-Cookie": "sid=abc; Path=/"}
    res = scanner.run_scan("localhost", dev_env, dns_fn=make_dns({}))
    f = by_id(res)
    assert f["https_available"]["status"] == "pass"
    assert f["cert_valid"]["status"] == "pass" and f["tls_version"]["status"] == "pass"
    assert f["http_redirect"]["status"] == "pass"
    for bad in ("hsts", "csp", "frame", "nosniff", "referrer", "permissions", "cookies", "disclosure", "spf", "dmarc"):
        assert f[bad]["status"] == "fail", (bad, f[bad])
    assert res["level"] == "critical" and res["score"] < 55
    # every failing finding comes with bilingual advice
    assert all(x["advice"]["fr"] and x["advice"]["ar"] for x in res["findings"] if x["status"] in ("warn", "fail"))



def test_strong_site_scores_high(site, dev_env, monkeypatch):
    site.headers = dict(STRONG)

    # Make the test independent of services running on the host machine.
    monkeypatch.setattr(scanner, "_scan_port", lambda ip, port, timeout=1.5: False)

    table = {
        "localhost": ["v=spf1 -all"],
        "_dmarc.localhost": ["v=DMARC1; p=reject"],
        "default._domainkey.localhost": ["v=DKIM1; p=abc"],
    }

    res = scanner.run_scan("localhost", dev_env, dns_fn=make_dns(table))

    assert res["score"] >= 95 and res["level"] == "good", [
        (x["id"], x["status"], x["detail"])
        for x in res["findings"]
        if x["status"] != "pass"
    ]



def test_untrusted_certificate_reported_but_headers_still_read(site, dev_env):
    import dataclasses
    s = dataclasses.replace(dev_env, ca_file=None)            # system CAs do not know our self-signed cert
    site.headers = dict(STRONG)
    f = by_id(scanner.run_scan("localhost", s, dns_fn=make_dns({})))
    assert f["cert_valid"]["status"] == "fail"
    assert f["hsts"]["status"] == "pass"


def test_http_that_does_not_redirect_is_flagged(site, dev_env):
    site.http_redirects = False
    f = by_id(scanner.run_scan("localhost", dev_env, dns_fn=make_dns({})))
    assert f["http_redirect"]["status"] == "fail"


def test_no_website_skips_web_checks(dev_env):
    import dataclasses
    s = dataclasses.replace(dev_env, https_port=1, http_port=2)   # closed ports
    res = scanner.run_scan("localhost", s, dns_fn=make_dns(GOOD_DNS | {"localhost": ["v=spf1 -all"]}))
    f = by_id(res)
    assert "no_website" in res["notes"] and f["hsts"]["status"] == "skipped" and f["https_available"]["status"] == "skipped"
    assert f["spf"]["status"] == "pass"


def test_dns_failure_is_unknown_not_fail(site, dev_env):
    from app import dnsutil
    def boom(name, timeout=1.0): raise dnsutil.DNSError("timeout")
    f = by_id(scanner.run_scan("localhost", dev_env, dns_fn=boom))
    assert f["spf"]["status"] == "skipped" and f["dmarc"]["status"] == "skipped" and f["dkim"]["status"] == "skipped"


def test_ssrf_guard_refuses_private_target(site, dev_env):
    import dataclasses
    s = dataclasses.replace(dev_env, allow_private=False)
    with pytest.raises(netsafe.BlockedTarget):
        scanner.run_scan("localhost", s, dns_fn=make_dns({}))


def test_open_dangerous_port_is_detected(site, dev_env, monkeypatch):
    monkeypatch.setattr(scanner, "_scan_port", lambda ip, port, timeout=1.5: port in (3306, 22))
    f = by_id(scanner.run_scan("localhost", dev_env, dns_fn=make_dns({})))
    assert f["ports"]["status"] == "fail" and 3306 in f["ports"]["extra"]["open"]


def test_score_is_bounded_and_weights_sum_to_100():
    assert sum(m for _, m in scanner.WEIGHTS.values()) == 100
    allpass = [scanner.P(i) for i in scanner.WEIGHTS]
    allfail = [scanner.F(i) for i in scanner.WEIGHTS]
    assert scanner.score_checks(allpass)["score"] == 100 and scanner.score_checks(allfail)["score"] == 0
