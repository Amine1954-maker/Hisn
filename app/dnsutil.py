"""DNS helpers (dnspython). TXT lookups return [] when the name has no record and raise DNSError on a
resolver failure (timeout, SERVFAIL...), so callers can tell 'absent' from 'unknown'."""
import dns.exception
import dns.resolver


class DNSError(Exception):
    pass


def txt_records(name: str, timeout: float = 4.0) -> list[str]:
    r = dns.resolver.Resolver()
    r.lifetime = timeout
    r.timeout = timeout
    try:
        ans = r.resolve(name, "TXT")
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except (dns.exception.DNSException, OSError) as e:
        raise DNSError(str(e)) from e
    return ["".join(p.decode("utf-8", "ignore") for p in rd.strings) for rd in ans]
