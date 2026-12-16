import pytest
from app import netsafe


@pytest.mark.parametrize("raw,expected", [("https://Exemple.DZ/path?x=1", "exemple.dz"), ("  boutique.com.dz. ", "boutique.com.dz"), ("bücher.de", "xn--bcher-kva.de")])
def test_validate_ok(raw, expected):
    assert netsafe.validate_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "127.0.0.1", "exemple.dz:8080", "user@exemple.dz", "a b.dz", "-bad-.dz", "localhost", "exemple", "x" * 70 + ".dz"])
def test_validate_rejects(raw):
    with pytest.raises(ValueError):
        netsafe.validate_domain(raw)


def test_validate_localhost_only_in_dev():
    assert netsafe.validate_domain("localhost", dev=True) == "localhost"


def test_ssrf_guard_blocks_loopback_by_default():
    with pytest.raises(netsafe.BlockedTarget):
        netsafe.resolve_public("localhost", allow_private=False)


def test_dev_switch_allows_loopback():
    assert "127.0.0.1" in netsafe.resolve_public("localhost", allow_private=True)
