import pytest

from drophunter.importer.normalize import EXCLUDED, INVALID, OK, normalize

CASES = [
    # (вхід, статус, очікуване ім'я або None)
    ("onet.pl", OK, "onet.pl"),
    ("WWW.Onet.PL", OK, "onet.pl"),
    ("  sport.onet.pl. ", OK, "onet.pl"),
    ("www.bbc.co.uk", OK, "bbc.co.uk"),
    ("euro.com.pl", OK, "euro.com.pl"),
    ("shop.euro.com.pl", OK, "euro.com.pl"),
    ("a.waw.pl", OK, "a.waw.pl"),                       # регіональний польський суфікс
    ("https://www.example.com/path?x=1", OK, "example.com"),
    ("dyżurnet.pl", OK, "xn--dyurnet-xwb.pl"),           # IDN → punycode
    ("xn--dyurnet-xwb.pl", OK, "xn--dyurnet-xwb.pl"),
    ("sub_x.example.com", OK, "example.com"),            # "_" у субдомені не заважає
    ("uokik.gov.pl", EXCLUDED, "uokik.gov.pl"),
    ("pw.edu.pl", EXCLUDED, "pw.edu.pl"),
    ("www.gov.uk", EXCLUDED, None),
    ("cam.ac.uk", EXCLUDED, None),
    ("europa.eu.int", EXCLUDED, None),
    ("canada.gc.ca", EXCLUDED, None),
    ("tokyo.go.jp", EXCLUDED, None),
    ("whitehouse.gov", EXCLUDED, None),
    ("x.blogspot.com", EXCLUDED, "x.blogspot.com"),     # приватний суфікс
    ("blogspot.com", EXCLUDED, "blogspot.com"),
    ("m.in", INVALID, None),                             # польське «m.in.»
    ("[www.youtube](https://www.youtube)", INVALID, None),
    ("zaż�ółć.pl", INVALID, None),
    ("a" * 64 + ".com", INVALID, None),
    ("com.pl", INVALID, None),
    ("foo.zzzz", INVALID, None),
    ("1.1.1.1", INVALID, None),
    ("localhost", INVALID, None),
    ("a..b.com", INVALID, None),
    ("-bad-.com", INVALID, None),
    ("under_score.com", INVALID, None),
    ("", INVALID, None),
]


@pytest.mark.parametrize("raw,status,name", CASES)
def test_normalize(raw, status, name):
    n = normalize(raw)
    assert n.status == status, (raw, n)
    if name:
        assert n.name == name
    if status != OK:
        assert n.reason


def test_idn_keeps_unicode_form():
    n = normalize("Świat.pl")
    assert n.name == "xn--wiat-k5a.pl"
    assert n.unicode_name == "świat.pl"
    assert n.suffix == "pl" and n.tld == "pl"


def test_suffix_is_zone():
    assert normalize("shop.euro.com.pl").suffix == "com.pl"
