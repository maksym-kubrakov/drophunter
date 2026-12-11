import re

from drophunter.pipeline.prefilter import Pattern, evaluate, label_of, spam_hits, zone_allowed
from drophunter.settings_store import DEFAULTS

S = dict(DEFAULTS)


def row(**kw):
    base = dict(name="x.pl", unicode_name=None, suffix="pl", max_dr=20, active_sources=1, geos=["PL"],
                networks=1, groups=0, grouped_sources=0)
    base.update(kw)
    return base


def pats(*specs):
    out = []
    for i, (p, kind) in enumerate(specs):
        pt = Pattern(i, p, kind, "тест")
        if kind == "regex":
            pt.rx = re.compile(p, re.I)
        out.append(pt)
    return out


def test_pass():
    assert evaluate(row(), [], S) == ("PASS", [])


def test_low_dr_but_many_sources_from_different_networks():
    assert evaluate(row(max_dr=2, active_sources=3, networks=2), [], S)[0] == "PASS"
    st, reasons = evaluate(row(max_dr=2, active_sources=3, networks=1, groups=1, grouped_sources=3), [], S)
    assert st == "FAIL" and any(r.startswith("low_dr|") for r in reasons)


def test_template_link():
    st, reasons = evaluate(row(max_dr=0, active_sources=15, networks=1, groups=1, grouped_sources=15), [], S)
    assert st == "FAIL"
    assert any(r.startswith("template|") for r in reasons)


def test_zone_bin_and_geo_cc():
    assert evaluate(row(name="x.de", suffix="de"), [], S)[0] == "BIN"
    assert zone_allowed("com.pl", ["PL"], S)
    assert zone_allowed("waw.pl", ["PL"], S)
    assert zone_allowed("co.uk", ["GB"], S)
    assert zone_allowed("com", [], S)
    assert not zone_allowed("ro", ["PL"], S)
    assert zone_allowed("de", ["PL"], {**S, "prefilter.zones_by_geo": {"PL": ["de"]}})
    assert not zone_allowed("pl", ["PL"], {**S, "prefilter.zones_geo_cc": False})


def test_no_active_sources():
    assert evaluate(row(active_sources=0), [], S)[0] == "FAIL"


def test_spam_on_label_without_zone():
    p = pats(("hoki", "substring"), (r"^[a-z]{3,14}(88|138)$", "regex"))
    assert label_of("satriahoki88.com", "com") == "satriahoki88"
    assert len(spam_hits(p, "satriahoki88.com", None, "com")) == 2
    assert len(spam_hits(p, "rjs138.com", None, "com")) == 1
    assert not spam_hits(p, "onet.pl", None, "pl")
    # «pl» у зоні не має тригерити патерн «pl»
    assert not spam_hits(pats(("pl", "substring")), "onet.pl", None, "pl")
    st, reasons = evaluate(row(name="satriahoki88.com", suffix="com"), p, S)
    assert st == "FAIL" and reasons[0].startswith("spam|")
