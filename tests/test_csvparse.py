from datetime import datetime

import pytest

from drophunter.importer.csvparse import CsvFormatError, parse_filename, read_bytes, read_file


def test_ahrefs_utf16_tab(fixtures_dir):
    p = read_file(fixtures_dir / "antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv")
    assert p.encoding == "utf-16"
    assert p.delimiter == "\t"
    assert {"domain", "dr", "links_from_target", "first_seen"} <= set(p.columns)
    assert p.rows[0].domain == "youtube.com"
    assert p.rows[0].dr == 99
    assert p.rows[0].first_seen == datetime(2021, 7, 30, 17, 53, 8)
    assert any(r.dr is not None and not float(r.dr).is_integer() for r in p.rows)  # дробовий DR
    assert any(r.domain == "dyżurnet.pl" for r in p.rows)
    assert not p.bad_lines


def test_utf8_comma(fixtures_dir):
    p = read_file(fixtures_dir / "onet.pl-linked-domains-subdomains_2026-11-20_10-00-00.csv")
    assert p.encoding == "utf-8" and p.delimiter == ","
    row = next(r for r in p.rows if r.domain == "example-drop.pl")
    assert row.traffic == 1234  # «1,234» → тисячі


def test_utf16_without_bom_and_semicolon():
    data = "Domain;DR\nexample.com;5\n".encode("utf-16-le")
    p = read_bytes(data)
    assert p.encoding == "utf-16-le" and p.delimiter == ";"
    assert p.rows[0].domain == "example.com" and p.rows[0].dr == 5


def test_utf8_bom_and_decimal_comma():
    data = "﻿Domain\tDR\nexample.com\t0,7\n".encode("utf-8")
    p = read_bytes(data)
    assert p.rows[0].dr == pytest.approx(0.7)


def test_broken_bytes_do_not_crash():
    data = b"Domain,DR\nok.pl,10\nbad\xff\xfe.pl,5\n"
    p = read_bytes(data)
    assert len(p.rows) == 2
    assert "�" in p.rows[1].domain


def test_bad_number_is_reported_not_fatal():
    p = read_bytes(b"Domain,DR\nok.pl,abc\n")
    assert p.rows[0].dr is None
    assert p.bad_lines and "dr" in p.bad_lines[0][1]


def test_missing_domain_column():
    with pytest.raises(CsvFormatError):
        read_bytes(b"Foo,Bar\n1,2\n")


def test_empty_file():
    with pytest.raises(CsvFormatError):
        read_bytes(b"")


@pytest.mark.parametrize("name,source,date", [
    ("antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv", "antyweb.pl", datetime(2026, 11, 26, 16, 14, 57)),
    ("4d318339-antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv", "antyweb.pl", datetime(2026, 11, 26, 16, 14, 57)),
    ("www.wp.pl-linked-domains-exact_2025-01-02_03-04-05.csv", "wp.pl", datetime(2025, 1, 2, 3, 4, 5)),
    ("sport-news.ro-linked-domains_2025-01-02_03-04-05.csv", "sport-news.ro", datetime(2025, 1, 2, 3, 4, 5)),
    ("export.csv", None, None),
])
def test_parse_filename(name, source, date):
    info = parse_filename(name)
    assert info.source_domain == source
    assert info.export_at == date
