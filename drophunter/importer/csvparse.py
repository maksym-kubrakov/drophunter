"""Читання вигрузок Ahrefs «Linked domains».

Підтримує: UTF-16 LE/BE з BOM або без, UTF-8 (з BOM чи без);
роздільник TAB / кома / крапка з комою; значення в лапках чи без.
Колонки шукаються за назвою (регістр і пробіли не важливі), тому порядок не важливий.
Обов'язкова лише колонка з доменом.
"""
from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Iterator

# Внутрішня назва поля → можливі назви колонок у файлі
COLUMN_ALIASES: dict[str, tuple[str, ...]] = {
    "domain": ("domain", "linked domain", "linked domains", "domains", "target", "referring domain"),
    "dr": ("dr", "domain rating"),
    "dofollow_ref_domains": ("dofollow ref. domains", "dofollow referring domains", "dofollow ref domains"),
    "dofollow_linked_domains": ("dofollow linked domains",),
    "traffic": ("traffic", "organic traffic"),
    "linked_pages": ("linked pages",),
    "links_from_target": ("links from target", "links"),
    "dofollow": ("dofollow", "dofollow links"),
    "first_seen": ("first seen",),
}

FILENAME_RE = re.compile(
    r"(?P<source>[A-Za-z0-9.\- -￿]+?)-linked-domains(?:-(?P<mode>[a-z]+))?"
    r"_(?P<date>\d{4}-\d{2}-\d{2})_(?P<time>\d{2}-\d{2}-\d{2})",
    re.IGNORECASE,
)


@dataclass
class FilenameInfo:
    source_domain: str | None
    export_at: datetime | None
    mode: str | None  # subdomains / exact / prefix ...


def parse_filename(name: str) -> FilenameInfo:
    """`antyweb.pl-linked-domains-subdomains_2026-11-26_16-14-57.csv` → джерело + дата."""
    base = Path(name).name
    m = FILENAME_RE.search(base)
    if not m:
        return FilenameInfo(None, None, None)
    source = m.group("source").lower()
    # Дописаний спереду префікс (напр. "4d318339-antyweb.pl") відкидаємо,
    # лише якщо він схожий на хеш і решта — повноцінний домен
    pm = re.match(r"^[0-9a-f]{6,}[-_](.+\..+)$", source)
    if pm:
        source = pm.group(1)
    if source.startswith("www."):
        source = source[4:]
    try:
        export_at = datetime.strptime(f"{m.group('date')} {m.group('time')}", "%Y-%m-%d %H-%M-%S")
    except ValueError:
        export_at = None
    return FilenameInfo(source, export_at, (m.group("mode") or "").lower() or None)


@dataclass
class Row:
    line_no: int
    domain: str
    dr: float | None = None
    dofollow_ref_domains: int | None = None
    dofollow_linked_domains: int | None = None
    traffic: int | None = None
    linked_pages: int | None = None
    links_from_target: int | None = None
    dofollow: int | None = None
    first_seen: datetime | None = None


@dataclass
class ParsedFile:
    encoding: str
    delimiter: str
    columns: dict[str, int]          # поле → індекс колонки
    header: list[str]
    bad_lines: list[tuple[int, str]] = field(default_factory=list)  # (рядок, причина)
    rows: list[Row] = field(default_factory=list)


class CsvFormatError(ValueError):
    pass


def detect_encoding(head: bytes) -> str:
    if head.startswith(b"\xff\xfe") or head.startswith(b"\xfe\xff"):
        return "utf-16"
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    sample = head[:2000]
    if len(sample) >= 4:
        odd_zero = sample[1::2].count(0) / max(1, len(sample) // 2)
        even_zero = sample[0::2].count(0) / max(1, len(sample) // 2)
        if odd_zero > 0.3:
            return "utf-16-le"
        if even_zero > 0.3:
            return "utf-16-be"
    return "utf-8"


def _detect_delimiter(first_line: str) -> str:
    counts = {d: first_line.count(d) for d in ("\t", ",", ";")}
    return max(counts, key=counts.get) if max(counts.values()) > 0 else "\t"


def _norm_header(h: str) -> str:
    return re.sub(r"\s+", " ", h.replace("﻿", "").strip().strip('"').strip().lower())


def _map_columns(header: list[str]) -> dict[str, int]:
    normed = [_norm_header(h) for h in header]
    result: dict[str, int] = {}
    for fld, aliases in COLUMN_ALIASES.items():
        for alias in aliases:
            if alias in normed:
                result[fld] = normed.index(alias)
                break
    return result


_THOUSANDS = re.compile(r"^\d{1,3}([,\s ]\d{3})+$")


def _num(value: str) -> float | None:
    v = (value or "").strip().replace(" ", " ")
    if v in ("", "-", "n/a", "N/A"):
        return None
    if _THOUSANDS.match(v):
        v = re.sub(r"[,\s]", "", v)
    elif re.match(r"^\d+,\d+$", v):
        v = v.replace(",", ".")
    try:
        return float(v)
    except ValueError:
        raise ValueError(f"не число: {value!r}") from None


def _int(value: str) -> int | None:
    f = _num(value)
    return None if f is None else int(round(f))


def _dt(value: str) -> datetime | None:
    v = (value or "").strip()
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(v[:19], fmt)
        except ValueError:
            continue
    return None


def read_file(path: str | Path) -> ParsedFile:
    with open(path, "rb") as fh:
        return read_bytes(fh.read())


def read_bytes(data: bytes) -> ParsedFile:
    encoding = detect_encoding(data[:4096])
    # errors="replace": битий байт → «�», такий рядок стане INVALID, а не уронить імпорт
    text = data.decode(encoding, errors="replace")
    if text.startswith("﻿"):
        text = text[1:]
    first_line = text.split("\n", 1)[0]
    delimiter = _detect_delimiter(first_line)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        header = next(reader)
    except StopIteration:
        raise CsvFormatError("файл порожній") from None
    columns = _map_columns(header)
    if "domain" not in columns:
        raise CsvFormatError(
            "не знайдено колонку з доменом (очікується «Domain»). Заголовок файлу: "
            + ", ".join(h.strip() for h in header[:12])
        )
    parsed = ParsedFile(encoding=encoding, delimiter=delimiter, columns=columns, header=header)
    di = columns["domain"]
    for line_no, cells in enumerate(reader, start=2):
        if not cells or all(not c.strip() for c in cells):
            continue
        if di >= len(cells):
            parsed.bad_lines.append((line_no, "немає колонки з доменом"))
            continue
        row = Row(line_no=line_no, domain=cells[di])
        for fld, idx in columns.items():
            if fld == "domain" or idx >= len(cells):
                continue
            try:
                if fld == "dr":
                    row.dr = _num(cells[idx])
                elif fld == "first_seen":
                    row.first_seen = _dt(cells[idx])
                else:
                    setattr(row, fld, _int(cells[idx]))
            except ValueError as e:
                parsed.bad_lines.append((line_no, f"{fld}: {e}"))
        parsed.rows.append(row)
    return parsed


def iter_domains(parsed: ParsedFile) -> Iterator[str]:
    for r in parsed.rows:
        yield r.domain
