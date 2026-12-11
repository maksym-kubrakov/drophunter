"""Службові команди: python -m drophunter.cli <команда>

  ensure-admin              створити адміна з ADMIN_USERNAME/ADMIN_PASSWORD, якщо користувачів немає
  set-password USER PASS    задати пароль (створить користувача, якщо немає)
  import-file PATH [--source DOMAIN] [--geo GEO]   імпорт CSV з диска без UI
"""
import argparse
import hashlib
import shutil
import sys
from pathlib import Path

from drophunter import config
from drophunter.auth import ensure_admin, set_password
from drophunter.db import SessionLocal, pg_connect
from drophunter.importer.csvparse import parse_filename
from drophunter.importer.importer import analyze_upload, import_upload


def main(argv=None):
    p = argparse.ArgumentParser(prog="drophunter.cli")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("ensure-admin")
    sp = sub.add_parser("set-password")
    sp.add_argument("username")
    sp.add_argument("password")
    ip = sub.add_parser("import-file")
    ip.add_argument("path", nargs="+")
    ip.add_argument("--source")
    ip.add_argument("--geo")
    a = p.parse_args(argv)

    if a.cmd == "ensure-admin":
        with SessionLocal() as db:
            print(ensure_admin(db, config.ADMIN_USERNAME, config.ADMIN_PASSWORD))
    elif a.cmd == "set-password":
        with SessionLocal() as db:
            print(set_password(db, a.username, a.password))
    elif a.cmd == "import-file":
        for path in a.path:
            print(path, "→", import_path(Path(path), a.source, a.geo))
    return 0


def import_path(path: Path, source: str | None = None, geo: str | None = None) -> str:
    data = path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    config.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    with pg_connect() as conn:
        if conn.execute("SELECT 1 FROM uploads WHERE file_sha256=%s", (sha,)).fetchone():
            return "вже імпортовано раніше (той самий файл)"
        info = parse_filename(path.name)
        stored = config.UPLOAD_DIR / f"{sha}.csv"
        shutil.copyfile(path, stored)
        from drophunter.web.uploads import guess_geo
        src = source or info.source_domain
        uid = conn.execute(
            """INSERT INTO uploads (filename, stored_path, file_sha256, size_bytes, source_domain, geo,
                                    export_at, export_mode, status)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'analyzing') RETURNING id""",
            (path.name, str(stored), sha, len(data), src, geo or guess_geo(src), info.export_at, info.mode),
        ).fetchone()[0]
    analyze_upload(uid)
    return str(import_upload(uid))


if __name__ == "__main__":
    sys.exit(main())
