"""Saves the data of the running project, and puts it back.

    python scripts/backup.py                      saves to backups/<date and time>/
    python scripts/backup.py restore <folder>     puts the two databases back

Saved: GRC's database, Blue's database and Red's evidence (red-team/runs). Restoring replaces
the current databases, so they are saved first. Red's evidence is copied back by hand if needed.
"""
import shutil
import sqlite3
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATABASES = {"grc": "/data/grc.db", "blue": "/app/data/out/blueteam.db"}
# SQLite's own backup, because copying the file while it is in use can give a broken copy.
SNAPSHOT = "import sqlite3; sqlite3.connect('{0}').backup(sqlite3.connect('/tmp/snapshot.db'))"


def compose(*args):
    result = subprocess.run(["docker", "compose", *args], cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(f"docker compose {args[0]} failed: {result.stderr.strip()[-400:]}")


def rows(file):
    """Opens the copy, so a broken one is noticed now and not when it is needed."""
    db = sqlite3.connect(file)
    try:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise SystemExit(f"{file} is damaged")
        tables = [t for t, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        return sum(db.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in tables)
    finally:
        db.close()


def save(name=""):
    folder = ROOT / "backups" / f"{datetime.now():%Y%m%d-%H%M%S}{name}"
    folder.mkdir(parents=True)
    for service, path in DATABASES.items():
        compose("exec", "-T", service, "python", "-c", SNAPSHOT.format(path))
        compose("cp", f"{service}:/tmp/snapshot.db", str(folder / f"{service}.db"))
        compose("exec", "-T", service, "rm", "/tmp/snapshot.db")
        print(f"{service}.db: {rows(folder / f'{service}.db')} rows")
    runs = ROOT / "red-team" / "runs"
    if runs.exists():
        shutil.copytree(runs, folder / "red-runs")
    print(f"Saved to {folder}")


def restore(folder):
    files = {service: Path(folder).resolve() / f"{service}.db" for service in DATABASES}
    for file in files.values():
        if not file.exists():
            raise SystemExit(f"{file} does not exist")
        rows(file)
    save("-before-restore")
    compose("stop", *files)
    try:
        for service, file in files.items():
            compose("cp", str(file), f"{service}:{DATABASES[service]}")
    finally:
        compose("start", *files)
    print("Restored. GRC and Blue are starting again.")


if __name__ == "__main__":
    if sys.argv[1:] == []:
        save()
    elif len(sys.argv) == 3 and sys.argv[1] == "restore":
        restore(sys.argv[2])
    else:
        raise SystemExit(__doc__)
