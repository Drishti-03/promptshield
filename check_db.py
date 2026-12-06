"""Checks that promptshield.db stores metadata only (no raw prompts or secrets).

Run from the project folder (the one containing run.py):
    venv\\Scripts\\python.exe check_db.py
Optional: venv\\Scripts\\python.exe check_db.py path\\to\\other.db

It lists every table, then scans every text value for things that look like real
emails, keys, card numbers, Aadhaar/phone numbers, passwords and connection strings.
Placeholders such as [EMAIL_1] are fine. Read-only: it never changes the database.
"""
import re
import sqlite3
import sys
from pathlib import Path

db_path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("promptshield.db")
if not db_path.exists():
    sys.exit(f"Could not find {db_path}. Run this from the folder that contains run.py.")

PATTERNS = {
    "email": r"[\w.+-]+@[\w-]+\.[\w.]+",
    "api key / token": r"\b(?:sk[-_]|AKIA|ghp_|xox[baprs]-|AIza|eyJ)[\w.-]{8,}",
    "card number": r"\b(?:\d{4}[-\s]){3}\d{4}\b",
    "aadhaar-like": r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b",
    "phone-like": r"(?<!\d)[6-9]\d{9}(?!\d)",
    "password assignment": r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*\S+",
    "connection string": r"\b\w+://[^\s/]+:[^\s/]+@\S+",
}

con = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
tables = [r[0] for r in con.execute("select name from sqlite_master where type='table' and name not like 'sqlite_%'")]
print(f"Database: {db_path}")
hits = 0
for t in tables:
    cols = [r[1] for r in con.execute(f'pragma table_info("{t}")')]
    count = con.execute(f'select count(*) from "{t}"').fetchone()[0]
    print(f"\nTable {t}: {count} rows | columns: {', '.join(cols)}")
    for row in con.execute(f'select * from "{t}"'):
        for col, val in zip(cols, row):
            if not isinstance(val, str):
                continue
            for label, pat in PATTERNS.items():
                m = re.search(pat, val)
                if m:
                    hits += 1
                    shown = m.group(0)[:4] + "***"
                    if hits <= 15:
                        print(f"  POSSIBLE LEAK in column '{col}': looks like {label} ({shown})")
con.close()
print()
if hits:
    print(f"RESULT: {hits} suspicious value(s) found. Send me this output so we can check them.")
else:
    print("RESULT: no raw emails, keys, cards, Aadhaar/phone numbers, passwords or connection strings found.")
