"""PromptShield detector fixes (from the evaluation mistakes).

Run from the project folder (the one containing run.py):
    venv\\Scripts\\python.exe apply_fixes.py

1. regex_detector.py
   - catches secrets written as  name = "value"  inside normal sentences
     (client_secret, SECRET_KEY, db_password ...); the AST layer only parses real code
   - ignores emails on reserved example domains (example.com/.org/.net, .test, ...)
   - password = input(...) is no longer reported as a hardcoded password
2. ner_detector.py
   - stops spaCy from labelling tech terms such as OAuth, JWT, TCP, Aadhaar as organisations
Backups: *.fix.bak next to each file. All-or-nothing. Safe to run twice.
"""
import shutil
import sys
from pathlib import Path

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
det = root / "backend" / "detectors"
regex_path, ner_path = det / "regex_detector.py", det / "ner_detector.py"
for p in (regex_path, ner_path):
    if not p.exists():
        sys.exit(f"Could not find {p}. Run this from the folder that contains run.py.")

REGEX_CONSTANTS = '''PLAIN_NUMBER_PATTERN = re.compile(r"^\\d+$")

# Reserved documentation/test domains (RFC 2606): emails here are examples, not real people
RESERVED_EMAIL_DOMAINS = {"example.com", "example.org", "example.net"}
RESERVED_EMAIL_SUFFIXES = (".test", ".invalid", ".example", ".localhost")

# name = "value" written inside normal text (the AST layer only parses real code)
ASSIGNED_SECRET_PATTERN = re.compile(
    r"\\b[A-Za-z0-9_]*(?:password|passwd|pwd|secret|token|api_?key|access_?key|private_?key)"
    r"[A-Za-z0-9_]*\\s*[:=]\\s*([\\"'])([^\\"'\\n]{3,80})\\1",
    re.IGNORECASE,
)
'''

PASSWORD_GUARD = '''            pw_val = match.group(1)
            if pw_val.endswith("(") or pw_val.lower() in ("input", "getpass"):
                continue  # password = input(...) is reading a password, not a hardcoded one
'''

ASSIGNED_BLOCK = '''        # 5b. Secrets assigned inside normal text, e.g. client_secret = "abc123"
        for match in ASSIGNED_SECRET_PATTERN.finditer(text):
            value = match.group(2)
            if self._is_git_hash_or_uuid(value):
                continue
            var_name = re.split(r"[:=]", match.group(0), maxsplit=1)[0].strip().lower()
            findings.append(
                DetectionFinding(
                    type="API_KEY" if ("key" in var_name or "token" in var_name) else "PASSWORD",
                    text=value,
                    start=match.start(2),
                    end=match.end(2),
                    source="regex",
                    confidence=0.90,
                    metadata={"variable": var_name},
                )
            )

        # 6. Credit Cards
'''

EMAIL_NEW = '''        # 9. Email (skip reserved example/test domains)
        for match in self.email_pattern.finditer(text):
            domain = match.group(0).rsplit("@", 1)[1].lower()
            if domain in RESERVED_EMAIL_DOMAINS or domain.endswith(RESERVED_EMAIL_SUFFIXES):
                continue
'''

TECH_TERMS = '''from backend.config import config

# Technical terms spaCy often mislabels as organisations or people. They are not sensitive.
TECH_TERMS = {
    "oauth", "jwt", "aadhaar", "tcp", "udp", "ip", "api", "http", "https", "sql", "nosql", "json", "xml",
    "dns", "ssh", "ssl", "tls", "rest", "docker", "kubernetes", "linux", "git", "github", "html", "css",
    "javascript", "java", "aws", "hr", "us", "usa", "rupee", "rupees", "dollar", "dollars",
}
'''

regex_text = regex_path.read_text(encoding="utf-8")
ner_text = ner_path.read_text(encoding="utf-8")
problems = []

if "ASSIGNED_SECRET_PATTERN" not in regex_text:
    edits = [
        ('PLAIN_NUMBER_PATTERN = re.compile(r"^\\d+$")\n', REGEX_CONSTANTS),
        ("        # 6. Credit Cards\n", ASSIGNED_BLOCK),
        ("        # 9. Email\n        for match in self.email_pattern.finditer(text):\n", EMAIL_NEW),
        ("            pw_val = match.group(1)\n", PASSWORD_GUARD),
    ]
    for anchor, _ in edits:
        if regex_text.count(anchor) != 1:
            problems.append(f"regex_detector.py: {anchor.strip()[:50]}")
else:
    edits = None

if "TECH_TERMS" not in ner_text:
    ner_edits = [
        ("from backend.config import config\n", TECH_TERMS),
        ("        self.excluded_words = config.EXCLUDED_NAME_WORDS\n",
         "        self.excluded_words = set(config.EXCLUDED_NAME_WORDS) | TECH_TERMS\n"),
    ]
    for anchor, _ in ner_edits:
        if ner_text.count(anchor) != 1:
            problems.append(f"ner_detector.py: {anchor.strip()[:50]}")
else:
    ner_edits = None

if problems:
    print("Could not apply. These lines were not found exactly once:")
    for pr in problems:
        print("  -", pr)
    sys.exit("Nothing was changed. Send me this message and I will adjust the patch.")

if edits:
    for anchor, replacement in edits:
        regex_text = regex_text.replace(anchor, replacement, 1)
    shutil.copyfile(regex_path, regex_path.with_name("regex_detector.py.fix.bak"))
    regex_path.write_text(regex_text, encoding="utf-8")
    print("patched backend/detectors/regex_detector.py")
if ner_edits:
    for anchor, replacement in ner_edits:
        ner_text = ner_text.replace(anchor, replacement, 1)
    shutil.copyfile(ner_path, ner_path.with_name("ner_detector.py.fix.bak"))
    ner_path.write_text(ner_text, encoding="utf-8")
    print("patched backend/detectors/ner_detector.py")
if not edits and not ner_edits:
    print("Fixes were already applied. Nothing to do.")
else:
    print("Done. Restart the app, then run the evaluation on data/test_set.csv again.")
