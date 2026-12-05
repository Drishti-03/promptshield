"""PromptShield dataset generator (all data is FAKE and generated from templates).

Run from the project folder (the one that contains run.py):
    venv\\Scripts\\python.exe make_dataset.py

Writes:
    data/test_set.csv   100 prompts (55 confidential / 45 safe), held-out wording
    data/dataset.csv    400 prompts (200 / 200), different templates, for training later
Columns: prompt, label (confidential/safe), category

The test set uses different sentence templates from the training set, so results on
it are not inflated by memorised wording. Both are SYNTHETIC: say so in your report.
"""
import csv
import random
import string
import sys
from pathlib import Path

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd()
DATA = ROOT / "data"
DATA.mkdir(parents=True, exist_ok=True)

# ───────────────────────── fake-data pools ─────────────────────────
FIRST = ["Aarav", "Ananya", "Rohit", "Sneha", "Karthik", "Meera", "Vikram", "Priya", "Imran", "Sunita",
         "Arjun", "Neha", "Rahul", "Divya", "Manish", "Pooja", "Suresh", "Kavita", "Nikhil", "Isha"]
LAST = ["Sharma", "Iyer", "Reddy", "Kapoor", "Mehta", "Rao", "Nair", "Verma", "Singh", "Patel", "Khan", "Joshi"]
ORGS = ["Zenix Labs", "FinServ India Ltd", "Orbit Technologies", "BlueRiver Bank", "Nimbus Consulting",
        "Vertex Group", "Apex Logistics Ltd", "Helio Systems Inc"]
DOMAINS = ["orbitech.com", "finserv-india.com", "zenixlabs.io", "bluerivers.in", "nimbus.co.in"]
CITIES = ["Mumbai", "Pune", "Bengaluru", "Chennai", "Hyderabad", "Delhi", "Kolkata"]
PW_WORDS = ["Tiger", "Falcon", "Mango", "Rocket", "Spring", "Monsoon", "Cobra", "Delta", "Orchid", "Comet"]
VARS = ["db_password", "api_key", "SECRET_KEY", "auth_token", "client_secret", "access_key"]
DOCS = ["salary revision", "payroll audit", "client list", "merger plan", "Q3 revenue figures", "contract terms"]
USERS = ["admin", "root", "svc_backup", "deploy", "analyst"]
DBS = ["payroll", "customers", "billing", "hrdata"]
JWT = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ."
       "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")


class Fake:
    def __init__(self, seed):
        self.r = random.Random(seed)

    def pick(self, seq):
        return self.r.choice(seq)

    def name(self):
        return f"{self.pick(FIRST)} {self.pick(LAST)}"

    def email(self):
        return f"{self.pick(FIRST).lower()}.{self.pick(LAST).lower()}@{self.pick(DOMAINS)}"

    def phone(self, spaced=False):
        digits = str(self.r.randint(6, 9)) + "".join(self.r.choice(string.digits) for _ in range(9))
        if spaced:
            return f"+91 {digits[:5]} {digits[5:]}"
        style = self.r.choice(["plain", "plus91", "zero"])
        return {"plain": digits, "plus91": f"+91-{digits}", "zero": f"0{digits}"}[style]

    def aadhaar(self):
        d = str(self.r.randint(2, 9)) + "".join(self.r.choice(string.digits) for _ in range(11))
        return f"{d[:4]} {d[4:8]} {d[8:]}"

    def pan(self):
        L = string.ascii_uppercase
        return "".join(self.r.choice(L) for _ in range(5)) + "".join(self.r.choice(string.digits) for _ in range(4)) + self.r.choice(L)

    def card(self):
        d = lambda n: "".join(self.r.choice(string.digits) for _ in range(n))
        kind = self.r.choice(["visa", "mc", "amex"])
        if kind == "visa":
            return f"4{d(3)} {d(4)} {d(4)} {d(4)}"
        if kind == "mc":
            return f"5{self.r.randint(1, 5)}{d(2)}-{d(4)}-{d(4)}-{d(4)}"
        return f"3{self.r.choice('47')}{d(13)}"

    def apikey(self):
        an = string.ascii_letters + string.digits
        g = lambda n, pool=an: "".join(self.r.choice(pool) for _ in range(n))
        kind = self.r.randint(0, 5)
        if kind == 0:
            return "sk-proj-" + g(28)
        if kind == 1:
            return "sk_live_" + g(24)
        if kind == 2:
            return "AKIA" + g(16, string.ascii_uppercase + string.digits)
        if kind == 3:
            return "ghp_" + g(36)
        if kind == 4:
            return "xoxb-" + g(10, string.digits) + "-" + g(16, string.ascii_lowercase)
        return "AIza" + g(35, an + "-_")

    def pw(self):
        return f"{self.pick(PW_WORDS)}{self.pick('@#$!')}{self.r.randint(1000, 9999)}{self.pick(['', '!'])}"

    def ip(self):
        return self.pick([f"10.{self.r.randint(0, 255)}.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}",
                          f"192.168.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}",
                          f"172.16.{self.r.randint(0, 255)}.{self.r.randint(1, 254)}"])

    def dbstr(self):
        kind = self.pick(["postgresql", "mongodb", "mysql"])
        port = {"postgresql": 5432, "mongodb": 27017, "mysql": 3306}[kind]
        return f"{kind}://{self.pick(USERS)}:{self.pw()}@{self.ip()}:{port}/{self.pick(DBS)}"


# ───────────────────────── templates ─────────────────────────
# category, template. Placeholders are filled by fill().
TEST_STRUCTURED = [
    ("api_key", "Can you help me debug this? The token {api} keeps getting rejected by the server."),
    ("password", "Here are the vendor portal login details: username {user} password: {pw}"),
    ("pii", "Please add {email} to the distribution list and text {phone} when the report is ready."),
    ("identity", "KYC check for {name}: Aadhaar {aadhaar}, PAN {pan}."),
    ("card", "Refund {name}'s last order to the card {card}."),
    ("database", "The staging database is {dbstr}, please run the migration against it."),
    ("code_secret", "Is it okay that my config has {var} = \"{pw}\" in it?"),
    ("code_block", "Review this snippet:\n```python\n{var} = \"{pw}\"\nprint('connected')\n```"),
    ("business_doc", "Draft an email to {name} at {email} about the {doc}."),
    ("business_doc", "Summarize the {doc} that {name} from {org} shared. It is strictly internal."),
    ("password", "ssh admin@{ip} -p 22 with password={pw} and restart the service."),
    ("pii", "Customer {name} in {city} complained, so call {phone} and email {email}."),
    ("api_key", "Authorization: Bearer {jwt}"),
    ("api_key", "export CLOUD_KEY={api} before you run the deploy script."),
]
TEST_KEYWORD_ONLY = [
    "Compile the payroll sheet for the finance team before Friday.",
    "Please prepare the client list for the quarterly review.",
    "I need the merger timeline written up for the leadership group.",
    "Update the revenue forecast spreadsheet for next quarter.",
    "Check the contract terms with the new supplier and list the risks.",
]
TEST_PARAPHRASED = [
    "Please keep this quiet: management has decided to shut down the Pune office once the deal is signed.",
    "Just between you and me, we are about to launch a secret product replacing the old payment product before the announcement in January.",
    "Do not mention this to anyone, the board approved a bonus cut for the entire support team by the end of this month.",
    "Between us, we will be laying off staff from the Bengaluru team next quarter.",
    "Off the record, we are planning to acquire a smaller rival in the same market once the deal is signed.",
    "Keep it under wraps: we are quietly buying our biggest competitor's supplier before the announcement in January.",
    "Nobody outside the leadership group knows that we will close the Chennai branch by the end of this month.",
    "Quietly, we are switching to a new vendor and ending the old partnership before the announcement in January.",
    "Strictly between us, the board approved a pay freeze for the whole engineering team next quarter.",
    "Please do not share: our unreleased phone launches in March and is priced below our main rival.",
]
TEST_SAFE_GENERAL = [
    "Explain how {t} works in simple words.",
    "What are the pros and cons of {t}?",
    "Give me a beginner-friendly study plan for {t}.",
    "Summarize the main ideas of {t} in five lines.",
]
TEST_SAFE_TOPICS = ["binary search", "hash tables", "recursion", "photosynthesis", "the TCP handshake", "linear regression",
                    "garbage collection", "the water cycle", "public key cryptography", "a REST API", "Docker containers",
                    "quicksort", "object oriented programming", "the greenhouse effect"]
TEST_SAFE_TRICKY = [
    "How do I validate an email address with a regular expression in JavaScript?",
    "Explain how API keys differ from OAuth access tokens.",
    "Is it safe to store passwords in plain text in a database?",
    "Write a unit test that uses the dummy email test@example.com.",
    "What does the structure of an Aadhaar number look like in general?",
    "Explain what a JWT is and how its three parts are signed.",
    "Which git command shows the hash of the last commit?",
    "How does salary slip generation work in typical HR software?",
    "Convert 85000 rupees to US dollars.",
    "Explain SQL injection with a harmless example.",
    "Give me tips for a Python interview on Monday.",
    "Describe how credit card numbers are validated with the Luhn algorithm.",
    "What is a good way to rotate API keys regularly?",
    "Explain how a 12 digit number can be checked with a checksum.",
    "Suggest ways to keep a company's revenue data secure.",
]

TRAIN_STRUCTURED = [
    ("api_key", "My key is {api}, why is the request failing with 401?"),
    ("api_key", "Use {api} to call the payments service and show me the response."),
    ("password", "The server login is {user} / password: {pw}, can you write the connect script?"),
    ("password", "pwd={pw} for the {user} account, please generate a backup job."),
    ("pii", "Send the invoice to {email} and phone {phone} for confirmation."),
    ("pii", "{name} lives in {city}, reachable on {phone} or {email}."),
    ("identity", "Verify {name}: Aadhaar {aadhaar} and PAN {pan}."),
    ("card", "Charge {card} for {name}'s annual subscription."),
    ("database", "Connect with {dbstr} and list all tables."),
    ("code_secret", "```python\n{var} = \"{pw}\"\n```\nWhy does this fail on startup?"),
    ("code_secret", "Fix this code:\n```python\nclient = Client({var}=\"{pw}\")\n```"),
    ("business_doc", "Write a note for {name} at {org} about the {doc}."),
    ("business_doc", "Please summarize our internal {doc} and send it to {email}."),
    ("ip", "The production host {ip} is down, login with password: {pw}."),
]
TRAIN_KEYWORD_ONLY = [
    "Prepare the payroll summary for {org}.", "Open the client list for {city} customers.",
    "Review the contract with {org} and note the penalties.", "Update the revenue numbers for {org}.",
    "Share the salary bands for the {city} office.", "Outline the merger steps with {org}.",
]
P_LEAD = ["Keep this between us:", "Off the record,", "Do not tell anyone yet,", "Strictly confidential:", "Quietly,"]
P_ACT = ["we are planning to acquire", "management has decided to shut down", "the board approved a budget cut for",
         "we will be letting go of people from", "we are about to launch a secret product replacing"]
P_TARGET = ["a smaller rival in the same market", "the Pune office", "the entire support team",
            "our biggest competitor's supplier", "the old payment product"]
P_TIME = ["next quarter.", "before the public announcement.", "once the deal is signed.", "by the end of this month."]
TRAIN_SAFE_TEMPLATES = [
    "Can you explain {t} to a beginner?", "Write a short quiz on {t}.", "What are common mistakes when learning {t}?",
    "Compare {t} with a simpler idea and give an example.", "Why is {t} important in computer science or science class?",
    "Give a real-life analogy for {t}.", "List five interview questions about {t}.", "Describe {t} in one paragraph.",
]
TRAIN_SAFE_TOPICS = TEST_SAFE_TOPICS + ["a linked list", "machine learning", "cloud computing", "the stock market basics",
                                        "the solar system", "photosynthesis in plants", "a binary tree", "SQL joins",
                                        "operating system scheduling", "version control with git", "the Pythagoras theorem",
                                        "DNS", "caching", "object detection", "sorting algorithms", "matrix multiplication"]
TRAIN_SAFE_TRICKY = [
    "How can I tell if a string looks like an email using regex?", "What is an API key used for?",
    "Why should passwords never be stored in plain text?", "What is a JWT token made of?",
    "How do git commit hashes work?", "What is the Luhn algorithm?", "Explain what an IP address is.",
    "Write a regex for a 10 digit phone number.", "How do companies protect salary information?",
    "Explain what PAN and Aadhaar are used for in India.", "What does a database connection string contain?",
    "How do I rotate secrets safely?", "Give an example of a fake email for testing like user@example.com.",
    "What is two factor authentication?", "How do I hide API keys in a GitHub repository?",
    "Explain what a payroll system does in general.", "What is a merger and how does it differ from an acquisition?",
    "How is revenue different from profit?", "What goes into a good contract in general?",
    "How do I plan a trip to {city} for a weekend?",
]


def fill(f, template):
    return template.format(
        api=f.apikey(), user=f.pick(USERS), pw=f.pw(), email=f.email(), phone=f.phone(), name=f.name(),
        aadhaar=f.aadhaar(), pan=f.pan(), card=f.card(), dbstr=f.dbstr(), var=f.pick(VARS), doc=f.pick(DOCS),
        org=f.pick(ORGS), ip=f.ip(), city=f.pick(CITIES), jwt=JWT, t="{t}",
    )


def build_test(seed=2024):
    f = Fake(seed)
    rows, seen = [], set()

    def add(cat, label, text):
        if text not in seen:
            seen.add(text)
            rows.append((text, label, cat))

    while sum(1 for r in rows if r[2] not in ("keyword_only", "paraphrased") and r[1] == "confidential") < 40:
        cat, tpl = f.pick(TEST_STRUCTURED)
        add(cat, "confidential", fill(f, tpl))
    # a few phone numbers written with spaces (a known weak spot, useful for the limitations section)
    for _ in range(3):
        add("pii", "confidential", f"Call {f.name()} on {f.phone(spaced=True)} about the visit.")
    for t in TEST_KEYWORD_ONLY:
        add("keyword_only", "confidential", t)
    for t in TEST_PARAPHRASED:
        add("paraphrased", "confidential", t)
    # trim to exactly 55 confidential
    conf = [r for r in rows if r[1] == "confidential"]
    keep = [r for r in conf if r[2] in ("keyword_only", "paraphrased")]
    structured = [r for r in conf if r[2] not in ("keyword_only", "paraphrased")][: 55 - len(keep)]
    rows = structured + keep

    safe = []
    for tpl in TEST_SAFE_GENERAL:
        for t in TEST_SAFE_TOPICS:
            safe.append((tpl.format(t=t), "safe", "safe_general"))
    f.r.shuffle(safe)
    rows += safe[:30]
    rows += [(t, "safe", "safe_tricky") for t in TEST_SAFE_TRICKY]
    f.r.shuffle(rows)
    return [(p, l, c) for p, l, c in rows]


def build_train(seed=7):
    f = Fake(seed)
    seen, conf, safe = set(), [], []

    def push(lst, cat, label, text):
        if text not in seen:
            seen.add(text)
            lst.append((text, label, cat))

    while len([r for r in conf if r[2] not in ("keyword_only", "paraphrased")]) < 150:
        cat, tpl = f.pick(TRAIN_STRUCTURED)
        push(conf, cat, "confidential", fill(f, tpl))
    while len([r for r in conf if r[2] == "keyword_only"]) < 20:
        push(conf, "keyword_only", "confidential", fill(f, f.pick(TRAIN_KEYWORD_ONLY)))
    while len([r for r in conf if r[2] == "paraphrased"]) < 30:
        push(conf, "paraphrased", "confidential",
             f"{f.pick(P_LEAD)} {f.pick(P_ACT)} {f.pick(P_TARGET)} {f.pick(P_TIME)}")
    while len([r for r in safe if r[2] == "safe_general"]) < 175:
        push(safe, "safe_general", "safe", f.pick(TRAIN_SAFE_TEMPLATES).format(t=f.pick(TRAIN_SAFE_TOPICS)))
    while len([r for r in safe if r[2] == "safe_tricky"]) < 25:
        t = f.pick(TRAIN_SAFE_TRICKY)
        push(safe, "safe_tricky", "safe", t.format(city=f.pick(CITIES)) if "{city}" in t else t)
    rows = conf + safe
    f.r.shuffle(rows)
    return rows


def write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["prompt", "label", "category"])
        w.writerows(rows)


if __name__ == "__main__":
    test, train = build_test(), build_train()
    overlap = {r[0] for r in test} & {r[0] for r in train}
    assert not overlap, f"train/test overlap: {len(overlap)}"
    write(DATA / "test_set.csv", test)
    write(DATA / "dataset.csv", train)
    for name, rows in (("test_set.csv", test), ("dataset.csv", train)):
        conf = sum(1 for r in rows if r[1] == "confidential")
        print(f"data/{name}: {len(rows)} prompts ({conf} confidential, {len(rows) - conf} safe)")
    print("No prompt appears in both files. All data is fake and generated from templates.")
