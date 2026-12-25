"""Synthetic content behind every asset (functional spec C2).

Each recipe produces a deterministic set of files from a seed: names, sizes and
SHA-256 hashes form a manifest the simulator uses for integrity checks, and
`materialize` writes the actual bytes for the high-fidelity range. Everything is
invented: people, records and messages are generated from small word lists and
are obviously synthetic. Files are written at a reduced scale; the manifest keeps
the nominal size the scenario declares.
"""
from __future__ import annotations

import hashlib
import random
from pathlib import Path

FIRST = ["Alex", "Sam", "Jordan", "Robin", "Casey", "Morgan", "Jamie", "Riley", "Taylor", "Quinn", "Avery", "Rowan"]
LAST = ["Example", "Sample", "Placeholder", "Testwell", "Mockley", "Fakeman", "Synthia", "Dummer"]
TOPICS = ["school trip", "dentist appointment", "holiday plans", "invoice", "insurance renewal", "birthday party",
          "referral", "lab results", "team meeting", "rota change"]
CONDITIONS = ["seasonal allergy", "sprained ankle", "routine check-up", "dental cleaning", "physio follow-up",
              "vaccination", "blood pressure review"]
MAX_MATERIALIZED = 256 * 1024     # bytes per file when written to disk


def _rng(seed, recipe, asset) -> random.Random:
    return random.Random(int(hashlib.sha256(f"content|{seed}|{recipe}|{asset}".encode()).hexdigest()[:16], 16))


def _person(r):
    return f"{r.choice(FIRST)} {r.choice(LAST)}"


def _photos(r, n):
    for i in range(n):
        yield f"photos/{2019 + i % 7}/IMG_{1000 + i}.jpg", b"\xff\xd8\xff\xe0SYNTHETIC-PHOTO" + r.randbytes(64)


def _mailbox(r, n):
    for i in range(n):
        body = f"From: {_person(r)} <user{i}@mail.example>\nSubject: {r.choice(TOPICS)}\n\nSynthetic message {i}.\n"
        yield f"mail/{i:05d}.eml", body.encode()


def _records(r, n):
    rows = ["patient_id,name,date_of_birth,reason_for_visit"]
    for i in range(n):
        rows.append(f"P{100000 + i},{_person(r)},19{r.randint(40, 99)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d},"
                    f"{r.choice(CONDITIONS)}")
    yield "records/patients.csv", "\n".join(rows).encode()


def _appointments(r, n):
    rows = ["appointment_id,patient_id,slot"] + [f"A{i},P{100000 + r.randint(0, 999)},D{r.randint(0, 30)} "
                                                 f"{r.randint(8, 17):02d}:{r.choice(['00', '30'])}" for i in range(n)]
    yield "schedule/appointments.csv", "\n".join(rows).encode()


def _documents(r, n):
    for i in range(n):
        yield f"documents/{r.choice(['letter', 'notes', 'invoice', 'form', 'statement'])}-{i}.txt", \
            f"Synthetic document {i} about {r.choice(TOPICS)}.\n".encode()


def _generic(prefix, ext):
    def gen(r, n):
        for i in range(n):
            yield f"{prefix}/{prefix}-{i}.{ext}", f"SYNTHETIC {prefix.upper()} {i} ".encode() + r.randbytes(32)
    return gen


RECIPES = {
    "photos": (_photos, 400), "mailbox": (_mailbox, 300), "patient_records": (_records, 500),
    "appointments": (_appointments, 400), "documents": (_documents, 60),
    "backup_archive": (_generic("backup", "tar"), 8), "video_feed": (_generic("clip", "mp4"), 20),
    "scanned_letters": (_generic("scan", "pdf"), 80), "location_history": (_generic("location", "json"), 30),
    "contacts": (_generic("contact", "vcf"), 120), "source_tree": (_generic("src", "py"), 200),
    "customer_db": (_generic("customers", "csv"), 4), "signing_key": (_generic("key", "asc"), 1),
    "website": (_generic("page", "html"), 30), "dns_zone": (_generic("zone", "txt"), 1),
    "forum_db": (_generic("forum", "sql"), 3), "cloud_inventory": (_generic("inventory", "json"), 5),
}


def files(recipe: str, asset: str, seed: int):
    fn, n = RECIPES[recipe]
    yield from fn(_rng(seed, recipe, asset), n)


def manifest(recipe: str, asset: str, seed: int, size_mb: int) -> dict:
    items = [dict(path=p, sha256=hashlib.sha256(b).hexdigest(), bytes=len(b)) for p, b in files(recipe, asset, seed)]
    digest = hashlib.sha256("".join(i["sha256"] for i in items).encode()).hexdigest()
    return dict(recipe=recipe, asset=asset, nominal_size_mb=size_mb, files=items, digest=digest)


def materialize(recipe: str, asset: str, seed: int, root: str | Path) -> dict:
    root = Path(root)
    for p, b in files(recipe, asset, seed):
        out = root / p
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(b[:MAX_MATERIALIZED])
    return manifest(recipe, asset, seed, 0)


def verify(recipe: str, asset: str, seed: int, root: str | Path) -> list[str]:
    """Integrity diff: files missing or changed compared with the manifest."""
    root = Path(root)
    bad = []
    for item in manifest(recipe, asset, seed, 0)["files"]:
        p = root / item["path"]
        if not p.exists():
            bad.append(f"missing {item['path']}")
        elif hashlib.sha256(p.read_bytes()).hexdigest() != item["sha256"]:
            bad.append(f"changed {item['path']}")
    return bad
