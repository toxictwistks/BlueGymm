"""Run storage (functional spec A5) with the oracle kept out of band (I2).

Layout under one root:

    <root>/public/<run>/<episode>/    what the agent could see: public scenario half, steps, audit log,
                                       telemetry it could query, alerts
    <root>/grading/<run>/<episode>/   scores, ledger, step rewards, critiques (for the trainer and reviewers)
    <root>/sealed/<run>/<episode>/    sealed scenario half and the oracle record

Deploy with `sealed/` owned by a different user from the one the agent's harness runs as (directory mode
0700). Files are append-only JSON lines or write-once JSON; an existing write-once file is never overwritten.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable, Optional

AREAS = ("public", "grading", "sealed")


class WriteOnceError(RuntimeError):
    pass


def _dump(obj) -> str:
    return json.dumps(obj, default=_default, sort_keys=True)


def _default(o):
    if isinstance(o, (set, frozenset)):
        return sorted(o)
    if isinstance(o, tuple):
        return list(o)
    if hasattr(o, "model_dump"):
        return o.model_dump(mode="json")
    if hasattr(o, "__dict__"):
        return o.__dict__
    return str(o)


class HashChain:
    """Append-only JSON-lines file where each record carries the hash of the previous one (tamper-evident)."""

    def __init__(self, path: Path):
        self.path = path
        self.prev = "0" * 64
        if path.exists():
            for line in path.read_text().splitlines():
                if line.strip():
                    self.prev = json.loads(line)["hash"]

    def append(self, record: dict) -> str:
        body = _dump(record)
        h = hashlib.sha256((self.prev + body).encode()).hexdigest()
        with open(self.path, "a") as f:
            f.write(json.dumps({"prev": self.prev, "hash": h, "record": json.loads(body)}) + "\n")
        self.prev = h
        return h

    @staticmethod
    def verify(path: Path) -> bool:
        prev = "0" * 64
        for line in Path(path).read_text().splitlines():
            if not line.strip():
                continue
            d = json.loads(line)
            if d["prev"] != prev:
                return False
            if hashlib.sha256((prev + _dump(d["record"])).encode()).hexdigest() != d["hash"]:
                return False
            prev = d["hash"]
        return True


class EpisodeStore:
    def __init__(self, root: Path, run: str, episode: str):
        self.dirs = {a: Path(root) / a / run / episode for a in AREAS}
        for a, d in self.dirs.items():
            d.mkdir(parents=True, exist_ok=True)
            if a == "sealed":
                os.chmod(d, 0o700)
                os.chmod(d.parent, 0o700)
                os.chmod(d.parent.parent, 0o700)
        self.chains: dict[str, HashChain] = {}

    def path(self, area: str, name: str) -> Path:
        return self.dirs[area] / name

    def write_once(self, area: str, name: str, obj: Any):
        p = self.path(area, name)
        if p.exists():
            raise WriteOnceError(f"{p} already written")
        p.write_text(json.dumps(obj, default=_default, indent=1, sort_keys=True))
        if area == "sealed":
            os.chmod(p, 0o600)

    def append(self, area: str, name: str, record: dict) -> str:
        key = f"{area}/{name}"
        if key not in self.chains:
            self.chains[key] = HashChain(self.path(area, name))
        return self.chains[key].append(record)

    def append_many(self, area: str, name: str, records: Iterable[dict]):
        for r in records:
            self.append(area, name, r)


class RunStore:
    def __init__(self, root: str | Path, run: str):
        self.root = Path(root)
        self.run = run
        for a in AREAS:
            (self.root / a / run).mkdir(parents=True, exist_ok=True)
        os.chmod(self.root / "sealed", 0o700)

    def episode(self, episode_id: str) -> EpisodeStore:
        return EpisodeStore(self.root, self.run, episode_id)

    def episodes(self) -> list[str]:
        d = self.root / "grading" / self.run
        return sorted(p.name for p in d.iterdir() if (p / "result.json").exists()) if d.exists() else []

    def load(self, area: str, episode_id: str, name: str):
        p = self.root / area / self.run / episode_id / name
        if name.endswith(".jsonl"):
            return [json.loads(x)["record"] for x in p.read_text().splitlines() if x.strip()]
        return json.loads(p.read_text())
