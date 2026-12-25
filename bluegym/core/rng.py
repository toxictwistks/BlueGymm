"""Named random streams (functional spec A2, R5).

Every component draws from its own stream, derived from the episode seed by
name. Two rollouts of the same scenario therefore share the attacker's and the
people's randomness even when the agent acts differently: a decoy the agent
plants does not shift the draws that decide when a parent's video call happens.
"""
from __future__ import annotations

import hashlib
import random


def derive(seed: int, *names) -> int:
    h = hashlib.sha256(("bluegym|" + str(seed) + "|" + "|".join(map(str, names))).encode()).digest()
    return int.from_bytes(h[:8], "big")


class Streams:
    def __init__(self, seed: int, *prefix):
        self.seed = seed
        self.prefix = prefix
        self._s: dict[str, random.Random] = {}

    def __call__(self, name: str) -> random.Random:
        r = self._s.get(name)
        if r is None:
            r = self._s[name] = random.Random(derive(self.seed, *self.prefix, name))
        return r
