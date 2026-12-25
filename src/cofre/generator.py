"""Gerador de senhas com `secrets` (CSPRNG)."""
from __future__ import annotations

import secrets

CLASSES = {
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "digits": "0123456789",
    "symbols": "!@#$%^&*()-_=+[]{};:,.?/",
}
MIN_LENGTH = 12
MAX_LENGTH = 128


class GeneratorError(ValueError):
    pass


def generate(length: int = 20, classes: set[str] | None = None) -> str:
    chosen = set(classes) if classes else set(CLASSES)
    unknown = chosen - set(CLASSES)
    if unknown or not chosen:
        raise GeneratorError("classes inválidas")
    if not isinstance(length, int) or not MIN_LENGTH <= length <= MAX_LENGTH:
        raise GeneratorError(f"comprimento deve estar entre {MIN_LENGTH} e {MAX_LENGTH}")
    pool = "".join(CLASSES[c] for c in sorted(chosen))
    chars = [secrets.choice(CLASSES[c]) for c in sorted(chosen)]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)
