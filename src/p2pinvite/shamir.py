"""Shamir secret sharing over GF(p), p = 2^521 - 1 (a Mersenne prime).

Splits a 32-byte secret into n shares; any k reconstruct it, k-1 reveal nothing.
Shares are text: "p2pshare1:<k>:<x>:<y hex>". Reconstruction cannot detect a wrong or
tampered share by itself: callers must check the result (e.g. against the expected public key).
"""
import secrets

P = 2 ** 521 - 1
PREFIX = "p2pshare1"


class ShareError(Exception):
    pass


def split(secret: bytes, k: int, n: int) -> list:
    if len(secret) != 32:
        raise ShareError("secret must be 32 bytes")
    if not 2 <= k <= n <= 255:
        raise ShareError("need 2 <= k <= n <= 255")
    coeffs = [int.from_bytes(secret, "big")] + [secrets.randbelow(P) for _ in range(k - 1)]
    out = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):          # Horner
            y = (y * x + c) % P
        out.append(f"{PREFIX}:{k}:{x}:{y:x}")
    return out


def _parse(s: str):
    try:
        pre, k, x, y = s.split(":")
        if pre != PREFIX:
            raise ValueError
        k, x, y = int(k), int(x), int(y, 16)
        if not (2 <= k <= 255 and 1 <= x <= 255 and 0 <= y < P):
            raise ValueError
        return k, x, y
    except ValueError:
        raise ShareError("malformed share")


def combine(shares: list) -> bytes:
    parsed = [_parse(s) for s in shares]
    if not parsed:
        raise ShareError("no shares")
    k = parsed[0][0]
    if any(p[0] != k for p in parsed):
        raise ShareError("shares come from different splits")
    xs = [p[1] for p in parsed]
    if len(set(xs)) != len(xs):
        raise ShareError("duplicate share")
    if len(parsed) < k:
        raise ShareError(f"need {k} shares, got {len(parsed)}")
    pts = parsed[:k]
    secret = 0
    for i, (_, xi, yi) in enumerate(pts):   # Lagrange interpolation at x = 0
        num = den = 1
        for j, (_, xj, _) in enumerate(pts):
            if i != j:
                num = num * (-xj) % P
                den = den * (xi - xj) % P
        secret = (secret + yi * num * pow(den, -1, P)) % P
    if secret >= 1 << 256:
        raise ShareError("shares do not reconstruct a valid secret")
    return secret.to_bytes(32, "big")
