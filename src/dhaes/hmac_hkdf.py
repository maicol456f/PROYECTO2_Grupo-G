"""HMAC-SHA256 (RFC 2104) y HKDF (RFC 5869) sobre nuestro SHA-256."""
from .sha256 import sha256, BLOCK_SIZE, DIGEST_SIZE


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    if len(key) > BLOCK_SIZE:
        key = sha256(key)
    key = key.ljust(BLOCK_SIZE, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5C for b in key)
    return sha256(opad + sha256(ipad + msg))


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    if not salt:
        salt = b"\x00" * DIGEST_SIZE
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    if length > 255 * DIGEST_SIZE:
        raise ValueError("HKDF: longitud solicitada demasiado grande")
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac_sha256(prk, t + info + bytes([i]))
        okm += t
        i += 1
    return okm[:length]


def hkdf(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def ct_equal(a: bytes, b: bytes) -> bool:
    """Comparación sin cortocircuito: acumula XOR de todos los bytes."""
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0
