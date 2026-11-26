"""SHA-256 implementado desde cero (FIPS 180-4).

Solo se usan operaciones de enteros de Python. No se importa hashlib.
"""
import struct

_MASK = 0xFFFFFFFF


def _primes(n):
    """Primeros n primos (se usan para derivar las constantes K y H0)."""
    out, c = [], 2
    while len(out) < n:
        if all(c % p for p in out if p * p <= c):
            out.append(c)
        c += 1
    return out


def _frac_root_bits(p, root):
    """Primeros 32 bits de la parte fraccionaria de p**(1/root) (aritmética entera exacta)."""
    target = p << (32 * root)
    lo, hi = 0, 1 << 40
    while lo < hi:
        mid = (lo + hi + 1) >> 1
        if mid ** root <= target:
            lo = mid
        else:
            hi = mid - 1
    return lo & _MASK


# Constantes de FIPS 180-4 derivadas matemáticamente (no copiadas a mano):
_P = _primes(64)
H0 = tuple(_frac_root_bits(p, 2) for p in _P[:8])   # raíces cuadradas de los 8 primeros primos
K = tuple(_frac_root_bits(p, 3) for p in _P)        # raíces cúbicas de los 64 primeros primos


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & _MASK


def _compress(state, block):
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _MASK
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ (~e & _MASK & g)
        t1 = (h + S1 + ch + K[i] + w[i]) & _MASK
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & _MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & _MASK, c, b, a, (t1 + t2) & _MASK
    return tuple((x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h)))


def sha256(data: bytes) -> bytes:
    """Devuelve el digest de 32 bytes de `data`."""
    data = bytes(data)
    bitlen = len(data) * 8
    data += b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack(">Q", bitlen)
    state = H0
    for i in range(0, len(data), 64):
        state = _compress(state, data[i:i + 64])
    return struct.pack(">8I", *state)


BLOCK_SIZE = 64
DIGEST_SIZE = 32
