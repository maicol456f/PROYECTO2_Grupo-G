"""Aritmética modular y generación de primos desde cero.

 - modexp: exponenciación modular por cuadrados repetidos (square-and-multiply)
 - modinv: inverso modular con Euclides extendido
 - is_probable_prime: Miller-Rabin con bases aleatorias
 - gen_safe_prime: primo seguro p = 2q + 1 (q primo) por criba + Miller-Rabin
"""
import secrets

_SMALL = []


def _init_small(limit=2000):
    sieve = bytearray([1]) * (limit + 1)
    sieve[0:2] = b"\x00\x00"
    for i in range(2, int(limit ** 0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    _SMALL.extend(i for i, v in enumerate(sieve) if v)


_init_small()


def modexp(base: int, exp: int, mod: int) -> int:
    """base**exp mod mod (cuadrados repetidos, de izquierda a derecha)."""
    if mod == 1:
        return 0
    if exp < 0:
        base, exp = modinv(base, mod), -exp
    result, base = 1, base % mod
    for bit in bin(exp)[2:]:
        result = (result * result) % mod
        if bit == "1":
            result = (result * base) % mod
    return result


def egcd(a: int, b: int):
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def modinv(a: int, m: int) -> int:
    g, x, _ = egcd(a % m, m)
    if g != 1:
        raise ValueError("no existe inverso modular")
    return x % m


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin. Probabilidad de error <= 4^-rounds para compuestos."""
    if n < 2:
        return False
    for p in _SMALL[:50]:
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        a = 2 + secrets.randbelow(n - 3)
        x = modexp(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def gen_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(c):
            return c


def gen_safe_prime(bits: int, progress=None) -> int:
    """Primo seguro de `bits` bits: p = 2q+1 con p y q primos.

    Se criba q y p contra primos pequeños; solo los candidatos supervivientes
    pasan a Miller-Rabin (primero pocas rondas, luego las 40 completas).
    """
    tries = 0
    while True:
        tries += 1
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        p = 2 * q + 1
        if any(q % sp == 0 or p % sp == 0 for sp in _SMALL):
            continue
        if progress and tries % 2000 == 0:
            progress(tries)
        if is_probable_prime(q, 4) and is_probable_prime(p, 4):
            if is_probable_prime(q, 40) and is_probable_prime(p, 40):
                return p
