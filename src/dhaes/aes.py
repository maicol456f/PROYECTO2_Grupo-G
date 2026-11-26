"""AES (FIPS 197) implementado desde cero. Soporta claves de 128, 192 y 256 bits.

La S-box NO está copiada a mano: se calcula como el inverso multiplicativo en
GF(2^8) (polinomio irreducible x^8 + x^4 + x^3 + x + 1) seguido de la
transformación afín de FIPS 197 sec. 5.1.1.
"""


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    """Multiplicación en GF(2^8)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = _xtime(a)
        b >>= 1
    return r


def _build_sbox():
    # inverso: a^254 en GF(2^8) (a^255 = 1 para a != 0); inv(0) := 0
    def inv(a):
        if a == 0:
            return 0
        r, base, e = 1, a, 254
        while e:
            if e & 1:
                r = _gmul(r, base)
            base = _gmul(base, base)
            e >>= 1
        return r

    sbox = []
    for a in range(256):
        b = inv(a)
        s = b
        for i in range(1, 5):                      # b ^ rotl(b,1..4) ^ 0x63
            s ^= ((b << i) | (b >> (8 - i))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i

_MUL = {n: [_gmul(x, n) for x in range(256)] for n in (2, 3, 9, 11, 13, 14)}


class AES:
    """Cifrador de bloque AES. Bloques de 16 bytes."""

    def __init__(self, key: bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("la clave AES debe medir 16, 24 o 32 bytes")
        self.nk = len(key) // 4
        self.nr = self.nk + 6
        self.round_keys = self._expand(bytes(key))

    # ---- Expansión de clave (FIPS 197 sec. 5.2) ----
    def _expand(self, key):
        nk, nr = self.nk, self.nr
        w = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
        rcon = 1
        for i in range(nk, 4 * (nr + 1)):
            t = list(w[i - 1])
            if i % nk == 0:
                t = t[1:] + t[:1]
                t = [SBOX[b] for b in t]
                t[0] ^= rcon
                rcon = _xtime(rcon)
            elif nk > 6 and i % nk == 4:
                t = [SBOX[b] for b in t]
            w.append([a ^ b for a, b in zip(w[i - nk], t)])
        # round_keys[r] = 16 bytes (column-major, igual que el estado)
        return [sum((w[4 * r + c] for c in range(4)), []) for r in range(nr + 1)]

    # ---- Cifrado de un bloque ----
    def encrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("el bloque debe medir 16 bytes")
        rk = self.round_keys
        s = [b ^ k for b, k in zip(block, rk[0])]
        m2, m3 = _MUL[2], _MUL[3]
        for r in range(1, self.nr):
            # SubBytes + ShiftRows (fila r desplaza r columnas a la izquierda)
            t = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            # MixColumns + AddRoundKey
            k = rk[r]
            s = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = t[c:c + 4]
                s.append(m2[a0] ^ m3[a1] ^ a2 ^ a3 ^ k[c])
                s.append(a0 ^ m2[a1] ^ m3[a2] ^ a3 ^ k[c + 1])
                s.append(a0 ^ a1 ^ m2[a2] ^ m3[a3] ^ k[c + 2])
                s.append(m3[a0] ^ a1 ^ a2 ^ m2[a3] ^ k[c + 3])
        t = [SBOX[s[(i + 4 * (i % 4)) % 16]] for i in range(16)]
        return bytes(b ^ k for b, k in zip(t, rk[self.nr]))

    def decrypt_block(self, block: bytes) -> bytes:
        if len(block) != 16:
            raise ValueError("el bloque debe medir 16 bytes")
        rk = self.round_keys
        s = [b ^ k for b, k in zip(block, rk[self.nr])]
        m9, m11, m13, m14 = _MUL[9], _MUL[11], _MUL[13], _MUL[14]
        for r in range(self.nr - 1, 0, -1):
            # InvShiftRows + InvSubBytes
            t = [0] * 16
            for i in range(16):
                row = i % 4
                t[(i + 4 * row) % 16] = INV_SBOX[s[i]]
            # AddRoundKey + InvMixColumns
            k = rk[r]
            t = [a ^ b for a, b in zip(t, k)]
            s = []
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = t[c:c + 4]
                s.append(m14[a0] ^ m11[a1] ^ m13[a2] ^ m9[a3])
                s.append(m9[a0] ^ m14[a1] ^ m11[a2] ^ m13[a3])
                s.append(m13[a0] ^ m9[a1] ^ m14[a2] ^ m11[a3])
                s.append(m11[a0] ^ m13[a1] ^ m9[a2] ^ m14[a3])
        t = [0] * 16
        for i in range(16):
            t[(i + 4 * (i % 4)) % 16] = INV_SBOX[s[i]]
        return bytes(b ^ k for b, k in zip(t, rk[0]))
