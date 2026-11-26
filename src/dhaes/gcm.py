"""AES-GCM (NIST SP 800-38D) desde cero: cifrado autenticado con datos asociados (AEAD).

GCM = CTR para confidencialidad + GHASH (multiplicación en GF(2^128)) para integridad.
Solo se admite IV de 96 bits (la longitud recomendada por SP 800-38D).
"""
import struct

from .aes import AES
from .hmac_hkdf import ct_equal

_R = 0xE1 << 120  # polinomio reductor x^128 + x^7 + x^2 + x + 1 en representación GCM (bit-reflejada)


class InvalidTag(Exception):
    """La etiqueta de autenticación no coincide: mensaje alterado o clave/nonce incorrectos."""


class _GHash:
    """GHASH_H con tablas por byte: la multiplicación por H es lineal sobre GF(2)."""

    def __init__(self, h_block: bytes):
        h = int.from_bytes(h_block, "big")
        v = [0] * 128                 # v[j] = H * x^j
        v[0] = h
        for j in range(1, 128):
            prev = v[j - 1]
            v[j] = (prev >> 1) ^ _R if prev & 1 else prev >> 1
        self.tables = []
        for b in range(16):
            t = [0] * 256
            for val in range(1, 256):
                low = val & -val                    # bit más bajo de val
                k = 7 - (low.bit_length() - 1)      # posición MSB-first dentro del byte
                t[val] = t[val & (val - 1)] ^ v[8 * b + k]
            self.tables.append(t)

    def mul(self, x: int) -> int:
        z, tabs = 0, self.tables
        for b in range(16):
            z ^= tabs[b][(x >> (120 - 8 * b)) & 0xFF]
        return z

    def digest(self, aad: bytes, ct: bytes) -> int:
        y = 0
        for data in (aad, ct):
            for i in range(0, len(data), 16):
                blk = data[i:i + 16].ljust(16, b"\x00")
                y = self.mul(y ^ int.from_bytes(blk, "big"))
        lens = (len(aad) * 8 << 64) | (len(ct) * 8)
        return self.mul(y ^ lens)


class AESGCM:
    TAG_SIZE = 16
    IV_SIZE = 12

    def __init__(self, key: bytes):
        self._aes = AES(key)
        self._ghash = _GHash(self._aes.encrypt_block(b"\x00" * 16))

    def _ctr(self, j0: bytes, data: bytes) -> bytes:
        """GCTR con contador de 32 bits que empieza en inc32(J0)."""
        prefix = j0[:12]
        ctr = int.from_bytes(j0[12:], "big")
        out = bytearray()
        for i in range(0, len(data), 16):
            ctr = (ctr + 1) & 0xFFFFFFFF
            ks = self._aes.encrypt_block(prefix + struct.pack(">I", ctr))
            chunk = data[i:i + 16]
            out += bytes(a ^ b for a, b in zip(chunk, ks))
        return bytes(out)

    def _tag(self, j0: bytes, aad: bytes, ct: bytes) -> bytes:
        s = self._ghash.digest(aad, ct).to_bytes(16, "big")
        ek = self._aes.encrypt_block(j0)
        return bytes(a ^ b for a, b in zip(s, ek))

    @staticmethod
    def _j0(iv: bytes) -> bytes:
        if len(iv) != 12:
            raise ValueError("el IV/nonce debe medir exactamente 12 bytes (96 bits)")
        return iv + b"\x00\x00\x00\x01"

    def encrypt(self, iv: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
        """Devuelve ciphertext || tag (16 bytes)."""
        j0 = self._j0(iv)
        ct = self._ctr(j0, plaintext)
        return ct + self._tag(j0, aad, ct)

    def decrypt(self, iv: bytes, data: bytes, aad: bytes = b"") -> bytes:
        """Verifica la etiqueta ANTES de descifrar. Lanza InvalidTag si falla."""
        if len(data) < self.TAG_SIZE:
            raise InvalidTag("datos demasiado cortos")
        ct, tag = data[:-self.TAG_SIZE], data[-self.TAG_SIZE:]
        j0 = self._j0(iv)
        if not ct_equal(tag, self._tag(j0, aad, ct)):
            raise InvalidTag("etiqueta GCM inválida")
        return self._ctr(j0, ct)
