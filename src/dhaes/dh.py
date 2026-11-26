"""Diffie-Hellman sobre grupos modulares (campo finito Z_p*), desde cero.

Grupos estándar: MODP-2048 y MODP-3072 de RFC 3526 (primos seguros, g = 2).
Los primos fueron regenerados con la fórmula p = 2^k - 2^(k-64) - 1 + 2^64 *
(floor(2^(k-130) * pi) + c) y verificados con Miller-Rabin (p y (p-1)/2 primos)
en tests/test_primitives.py.

También se pueden generar grupos propios (DHGroup.generate) con primo seguro.
"""
import secrets

from .primes import gen_safe_prime, is_probable_prime, modexp

_P14 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)

_P15 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33"
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7"
    "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864"
    "D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2"
    "08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF", 16)


class InvalidPublicKey(ValueError):
    """La clave pública recibida no pertenece al subgrupo de orden q (posible ataque)."""


class DHGroup:
    def __init__(self, p: int, g: int, name: str = "custom", group_id: int = 0xFF):
        self.p, self.g, self.name, self.group_id = p, g, name, group_id
        self.q = (p - 1) // 2                      # orden del subgrupo (p es primo seguro)
        self.nbytes = (p.bit_length() + 7) // 8
        # tamaño del exponente privado: 256 bits para grupos grandes (≥ 2·nivel de seguridad)
        self.exp_bits = min(self.q.bit_length(), 256)

    # --- Generación de claves ---
    def generate_keypair(self):
        """Devuelve (x, y = g^x mod p) con x aleatorio de un CSPRNG del SO."""
        x = 2 + secrets.randbelow((1 << self.exp_bits) - 3)
        if x >= self.q:
            x = 2 + secrets.randbelow(self.q - 3)
        return x, modexp(self.g, x, self.p)

    # --- Validación de clave pública (NIST SP 800-56A, 5.6.2.3.1) ---
    def validate_public(self, y: int) -> None:
        if not (2 <= y <= self.p - 2):
            raise InvalidPublicKey("clave pública fuera de rango [2, p-2]")
        if modexp(y, self.q, self.p) != 1:
            raise InvalidPublicKey("la clave pública no está en el subgrupo de orden q")

    # --- Secreto compartido ---
    def shared_secret(self, x: int, peer_y: int) -> bytes:
        """Z = peer_y^x mod p, codificado en ancho fijo (big-endian, nbytes)."""
        self.validate_public(peer_y)
        z = modexp(peer_y, x, self.p)
        if z in (0, 1):
            raise InvalidPublicKey("secreto compartido degenerado")
        return z.to_bytes(self.nbytes, "big")

    def encode_public(self, y: int) -> bytes:
        return y.to_bytes(self.nbytes, "big")

    # --- Fábricas ---
    @classmethod
    def generate(cls, bits: int, progress=None):
        """Grupo propio con primo seguro de `bits` bits (solo para demos/ataques de juguete)."""
        p = gen_safe_prime(bits, progress)
        g = 2 if modexp(2, (p - 1) // 2, p) == 1 else 4   # 4 = 2^2 siempre es residuo cuadrático
        return cls(p, g, "custom-%d" % bits)

    def __repr__(self):
        return "<DHGroup %s %d bits>" % (self.name, self.p.bit_length())


MODP14 = DHGroup(_P14, 2, "modp2048", 14)
MODP15 = DHGroup(_P15, 2, "modp3072", 15)
GROUPS = {14: MODP14, 15: MODP15}
