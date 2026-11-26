"""Pruebas de DH, protocolo, archivos híbridos y ataques."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dhaes import attacks, hybrid_file
from dhaes.dh import DHGroup, MODP14, MODP15, InvalidPublicKey
from dhaes.gcm import InvalidTag
from dhaes.primes import is_probable_prime
from dhaes.protocol import Handshake, HandshakeError, ReplayError, run_in_memory


def _formula_prime(k, shift, c):
    """p = 2^k - 2^(k-64) - 1 + 2^64 (floor(2^shift * pi) + c), pi por Machin con enteros."""
    guard = 64
    one = 1 << (shift + guard)

    def atan_inv(x):
        total = term = one // x
        n, sign = 3, -1
        while term:
            term //= x * x
            total += sign * (term // n)
            sign, n = -sign, n + 2
        return total
    pi = (16 * atan_inv(5) - 4 * atan_inv(239)) >> guard
    return (1 << k) - (1 << (k - 64)) - 1 + (1 << 64) * (pi + c)


class TestGroups(unittest.TestCase):
    def test_rfc3526_primes_match_formula_and_are_safe(self):
        self.assertEqual(MODP14.p, _formula_prime(2048, 1918, 124476))
        self.assertEqual(MODP15.p, _formula_prime(3072, 2942, 1690314))
        for G in (MODP14, MODP15):
            self.assertTrue(is_probable_prime(G.p, 8))
            self.assertTrue(is_probable_prime(G.q, 8))

    def test_generator_has_order_q(self):
        from dhaes.primes import modexp
        for G in (MODP14, MODP15):
            self.assertEqual(modexp(G.g, G.q, G.p), 1)
            self.assertNotEqual(modexp(G.g, 2, G.p), 1)

    def test_key_agreement(self):
        for G in (MODP14, MODP15):
            a, A = G.generate_keypair()
            b, B = G.generate_keypair()
            self.assertEqual(G.shared_secret(a, B), G.shared_secret(b, A))

    def test_custom_group(self):
        G = DHGroup.generate(64)
        a, A = G.generate_keypair()
        b, B = G.generate_keypair()
        self.assertEqual(G.shared_secret(a, B), G.shared_secret(b, A))

    def test_invalid_public_keys(self):
        G = MODP14
        from dhaes.primes import modexp
        nr = next(y for y in range(2, 100) if modexp(y, G.q, G.p) != 1)
        for bad in (0, 1, G.p - 1, G.p, G.p + 5, -3, nr):
            with self.assertRaises(InvalidPublicKey):
                G.validate_public(bad)


class TestProtocol(unittest.TestCase):
    def test_roundtrip_both_directions(self):
        c, s = run_in_memory()
        for i in range(5):
            m = os.urandom(i * 37)
            self.assertEqual(s.open(c.seal(m, b"meta"), b"meta"), m)
            self.assertEqual(c.open(s.seal(m)), m)

    def test_keys_differ_per_direction_and_session(self):
        c1, s1 = run_in_memory()
        c2, s2 = run_in_memory()
        self.assertNotEqual(c1._k[0], c2._k[0])
        self.assertNotEqual(c1._k[0], c1._k[1])

    def test_nonces_never_repeat(self):
        c, _ = run_in_memory()
        nonces = {c._nonce(c._iv_send, i) for i in range(5000)}
        self.assertEqual(len(nonces), 5000)

    def test_tamper_replay_reorder_reflection(self):
        c, s = run_in_memory()
        r0, r1 = c.seal(b"a"), c.seal(b"b")
        bad = bytearray(r0)
        bad[11] ^= 1
        with self.assertRaises(InvalidTag):
            s.open(bytes(bad))
        with self.assertRaises(ReplayError):
            s.open(r1)                       # reordenado (falta r0)
        self.assertEqual(s.open(r0), b"a")   # el fallo previo no avanzó el contador
        with self.assertRaises(ReplayError):
            s.open(r0)                       # replay
        self.assertEqual(s.open(r1), b"b")
        with self.assertRaises(ReplayError):
            c.open(r1)                       # reflexión

    def test_aad_binding(self):
        c, s = run_in_memory()
        rec = c.seal(b"x", b"contexto-A")
        with self.assertRaises(InvalidTag):
            s.open(rec, b"contexto-B")

    def test_handshake_rejects_bad_messages(self):
        s = Handshake("server")
        with self.assertRaises(HandshakeError):
            s.process_client_hello(b"basura" * 50)
        c = Handshake("client")
        ch = bytearray(c.client_hello())
        ch[5] = 99                            # grupo desconocido
        with self.assertRaises(HandshakeError):
            Handshake("server").process_client_hello(bytes(ch))

    def test_psk_match_and_mismatch(self):
        run_in_memory(psk_client=b"k", psk_server=b"k")
        with self.assertRaises(HandshakeError):
            run_in_memory(psk_client=b"k", psk_server=b"otra")
        with self.assertRaises(HandshakeError):
            run_in_memory(psk_client=b"k", psk_server=None)


def _j(path):
    with open(path) as f:
        return json.load(f)


class TestHybridFile(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            kp, pp = hybrid_file.keygen(os.path.join(d, "bob"))
            data = os.urandom(5000)
            blob = hybrid_file.encrypt_bytes(_j(pp), data)
            self.assertEqual(hybrid_file.decrypt_bytes(_j(kp), blob), data)
            bad = bytearray(blob)
            bad[-5] ^= 1
            with self.assertRaises(InvalidTag):
                hybrid_file.decrypt_bytes(_j(kp), bytes(bad))
            # otra clave privada no puede descifrar
            kp2, _ = hybrid_file.keygen(os.path.join(d, "eve"))
            with self.assertRaises(InvalidTag):
                hybrid_file.decrypt_bytes(_j(kp2), blob)

    def test_two_encryptions_differ(self):
        with tempfile.TemporaryDirectory() as d:
            _, pp = hybrid_file.keygen(os.path.join(d, "bob"))
            pub = _j(pp)
            self.assertNotEqual(hybrid_file.encrypt_bytes(pub, b"hola"), hybrid_file.encrypt_bytes(pub, b"hola"))


class TestAttacks(unittest.TestCase):
    def _quiet(self, fn):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            return fn()

    def test_all_attacks_behave_as_expected(self):
        for name, fn in attacks.ALL.items():
            self.assertTrue(self._quiet(fn), name)


if __name__ == "__main__":
    unittest.main()
