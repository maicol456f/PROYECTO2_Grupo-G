"""Pruebas de primitivas: vectores oficiales + comparación cruzada con referencias independientes."""
import hashlib
import hmac as std_hmac
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dhaes.aes import AES, SBOX
from dhaes.gcm import AESGCM, InvalidTag
from dhaes.hmac_hkdf import hmac_sha256, hkdf, ct_equal
from dhaes.primes import modexp, modinv, is_probable_prime, gen_safe_prime
from dhaes.sha256 import sha256

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as RefGCM
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    HAVE_REF = True
except Exception:  # pragma: no cover
    HAVE_REF = False


class TestSHA256(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(sha256(b"abc").hex(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(sha256(b"").hex(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.assertEqual(sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq").hex(),
                         "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")

    def test_random_against_hashlib(self):
        for n in list(range(0, 140)) + [255, 256, 1000, 4097]:
            d = os.urandom(n)
            self.assertEqual(sha256(d), hashlib.sha256(d).digest(), n)


class TestHMACHKDF(unittest.TestCase):
    def test_rfc4231_case1(self):
        self.assertEqual(hmac_sha256(b"\x0b" * 20, b"Hi There").hex(),
                         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")

    def test_hmac_random(self):
        for kl in (0, 1, 32, 64, 65, 200):
            k, m = os.urandom(kl), os.urandom(123)
            self.assertEqual(hmac_sha256(k, m), std_hmac.new(k, m, "sha256").digest())

    def test_hkdf_rfc5869_cases(self):
        okm = hkdf(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22, bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
        self.assertEqual(okm.hex(), "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
        # caso 3: sin sal ni info
        okm3 = hkdf(b"", b"\x0b" * 22, b"", 42)
        self.assertEqual(okm3.hex(), "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

    def test_ct_equal(self):
        self.assertTrue(ct_equal(b"abc", b"abc"))
        self.assertFalse(ct_equal(b"abc", b"abd"))
        self.assertFalse(ct_equal(b"abc", b"ab"))


class TestAES(unittest.TestCase):
    def test_sbox_computed(self):
        self.assertEqual(SBOX[0x00], 0x63)
        self.assertEqual(SBOX[0x53], 0xED)
        self.assertEqual(len(set(SBOX)), 256)

    def test_fips197_all_key_sizes(self):
        pt = bytes.fromhex("00112233445566778899aabbccddeeff")
        exp = {16: "69c4e0d86a7b0430d8cdb78070b4c55a", 24: "dda97ca4864cdfe06eaf70a0ec0d7191",
               32: "8ea2b7ca516745bfeafc49904b496089"}
        for kl, e in exp.items():
            a = AES(bytes(range(kl)))
            ct = a.encrypt_block(pt)
            self.assertEqual(ct.hex(), e)
            self.assertEqual(a.decrypt_block(ct), pt)

    @unittest.skipUnless(HAVE_REF, "cryptography no instalada")
    def test_against_reference(self):
        for kl in (16, 24, 32):
            for _ in range(20):
                k, b = os.urandom(kl), os.urandom(16)
                ref = Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)
                self.assertEqual(AES(k).encrypt_block(b), ref)


class TestGCM(unittest.TestCase):
    K = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2)
    IV = bytes.fromhex("cafebabefacedbaddecaf888")
    P = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    A = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")

    def test_nist_vector(self):
        out = AESGCM(self.K).encrypt(self.IV, self.P, self.A)
        self.assertEqual(out[:16].hex(), "522dc1f099567d07f47f37a32a84427d")
        self.assertEqual(out[-16:].hex(), "76fc6ece0f4e1768cddf8853bb2d551b")
        self.assertEqual(AESGCM(self.K).decrypt(self.IV, out, self.A), self.P)

    def test_empty_vector_aes256(self):
        # McGrew-Viega caso 13: clave 0^256, IV 0^96, sin datos
        out = AESGCM(bytes(32)).encrypt(bytes(12), b"")
        self.assertEqual(out.hex(), "530f8afbc74536b9a963b4f1c4cb738b")

    def test_tamper_everywhere(self):
        g = AESGCM(self.K)
        data = g.encrypt(self.IV, self.P, self.A)
        for i in range(0, len(data), 7):
            bad = bytearray(data)
            bad[i] ^= 0x04
            with self.assertRaises(InvalidTag):
                g.decrypt(self.IV, bytes(bad), self.A)
        with self.assertRaises(InvalidTag):
            g.decrypt(self.IV, data, self.A + b"x")       # AAD distinto
        with self.assertRaises(InvalidTag):
            g.decrypt(bytes(12), data, self.A)            # nonce distinto

    def test_bad_iv_len(self):
        with self.assertRaises(ValueError):
            AESGCM(self.K).encrypt(b"short", b"x")

    @unittest.skipUnless(HAVE_REF, "cryptography no instalada")
    def test_against_reference(self):
        for n in (0, 1, 15, 16, 17, 64, 333):
            for al in (0, 1, 16, 40):
                k, iv, p, a = os.urandom(32), os.urandom(12), os.urandom(n), os.urandom(al)
                self.assertEqual(AESGCM(k).encrypt(iv, p, a), RefGCM(k).encrypt(iv, p, a))


class TestPrimes(unittest.TestCase):
    def test_modexp_modinv(self):
        for _ in range(200):
            m = int.from_bytes(os.urandom(32), "big") | 1
            b, e = int.from_bytes(os.urandom(32), "big"), int.from_bytes(os.urandom(16), "big")
            self.assertEqual(modexp(b, e, m), pow(b, e, m))
        self.assertEqual((modinv(7, 40) * 7) % 40, 1)
        with self.assertRaises(ValueError):
            modinv(6, 40)

    def test_miller_rabin(self):
        primes = [2, 3, 5, 97, 7919, 2 ** 61 - 1, 2 ** 127 - 1]
        carmichael = [561, 1105, 1729, 2465, 2821, 6601, 8911, 41041, 825265]
        for p in primes:
            self.assertTrue(is_probable_prime(p), p)
        for c in carmichael + [1, 0, 91, 2 ** 61 + 1]:
            self.assertFalse(is_probable_prime(c), c)

    def test_safe_prime_generation(self):
        p = gen_safe_prime(64)
        self.assertEqual(p.bit_length(), 64)
        self.assertTrue(is_probable_prime(p) and is_probable_prime((p - 1) // 2))


if __name__ == "__main__":
    unittest.main()
