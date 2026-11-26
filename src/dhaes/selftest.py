"""Autoprueba con vectores de prueba oficiales (NIST / RFC). No requiere librerías externas."""
from .aes import AES
from .dh import MODP14, MODP15
from .gcm import AESGCM
from .hmac_hkdf import hmac_sha256, hkdf
from .primes import is_probable_prime
from .sha256 import sha256


def _chk(name, ok, results):
    print("  [%s] %s" % ("OK" if ok else "FALLO", name))
    results.append(ok)


def run():
    r = []
    print("Autoprueba de primitivas (vectores oficiales):")
    _chk("SHA-256('abc') FIPS 180-4",
         sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", r)
    _chk("SHA-256('') FIPS 180-4",
         sha256(b"").hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", r)
    _chk("HMAC-SHA256 RFC 4231 caso 1",
         hmac_sha256(b"\x0b" * 20, b"Hi There").hex() ==
         "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", r)
    okm = hkdf(bytes.fromhex("000102030405060708090a0b0c"), b"\x0b" * 22,
               bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    _chk("HKDF-SHA256 RFC 5869 caso 1",
         okm.hex() == "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", r)
    a = AES(bytes(range(32)))
    ct = a.encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"))
    _chk("AES-256 FIPS 197 apéndice C.3 (cifrar)", ct.hex() == "8ea2b7ca516745bfeafc49904b496089", r)
    _chk("AES-256 FIPS 197 apéndice C.3 (descifrar)",
         a.decrypt_block(ct).hex() == "00112233445566778899aabbccddeeff", r)
    key = bytes.fromhex("feffe9928665731c6d6a8f9467308308" * 2)
    iv = bytes.fromhex("cafebabefacedbaddecaf888")
    pt = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                       "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    out = AESGCM(key).encrypt(iv, pt, aad)
    _chk("AES-256-GCM McGrew-Viega caso 16 (cifrado + tag)", out[-16:].hex() == "76fc6ece0f4e1768cddf8853bb2d551b", r)
    _chk("AES-256-GCM descifrado", AESGCM(key).decrypt(iv, out, aad) == pt, r)
    _chk("MODP-2048 es primo seguro (Miller-Rabin)",
         is_probable_prime(MODP14.p, 10) and is_probable_prime(MODP14.q, 10), r)
    _chk("MODP-3072 es primo seguro (Miller-Rabin)",
         is_probable_prime(MODP15.p, 10) and is_probable_prime(MODP15.q, 10), r)
    x, X = MODP14.generate_keypair()
    y, Y = MODP14.generate_keypair()
    _chk("Diffie-Hellman: g^(xy) == g^(yx)", MODP14.shared_secret(x, Y) == MODP14.shared_secret(y, X), r)
    print("Resultado: %d/%d pruebas OK" % (sum(r), len(r)))
    return all(r)
