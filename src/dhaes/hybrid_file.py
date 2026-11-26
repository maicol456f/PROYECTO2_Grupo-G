"""Cifrado híbrido de archivos: Diffie-Hellman efímero-estático + AES-256-GCM.

El destinatario publica una clave DH estática (y = g^x). El remitente genera un par
efímero (a, A = g^a), calcula Z = y^a, deriva con HKDF una clave AES-256 y un nonce
únicos para ese archivo, y cifra. Solo el destinatario (que conoce x) puede recalcular
Z = A^x y descifrar. Formato: "DHAF" | 0x01 | group_id | A | ciphertext | tag(16)
"""
import json
import os

from .dh import GROUPS, MODP14, InvalidPublicKey
from .gcm import AESGCM
from .hmac_hkdf import hkdf_extract, hkdf_expand
from .sha256 import sha256

MAGIC = b"DHAF"


def keygen(prefix: str, group=MODP14):
    x, y = group.generate_keypair()
    with open(prefix + ".key", "w") as f:
        json.dump({"group": group.group_id, "x": format(x, "x")}, f)
    try:
        os.chmod(prefix + ".key", 0o600)
    except OSError:
        pass
    with open(prefix + ".pub", "w") as f:
        json.dump({"group": group.group_id, "y": format(y, "x")}, f)
    return prefix + ".key", prefix + ".pub"


def _load(path):
    with open(path) as f:
        return json.load(f)


def _derive(group, z, a_bytes, y_bytes):
    prk = hkdf_extract(sha256(a_bytes + y_bytes), z)
    key = hkdf_expand(prk, b"dhaes file v1 key", 32)
    iv = hkdf_expand(prk, b"dhaes file v1 iv", 12)
    return key, iv


def encrypt_bytes(pub: dict, data: bytes) -> bytes:
    group = GROUPS[pub["group"]]
    y = int(pub["y"], 16)
    group.validate_public(y)
    a, A = group.generate_keypair()
    z = group.shared_secret(a, y)
    key, iv = _derive(group, z, group.encode_public(A), group.encode_public(y))
    header = MAGIC + bytes([1, group.group_id]) + group.encode_public(A)
    return header + AESGCM(key).encrypt(iv, data, header)


def decrypt_bytes(priv: dict, blob: bytes) -> bytes:
    if blob[:4] != MAGIC or blob[4] != 1:
        raise ValueError("formato de archivo no reconocido")
    group = GROUPS[blob[5]]
    if priv["group"] != group.group_id:
        raise ValueError("el archivo usa otro grupo DH")
    n = group.nbytes
    header, body = blob[:6 + n], blob[6 + n:]
    A = int.from_bytes(header[6:], "big")
    x = int(priv["x"], 16)
    y = pow_pub(group, x)
    z = group.shared_secret(x, A)
    key, iv = _derive(group, z, header[6:], group.encode_public(y))
    return AESGCM(key).decrypt(iv, body, header)


def pow_pub(group, x):
    from .primes import modexp
    return modexp(group.g, x, group.p)


def encrypt_file(pub_path, src, dst):
    with open(src, "rb") as f:
        data = f.read()
    blob = encrypt_bytes(_load(pub_path), data)
    with open(dst, "wb") as f:
        f.write(blob)
    return len(data), len(blob)


def decrypt_file(key_path, src, dst):
    with open(src, "rb") as f:
        blob = f.read()
    data = decrypt_bytes(_load(key_path), blob)
    with open(dst, "wb") as f:
        f.write(data)
    return len(blob), len(data)
