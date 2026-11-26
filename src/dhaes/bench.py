"""Evaluación de rendimiento: DH, Miller-Rabin/primos seguros, SHA-256 y AES-256-GCM.

pow() integrado y la librería `cryptography` se usan SOLO como referencia de
comparación (línea base); la lógica del sistema no depende de ellos.
"""
import json
import os
import time

from .dh import MODP14, MODP15, DHGroup
from .gcm import AESGCM
from .primes import gen_safe_prime, is_probable_prime, modexp
from .protocol import Handshake
from .sha256 import sha256


def _time(fn, repeat=1):
    t = time.perf_counter()
    for _ in range(repeat):
        fn()
    return (time.perf_counter() - t) / repeat


def bench_dh(repeat=5):
    out = {}
    for G in (MODP14, MODP15):
        x, y = G.generate_keypair()
        t_gen = _time(G.generate_keypair, repeat)
        t_shared = _time(lambda: G.shared_secret(x, y), repeat)
        t_pow_own = _time(lambda: modexp(G.g, x, G.p), repeat)
        t_pow_py = _time(lambda: pow(G.g, x, G.p), repeat)

        def full():
            c, s = Handshake("client", G), Handshake("server")
            sh = s.process_client_hello(c.client_hello())
            c.process_server_hello(sh)
            s.verify_finished(c.finished())
            c.verify_finished(s.finished())
        t_hs = _time(full, max(1, repeat // 2))
        out[G.name] = {"keygen_ms": t_gen * 1e3, "shared_ms": t_shared * 1e3,
                       "modexp_own_ms": t_pow_own * 1e3, "pow_builtin_ms": t_pow_py * 1e3,
                       "handshake_total_ms": t_hs * 1e3}
    return out


def bench_primes(sizes=(128, 256, 512), samples=3):
    out = {}
    for bits in sizes:
        ts = []
        for _ in range(samples):
            t = time.perf_counter()
            p = gen_safe_prime(bits)
            ts.append(time.perf_counter() - t)
            assert is_probable_prime(p) and is_probable_prime((p - 1) // 2)
        out[str(bits)] = {"avg_s": sum(ts) / len(ts), "min_s": min(ts), "max_s": max(ts)}
    return out


def bench_symmetric(sizes=(1024, 16384, 65536)):
    try:    # la librería de referencia es OPCIONAL: sin ella solo se omite la columna de comparación
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM as RefGCM
    except ImportError:
        RefGCM = None
    key, iv = os.urandom(32), os.urandom(12)
    ours, ref = AESGCM(key), (RefGCM(key) if RefGCM else None)
    out = {}
    for n in sizes:
        data = os.urandom(n)
        t_ours = _time(lambda: ours.encrypt(iv, data, b"hdr"), 2)
        t_ref = _time(lambda: ref.encrypt(iv, data, b"hdr"), 200) if ref else None
        t_sha = _time(lambda: sha256(data), 2)
        out[str(n)] = {"gcm_ours_ms": t_ours * 1e3, "gcm_ours_KBps": n / 1024 / t_ours,
                       "gcm_ref_ms": t_ref * 1e3 if t_ref else None, "sha256_ms": t_sha * 1e3,
                       "sha256_KBps": n / 1024 / t_sha}
    return out


def run(quick=False):
    res = {"dh": bench_dh(3 if quick else 8),
           "primes": bench_primes((128, 192) if quick else (128, 256, 512), 2 if quick else 3),
           "symmetric": bench_symmetric((1024, 16384) if quick else (1024, 16384, 65536))}
    return res


def main(quick=False, out_path=None):
    res = run(quick)
    print("== Diffie-Hellman (ms) ==")
    for g, r in res["dh"].items():
        print("  %-9s keygen=%.1f  secreto=%.1f  modexp(propio)=%.1f  pow(builtin)=%.1f  handshake=%.1f"
              % (g, r["keygen_ms"], r["shared_ms"], r["modexp_own_ms"], r["pow_builtin_ms"], r["handshake_total_ms"]))
    print("== Generación de primo seguro (s, promedio) ==")
    for b, r in res["primes"].items():
        print("  %4s bits: %.2f s  (min %.2f, max %.2f)" % (b, r["avg_s"], r["min_s"], r["max_s"]))
    print("== AES-256-GCM y SHA-256 ==")
    for n, r in res["symmetric"].items():
        ref = "%.3f ms" % r["gcm_ref_ms"] if r["gcm_ref_ms"] is not None else "n/d (librería de referencia no instalada)"
        print("  %6s B: GCM propio %.1f ms (%.0f KB/s) | ref %s | SHA-256 propio %.1f ms (%.0f KB/s)"
              % (n, r["gcm_ours_ms"], r["gcm_ours_KBps"], ref, r["sha256_ms"], r["sha256_KBps"]))
    if out_path:
        with open(out_path, "w") as f:
            json.dump(res, f, indent=2)
    return res
