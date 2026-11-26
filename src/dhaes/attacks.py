"""Ataques en vivo contra el sistema (para la defensa oral).

Cada función imprime lo que ocurre y devuelve True si el sistema se comportó como
se espera (el ataque fue DETECTADO/BLOQUEADO), salvo las dos demostraciones
educativas que muestran cuándo el ataque SÍ funciona (MITM sin PSK, DH de 40 bits,
reutilización de nonce) para justificar las contramedidas.
"""
import math
import time

from .dh import DHGroup, MODP14, InvalidPublicKey
from .gcm import AESGCM, InvalidTag
from .primes import modexp
from .protocol import Handshake, HandshakeError, ReplayError, run_in_memory, MAGIC, T_CLIENT_HELLO


def _p(msg=""):
    print(msg, flush=True)


def attack_tamper():
    _p("[ATAQUE 1] Manipulación del texto cifrado / etiqueta (integridad)")
    c, s = run_in_memory()
    rec = c.seal(b"Transferir 100 Bs a Maria")
    _p("  registro original  : %s..." % rec.hex()[:48])
    bad = bytearray(rec)
    bad[12] ^= 0x01                      # 1 solo bit alterado en el ciphertext
    _p("  registro alterado  : %s...  (1 bit cambiado)" % bytes(bad).hex()[:48])
    try:
        s.open(bytes(bad))
        _p("  -> ACEPTADO (¡FALLO DE SEGURIDAD!)")
        return False
    except InvalidTag as e:
        _p("  -> RECHAZADO: %s" % e)
    bad2 = bytearray(rec)
    bad2[-1] ^= 0x80                     # alterar la etiqueta
    try:
        s.open(bytes(bad2))
        return False
    except InvalidTag:
        _p("  -> RECHAZADO también al alterar la etiqueta")
    _p("  registro legítimo  : %r" % s.open(rec))
    return True


def attack_replay():
    _p("[ATAQUE 2] Repetición (replay), reordenamiento y reflexión")
    c, s = run_in_memory()
    r0, r1 = c.seal(b"mensaje 0"), c.seal(b"mensaje 1")
    ok = True
    _p("  servidor acepta r0: %r" % s.open(r0))
    try:
        s.open(r0)
        _p("  replay de r0 -> ACEPTADO (¡FALLO!)")
        ok = False
    except ReplayError as e:
        _p("  replay de r0 -> RECHAZADO: %s" % e)
    c2, s2 = run_in_memory()
    a, b = c2.seal(b"A"), c2.seal(b"B")
    try:
        s2.open(b)
        _p("  reordenar (B antes que A) -> ACEPTADO (¡FALLO!)")
        ok = False
    except ReplayError as e:
        _p("  reordenar (B antes que A) -> RECHAZADO: %s" % e)
    try:
        c.open(r1)
        _p("  reflexión (devolver al cliente su propio registro) -> ACEPTADO (¡FALLO!)")
        ok = False
    except (ReplayError, InvalidTag) as e:
        _p("  reflexión -> RECHAZADO: %s" % e)
    return ok


def attack_invalid_pubkey():
    _p("[ATAQUE 3] Claves públicas inválidas / subgrupo pequeño")
    ok = True
    G = MODP14
    nr = next(y for y in range(2, 100) if modexp(y, G.q, G.p) != 1)   # no-residuo cuadrático
    candidates = [("A = 0", 0), ("A = 1", 1), ("A = p-1 (orden 2)", G.p - 1), ("A = p", G.p),
                  ("A = %d (fuera del subgrupo de orden q)" % nr, nr)]
    for name, A in candidates:
        s = Handshake("server")
        ch = (MAGIC + bytes([T_CLIENT_HELLO, G.group_id]) + b"\x00" * 32 + A.to_bytes(G.nbytes, "big"))
        try:
            s.process_client_hello(ch)
            _p("  %-38s -> ACEPTADA (¡FALLO!)" % name)
            ok = False
        except HandshakeError as e:
            _p("  %-38s -> RECHAZADA" % name)
    return ok


class _Mallory:
    """Atacante activo entre cliente y servidor: hace dos handshakes DH independientes."""

    def __init__(self):
        self.to_server = Handshake("client")      # se hace pasar por el cliente ante el servidor
        self.to_client = Handshake("server")      # se hace pasar por el servidor ante el cliente


def attack_mitm(psk=None):
    tag = "con PSK" if psk else "SIN PSK"
    _p("[ATAQUE 4] Hombre en el medio (MITM) sobre DH - %s" % tag)
    alice = Handshake("client", psk=psk)
    bob = Handshake("server", psk=psk)
    m = _Mallory()
    ch_a = alice.client_hello()                       # Alice -> (Mallory)
    sh_m = m.to_client.process_client_hello(ch_a)     # Mallory responde a Alice como "servidor"
    ch_m = m.to_server.client_hello()                 # Mallory -> Bob como "cliente"
    sh_b = bob.process_client_hello(ch_m)             # Bob responde a Mallory
    alice.process_server_hello(sh_m)
    m.to_server.process_server_hello(sh_b)
    try:
        # Finished de Alice llega a Mallory; Mallory construye Finished propios para cada lado.
        m.to_client.verify_finished(alice.finished())
        bob.verify_finished(m.to_server.finished())
        alice.verify_finished(m.to_client.finished())
    except HandshakeError as e:
        _p("  -> MITM DETECTADO en el Finished: %s" % e)
        return psk is not None
    ca, sb = alice.session(), bob.session()
    # Mallory descifra y reenvía
    rec = ca.seal(b"clave del banco: 1234")
    leaked = m.to_client.session().open(rec)
    _p("  Mallory leyó el mensaje de Alice: %r" % leaked)
    _p("  -> el MITM TUVO ÉXITO: DH sin autenticación no protege contra atacantes activos")
    return psk is None   # éxito 'esperado' solo cuando no hay PSK


def attack_dlog(bits=40):
    _p("[ATAQUE 5] Logaritmo discreto en un grupo DH pequeño (%d bits) con Baby-step Giant-step" % bits)
    G = DHGroup.generate(bits)
    a, A = G.generate_keypair()
    b, B = G.generate_keypair()
    z_real = G.shared_secret(a, B)
    _p("  p = %d (%d bits); clave pública de Alice A = %d" % (G.p, G.p.bit_length(), A))
    t0 = time.time()
    m = math.isqrt(G.q) + 1
    table = {}
    cur = 1
    for j in range(m):
        table.setdefault(cur, j)
        cur = (cur * G.g) % G.p
    factor = modexp(G.g, -m, G.p)
    gamma, x_found = A, None
    for i in range(m + 1):
        if gamma in table:
            x_found = i * m + table[gamma]
            break
        gamma = (gamma * factor) % G.p
    dt = time.time() - t0
    z_atk = G.shared_secret(x_found, B)
    _p("  exponente privado recuperado: x = %d (real: %d) en %.2f s (~2^%.0f operaciones)"
       % (x_found, a, dt, math.log2(2 * m)))
    _p("  secreto compartido del atacante == secreto real: %s" % (z_atk == z_real))
    q2048 = MODP14.q.bit_length()
    _p("  Para MODP-2048 el mismo ataque costaría ~2^%d operaciones (inviable)." % (q2048 // 2))
    return z_atk == z_real


def attack_nonce_reuse():
    _p("[ATAQUE 6] Reutilización de nonce en AES-GCM (por eso el nonce = IV XOR seq)")
    key, iv = bytes(range(32)), bytes(12)
    g = AESGCM(key)
    p1, p2 = b"ATAQUE AL AMANECER!!", b"retirada hacia el sur"
    c1, c2 = g.encrypt(iv, p1)[:-16], g.encrypt(iv, p2)[:-16]
    x = bytes(a ^ b for a, b in zip(c1, c2))
    _p("  C1 xor C2           = %s" % x.hex())
    _p("  P1 xor P2 (verdad)  = %s" % bytes(a ^ b for a, b in zip(p1, p2)).hex())
    _p("  -> iguales: con el mismo (clave, nonce) el atacante obtiene P1 xor P2 sin la clave")
    return x == bytes(a ^ b for a, b in zip(p1, p2))


ALL = {
    "tamper": attack_tamper,
    "replay": attack_replay,
    "invalid-key": attack_invalid_pubkey,
    "mitm": lambda: attack_mitm(None),
    "mitm-psk": lambda: attack_mitm(b"clave-precompartida-de-alta-entropia"),
    "dlog": attack_dlog,
    "nonce-reuse": attack_nonce_reuse,
}


def run_all():
    results = {}
    for name, fn in ALL.items():
        _p("=" * 72)
        results[name] = bool(fn())
    _p("=" * 72)
    _p("RESUMEN: " + ", ".join("%s=%s" % (k, "OK" if v else "FALLO") for k, v in results.items()))
    return all(results.values())
