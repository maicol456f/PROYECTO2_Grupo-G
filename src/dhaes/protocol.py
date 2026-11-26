"""Protocolo híbrido: Diffie-Hellman (acuerdo de clave) + AES-256-GCM (canal seguro).

Mensajes del handshake (todos con prefijo MAGIC):
  ClientHello : MAGIC | 0x01 | group_id | nonce_c (32) | A  (nbytes del grupo)
  ServerHello : MAGIC | 0x02 | group_id | nonce_s (32) | B
  Finished    : MAGIC | 0x03 | MAC (32)

Derivación de claves (HKDF-SHA256, RFC 5869):
  th   = SHA256(ClientHello || ServerHello)          (hash de transcripción)
  PRK  = HKDF-Extract(salt = th, IKM = Z)            (Z = g^(ab) mod p, ancho fijo)
  k_c2s, k_s2c = HKDF-Expand(PRK, "...key", 32)      (claves AES-256 por dirección)
  iv_c2s, iv_s2c = HKDF-Expand(PRK, "...iv", 12)     (IV base por dirección)
  k_conf = HKDF-Expand(PRK, "...confirm", 32)        (confirmación de clave)

Finished = HMAC(k_auth, th || etiqueta_del_rol), donde k_auth = k_conf, o
HMAC(PSK, k_conf) si ambos lados comparten una clave pre-compartida (autentica el
handshake y bloquea el ataque man-in-the-middle).

Canal (Session): cada registro = 0x01 | dirección | seq (8 B) | ciphertext | tag (16 B)
  nonce = iv_base XOR seq   (nunca se repite: seq estrictamente creciente)
  AAD   = cabecera (versión, dirección, seq) || AAD de la aplicación
"""
import secrets
import struct

from .dh import DHGroup, GROUPS, MODP14, InvalidPublicKey
from .gcm import AESGCM, InvalidTag
from .hmac_hkdf import hkdf_extract, hkdf_expand, hmac_sha256, ct_equal
from .sha256 import sha256

MAGIC = b"DHA1"
T_CLIENT_HELLO, T_SERVER_HELLO, T_FINISHED = 1, 2, 3
C2S, S2C = 0, 1
MAX_SEQ = (1 << 32) - 1          # límite de registros por clave (rotar sesión antes)


class HandshakeError(Exception):
    pass


class ReplayError(Exception):
    """Registro repetido, reordenado o con dirección incorrecta."""


def wipe(buf: bytearray) -> None:
    """Sobrescribe un bytearray con ceros (mejor esfuerzo; Python no garantiza no copiar)."""
    for i in range(len(buf)):
        buf[i] = 0


class Session:
    """Canal autenticado y cifrado (AEAD) bidireccional."""

    def __init__(self, role, k_send, k_recv, iv_send, iv_recv):
        self.role = role
        self._dir_send = C2S if role == "client" else S2C
        self._dir_recv = S2C if role == "client" else C2S
        self._k = (bytearray(k_send), bytearray(k_recv))
        self._iv_send, self._iv_recv = bytes(iv_send), bytes(iv_recv)
        self._gcm_send, self._gcm_recv = AESGCM(bytes(k_send)), AESGCM(bytes(k_recv))
        self.send_seq = 0
        self.recv_seq = 0

    @staticmethod
    def _nonce(iv: bytes, seq: int) -> bytes:
        return bytes(a ^ b for a, b in zip(iv, b"\x00" * 4 + struct.pack(">Q", seq)))

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        if self.send_seq >= MAX_SEQ:
            raise HandshakeError("límite de registros alcanzado: renegociar la sesión")
        header = bytes([1, self._dir_send]) + struct.pack(">Q", self.send_seq)
        ct = self._gcm_send.encrypt(self._nonce(self._iv_send, self.send_seq), plaintext, header + aad)
        self.send_seq += 1
        return header + ct

    def open(self, record: bytes, aad: bytes = b"") -> bytes:
        if len(record) < 10 + AESGCM.TAG_SIZE:
            raise InvalidTag("registro demasiado corto")
        header, body = record[:10], record[10:]
        if header[0] != 1 or header[1] != self._dir_recv:
            raise ReplayError("versión o dirección inválida (¿reflexión?)")
        seq = struct.unpack(">Q", header[2:])[0]
        if seq != self.recv_seq:
            raise ReplayError("número de secuencia inesperado: %d (esperado %d)" % (seq, self.recv_seq))
        pt = self._gcm_recv.decrypt(self._nonce(self._iv_recv, seq), body, header + aad)
        self.recv_seq += 1                      # solo avanza si la etiqueta fue válida
        return pt

    def close(self):
        for k in self._k:
            wipe(k)


class Handshake:
    LABELS = {"client": b"client finished", "server": b"server finished"}

    def __init__(self, role: str, group: DHGroup = MODP14, psk: bytes = None):
        assert role in ("client", "server")
        self.role, self.group, self.psk = role, group, psk
        self._x = None
        self._ch = self._sh = None
        self._keys = None
        self._th = None

    # -------- mensajes --------
    def client_hello(self) -> bytes:
        self._x, A = self.group.generate_keypair()
        self._ch = (MAGIC + bytes([T_CLIENT_HELLO, self.group.group_id]) + secrets.token_bytes(32)
                    + self.group.encode_public(A))
        return self._ch

    def process_client_hello(self, msg: bytes) -> bytes:
        """Servidor: valida ClientHello, genera ServerHello y deriva claves."""
        if msg[:4] != MAGIC or msg[4] != T_CLIENT_HELLO:
            raise HandshakeError("ClientHello inválido")
        grp = GROUPS.get(msg[5])
        if grp is None:
            raise HandshakeError("grupo DH no soportado: %d" % msg[5])
        if len(msg) != 6 + 32 + grp.nbytes:
            raise HandshakeError("longitud de ClientHello incorrecta")
        self.group = grp
        A = int.from_bytes(msg[38:], "big")
        self._ch = bytes(msg)
        self._x, B = grp.generate_keypair()
        self._sh = (MAGIC + bytes([T_SERVER_HELLO, grp.group_id]) + secrets.token_bytes(32)
                    + grp.encode_public(B))
        try:
            z = grp.shared_secret(self._x, A)
        except InvalidPublicKey as e:
            raise HandshakeError("clave pública del cliente rechazada: %s" % e)
        self._derive(z)
        return self._sh

    def process_server_hello(self, msg: bytes) -> None:
        """Cliente: valida ServerHello y deriva claves."""
        if msg[:4] != MAGIC or msg[4] != T_SERVER_HELLO or msg[5] != self.group.group_id:
            raise HandshakeError("ServerHello inválido")
        if len(msg) != 6 + 32 + self.group.nbytes:
            raise HandshakeError("longitud de ServerHello incorrecta")
        B = int.from_bytes(msg[38:], "big")
        self._sh = bytes(msg)
        try:
            z = self.group.shared_secret(self._x, B)
        except InvalidPublicKey as e:
            raise HandshakeError("clave pública del servidor rechazada: %s" % e)
        self._derive(z)

    # -------- derivación --------
    def _derive(self, z: bytes):
        self._th = sha256(self._ch + self._sh)
        prk = hkdf_extract(self._th, z)
        self._keys = {
            "c2s_key": hkdf_expand(prk, b"dhaes v1 c2s key", 32),
            "s2c_key": hkdf_expand(prk, b"dhaes v1 s2c key", 32),
            "c2s_iv": hkdf_expand(prk, b"dhaes v1 c2s iv", 12),
            "s2c_iv": hkdf_expand(prk, b"dhaes v1 s2c iv", 12),
            "confirm": hkdf_expand(prk, b"dhaes v1 confirm", 32),
        }
        self._x = None            # descarta el exponente privado (secreto efímero)

    def _mac(self, role: str) -> bytes:
        k = self._keys["confirm"]
        if self.psk is not None:
            k = hmac_sha256(self.psk, k)
        return hmac_sha256(k, self._th + self.LABELS[role])

    def finished(self) -> bytes:
        return MAGIC + bytes([T_FINISHED]) + self._mac(self.role)

    def verify_finished(self, msg: bytes) -> None:
        peer = "server" if self.role == "client" else "client"
        if msg[:4] != MAGIC or len(msg) != 37 or msg[4] != T_FINISHED:
            raise HandshakeError("Finished inválido")
        if not ct_equal(msg[5:], self._mac(peer)):
            raise HandshakeError("Finished no coincide: claves distintas o handshake manipulado (MITM)")

    def session(self) -> Session:
        k = self._keys
        if self.role == "client":
            return Session("client", k["c2s_key"], k["s2c_key"], k["c2s_iv"], k["s2c_iv"])
        return Session("server", k["s2c_key"], k["c2s_key"], k["s2c_iv"], k["c2s_iv"])


def run_in_memory(group=MODP14, psk_client=None, psk_server=None):
    """Ejecuta un handshake completo en memoria y devuelve (sesión_cliente, sesión_servidor)."""
    c, s = Handshake("client", group, psk_client), Handshake("server", group, psk_server)
    ch = c.client_hello()
    sh = s.process_client_hello(ch)
    c.process_server_hello(sh)
    s.verify_finished(c.finished())
    c.verify_finished(s.finished())
    return c.session(), s.session()
