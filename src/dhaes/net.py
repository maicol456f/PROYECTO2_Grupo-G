"""Transporte TCP mínimo: tramas con prefijo de longitud (4 bytes, big-endian)."""
import socket
import struct

MAX_FRAME = 1 << 20  # 1 MiB


def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack(">I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("conexión cerrada por el par")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> bytes:
    (n,) = struct.unpack(">I", _recv_exact(sock, 4))
    if n > MAX_FRAME:
        raise ValueError("trama demasiado grande")
    return _recv_exact(sock, n)
