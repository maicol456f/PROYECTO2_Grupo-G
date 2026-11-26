"""Interfaz de línea de comandos:  python -m dhaes <comando> [opciones]

Comandos: gui | selftest | demo | server | client | keygen | encrypt | decrypt |
          genprime | attack | bench
"""
import argparse
import socket
import sys
import time

from . import attacks, bench, hybrid_file, selftest
from .dh import GROUPS, MODP14, DHGroup
from .gcm import InvalidTag
from .net import recv_frame, send_frame
from .primes import gen_safe_prime, is_probable_prime
from .protocol import Handshake, HandshakeError, ReplayError, run_in_memory


def _psk(args):
    return args.psk.encode() if getattr(args, "psk", None) else None


def _hx(b, n=24):
    h = b.hex()
    return h if len(h) <= 2 * n else h[:2 * n] + "..."


# ---------------------------------------------------------------- demo
def cmd_demo(args):
    G = GROUPS[args.group]
    print("=== Demo Diffie-Hellman + AES-256-GCM (grupo %s, %d bits) ===" % (G.name, G.p.bit_length()))
    c, s = Handshake("client", G), Handshake("server", G)
    t0 = time.time()
    ch = c.client_hello()
    print("1) Alice -> Bob  ClientHello  A = g^a mod p = %s" % _hx(ch[38:]))
    sh = s.process_client_hello(ch)
    print("2) Bob -> Alice  ServerHello  B = g^b mod p = %s" % _hx(sh[38:]))
    c.process_server_hello(sh)
    print("3) Ambos calculan Z = g^(ab) mod p  (nunca viaja por el canal) y derivan claves con HKDF-SHA256")
    print("   th = SHA256(ClientHello||ServerHello) = %s" % c._th.hex())
    print("   k_c2s (AES-256) = %s" % _hx(c._keys["c2s_key"], 32))
    print("   ¿Claves iguales en ambos lados? %s" % (c._keys == s._keys))
    s.verify_finished(c.finished())
    c.verify_finished(s.finished())
    print("4) Confirmación de clave (Finished/HMAC) verificada en ambos sentidos [%.0f ms en total]"
          % ((time.time() - t0) * 1e3))
    ca, sb = c.session(), s.session()
    for msg in (args.message.encode(), "Segundo mensaje, cifrado con otro nonce".encode()):
        rec = ca.seal(msg)
        print("5) Alice cifra %r" % msg.decode())
        print("   registro en el cable: %s" % _hx(rec, 40))
        print("   Bob descifra y verifica etiqueta: %r" % sb.open(rec).decode())
    rec = sb.seal(b"Recibido, Alice")
    print("6) Bob responde cifrado: %s -> Alice lee %r" % (_hx(rec, 20), ca.open(rec).decode()))
    ca.close()
    sb.close()
    return 0


# ---------------------------------------------------------------- red
def cmd_server(args):
    G = GROUPS[args.group]
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(1)
    print("[servidor] escuchando en %s:%d (PSK: %s)" % (args.host, args.port, "sí" if args.psk else "no"))
    while True:
        conn, addr = srv.accept()
        print("[servidor] conexión de %s:%d" % addr)
        try:
            hs = Handshake("server", G, _psk(args))
            ch = recv_frame(conn)
            send_frame(conn, hs.process_client_hello(ch))
            hs.verify_finished(recv_frame(conn))
            send_frame(conn, hs.finished())
            sess = hs.session()
            print("[servidor] handshake OK; canal AES-256-GCM establecido")
            while True:
                try:
                    rec = recv_frame(conn)
                except ConnectionError:
                    break
                try:
                    msg = sess.open(rec)
                except (InvalidTag, ReplayError) as e:
                    print("[servidor] registro RECHAZADO: %s" % e)
                    break
                print("[servidor] cifrado=%s  ->  mensaje=%r" % (_hx(rec, 12), msg.decode(errors="replace")))
                send_frame(conn, sess.seal(b"ACK: " + msg))
            sess.close()
        except HandshakeError as e:
            print("[servidor] handshake FALLIDO: %s" % e)
        except Exception as e:           # noqa: BLE001
            print("[servidor] error: %s" % e)
        finally:
            conn.close()
        if args.once:
            return 0


def cmd_client(args):
    G = GROUPS[args.group]
    conn = socket.create_connection((args.host, args.port))
    hs = Handshake("client", G, _psk(args))
    send_frame(conn, hs.client_hello())
    hs.process_server_hello(recv_frame(conn))
    send_frame(conn, hs.finished())
    try:
        hs.verify_finished(recv_frame(conn))
    except HandshakeError as e:
        print("[cliente] handshake FALLIDO: %s" % e)
        return 1
    except ConnectionError:
        print("[cliente] handshake FALLIDO: el servidor cerró la conexión (Finished rechazado: ¿PSK distinto?)")
        return 1
    sess = hs.session()
    print("[cliente] handshake OK; canal AES-256-GCM establecido")
    msgs = args.msg or []
    if not msgs:
        print("[cliente] escribe mensajes (Ctrl-D para terminar):")
        msgs = (line.rstrip("\n") for line in sys.stdin)
    for m in msgs:
        rec = sess.seal(m.encode())
        send_frame(conn, rec)
        print("[cliente] enviado cifrado=%s" % _hx(rec, 12))
        print("[cliente] respuesta: %s" % sess.open(recv_frame(conn)).decode())
    conn.close()
    sess.close()
    return 0


# ---------------------------------------------------------------- archivos
def cmd_keygen(args):
    k, p = hybrid_file.keygen(args.name, GROUPS[args.group])
    print("clave privada: %s\nclave pública: %s" % (k, p))
    return 0


def cmd_encrypt(args):
    n_in, n_out = hybrid_file.encrypt_file(args.pub, args.input, args.output)
    print("cifrado: %d B -> %d B (%s)" % (n_in, n_out, args.output))
    return 0


def cmd_decrypt(args):
    try:
        n_in, n_out = hybrid_file.decrypt_file(args.key, args.input, args.output)
    except InvalidTag as e:
        print("ERROR de autenticación: %s (archivo alterado o clave incorrecta)" % e)
        return 2
    print("descifrado: %d B -> %d B (%s)" % (n_in, n_out, args.output))
    return 0


# ---------------------------------------------------------------- varios
def cmd_genprime(args):
    t = time.time()
    p = gen_safe_prime(args.bits, lambda n: print("  ...%d candidatos" % n, flush=True))
    print("primo seguro de %d bits (%.1f s):\np = %d\nq=(p-1)/2 primo: %s"
          % (p.bit_length(), time.time() - t, p, is_probable_prime((p - 1) // 2)))
    return 0


def cmd_attack(args):
    if args.name == "all":
        return 0 if attacks.run_all() else 1
    return 0 if attacks.ALL[args.name]() else 1


def cmd_bench(args):
    bench.main(args.quick, args.out)
    return 0


def cmd_selftest(args):
    return 0 if selftest.run() else 1


def cmd_gui(args):
    from . import gui
    return gui.serve(args.port, not args.no_browser)


def build_parser():
    ap = argparse.ArgumentParser(prog="dhaes", description="Diffie-Hellman + AES-256-GCM (ELC107 Proyecto 2)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        p = sub.add_parser(name, help=help_)
        p.set_defaults(fn=fn)
        return p

    p = add("gui", cmd_gui, "abre la interfaz gráfica en el navegador (http://127.0.0.1:PUERTO)")
    p.add_argument("--port", type=int, default=8080)
    p.add_argument("--no-browser", action="store_true", help="no abrir el navegador automáticamente")
    add("selftest", cmd_selftest, "verifica las primitivas con vectores oficiales")
    p = add("demo", cmd_demo, "demostración paso a paso en memoria")
    p.add_argument("--group", type=int, choices=sorted(GROUPS), default=14)
    p.add_argument("--message", default="Hola Bob, este mensaje viaja cifrado")
    for name, fn in (("server", cmd_server), ("client", cmd_client)):
        p = add(name, fn, "%s TCP del canal seguro" % name)
        p.add_argument("--host", default="127.0.0.1")
        p.add_argument("--port", type=int, default=9000)
        p.add_argument("--group", type=int, choices=sorted(GROUPS), default=14)
        p.add_argument("--psk", help="clave pre-compartida (autentica el handshake y evita MITM)")
        if name == "server":
            p.add_argument("--once", action="store_true", help="atender una sola conexión")
        else:
            p.add_argument("--msg", action="append", help="mensaje a enviar (repetible)")
    p = add("keygen", cmd_keygen, "genera par DH estático (NOMBRE.key / NOMBRE.pub)")
    p.add_argument("name")
    p.add_argument("--group", type=int, choices=sorted(GROUPS), default=14)
    p = add("encrypt", cmd_encrypt, "cifra un archivo para una clave pública")
    p.add_argument("--pub", required=True)
    p.add_argument("input")
    p.add_argument("output")
    p = add("decrypt", cmd_decrypt, "descifra un archivo con la clave privada")
    p.add_argument("--key", required=True)
    p.add_argument("input")
    p.add_argument("output")
    p = add("genprime", cmd_genprime, "genera un primo seguro con Miller-Rabin")
    p.add_argument("--bits", type=int, default=256)
    p = add("attack", cmd_attack, "ataques en vivo")
    p.add_argument("name", choices=["all"] + sorted(attacks.ALL))
    p = add("bench", cmd_bench, "benchmarks de rendimiento")
    p.add_argument("--quick", action="store_true")
    p.add_argument("--out", help="guarda resultados en JSON")
    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
