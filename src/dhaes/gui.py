"""Interfaz gráfica web local:  python -m dhaes gui [--port 8080] [--no-browser]

Servidor HTTP mínimo (solo biblioteca estándar) que expone la lógica criptográfica del
paquete a una página HTML. Escucha SOLO en 127.0.0.1. Toda la criptografía se ejecuta
en Python con nuestras implementaciones; el navegador solo dibuja los resultados.

Protecciones del propio servidor (por buenas prácticas, aunque sea local):
  - solo acepta peticiones cuyo Host sea localhost/127.0.0.1 (anti DNS-rebinding)
  - las peticiones POST exigen la cabecera X-Requested-With (anti CSRF desde otras webs)
  - cuerpo máximo de 4 MiB
"""
import base64
import contextlib
import io
import json
import os
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import attacks, bench, selftest
from .dh import GROUPS
from .gcm import InvalidTag
from .hybrid_file import decrypt_bytes, encrypt_bytes
from .primes import gen_safe_prime, is_probable_prime, modexp
from .protocol import Handshake, HandshakeError, ReplayError

WEB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
MAX_BODY = 4 * 1024 * 1024
_LOCK = threading.Lock()        # stdout capturado y estado de la sesión son globales
STATE = {"ca": None, "sb": None, "last": None, "group": None}


class _Capturing(Handshake):
    """Handshake que además guarda Z = g^(ab) para mostrarlo en la demo educativa."""

    def _derive(self, z):
        self.z = z
        super()._derive(z)


def _hx(b, n=32):
    h = b.hex()
    return h if len(h) <= 2 * n else h[:2 * n] + "…"


def _capture(fn, *a):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        res = fn(*a)
    return res, buf.getvalue()


# ------------------------------------------------------------------ API
def api_handshake(d):
    G = GROUPS[int(d.get("group", 14))]
    pa = d.get("psk_a", "").encode() or None
    pb = d.get("psk_b", "").encode() or None
    c, s = _Capturing("client", G, pa), _Capturing("server", G, pb)
    steps, t0 = [], time.perf_counter()

    def ms():
        return round((time.perf_counter() - t0) * 1e3, 1)

    ch = c.client_hello()
    steps.append({"who": "alice", "title": "ClientHello  (Alice → Bob)", "ms": ms(), "ok": True,
                  "items": [["grupo", "%s (%d bits)" % (G.name, G.p.bit_length())],
                            ["nonce_c", ch[6:38].hex()],
                            ["A = g^a mod p", _hx(ch[38:], 40)]],
                  "note": "Alice elige a secreto y envía A. El exponente a nunca sale de su equipo."})
    try:
        sh = s.process_client_hello(ch)
        steps.append({"who": "bob", "title": "ServerHello  (Bob → Alice)", "ms": ms(), "ok": True,
                      "items": [["validación de A", "A en [2, p-2] y A^q ≡ 1 (mod p): válida"],
                                ["nonce_s", sh[6:38].hex()],
                                ["B = g^b mod p", _hx(sh[38:], 40)]],
                      "note": "Bob valida la clave pública (SP 800-56A), responde con B y ya puede calcular Z."})
        c.process_server_hello(sh)
    except HandshakeError as e:
        steps.append({"who": "bob", "title": "Handshake abortado", "ms": ms(), "ok": False,
                      "items": [["motivo", str(e)]], "note": ""})
        return {"ok": False, "steps": steps}
    same = c.z == s.z
    steps.append({"who": "both", "title": "Secreto compartido y derivación de claves", "ms": ms(), "ok": same,
                  "items": [["Z = g^(ab) mod p", _hx(c.z, 40) + "   (nunca viaja por la red)"],
                            ["Z igual en ambos lados", "sí" if same else "NO"],
                            ["th = SHA256(CH‖SH)", c._th.hex()],
                            ["k_c2s  (AES-256)", c._keys["c2s_key"].hex()],
                            ["k_s2c  (AES-256)", c._keys["s2c_key"].hex()],
                            ["IV base c2s / s2c", c._keys["c2s_iv"].hex() + " / " + c._keys["s2c_iv"].hex()]],
                  "note": "PRK = HKDF-Extract(salt = th, IKM = Z). Claves e IV distintos por dirección (HKDF-Expand)."})
    try:
        s.verify_finished(c.finished())
        steps.append({"who": "alice", "title": "Finished de Alice  (HMAC)", "ms": ms(), "ok": True,
                      "items": [["MAC", c.finished()[5:].hex()], ["verificado por Bob", "sí"]], "note": ""})
        c.verify_finished(s.finished())
        steps.append({"who": "bob", "title": "Finished de Bob  (HMAC)", "ms": ms(), "ok": True,
                      "items": [["MAC", s.finished()[5:].hex()], ["verificado por Alice", "sí"]],
                      "note": "Confirmación de clave: ambos demuestran conocer las mismas claves%s."
                              % (" y el PSK" if pa and pb else "")})
    except HandshakeError as e:
        steps.append({"who": "both", "title": "Finished RECHAZADO", "ms": ms(), "ok": False,
                      "items": [["motivo", str(e)]],
                      "note": "Los PSK no coinciden (o el handshake fue manipulado): no se abre el canal."})
        return {"ok": False, "steps": steps}
    with _LOCK:
        STATE.update(ca=c.session(), sb=s.session(), last=None, group=G.name)
    return {"ok": True, "steps": steps, "total_ms": ms(),
            "mitm_warning": None if (pa and pb) else
            "Sin PSK el acuerdo DH no está autenticado: un atacante activo (MITM) podría interponerse."}


def _record_info(sess, rec, plaintext, seq):
    return {"seq": seq, "header": rec[:10].hex(), "ciphertext": _hx(rec[10:-16], 48),
            "tag": rec[-16:].hex(), "nonce": sess._nonce(sess._iv_send, seq).hex(),
            "bytes": len(rec), "plaintext": plaintext}


def api_send(d):
    who, text = d["from"], d.get("text", "")
    with _LOCK:
        ca, sb = STATE["ca"], STATE["sb"]
        if ca is None:
            return {"error": "Primero ejecuta el handshake en la pestaña 1."}
        snd, rcv = (ca, sb) if who == "alice" else (sb, ca)
        seq = snd.send_seq
        rec = snd.seal(text.encode(), b"")
        info = _record_info(snd, rec, text, seq)
        STATE["last"] = {"rec": rec, "to": "bob" if who == "alice" else "alice"}
        try:
            got = rcv.open(rec).decode(errors="replace")
            info.update(ok=True, received=got, to="bob" if who == "alice" else "alice")
        except (InvalidTag, ReplayError) as e:
            info.update(ok=False, error=str(e))
        return info


def api_inject(d):
    kind = d["kind"]
    with _LOCK:
        ca, sb, last = STATE["ca"], STATE["sb"], STATE["last"]
        if ca is None or last is None:
            return {"error": "Envía primero un mensaje para tener un registro que atacar."}
        to_bob = last["to"] == "bob"
        snd, rcv = (ca, sb) if to_bob else (sb, ca)
        if kind == "tamper":
            # registro NUEVO (la secuencia coincide con la esperada) con 1 bit alterado: falla la etiqueta
            seq = snd.send_seq
            real = snd.seal(b"Transferir 100 Bs a Maria", b"")
            bad = bytearray(real)
            bad[11] ^= 0x01
            try:
                rcv.open(bytes(bad))
                return {"ok": False, "result": "ACEPTADO (¡fallo de seguridad!)"}
            except (InvalidTag, ReplayError) as e:
                msg = "RECHAZADO: %s" % e
            try:                                            # el registro legítimo sí pasa: el canal sigue vivo
                rcv.open(real)
                msg += "  ·  el registro original sin alterar SÍ se acepta (seq %d)" % seq
            except (InvalidTag, ReplayError):
                pass
            return {"ok": True, "result": msg, "kind": kind, "sent": _hx(bytes(bad), 40)}
        rec = last["rec"]
        if kind == "replay":
            target = rec                                   # reenvío del mismo registro
        elif kind == "reflect":
            target, rcv = rec, snd                         # devolver al emisor su propio registro
        else:
            return {"error": "ataque desconocido"}
        try:
            rcv.open(target)
            return {"ok": False, "result": "ACEPTADO (¡fallo de seguridad!)"}
        except (InvalidTag, ReplayError) as e:
            return {"ok": True, "result": "RECHAZADO: %s" % e, "kind": kind,
                    "sent": _hx(target, 40)}


def api_keygen(d):
    G = GROUPS[int(d.get("group", 14))]
    x, y = G.generate_keypair()
    return {"key": json.dumps({"group": G.group_id, "x": format(x, "x")}, indent=1),
            "pub": json.dumps({"group": G.group_id, "y": format(y, "x")}, indent=1),
            "y_short": _hx(G.encode_public(y), 24)}


def api_encrypt(d):
    data = base64.b64decode(d["data"])
    if len(data) > 1 << 20:
        return {"error": "Archivo demasiado grande para la demo (máx. 1 MiB; el GCM está en Python puro)."}
    t = time.perf_counter()
    blob = encrypt_bytes(json.loads(d["pub"]), data)
    return {"blob": base64.b64encode(blob).decode(), "in": len(data), "out": len(blob),
            "ms": round((time.perf_counter() - t) * 1e3, 1), "head": _hx(blob, 28)}


def api_decrypt(d):
    blob = bytearray(base64.b64decode(d["data"]))
    if d.get("tamper"):
        blob[len(blob) // 2] ^= 0x01
    t = time.perf_counter()
    try:
        data = decrypt_bytes(json.loads(d["key"]), bytes(blob))
    except InvalidTag as e:
        return {"ok": False, "error": "Autenticación fallida: %s (archivo alterado o clave incorrecta)" % e}
    except (ValueError, KeyError) as e:
        return {"ok": False, "error": "Archivo/clave no válidos: %s" % e}
    return {"ok": True, "data": base64.b64encode(data).decode(), "in": len(blob), "out": len(data),
            "ms": round((time.perf_counter() - t) * 1e3, 1)}


def api_attack(d):
    fn = attacks.ALL[d["name"]]
    ok, out = _capture(fn)
    return {"ok": bool(ok), "output": out}


def api_selftest(d):
    ok, out = _capture(selftest.run)
    return {"ok": bool(ok), "output": out}


def api_genprime(d):
    bits = max(32, min(int(d.get("bits", 128)), 512))
    t = time.perf_counter()
    p = gen_safe_prime(bits)
    return {"p": str(p), "hex": format(p, "x"), "bits": p.bit_length(),
            "q_prime": is_probable_prime((p - 1) // 2), "seconds": round(time.perf_counter() - t, 3)}


def api_isprime(d):
    raw = str(d.get("n", "")).strip().replace("_", "")
    try:
        n = int(raw, 0) if raw[:2].lower() in ("0x", "0b", "0o") else int(raw)
    except ValueError:
        return {"error": "Número no válido (usa decimal o 0x...)."}
    if n.bit_length() > 4096:
        return {"error": "Máximo 4096 bits."}
    rounds = max(1, min(int(d.get("rounds", 40)), 100))
    t = time.perf_counter()
    res = is_probable_prime(n, rounds)
    return {"prime": res, "bits": n.bit_length(), "rounds": rounds,
            "error_bound": "≤ 4^-%d" % rounds if res else "—", "ms": round((time.perf_counter() - t) * 1e3, 2)}


def api_modexp(d):
    try:
        b, e, m = (int(str(d[k]).strip(), 0) for k in ("b", "e", "m"))
    except (ValueError, KeyError):
        return {"error": "Valores no válidos."}
    if m < 2 or max(b.bit_length(), e.bit_length(), m.bit_length()) > 4096:
        return {"error": "Módulo ≥ 2 y máximo 4096 bits."}
    return {"result": str(modexp(b, e, m)), "check": modexp(b, e, m) == pow(b, e, m)}


def api_bench(d):
    _, out = _capture(bench.main, True, None)
    return {"output": out}


ROUTES = {"/api/handshake": api_handshake, "/api/send": api_send, "/api/inject": api_inject,
          "/api/keygen": api_keygen, "/api/encrypt": api_encrypt, "/api/decrypt": api_decrypt,
          "/api/attack": api_attack, "/api/selftest": api_selftest, "/api/genprime": api_genprime,
          "/api/isprime": api_isprime, "/api/modexp": api_modexp, "/api/bench": api_bench}


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "dhaes-gui"

    def log_message(self, fmt, *args):      # silencioso
        pass

    def _host_ok(self):
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in ("127.0.0.1", "localhost", "::1")

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, b"{}")
        if self.path.split("?")[0] in ("/", "/index.html"):
            with open(os.path.join(WEB_DIR, "index.html"), "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        self._send(404, b'{"error":"no encontrado"}')

    def do_POST(self):
        if not self._host_ok() or self.headers.get("X-Requested-With") != "dhaes":
            return self._send(403, b'{"error":"prohibido"}')
        fn = ROUTES.get(self.path)
        if fn is None:
            return self._send(404, b'{"error":"ruta desconocida"}')
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if n > MAX_BODY:
                return self._send(413, b'{"error":"cuerpo demasiado grande"}')
            data = json.loads(self.rfile.read(n) or b"{}")
            res = fn(data)
            self._send(200, json.dumps(res).encode())
        except Exception as e:      # noqa: BLE001  (la GUI nunca debe tumbar el servidor)
            self._send(400, json.dumps({"error": "%s: %s" % (type(e).__name__, e)}).encode())


def serve(port=8080, open_browser=True):
    httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = "http://127.0.0.1:%d/" % port
    print("Interfaz DH + AES-256-GCM en %s   (Ctrl+C para salir)" % url)
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServidor detenido.")
    finally:
        httpd.server_close()
    return 0
