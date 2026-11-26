"""Pruebas de la capa API de la interfaz gráfica (sin abrir el navegador)."""
import base64
import json
import os
import sys
import threading
import unittest
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from dhaes import gui


class TestGuiAPI(unittest.TestCase):
    def test_handshake_psk_igual_distinto_y_sin_psk(self):
        self.assertTrue(gui.api_handshake({"group": 14, "psk_a": "k", "psk_b": "k"})["ok"])
        r = gui.api_handshake({"group": 14, "psk_a": "k", "psk_b": "otra"})
        self.assertFalse(r["ok"])
        self.assertIn("RECHAZADO", r["steps"][-1]["title"])
        r = gui.api_handshake({"group": 14})
        self.assertTrue(r["ok"])
        self.assertIsNotNone(r["mitm_warning"])

    def test_canal_y_ataques(self):
        gui.api_handshake({"group": 14, "psk_a": "k", "psk_b": "k"})
        r = gui.api_send({"from": "alice", "text": "hola"})
        self.assertTrue(r["ok"])
        self.assertEqual(r["received"], "hola")
        for kind in ("tamper", "replay", "reflect"):
            j = gui.api_inject({"kind": kind})
            self.assertTrue(j["ok"], kind)
            self.assertIn("RECHAZADO", j["result"])
        self.assertIn("etiqueta GCM", gui.api_inject({"kind": "tamper"})["result"])
        self.assertTrue(gui.api_send({"from": "bob", "text": "sigue vivo"})["ok"])   # el canal no se rompe

    def test_archivos(self):
        k = gui.api_keygen({"group": 14})
        data = os.urandom(3000)
        enc = gui.api_encrypt({"pub": k["pub"], "data": base64.b64encode(data).decode()})
        dec = gui.api_decrypt({"key": k["key"], "data": enc["blob"]})
        self.assertTrue(dec["ok"])
        self.assertEqual(base64.b64decode(dec["data"]), data)
        self.assertFalse(gui.api_decrypt({"key": k["key"], "data": enc["blob"], "tamper": True})["ok"])

    def test_primos_y_modexp(self):
        self.assertTrue(gui.api_isprime({"n": "170141183460469231731687303715884105727"})["prime"])
        self.assertFalse(gui.api_isprime({"n": "170141183460469231731687303715884105729"})["prime"])
        self.assertTrue(gui.api_modexp({"b": 2, "e": 1000003, "m": 1000000007})["check"])
        self.assertTrue(gui.api_genprime({"bits": 64})["q_prime"])

    def test_servidor_http_seguro(self):
        httpd = gui.ThreadingHTTPServer(("127.0.0.1", 0), gui.Handler)
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            base = "http://127.0.0.1:%d" % port
            self.assertEqual(urllib.request.urlopen(base + "/").status, 200)
            req = urllib.request.Request(base + "/api/keygen", b"{}", {"Content-Type": "application/json"})
            with self.assertRaises(urllib.error.HTTPError) as c:         # sin X-Requested-With
                urllib.request.urlopen(req)
            self.assertEqual(c.exception.code, 403)
            req = urllib.request.Request(base + "/api/keygen", b"{}", {"X-Requested-With": "dhaes"})
            self.assertIn("pub", json.load(urllib.request.urlopen(req)))
            req = urllib.request.Request(base + "/", headers={"Host": "evil.example"})   # DNS rebinding
            with self.assertRaises(urllib.error.HTTPError) as c:
                urllib.request.urlopen(req)
            self.assertEqual(c.exception.code, 403)
        finally:
            httpd.shutdown()
            httpd.server_close()


if __name__ == "__main__":
    unittest.main()
