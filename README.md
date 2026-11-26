# Proyecto 2 – ELC107 Criptografía y Seguridad (UAGRM · FICCT)

**Tema 2:** Protocolo de Intercambio de Claves Diffie-Hellman y Cifrado Híbrido AES-256-GCM.

Implementación **desde cero** (sin librerías de caja negra) de:

| Componente | Archivo | Estándar |
|---|---|---|
| Exponenciación modular, Euclides, Miller-Rabin, primos seguros | `src/dhaes/primes.py` | Rabin (1980) |
| Diffie-Hellman en Z_p* (MODP-2048/3072) + validación de claves públicas | `src/dhaes/dh.py` | RFC 3526, SP 800-56A |
| SHA-256 | `src/dhaes/sha256.py` | FIPS 180-4 |
| HMAC-SHA256 y HKDF | `src/dhaes/hmac_hkdf.py` | RFC 2104, RFC 5869 |
| AES-128/192/256 (S-box calculada en GF(2^8)) | `src/dhaes/aes.py` | FIPS 197 |
| AES-GCM (CTR + GHASH) | `src/dhaes/gcm.py` | SP 800-38D |
| Handshake + canal AEAD (secuencia, anti-replay) | `src/dhaes/protocol.py` | diseño propio |
| Cifrado híbrido de archivos | `src/dhaes/hybrid_file.py` | diseño propio |
| Interfaz gráfica web local (stdlib, sin dependencias) | `src/dhaes/gui.py`, `src/dhaes/web/index.html` | — |
| Ataques en vivo y benchmarks | `src/dhaes/attacks.py`, `bench.py` | — |

La única fuente externa es `secrets` (CSPRNG del sistema operativo). `hashlib` y la librería
`cryptography` se usan **solo en las pruebas** como oráculos de comparación.

## Instalación rápida

Requisitos: **Python 3.8 o superior**. No hay dependencias para ejecutar el sistema.

```bash
git clone <URL-DEL-REPOSITORIO>
cd PROYECTO2_GrupoXX
cd src
python -m dhaes gui             # INTERFAZ GRÁFICA: abre http://127.0.0.1:8080 en el navegador
python -m dhaes selftest        # verifica las primitivas con vectores oficiales
python -m dhaes demo            # demostración paso a paso
```

(Opcional, solo para las comparaciones cruzadas de las pruebas: `pip install cryptography`.)

## Comandos principales (ejecutar dentro de `src/`)

```bash
python -m dhaes gui [--port 8080] [--no-browser]    # interfaz gráfica web local
python -m dhaes selftest
python -m dhaes demo [--group 14|15] [--message "texto"]
python -m dhaes server --port 9000 [--psk CLAVE]        # terminal 1
python -m dhaes client --port 9000 --msg "hola" [--psk CLAVE]   # terminal 2
python -m dhaes keygen bob
python -m dhaes encrypt --pub bob.pub archivo.txt archivo.enc
python -m dhaes decrypt --key bob.key archivo.enc recuperado.txt
python -m dhaes genprime --bits 256
python -m dhaes attack all        # o: tamper | replay | invalid-key | mitm | mitm-psk | dlog | nonce-reuse
python -m dhaes bench [--quick]
```

Pruebas unitarias (desde la raíz del repositorio): `python -m unittest discover -s tests -v`

Guía completa: **MANUAL_DESPLIEGUE.md**.
