# -*- coding: utf-8 -*-
# MIDXEMPIRE — locked package loader
import base64 as _b, hashlib as _h, hmac as _m, zlib as _z, sys as _s, os as _o

_P = ['rdRv21/kzEU=', 'fcgGYsGwaf0=', '4T9ygdZQS9E=', 'bQU1Q4jKmfY=']
_M = ['OsxwNuL2YlU=', '295GbMWeYDk=', 'T8udTD4D+4Q=', '8XDrFqd90tc=']


def _seed():
    d = []
    for i in range(4):
        x = _b.b64decode(_P[i].encode())
        m = _b.b64decode(_M[i].encode())
        d.append(bytes(a ^ b for a, b in zip(x, m)))
    return b"".join(d)


def _xor(data, k):
    out = bytearray()
    c = 0
    while len(out) < len(data):
        out += _h.sha256(k + c.to_bytes(4, "big")).digest()
        c += 1
    return bytes(a ^ b for a, b in zip(data, out))


def _fail(msg):
    print("  [!] " + msg)
    _s.exit(1)


def _run():
    here = _o.path.dirname(_o.path.abspath(__file__))
    p = _o.path.join(here, "midx_gen.dat")
    if not _o.path.isfile(p):
        _fail("package file missing (midx_gen.dat)")
    data = open(p, "rb").read()
    if not data.startswith(b"MIDXPKG1") or len(data) < 48:
        _fail("package damaged - cannot start")
    tag, ct = data[8:40], data[40:]
    k = _h.sha256(_seed()).digest()
    mk = _h.sha256(k + b"|mac").digest()
    if not _m.compare_digest(_m.new(mk, ct, _h.sha256).digest(), tag):
        _fail("integrity check failed - package was modified")
    ek = _h.sha256(k + b"|enc").digest()
    try:
        src = _z.decompress(_xor(ct, ek)).decode("utf-8")
    except Exception:
        _fail("package unreadable")
    code = compile(src, "<midx>", "exec")
    g = {"__name__": "__main__", "__file__": p, "__builtins__": __builtins__}
    exec(code, g)


if __name__ == "__main__":
    _run()
