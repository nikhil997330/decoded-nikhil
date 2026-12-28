"""Clean bridge loader for midx_gen/midx_gen.dat (non-interactive)."""
from __future__ import annotations

import base64 as _b
import hashlib as _h
import hmac as _m
import os
import threading
import zlib as _z
from pathlib import Path
from typing import Any, Dict

_P = ['rdRv21/kzEU=', 'fcgGYsGwaf0=', '4T9ygdZQS9E=', 'bQU1Q4jKmfY=']
_M = ['OsxwNuL2YlU=', '295GbMWeYDk=', 'T8udTD4D+4Q=', '8XDrFqd90tc=']

_LOCK = threading.Lock()
_NS: Dict[str, Any] | None = None


def _seed() -> bytes:
    out = []
    for i in range(4):
        x = _b.b64decode(_P[i].encode())
        m = _b.b64decode(_M[i].encode())
        out.append(bytes(a ^ b for a, b in zip(x, m)))
    return b"".join(out)


def _xor(data: bytes, k: bytes) -> bytes:
    out = bytearray()
    c = 0
    while len(out) < len(data):
        out += _h.sha256(k + c.to_bytes(4, "big")).digest()
        c += 1
    return bytes(a ^ b for a, b in zip(data, out))


def load_midx(storage_dir: Path | str | None = None) -> Dict[str, Any]:
    """Decrypt and load midx_gen.dat once without executing interactive main()."""
    global _NS
    with _LOCK:
        if _NS is not None:
            return _NS

        root = Path(__file__).resolve().parent
        dat_path = root / "midx_gen" / "midx_gen.dat"
        if not dat_path.is_file():
            raise FileNotFoundError(f"MIDX core missing: {dat_path}")

        raw = dat_path.read_bytes()
        if not raw.startswith(b"MIDXPKG1") or len(raw) < 48:
            raise RuntimeError("midx_gen.dat is corrupted")

        tag, ct = raw[8:40], raw[40:]
        k = _h.sha256(_seed()).digest()
        mk = _h.sha256(k + b"|mac").digest()
        if not _m.compare_digest(_m.new(mk, ct, _h.sha256).digest(), tag):
            raise RuntimeError("midx_gen.dat integrity check failed")

        ek = _h.sha256(k + b"|enc").digest()
        src = _z.decompress(_xor(ct, ek)).decode("utf-8")

        # Execute with __name__='midx_core' so `if __name__ == "__main__": main()` is skipped.
        ns: Dict[str, Any] = {
            "__name__": "midx_core",
            "__file__": str(dat_path),
            "__builtins__": __builtins__,
        }
        exec(compile(src, "<midx_core>", "exec"), ns)

        # Redirect file dumps cleanly into DATA_DIR/generated so /app stays clean.
        if storage_dir is None:
            data_dir = Path(
                os.environ.get("JNL_DATA_DIR", str(root / "webapp" / "instance"))
            ).expanduser()
            storage_dir = data_dir / "generated"
        storage_path = Path(storage_dir)
        storage_path.mkdir(parents=True, exist_ok=True)
        ns["CURRENT_DIR"] = str(storage_path)
        ns["ACCOUNTS_FILE"] = str(storage_path / "account.json")
        ns["GEN_FILE"] = str(storage_path / "MIDx.json")
        ns["ACCOUNT_TXT_FILE"] = str(storage_path / "account.txt")
        ns["DEVICES_FILE"] = str(storage_path / "devices.json")

        # Guest registration rate-limit gap (original 1.6s). Lowering caused 429 server rejects.
        try:
            _gap = os.environ.get("JNL_REG_MIN_GAP")
            if _gap is not None and "_REG_MIN_GAP" in ns:
                ns["_REG_MIN_GAP"] = float(_gap)
            elif "_REG_MIN_GAP" in ns:
                ns["_REG_MIN_GAP"] = max(float(ns.get("_REG_MIN_GAP", 1.6)), 1.6)
        except Exception:
            pass
        _NS = ns
        return _NS


def get_account_generator(storage_dir: Path | str | None = None):
    return load_midx(storage_dir)["AccountGenerator"]


def build_ob56_login_payloads(open_id: str, access_token: str, platform: str = "4", region: str = "IND"):
    """Build matched OB56 (MajorLogin, GetLoginData) AES-encrypted payloads + Unity version."""
    ns = load_midx()
    cfg = ns["Config"]
    lang = cfg.REGION_LANG.get((region or "IND").upper(), "hi")
    enc_ml, enc_ld = ns["build_login_and_data_payloads"](
        access_token=access_token,
        open_id=open_id,
        platform=str(platform),
        game_version=cfg.GAME_VERSION,
        lang_code=lang,
        region=(region or "IND").upper(),
        client_version_code=cfg.GAME_VERSION_CODE,
    )
    return enc_ml, enc_ld, cfg.UNITY_VERSION, cfg.RELEASE_VER
